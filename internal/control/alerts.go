package control

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const slackAction = "tw_challenge_2h"

var eventPattern = regexp.MustCompile("^[0-9a-f]{20}$")

func validateAlerts(cfg Config) error {
	if cfg.SlackSecret != "" || cfg.SlackTeam != "" || len(cfg.SlackApprovers) > 0 {
		if cfg.WebhookKind != "slack" || cfg.Webhook == "" || len(cfg.SlackSecret) < 24 || cfg.SlackTeam == "" || len(cfg.SlackApprovers) == 0 {
			return errors.New("interactive Slack approvals require a Slack webhook, signing secret, team ID and approved users")
		}
	}
	switch cfg.WebhookKind {
	case "pagerduty":
		if cfg.PagerDutyKey == "" || cfg.Webhook != "" {
			return errors.New("PagerDuty requires a routing key and an empty WEBHOOK_URL")
		}
	case "", "slack", "feishu":
	default:
		return errors.New("unsupported WEBHOOK_KIND")
	}
	return nil
}

func (c *Control) notify(e Event) error {
	if c.cfg.Webhook == "" && c.cfg.WebhookKind != "pagerduty" {
		return nil
	}
	link := strings.TrimRight(c.cfg.Console, "/") + "/triage?id=" + e.ID
	endpoint := c.cfg.Webhook
	if c.cfg.WebhookKind == "pagerduty" {
		endpoint = "https://events.pagerduty.com/v2/enqueue"
	}
	payload := c.alertPayload(e, link)
	return send("POST", endpoint, "", payload, nil, 5*time.Second)
}

func (c *Control) alertPayload(e Event, link string) any {
	// Only the aliases, restricted draft and aggregate numbers leave the node.
	title := fmt.Sprintf("Turing Wall · %s · %d requests", e.Reason, e.Group.N)
	if e.Band() != "unrated" {
		title += fmt.Sprintf(" · %s (%.2f)", e.Band(), e.Confidence)
	}
	replay := ""
	if v := e.Replay; v != nil {
		replay = fmt.Sprintf("History %d/%d · Cluster %d/%d", v.FP, v.History, v.TP, v.Cluster)
		if v.History > 0 && v.Cluster > 0 {
			replay += fmt.Sprintf(" (%.4f%% overlap, %.2f%% coverage)", 100*float64(v.FP)/float64(v.History), 100*float64(v.TP)/float64(v.Cluster))
		}
	}
	plain := func(key, value string) map[string]string { return map[string]string{key: "plain_text", "text": value} }
	parts := []string{title, replay, e.Summary, e.Draft}
	switch c.cfg.WebhookKind {
	case "pagerduty":
		return map[string]any{"routing_key": c.cfg.PagerDutyKey, "event_action": "trigger", "dedup_key": e.ID,
			"payload": map[string]any{"summary": title, "source": "turing-wall", "severity": "warning", "custom_details": map[string]string{"evidence": e.Summary, "replay": replay, "proposal": e.Draft}},
			"links":   []any{map[string]string{"href": link, "text": "Review"}}}
	case "feishu":
		return map[string]any{"msg_type": "interactive", "card": map[string]any{"elements": []any{
			map[string]any{"tag": "div", "text": plain("tag", strings.Join(parts, "\n"))},
			map[string]any{"tag": "action", "actions": []any{map[string]any{"tag": "button", "url": link, "text": plain("tag", "Review")}}}}}}
	default:
		var blocks []any
		for _, part := range parts {
			if part != "" {
				blocks = append(blocks, map[string]any{"type": "section", "text": plain("type", part)})
			}
		}
		actions := []any{map[string]any{"type": "button", "action_id": "tw_review", "url": link, "text": plain("type", "Review")}}
		if c.cfg.SlackSecret != "" && e.CanChallenge() && e.Status == "pending" && e.Replay != nil && e.Replay.Passed {
			actions = append(actions, map[string]any{"type": "button", "action_id": slackAction, "style": "primary", "value": e.ID, "text": plain("type", "Challenge for 2 h")})
		}
		blocks = append(blocks, map[string]any{"type": "actions", "elements": actions})
		return map[string]any{"text": title, "blocks": blocks}
	}
}

// Slack signs the exact form bytes, before URL decoding. Only a human
// challenge may cross this boundary. Blocks require console authentication.
func (c *Control) slackCallback(w http.ResponseWriter, r *http.Request) {
	reject := func() { http.Error(w, "Unverified interaction", http.StatusForbidden) }
	stamp := r.Header.Get("X-Slack-Request-Timestamp")
	ts, err := strconv.ParseInt(stamp, 10, 64)
	now := time.Now().Unix()
	if err != nil || ts < now-300 || ts > now+300 {
		reject()
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		reject()
		return
	}
	mac := hmac.New(sha256.New, []byte(c.cfg.SlackSecret))
	mac.Write([]byte("v0:" + stamp + ":"))
	mac.Write(b)
	if !hmac.Equal([]byte(r.Header.Get("X-Slack-Signature")), []byte("v0="+hex.EncodeToString(mac.Sum(nil)))) {
		reject()
		return
	}
	form, err := url.ParseQuery(string(b))
	var payload struct {
		Type       string
		Team, User struct{ ID string }
		Actions    []struct {
			ID    string `json:"action_id"`
			Value string
		}
	}
	if err != nil || len(form["payload"]) != 1 || json.Unmarshal([]byte(form.Get("payload")), &payload) != nil || payload.Type != "block_actions" || payload.Team.ID != c.cfg.SlackTeam || len(payload.Actions) != 1 {
		reject()
		return
	}
	action := payload.Actions[0]
	if action.ID == "tw_review" {
		w.WriteHeader(200)
		return
	}
	if action.ID != slackAction || !eventPattern.MatchString(action.Value) || payload.User.ID == "" || !slices.Contains(c.cfg.SlackApprovers, payload.User.ID) {
		reject()
		return
	}
	// The same serialized decision and pending-state check also reject retries.
	if err := c.decide("challenge", action.Value, now, false, payload.User.ID); err != nil {
		if errors.Is(err, denied) {
			http.Error(w, "Approval is no longer available", 409)
		} else {
			http.Error(w, "Could not confirm gateway update", 503)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"response_type":"ephemeral","replace_original":false,"text":"Challenge approved for two hours."}`)
}
