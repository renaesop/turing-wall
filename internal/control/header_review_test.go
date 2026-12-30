package control

import (
	"bytes"
	"encoding/json"
	"github.com/renaesop/turing-wall/internal/logs"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAdvisoryReview(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte("private.example")) || !bytes.Contains(raw, []byte("HeaderVerdict")) || !bytes.Contains(raw, []byte("prior_ten_minutes")) {
			t.Error("incorrect evidence projection")
		}
		value := 0.1
		if bytes.Contains(raw, []byte("malicious traffic dominates")) {
			value = 0.9
		}
		content, _ := json.Marshal(map[string]any{"reason": "Insufficient context", "probability": value})
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(content)}}}})
	}))
	defer server.Close()
	c := Control{cfg: Config{ModelURL: server.URL, Model: "test"}}
	b := HeaderBatch{Groups: []logs.HeaderEvidence{{Host: "private.example", Field: "user_agent", Kind: "uncertain", Support: "none", Rule: 913100, N: 2, Prior: 1}}}
	c.assessHeaders(&b)
	if calls.Load() != 0 {
		t.Fatal("not opted in")
	}
	c.cfg.HeaderModelReview = true
	c.assessHeaders(&b)
	if calls.Load() != 2 || b.Failed || b.Assessment == nil || b.Assessment.Malicious != 0.9 {
		t.Fatal("missing advisory review")
	}
	b.Groups[0].Kind = "novel"
	c.assessHeaders(&b)
	if calls.Load() != 2 {
		t.Fatal("routine model call")
	}
	c.cfg.ModelURL = "://invalid"
	b = HeaderBatch{Groups: []logs.HeaderEvidence{{Kind: "conflict"}}}
	c.assessHeaders(&b)
	if !b.Failed || b.Assessment != nil {
		t.Fatal("missing review treated as success")
	}
}
