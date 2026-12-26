<p align="center">
  <img src="docs/assets/turing-wall.svg" alt="Turing Wall — a self-hosted web application firewall. Replay a week of traffic before you block." width="100%">
</p>

<p align="center">
  <a href="https://github.com/renaesop/turing-wall/actions/workflows/ci.yml"><img src="https://github.com/renaesop/turing-wall/actions/workflows/ci.yml/badge.svg?branch=main" alt="Verify Turing Wall on main"></a>
  <a href="go.mod"><img src="docs/assets/go.svg" alt="Go 1.26"></a>
  <a href="internal/logs/"><img src="docs/assets/duckdb.svg" alt="Embedded DuckDB"></a>
  <a href="LICENSE"><img src="docs/assets/license.svg" alt="Apache License 2.0"></a>
</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="#inside-a-decision">Inside&nbsp;a&nbsp;decision</a> ·
  <a href="#safety-controls">Safety&nbsp;controls</a> ·
  <a href="docs/operations.md">Operations</a> ·
  <a href="docs/offline-evaluation.md">Offline&nbsp;evaluation</a>
</p>

**What else would this rule have blocked last week?**

Turing Wall is a self-hosted WAF for spotting unusual traffic from bots and AI agents. It tests proposed rules against seven days of your own traffic so you can see who else might get caught.

- **Keep your existing NGINX.** Start with a JSON access log and [add a local Go sidecar](docs/nginx.md) when you are ready to test temporary rules.
- **Starting a new gateway?** The standalone Caddy and Coraza stack enforces the OWASP Core Rule Set while Turing Wall learns each site's traffic patterns.
- **Catch changes in request structure.** Train an optional [site profile](docs/operations.md#request-profiles) on trusted traffic and compare its extra detections and false positives with [the local benchmark](docs/offline-evaluation.md#measure-waf-detection-and-false-positives).
- **Review the evidence.** Inspect the exact rule, the routes it targets, and how often it would have matched past requests.
- **Keep language models off the request path.** Traffic analysis and rule replay run locally in DuckDB. An optional model can review alerts and draft rules. A temporary block always needs your approval.

## Quickstart

**Already running NGINX?** Follow the [NGINX guide](docs/nginx.md). The log reader stays off the request path. The optional `auth_request` integration supports Shadow and manually approved blocks. Run `make nginx-smoke` to test with isolated sockets and a disposable origin.

### Standalone Caddy demo

You'll need Go 1.26, Make, and Docker with Compose support for `up --wait`. The default setup includes a test origin and runs without an API key.

```sh
git clone https://github.com/renaesop/turing-wall.git
cd turing-wall
make start
curl -fsS http://127.0.0.1:8090/
```

If you see `Turing Wall test origin`, the request made it through the gateway. Open the [console](http://127.0.0.1:8180/) and sign in as `admin` with the `ADMIN_TOKEN` generated in your local `.env`. Both ports bind to loopback.

A fresh install starts in **Shadow**. Expect an empty event list at first. Without a model, you'll see statistical alerts only. Run `docker compose down` to stop the stack and keep its data.

## Inside a decision

Twelve IPs share one TLS fingerprint. In two minutes they send 80 requests to a shop, mostly to two API routes. Would a rule covering those API calls also catch a partner's integration?

![Event review in the Turing Wall console showing a pending rule, its seven-day replay, and the challenge, block and mark benign controls](docs/assets/event-review.png)

*The console above uses synthetic traffic and sample assessments. DuckDB ran the replay against local logs.*

| What the rule matched | Replay result | Required to pass |
| --- | ---: | ---: |
| Requests to the site in the previous seven days | 1 of 20,000 **(0.005%)** | Below 0.01% |
| Requests in the current cluster | 76 of 80 **(95%)** | Above 70% |

Both checks pass. **That one historical match still matters.** The rule covers every IP in the same network accessing `/api/`, even clients with a different fingerprint. Check the earlier request before approving a block. Replay measures overlap and coverage. It cannot tell you which clients were legitimate.

## Safety controls

The following table describes the standalone gateway. In NGINX log mode no rules are published. The NGINX sidecar has no browser challenge or Autonomous mode.

| Mode | What happens to temporary rules |
| --- | --- |
| **Shadow** | Observe while each site builds a baseline. The default is seven consecutive active days. |
| **Review** | Approve a challenge or block within 20 minutes of the analysis window closing. |
| **Autonomous** | Only very high confidence with at least two anomaly signals can trigger an automatic challenge after replay. Blocks still require approval. |

The [confidence policy](docs/operations.md#confidence-and-review) shows how the two reviewers scored a group. When they split on the alert threshold, a blind third review can raise an alert for human inspection only. Agreement at high confidence permits a manual challenge after replay. A block needs very high confidence and two signals. [Replay a trace alongside normal traffic](docs/offline-evaluation.md#replay-a-mixed-timeline) to measure coverage and delay before enabling a reviewer.

Temporary rules start with a **two-hour lifetime**. The controller retires idle rules after 30 minutes. If the controller goes offline, the gateway stops applying temporary rules within 90 seconds of the last sync. The base OWASP rules stay active.

Use [Slack or Feishu cards and PagerDuty alerts](docs/operations.md#alerts-and-approvals) to bring evidence to your team. Approved Slack users can issue a two-hour challenge directly from the card.

See [expiry and recovery](docs/operations.md#expiry-and-recovery) for the origin error threshold and [administration](docs/operations.md#administration) for the emergency stop.

## Under the hood

| Component | What it does |
| --- | --- |
| [NGINX sidecar](cmd/nginx-bouncer/) · Go, CGO off | Checks leased rules in memory over a Unix socket. |
| [Caddy gateway](gateway/) · Go, CGO off | Terminates TLS, records fingerprints and evaluates temporary rules before Coraza and the upstream. |
| [Control plane](internal/control/) · Go, CGO on | Schedules scans and serves the console. Embeds DuckDB for analytics and SQLite for state. |
| [Rule policy](internal/policy/) · CEL | Restricts each rule to one site and requires two distinct signals. Binds values for SQL replay. |

Turing Wall runs on a single node. No separate database service or frontend build is required. Read the [operations guide](docs/operations.md) before connecting an upstream, enabling TLS, or sending masked evidence to a model.

## Development

With Go 1.26, Make, a C/C++ toolchain, and OpenSSL installed, run the Go tests and exercise the full review loop against a local TLS gateway. The smoke test uses a simulated reviewer and requires no API key.

```sh
make test
make smoke
```

Build the control plane with `make control`. Use `make nginx-bouncer` for the optional NGINX sidecar or `make gateway` for Caddy. Run `make compose-check` against a fresh default stack to check forwarding, console authentication, and gateway sync. For dataset testing without sending network traffic, see [offline evaluation](docs/offline-evaluation.md).

[Apache License 2.0](LICENSE)
