# Operating Turing Wall

[Quickstart](../README.md#quickstart) · [Configuration](#configuration) · [Administration](#administration) · [Offline evaluation](offline-evaluation.md)

## Local services

| Service | Local address | Purpose |
| --- | --- | --- |
| [Gateway](http://127.0.0.1:8090/) | `127.0.0.1:8090` | Proxies requests to a built-in test origin by default |
| [Console](http://127.0.0.1:8180/) | `127.0.0.1:8180` | Shows 24-hour trends, events, temporary rules, site profiles, and the audit log |
| Caddy Admin | `127.0.0.1:2019` inside the shared network namespace | Accepts leased rule snapshots from the control plane. Compose leaves this port unpublished. |

Run `curl -fsS http://127.0.0.1:8180/healthz` to check the control plane. Expect `{"ok":true}`. Running `make init` again preserves existing credentials.

Set `UPSTREAM` in `.env` to an application reachable from the gateway container, then run `docker compose up -d`. Keep admin endpoints out of the upstream and off the public internet. Use `docker compose logs --tail 100` for diagnostics and `docker compose down` to stop the services while retaining named volumes.

For a real site, configure a dedicated hostname, TLS, access controls, and backups. Run one control process per state database to avoid competing schedulers. Keep credentials, logs, and forensic data outside version control.

## Architecture

| Component | Build | Responsibility |
| --- | --- | --- |
| [Gateway](../gateway/) | Go, `CGO_ENABLED=0` | Caddy reverse proxy, Coraza, OWASP CRS, TLS fingerprints, and temporary CEL rules |
| [Control plane](../internal/control/) | Go, `CGO_ENABLED=1` | Scheduling, model review, approvals, SQLite state, and an embedded HTML console |
| [Analytics](../internal/logs/) | DuckDB embedded through its [official Go driver](https://github.com/duckdb/duckdb-go) | Reads local JSONL and Parquet snapshots for detection, replay, and health checks |
| [Rule policy](../internal/policy/) | Go and CEL | Masks sensitive fields, validates predicates, and binds values for SQL replay |

The console uses Go templates and bundled [HTMX](../internal/control/static/htmx.LICENSE). No separate frontend build or database service is required. The control binary links the native DuckDB and SQLite engines. Only the gateway is built with CGO disabled.

### From a request to a decision

1. **Observe.** The gateway evaluates compiled temporary rules before Coraza and the upstream. It derives client addresses from the TCP peer and fingerprints from the local TLS handshake. It ignores client-supplied fingerprint headers. Go exposes an unordered header set, so `header_set` is a separate signal and `ja4h` is empty by default. The gateway accepts HTTP/1.1 and HTTP/2.
2. **Record.** A bounded queue writes hourly UTC JSONL files. If the queue fills, the gateway drops telemetry to keep serving traffic. Retention is at least 14 days and increases for longer observation periods. Raw bodies, credentials in Cookie and Authorization headers, and query strings stay out of the default access log. Treat paths, IP addresses, truncated user agents, and JSON key names as sensitive. Review upstream and error logs separately.
3. **Detect.** Every ten minutes, DuckDB compares each site's 403/404 rate, route entropy, endpoint volume, and fingerprint consistency with the same time of day across the preceding week. The analysis excludes release windows and trusted fingerprints. Site profiles list the top 20 routes. [Log ingestion](../internal/logs/logs.go) accepts Unix seconds and ISO 8601 timestamps.
4. **Review.** Each analysis window assigns aliases to hosts and IPs and masks unfamiliar path segments. An optional model reviews the evidence from two perspectives in parallel. Both must support a malicious interpretation above the confidence threshold before a third call drafts a rule. The model receives aggregate data, including fingerprints, ASNs, and masked routes. Assess the privacy implications before enabling external review. Missing or invalid results produce alerts only.
5. **Replay.** The control plane accepts a restricted subset of the Common Expression Language (CEL) with equality, membership, path `startsWith` and `contains`, and conjunctions. It binds the expression to one site and requires two distinct signals including a fingerprint or a known autonomous system number (ASN). A rule must match **less than 0.01%** of that site's historical requests and **more than 70%** of the current cluster. Both denominators must be nonzero. These ratios estimate overlap and coverage without ground-truth labels.
6. **Enforce.** A site stays in Shadow until its baseline is ready. The initial mode then defaults to Review, which requires authenticated approval. Autonomous must be explicitly enabled and can only issue challenges automatically. Browser challenges use short-lived proof-of-work cookies and require JavaScript and a secure context. Non-GET requests are never retried automatically. Check compatibility before enabling challenges for machine clients.

### Expiry and recovery

Temporary rules start with a two-hour lifetime. Operators can extend or revoke them. The controller checks every 30 seconds and retires rules with no matches for 30 minutes. If any protected site has at least 20 origin requests in five minutes and at least 5% return 5xx, the controller clears temporary rules globally and returns to Shadow. If the control plane disconnects, the gateway stops enforcing temporary rules within 90 seconds. The base CRS remains active.

## Configuration

Start with [.env.example](../.env.example). Keep `LLM_BASE_URL` and `WEBHOOK_URL` empty to avoid external calls.

| Setting | Behavior |
| --- | --- |
| `SITE_ADDRESS` | Defaults to `http://:8090`. For JA4, terminate TLS at this gateway and configure a certificate and matching port mapping. |
| `ASN_DB`, `COUNTRY_DB` | Optional MaxMind-compatible databases. Mount files from `data/geoip/` and set container paths under `/geoip/`. Unknown ASNs are zero and unknown countries are empty. |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | Optional OpenAI-compatible chat endpoint with strict JSON Schema support. Include `/v1` in the base URL. The images contain no model weights. |
| `WEBHOOK_URL`, `WEBHOOK_KIND`, `CONSOLE_URL` | Optional Slack or Feishu notifications. Use `slack` or `feishu` and an HTTPS console URL reachable by operators. Links require authentication. |
| `SHADOW_DAYS` | Defaults to 7, adjustable up to 28. Each site needs consecutive active days, sufficient elapsed time, and fresh traffic before leaving observation. |
| `TOP_N`, `MIN_REQUESTS`, `SCRIPT_JA4` | Review up to 5 candidates per window with at least 20 requests per cluster by default. List known script fingerprints separated by commas. |
| `SAMPLING_ENABLED` | Off by default. When enabled, sample only selected site, JA4, and ASN combinations for five minutes. Record redacted structure for complete JSON up to 2 KiB. |
| `LOG_DIR`, `STATE_DB`, `CADDY_ADMIN`, `CONTROL_LISTEN` | Override the log directory, SQLite file, gateway admin endpoint, and console listener for standalone operation. |

## Administration

Trusted automation can use `Authorization: Bearer <ADMIN_TOKEN>` on the same POST endpoints as the console. Keep this credential away from models and chat integrations. Operators have 20 minutes from the end of the analysis window to approve a pending rule. The server rechecks the event, site, mode, and replay result before activation.

| POST endpoint | Effect |
| --- | --- |
| `/actions/mode/{shadow,review,autonomous}` | Change mode. Shadow clears temporary rules. |
| `/actions/{challenge,block,benign}/{event_id}` | Approve an action or trust the fingerprint combination |
| `/actions/{revoke,extend}/{rule_id}` | Revoke a rule or extend it by two hours |
| `/actions/emergency/all` | Withdraw pending events, clear rules, and stay in Shadow |
