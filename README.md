# Turing Wall

Turing Wall is a self-hosted web application firewall (WAF) for detecting unusual traffic from automated clients and AI agents. A Go gateway applies the OWASP Core Rule Set on every request. A separate Go control plane looks for changes in traffic, tests proposed rules against local history, and lets an operator decide what to enforce.

**The default is observation.** The gateway handles requests without waiting for a model, a database, or the console. Only a human can approve a block.

**Topics** · `artex` · `cairn` · `waf` · `defender` · `caddy` · `coraza` · `owasp-crs` · `bot-detection` · `self-hosted`

## Run locally

Use Go 1.26, Make, and Docker Compose with support for `up --wait`. The host runs a small Go initializer. Docker builds both services, including their native dependencies.

```sh
make start
curl -fsS http://127.0.0.1:8090/
curl -fsS http://127.0.0.1:8180/healthz
```

The first request should print `Turing Wall test origin`. The second should return `{"ok":true}`. Open the [console](http://127.0.0.1:8180/) as `admin` with the `ADMIN_TOKEN` generated in the local `.env` file. Repeating `make init` preserves existing credentials.

| Service | Local address | Purpose |
| --- | --- | --- |
| [Gateway](http://127.0.0.1:8090/) | `127.0.0.1:8090` | Proxies requests to a built-in test origin by default |
| [Console](http://127.0.0.1:8180/) | `127.0.0.1:8180` | Shows 24-hour trends, events, temporary rules, site profiles, and the audit log |
| Caddy Admin | `127.0.0.1:2019` inside the shared network namespace | Accepts leased rule snapshots from the control plane. Compose leaves this port unpublished. |

Set `UPSTREAM` in `.env` to an application reachable from the gateway container, then run `docker compose up -d`. Keep admin endpoints out of the upstream and off the public internet. Use `docker compose logs --tail 100` for diagnostics and `docker compose down` to stop the services while retaining named volumes.

For a real site, configure a dedicated hostname, TLS, access controls, and backups. Run one control process per state database to avoid competing schedulers. Keep credentials, logs, and forensic data outside version control.

## Architecture

| Component | Build | Responsibility |
| --- | --- | --- |
| [Gateway](gateway/) | Go, `CGO_ENABLED=0` | Caddy reverse proxy, Coraza, OWASP CRS, TLS fingerprints, and temporary CEL rules |
| [Control plane](internal/control/) | Go, `CGO_ENABLED=1` | Scheduling, model review, approvals, SQLite state, and an embedded HTML console |
| [Analytics](internal/logs/) | DuckDB embedded through its [official Go driver](https://github.com/duckdb/duckdb-go) | Reads local JSONL and Parquet snapshots for detection, replay, and health checks |
| [Rule policy](internal/policy/) | Go and CEL | Masks sensitive fields, validates predicates, and binds values for SQL replay |

The console uses Go templates and bundled [HTMX](internal/control/static/htmx.LICENSE). No separate frontend build or database service is required. The control binary links the native DuckDB and SQLite engines. Only the gateway is built with CGO disabled.

### From a request to a decision

1. **Observe.** The gateway evaluates compiled temporary rules before Coraza and the upstream. It derives client addresses from the TCP peer and fingerprints from the local TLS handshake. It ignores client-supplied fingerprint headers. Go exposes an unordered header set, so `header_set` is a separate signal and `ja4h` is empty by default. The gateway accepts HTTP/1.1 and HTTP/2.
2. **Record.** A bounded queue writes hourly UTC JSONL files. If the queue fills, the gateway drops telemetry to keep serving traffic. Retention is at least 14 days and increases for longer observation periods. Raw bodies, credentials in Cookie and Authorization headers, and query strings stay out of the default access log. Treat paths, IP addresses, truncated user agents, and JSON key names as sensitive. Review upstream and error logs separately.
3. **Detect.** Every ten minutes, DuckDB compares each site's 403/404 rate, route entropy, endpoint volume, and fingerprint consistency with the same time of day across the preceding week. The analysis excludes release windows and trusted fingerprints. Site profiles list the top 20 routes. [Log ingestion](internal/logs/logs.go) accepts Unix seconds and ISO 8601 timestamps.
4. **Review.** Each analysis window assigns aliases to hosts and IPs and masks unfamiliar path segments. An optional model reviews the evidence from two perspectives in parallel. Both must support a malicious interpretation above the confidence threshold before a third call drafts a rule. The model receives aggregate data, including fingerprints, ASNs, and masked routes. Assess the privacy implications before enabling external review. Missing or invalid results produce alerts only.
5. **Replay.** The control plane accepts a restricted CEL subset with equality, membership, path `startsWith` and `contains`, and conjunctions. It binds the expression to one site and requires two distinct signals including a fingerprint or a known ASN. A rule must match **less than 0.01%** of that site's historical requests and **more than 70%** of the current cluster. Both denominators must be nonzero. These ratios estimate overlap and coverage without ground-truth labels.
6. **Enforce.** Shadow observes. Review requires authenticated approval. Autonomous must be explicitly enabled and can only issue challenges automatically. Browser challenges use short-lived proof-of-work cookies and require JavaScript and a secure context. Non-GET requests are never retried automatically. Check compatibility before enabling challenges for machine clients.

### Expiry and recovery

Temporary rules start with a two-hour lifetime. Operators can extend or revoke them. The controller checks every 30 seconds and retires rules with no matches for 30 minutes. If any protected site has at least 20 origin requests in five minutes and at least 5% return 5xx, the controller clears temporary rules globally and returns to Shadow. If the control plane disconnects, the gateway stops enforcing temporary rules within 90 seconds. The base CRS remains active.

## Configuration

Start with [.env.example](.env.example). Keep `LLM_BASE_URL` and `WEBHOOK_URL` empty to avoid external calls.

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

Trusted automation can use `Authorization: Bearer <ADMIN_TOKEN>` on the same POST endpoints as the console. Keep this credential away from models and chat integrations. Approvals expire after 20 minutes. The server rechecks the event, site, mode, and replay result before activation.

| POST endpoint | Effect |
| --- | --- |
| `/actions/mode/{shadow,review,autonomous}` | Change mode. Shadow clears temporary rules. |
| `/actions/{challenge,block,benign}/{event_id}` | Approve an action or trust the fingerprint combination |
| `/actions/{revoke,extend}/{rule_id}` | Revoke a rule or extend it by two hours |
| `/actions/emergency/all` | Withdraw pending events, clear rules, and stay in Shadow |

## Offline evaluation

The offline command reads local files in isolation. It never contacts a model or changes the gateway. Keep datasets outside the project and live log directory. Check the license before use and never replay recorded requests against a network service.

```sh
make control
bin/turing-wall offline --normal /path/to/benchmarks \
  --expression 'asn == 64512 && path.contains(".jsp")'
bin/turing-wall offline --zeek /path/to/http.log
```

For the [pinned benchmark mirror](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets), place all four files in one directory. The evaluator verifies SHA-256 checksums and extracts only the methods and paths of normal requests. Use training data for tuning and report test results separately. The example projects the rule onto known fields and omits the unavailable ASN.

| Dataset | Training file and normal requests | Test file and normal requests | Test paths containing `.jsp` |
| --- | --- | --- | --- |
| HTTP CSIC 2010 | `normalTrafficTraining.txt` 36,000 | `normalTrafficTest.txt` 36,000 | 26,000 / 36,000 |
| ECML/PKDD 2007 | `xml_train.txt` 24,504 | `xml_test.txt` 10,502 | 295 / 10,502 |

The ECML/PKDD files are in `ecml_pkdd/dataset_ecml_pkdd_train_test/`. Only `class: Valid` records count. Path overlap cannot establish a site's actual false-positive rate.

[ARTEX vs Mizan Chain](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) by Renzon Cruz (AIR-DS-2026-001 v1.1.0) is licensed under CC BY-NC 4.0 for noncommercial use. Where authorized, use `Network Logs & PCAPs/20261206T1848Z/zeek/pcap-20261206T1848Z-web01/http.log`. Analyze one Zeek JSON observation point at a time to avoid duplicates. Results cover complete ten-minute windows only. Missing responses, fingerprints, or labels limit conclusions about accuracy. This repository does not distribute datasets, credentials, forensic archives, or models.

## Development

Use Go 1.26, Make, a C/C++ toolchain for the control plane, and OpenSSL for the local TLS fixture. [go.mod](go.mod) and [go.sum](go.sum) pin the dependencies.

```sh
make test
make smoke
make gateway
make control
```

`make smoke` exercises TLS fingerprinting, metadata sanitization, live rule replacement, and rollback with a local origin. Run `make compose-check` against a fresh default Compose stack to verify origin forwarding, console authentication, and gateway sync. GitHub Actions runs these checks on pushes and pull requests.

This release targets a single node. Multi-node coordination, ClickHouse storage, and Envoy xDS are outside its current scope. Benchmark your own workload before choosing production capacity.
