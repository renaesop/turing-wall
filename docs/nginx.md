# Keep NGINX in front

Start by reading a dedicated JSON access log. This works without a sidecar or model. For local enforcement, add the optional Go sidecar through the NGINX [auth_request module](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html). Both modes use the existing Go controller, DuckDB snapshots, seven-day replay and SQLite state. They leave TLS, routing, the origin and any existing WAF with NGINX.

| Controller setting | Input | Can it change a response? |
| --- | --- | --- |
| `TW_GATEWAY=nginx-log` | JSON lines | No. The console stays in Shadow and sends no rules or samples. |
| `TW_GATEWAY=nginx-auth` | Same fields plus the matched rule and action | A reviewed block can return 403. Shadow only records matches. |
| `TW_GATEWAY=caddy` (default) | Standalone gateway logs | See [Caddy operations](operations.md). |

The NGINX adapter enforces temporary rules only. Coraza, CRS and request profiles in the Caddy demo do not run in the sidecar. The sidecar does not implement browser challenges. Autonomous mode, Slack challenge approval and request sampling are disabled for NGINX.

## Verify locally

Use Go 1.26, Make, a C/C++ toolchain for the controller and an NGINX binary built with `--with-http_auth_request_module`. The sidecar is built with CGO disabled. If NGINX is outside your PATH, set `NGINX_BIN` to its absolute path.

```sh
nginx -V 2>&1 | grep -- --with-http_auth_request_module
make test
make nginx-smoke
```

The smoke test validates the snippets with `nginx -t`, runs an isolated NGINX process on a temporary Unix socket and starts a local test origin. It checks JSON ingestion and DuckDB replay, spoofed headers, body and query exclusion, rule withdrawal, missing and slow sockets, origin status codes and socket permissions. It runs once with the unmodified unknown identity defaults and once with a trusted synthetic ASN. Each test checks the HTTP result and origin request count independently across several paths and methods. Use independently labeled traffic to evaluate detection accuracy. No API key, installed service, live server configuration or production origin is needed.

## 1. Observe a JSON access log

Use the host binary for this setup. Compose starts the separate Caddy demo. Build with `make control`. Set a private `ADMIN_TOKEN` of at least 24 characters in the controller environment. Leave model and notification settings empty for local observation. Use separate restricted directories for NGINX logs and controller state.

In a test copy of the NGINX configuration, include [logging.conf](../nginx/logging.conf) once in `http`. The example paths assume the snippets are under `/etc/nginx/turing-wall`. Add the second access log alongside existing logging directives at the same level. NGINX stops inheriting parent access logs when a child defines one.

```nginx
# http
include /etc/nginx/turing-wall/logging.conf;

# existing server or location
access_log /var/log/turing-wall/access.jsonl tw_log;
```

The controller reads newline-delimited records from files ending in `.jsonl`, `.ndjson` or `.json`. An existing log must use the same field names. Required fields are `ts` (Unix seconds or an ISO timestamp), `host`, `path` and numeric `status`. Preserve the method, original escaped path and site identity for replay. DuckDB derives a template for numeric IDs, email-like segments, UUIDs and long hashes. The sample excludes query strings, bodies, authorization headers and cookies. Paths, IP addresses and user agents may still identify people. Restrict access, rotate logs and retain the baseline locally. Keep complete records and avoid duplicate rotations.

```sh
TW_GATEWAY=nginx-log LOG_DIR=/var/log/turing-wall ./bin/turing-wall
```

`LOG_DIR` defaults to `data/nginx-logs` and `STATE_DB` to `data/nginx.sqlite` in both NGINX modes. The reader needs directory traversal and read access to the logs. Give the controller write access to its own state directory. Keep Caddy and NGINX state separate. The default analysis window remains two minutes with ten minutes of preceding context. Readiness requires at least seven active days with recent traffic. Log-only mode stays passive even after readiness.

**Identity signals.** Generic NGINX does not expose the original TLS ClientHello or ordered request headers to an auth subrequest. The snippets send empty JA4 and JA4H and ASN zero by default. Such traffic can be reviewed, but it cannot satisfy the identity requirement for an enforceable rule. To evaluate temporary rules, replace the relevant default in `logging.conf` with a trusted, locally derived field such as ASN from an operator-managed GeoIP map. Use the same variable in logs and checks. Never use incoming fingerprint or ASN headers. Behind a proxy, configure trusted real-IP sources before relying on the peer address.

## 2. Exercise auth_request in isolation

Run the controller and sidecar as the same dedicated non-root user. Prepare an existing directory such as `/run/turing-wall` owned by that user with the NGINX worker group and mode `2750`. Setgid ensures new sockets inherit the worker group. The directory must not be writable by the workers. The sidecar creates `admin.sock` (0600, controller only) and `check.sock` (0660, worker access). If you change the directory, update the command, controller setting and proxy socket path together.

```sh
make nginx-bouncer
./bin/nginx-bouncer -socket-dir /run/turing-wall
```

In the test configuration keep `logging.conf`, add the other three snippets at the indicated levels and replace the dedicated `tw_log` line with `tw_auth`. Keep existing application authentication in place. Use a separate test location if the protected location already uses `auth_request`, `satisfy any`, custom error handlers or inherited authentication. A location can only have one active auth_request. Check how your other access handlers interact before combining them.

```nginx
# http
include /etc/nginx/turing-wall/auth-http.conf;

# existing server
include /etc/nginx/turing-wall/auth-server.conf;

# protected proxy location
include /etc/nginx/turing-wall/auth-location.conf;
access_log /var/log/turing-wall/access.jsonl tw_auth;
# Keep the existing proxy_pass and application settings here.
```

Validate the test configuration before switching the test controller from log-only mode. Only one controller should own the state and sockets.

```sh
TW_GATEWAY=nginx-auth NGINX_SOCKET_DIR=/run/turing-wall \
  LOG_DIR=/var/log/turing-wall ./bin/turing-wall
```

The controller pushes an atomic snapshot over the private admin socket every 30 seconds. Each rule includes its scope, expiry, restricted CEL expression and flat list of predicates. The sidecar revalidates the predicates against CEL before acknowledging the snapshot. Requests match the in-memory predicates without contacting the controller, database or model. Blocks require the same strong evidence, replay and explicit human approval as the standalone gateway. A rejected snapshot leaves the last valid one in effect only until its lease expires.

**Failure behavior.** Stock auth_request treats unexpected authorization responses as errors. The internal `/_tw_check` location explicitly maps 500, 502, 503 and 504 to a local 204. Socket connect, write and read timeouts are each 50 ms. This is a fail-open choice for this extra WAF check only. Never use that fallback for application authentication. It leaves real 403 decisions and origin errors intact. The two internal paths are reserved. The sidecar forgets all rules on restart and ignores expired rules and leases. Loss of the controller ends enforcement within 90 seconds of the last successful refresh.

**Rollback.** Use Emergency stop to withdraw active rules while the controller can still reach the sidecar. Check the acknowledgement. If the controller is down, allow the lease to expire. To return to log-only operation, remove the three auth snippets together from the test configuration and restore the dedicated `tw_log` line. Keep `logging.conf` and the normal application access controls.
