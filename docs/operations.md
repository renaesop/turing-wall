# Operating Turing Wall

[Quickstart](../README.md#quickstart) · [Configuration](#configuration) · [Administration](#administration) · [Offline evaluation](offline-evaluation.md)

For an existing NGINX installation, see [JSON access logs and the Go auth_request sidecar](nginx.md). The Compose addresses, base CRS, fingerprint hooks, sampling and browser challenges below apply to the standalone Caddy gateway.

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

1. **Observe.** The gateway evaluates compiled temporary rules before Coraza and the upstream. It derives client addresses from the TCP peer and fingerprints from the local TLS handshake. It ignores client-supplied fingerprint headers. For HTTP/1.1 and HTTP/2, `ja4h` holds the request and ordered header name components (`JA4H_ab`). It omits both cookie hash components. `header_set` is an independent, order-insensitive signal.
2. **Record.** A bounded queue writes hourly UTC JSONL files. If the queue fills, the gateway drops telemetry to keep serving traffic. Retention is at least 14 days and increases for longer observation periods. Raw bodies, credentials in Cookie and Authorization headers, and query strings stay out of the default access log. Treat paths, IP addresses, truncated user agents, and JSON key names as sensitive. Review upstream and error logs separately.
3. **Detect.** At each completed analysis window, DuckDB compares each site's 403/404 rate, route entropy, endpoint volume, and fingerprint consistency with the same time of day across the preceding week. A `release: true` flag on imported metadata suppresses that cluster for the current window. The scanner also filters trusted fingerprints. Site profiles list the top 20 routes. [Log ingestion](../internal/logs/logs.go) accepts Unix seconds and ISO 8601 timestamps.
4. **Review.** Each analysis window assigns aliases to hosts and IPs and masks unfamiliar path segments. An optional model reviews the evidence from two perspectives in parallel. The [confidence policy](#confidence-and-review) allows one further call for either independent review or rule drafting. The model receives aggregate data, including fingerprints, ASNs, and masked routes. Assess the privacy implications before enabling external review. Missing or invalid results produce alerts only.
5. **Replay.** The control plane accepts a restricted subset of the Common Expression Language (CEL) with equality, membership, path `startsWith` and `contains`, and conjunctions. It binds the expression to one site and requires two distinct signals including a fingerprint or a known autonomous system number (ASN). A rule must match **less than 0.01%** of that site's historical requests and **more than 70%** of the current cluster. Both denominators must be nonzero. These ratios estimate overlap and coverage without ground-truth labels.
6. **Enforce.** A site stays in Shadow until its baseline is ready. The initial mode then defaults to Review, which requires authenticated approval. Autonomous must be explicitly enabled and can only issue challenges automatically. Browser challenges use short-lived proof-of-work cookies and require JavaScript and a secure context. Non-GET requests are never retried automatically. Check compatibility before enabling challenges for machine clients.

### Traffic groups

The default window is two minutes. DuckDB groups requests by site, JA4 and ASN. The previous ten minutes provide context. The seven daily comparisons still use windows with the same duration as the current one. Only requests in the current window count toward an event and its replay coverage. Historical overlap still uses the entire site.

Many clients can share an ASN. When JA4 is missing, partition routes within each site and ASN, including the unknown network (ASN 0). Keep recent and historical evidence within that same boundary. If any method and route pair falls below `MIN_REQUESTS`, apply these rules in order.

1. Group sparse pairs seen on three or more of the previous seven days as established traffic.
2. Keep related routes together by their first path segment. Require multiple templates and mixed read/write methods or errors over the combined interval, with at least `MIN_REQUESTS` requests. A successful directory path, three or more distinct templates and an error also qualify. Exclude empty and placeholder roots. Pairs with at least ten times the minimum stay separate. Reviewers receive a compact summary for these single-route bursts, including route-specific history. The console keeps broader context available for operators.
3. Split a busy method and template into its own group. A pair with at least two new requests also qualifies if it reaches the minimum together with its recent history.
4. Where established traffic exists, isolate successful one-off pairs absent from the seven-day history when their first segment occurs only once in the combined interval. For these groups, diversity alone requires a peak of at least five requests per second. Other sparse routes stay together.

If every pair clears the minimum, keep the group intact for the site-wide growth check. Matching a path or first segment does not identify an individual client.

High route diversity needs a peak of at least five requests per second or three or more errors with an elevated error fraction. A fingerprint, a shared ASN or an occasional non-success response alone cannot corroborate diversity. The separate spike, fingerprint mismatch and 403/404 scan checks still apply.

### Cross-window review

The controller links matching route templates across methods under the same site, JA4 and ASN. A route family also links siblings with that first segment. Established and isolated groups receive no linked history. Each scan rebuilds the preceding ten minutes from local logs, skipping rows marked as releases. Release suppression still applies to the current group.

| Signal | Evidence required |
| --- | --- |
| Recurring activity | At least two current requests, at least one linked prior slot and at least `MIN_REQUESTS` combined, plus one of the patterns below |
| Related requests | At least three current requests, plus directory activity, errors across multiple routes, or read/write activity on the same route with three current writes and a zero baseline |

An elevated error fraction means the share of 4xx and 5xx responses is at least ten percentage points above the mean share in prior matching daily slots. Missing history uses zero. When elevated, the evidence records `failure_rate`, `base_failure_rate`, `elevated_errors` and `elevated_linked_errors`. The last flag compares the combined recent and current counts to the same baseline.

Recurring patterns include three combined errors with an elevated combined fraction, a route with reads and writes plus three combined writes with either a zero baseline or elevated combined fraction, or repeated writes in both periods with a zero baseline. A burst with at least five requests, a peak of three per second and a zero baseline can qualify. Another signal requires five current requests, two previous slots, mixed responses on a route, an elevated combined fraction and at least three routes with client errors in the broader site and identity context. That context may include unrelated clients.

A low-volume continuation can also qualify below the elevated error fraction. It requires the recurring minimums above, fewer than `MIN_REQUESTS` in the current window, no traffic in the matching daily slots, **one template across both periods**, prior errors in at least two slots including both 4xx and 5xx responses overall, and a current 2xx. One busy route cannot transfer this evidence to a sibling.

For the related-request error check, require an elevated current error fraction and either three errors and three routes in the current group, or at least five requests across three routes with two client errors and a peak of three per second. A zero baseline can reflect missing history. The console shows prior counts separately from current activity and records the reasoning behind each model score.

For a directory pattern or a family with both mixed methods and mixed response classes on its templates, inspect **Route order**. The console shows up to four active templates. Each row separates prior and current reads, writes and errors. The order flags require strictly increasing timestamps. They establish that two observations occurred in sequence. They cannot establish that one actor caused both. Reviewers receive masked aliases and relative times within the existing 2 KiB evidence budget.

**Ordered evidence.** The console counts templates with a current 2xx following an error and the subset with a preceding 401 or 403. It also counts 2xx writes after a failed read on the same template, after a 401 or 403 on the immediate non-root directory, and in the current window after both. The counts overlap. A write means POST, PUT, PATCH or DELETE and a read means GET or HEAD. The status code alone cannot show a change in state.

Shortlisted families can include a separate summary of activity from 60 to 10 minutes before the window. It shows both successful and failed requests, the number of affected routes, error slots and writes. It uses the same site, ASN and family with an empty JA4 and excludes releases. This context cannot select a group or expand its membership. The existing seven-day baseline and historical replay remain independent of this summary.

**Review only.** Groups admitted solely through these signals, route families and isolated successes can never draft a rule, challenge or block. Non-compact groups also require manual review for current successful writes following both events above, a current success after a 401 or 403 on the same template, or a current recovery with errors in multiple prior slots on a template and both error classes in linked history. High confidence retains its strict threshold and the usual ranking and `TOP_N` limit apply. A small request series can still miss the shortlist. Monitor reviewer cost and latency when shortening windows.

### Separate path review

The **Inspect writes** cue marks a current successful write following both a failed read on the same template and a 401 or 403 on its immediate parent. The controller checks this sequence again on the exact query-free path. Only one unambiguous path accounting for all linked writes qualifies for a separate assessment. No path, payload, query, family verdict or previous model prose enters this assessment.

With a model configured, each qualifying family can incur two additional parallel calls and a third if the reviewers disagree. These calls follow the family review and extend scan time. They use the same confidence policy. The path verdict and its explanations are displayed separately, even when the family score is low. A failed path review does not invalidate a complete family verdict. Neither a family nor its path review may draft a rule, challenge or block. An ordinary file creation workflow can produce this pattern. Verify identity and authorization before drawing conclusions.

### Confidence and review

Read the explanations alongside the scores. The two reviewers assess the same group from the threat and operations perspectives. For manual-only groups, the threat reviewer looks for a coherent sequence of abuse involving current requests, even when other members of the group appear routine. The operations reviewer evaluates whether an ordinary workflow explains the whole sequence. Historical activity alone is insufficient. For groups eligible for rule drafting, both reviewers assess the dominant activity. An independent reviewer uses the same question as the initial pair.

The controller compares `malicious` and `1 − benign` against the same strict threshold of 0.75, before rounding.

- When both scores fall on the same side of the threshold, the controller takes the lower score.
- When only one exceeds 0.75, a third call receives the same evidence without the earlier scores or explanations. The alert score is the median of all three threat scores. A split always requires human inspection and cannot produce a draft, challenge or block. Missing or invalid third responses preserve the initial pair and flag a review failure.
- The console preserves the numerical evidence and each explanation. The `disputed` flag specifically marks cases where both opposing probabilities exceed 0.75. The `arbitration` field records every successful third assessment.

The table describes the limits for agreeing reviewers. The scores describe a cluster and have no per-request probability calibration. A missing client address contributes neither a distinct IP nor a fabricated alias.

| Band | Combined score | Maximum action after policy checks |
| --- | --- | --- |
| Unrated | Missing or inconsistent scores | Observe or alert |
| Low | Below 0.40 | Alert. Escalate conflicting evidence for inspection |
| Medium | 0.40 through 0.75 | Human inspection without a draft |
| High | Above 0.75 and below 0.90 | Manually approved challenge |
| Very high | At least 0.90 | Manual challenge. Two or more anomaly signals also permit an automatic challenge in Autonomous or a manually approved block |

Signals are an elevated 403/404 rate, unusual path diversity, a fingerprint mismatch and a route spike. A draft requires a ready site and at least one usable JA4, JA4H or ASN. The restricted CEL policy, history checks, approval deadline and operating mode still apply. Older pending events without both scores cannot be approved. Existing rule leases retain their normal expiry.

A low-scoring burst goes to human inspection if a route absent from the seven corresponding historical windows carries at least half the group and exceeds five times the expected volume of the entire site. This escalation leaves the score unchanged and grants no rule authority.

**Site-wide growth.** With a ready baseline, an all-2xx group can stay local as an observation when the only signal is a spike. The site must exceed five times its historical volume for that slot. Each spiking route dominated by the group must average at least one request per historical slot and grow to at most twice its historical share of the site. The largest spike must account for less than half the group. The event records the shares. This skips model review and external notifications. Check local observations for broad changes that resemble normal growth.

### Gateway build and rule updates

Use `make gateway` or the Dockerfile with Go 1.26. The [Go build helper](../gateway/cmd/wirebuild/) observes field names before the HTTP parsers fold them into an unordered map. It uses temporary build overlays for the standard library and a private copy of the pinned HTTP/2 dependency. The helper leaves the Go installation and module cache untouched. It stops the build if the parser integration points change. Review these hooks on toolchain upgrades and run `make smoke` to test both negotiated protocols.

The observer captures at most 128 field names for fingerprinting. A request over this limit or a build without these hooks yields an empty `ja4h`. The gateway ignores client claims about fingerprints. It does not inspect raw TCP SYN packets or derive JA4T from a remote address.

The [storage and gateway interfaces](../internal/control/adapters.go) keep one snapshot per review window and publish a whole replacement rule set. The controller sends absolute expiry times to preserve deadlines across retries. The gateway also accepts a relative `ttl_seconds` of 1 through 7,200 in place of `expires`. The snapshot lease is independent of each rule's lifetime. Use the authenticated console for operational changes and keep Caddy Admin on the shared loopback interface.

### Expiry and recovery

Temporary rules start with a two-hour lifetime. Operators can extend or revoke them. The controller checks every 30 seconds and retires rules with no matches for 30 minutes. If any protected site has at least 20 origin requests in five minutes and at least 5% return 5xx, the controller clears temporary rules globally and returns to Shadow. If the control plane disconnects, the gateway stops enforcing temporary rules within 90 seconds. The base CRS remains active.

An emergency stop or automatic 5xx rollback clears pending approvals and sampling instructions. It also puts model review and rule updates on hold across restarts. The controller continues refreshing site profiles. Results from reviews already in flight cannot reapply rules. After checking the origin, use **Resume in Shadow** to restart observation. Select Review explicitly when ready.

### Site-specific CRS policy

The base WAF runs independently of model scores. Leave both compatibility options at their defaults unless the site's contract requires them. Split sites with different requirements into separate gateway configurations. Supply trusted operator values only.

The optional Latin-1 setting adjusts the CRS UTF-8 check (920250) for query values on GET without content or transfer headers and for URL-encoded POST with a single matching media type and no conflicting charset. A malformed filename or parameter name, or argument bytes outside printable ASCII and 160–255, keeps the check active. The gateway does not transcode the request. The PUT option changes only the allowed methods. Both options can reduce detection of anomalous requests. Compare normal and anomalous holdouts before changing either setting. Leave protocol and message framing checks enabled.

### Request profiles

The optional Go profile inspects the existing phase-two buffers after CRS has collected request signals. CRS evaluates its score before any additional profile block. Both `shadow` and `enforce` preserve standard CRS decisions. A profile covers every request routed through that WAF instance. Use a dedicated configuration and representative normal training stream for each site.

Train offline on at least 1,000 reviewed normal requests. Supply one JSON object per line with `method`, origin-form `target` including any query, and optional `form` containing the URL-encoded body. For example, one line could be `{"method":"POST","target":"/orders?page=2","form":"quantity=3"}`. Omit headers, other body types and credentials. The standard redacted gateway logs cannot reconstruct this input. Keep the training file outside the project.

```sh
mkdir -p data/profiles
CGO_ENABLED=0 go run -mod=readonly ./cmd/train-profile \
  -input /private/reviewed-normal.jsonl -out data/profiles/site-v1.profile
```

The tool creates a new private file. Give only the gateway process read access to the profile and directory traversal rights. The Compose gateway runs as UID 10001 and mounts `data/profiles` read-only at `/profiles`. Set `TW_PROFILE_FILE` to the path inside the gateway and leave `TW_PROFILE_MODE=shadow` to log candidate reasons. Use a **new filename** for each revision and reload the gateway configuration to avoid reusing a cached WAF. Test independent normal traffic including rare business flows before opting into `enforce`. Change the profile mode back to `shadow` to stop profile denials.

| Reason in gateway logs | Evidence |
| --- | --- |
| `additional_parameter` | Removing one previously unseen, nonempty parameter name restores a known layout. This is advisory in all modes. Field and syntax checks still run, and CRS scoring cannot be relaxed on this request. |
| `parameter_layout` | Other changes to a retained layout, including removals, moves and new repetitions. Order is ignored. Location and multiplicity matter. |
| `field_character_class` | A frequently observed field used a previously unseen class of byte. Letters, digits and high bytes are grouped separately. ASCII punctuation retains its identity. |
| `unusual_syntax` | At least five three-class windows in the decoded path or within a single name/value pair occurred fewer than three times in the corresponding training data. Weak signals across fields are kept separate. |
| `unseen_value_sequences` | A calibrated profile saw eight or more previously unseen five-class sequences within one decoded field value. |
| `recurring_header_capture` | A calibrated Cookie or User-Agent match qualifies for a one-point adjustment. The log identifies the rule, field category, mode, risk and credit. |
| `recurring_capture` | A familiar CRS capture matched an otherwise ordinary request. The decision log includes the rule ID and mode without the captured value. |

**Optional calibration.** Add `-precision` to the offline training command to build a versioned profile with the pinned Coraza ruleset. Review the normal traffic carefully and keep it isolated from untrusted submissions. Version 3 requires the same method, rule, variable type and case-folded token across at least five distinct paths. Argument signals also require five distinct field names. Repeat observations of one path or field cannot establish a site-wide exception. The trainer discards the supporting sets and stores only signal digests and counts. Version 2 profiles remain readable in shadow and enforcement modes. Retrain before using precision mode or changing the ruleset.

`TW_PROFILE_MODE=precision` opts into a change in blocking behavior. A single familiar file or argument signature on a structurally ordinary request can become an alert. Ambiguous captures, unsupported input, additional scoring signals, and unfamiliar findings retain CRS enforcement. A malicious request that resembles an approved pattern could be missed. Use an isolated site, review each affected rule, and validate independently before enabling this mode. Return to `enforce` to keep structure checks while restoring standard CRS scoring.

#### Shape enforcement

Use `-shape-calibration` to add the [shape detector](offline-evaluation.md#calibrate-a-separate-request-anomaly-detector) to a new precision profile. Supply two disjoint sets of reviewed normal requests from the same site. Keep a third, independent set for evaluation. Each training file needs at least 1,000 rows. Use separate files even if you already have a precision profile.

```sh
CGO_ENABLED=0 go run -mod=readonly ./cmd/train-profile \
  -input /private/normal-fit.jsonl \
  -shape-calibration /private/normal-calibration.jsonl \
  -out data/profiles/site-shape.profile
```

Use the normal JSONL format above. For this mode only, an optional `cookies` array can contain sanitized Cookie field values with the original character classes and separators preserved. Never record live secrets or enable raw cookie logging. Leave the array out of both streams to skip cookie inspection by the shape detector. If supplied, at least 1,000 records in each stream must have cookies. The file stores only class patterns, counts and digests. Treat it as sensitive.

The existing precision model uses both approved files. Only the first file contributes to the five syntax dictionaries. The second sets a separate upper cutoff for additional blocks at rank `ceil((n+1) × 0.999)`. This tighter budget applies to the new syntax score alone. It cannot bound total gateway errors. The score never incorporates the precision model, route contract or CRS result. It must exceed both the cutoff and five unseen sequences in a single field.

**Optional header evidence.** Add `-header-evidence` to the shape training command. Both private input files can then include a sanitized `user_agent` string and a `cookies` array. Keep structural delimiters intact and remove credentials before training. With this option the pinned CRS sees the supplied headers while training. Without it, existing profiles and training commands retain their previous behavior.

The trainer records a digest of the method, rule, field category, captured token, boundary position and punctuation pattern. It collapses alphanumeric runs. A signal needs five distinct decoded paths during fitting and two more during calibration. Repeated paths, query changes and replaying a fit path cannot supply independent confirmation. Path support sets are discarded. Keep the profile private.

In `shape` mode, only a single critical scanner signature on User-Agent (913100) or a file signature embedded in a simple Cookie name or value (930120) can qualify. The request must pass the site checks, have no unseen shape sequences and have complete body coverage. Duplicate Cookie or User-Agent fields, ambiguous captures and multiple scored findings prevent this adjustment. When the inbound score and threshold are both five, shape mode raises the threshold to six for this transaction while retaining the original rule and score. Shadow mode only logs the counterfactual decision. Header values are controlled by clients and a malicious request can share the learned pattern. Validate on independent traffic and review both newly admitted normal and anomalous requests before enabling it.

**Experimental context mode.** `TW_PROFILE_MODE=context` extends `shape` with a second way to review recurring matches. It requires a header profile with a calibrated User-Agent model. Refit with `-header-evidence` to learn the additional keys. The default remains `shadow`. Older profiles without these keys cannot grant a contextual adjustment.

The trainer groups captures by pinned CRS rule, field role and matched token. A key needs five distinct decoded paths in the fit stream and two additional paths in calibration. At least two fit paths must support the current HTTP method. A new method cannot qualify during calibration. The profile stores digests and capped counts. Even digests can reveal low-entropy values to someone with the profile. Protect it like the input data.

The gateway requires complete body coverage, a satisfied site contract and a request within the calibrated shape and header cutoffs. Duplicate reviewed header lines, an unrecognized scoring rule or an unexplained score prevent the new adjustment. The existing shape and precision decisions still apply. Header novelty alone cannot authorize a change.

| Evidence | Limits |
| --- | --- |
| User-Agent (913100) | A single embedded capture in a product string with a version separator and a space. |
| Cookie names or values and argument names or values (930120, 932260) | Embedded, bounded captures with checks for path boundaries and structured operators. Cookie matches also require calibrated cookie syntax. |
| Cookie value (932250) | A complete, case-sensitive match of the value evaluated by CRS, with additional syntax restrictions. |
| Request filename (930130) | An embedded capture outside standalone path segments. |
| Extension policy (920440) | Only as a second, independently confirmed signal alongside one of the above. |

With the standard threshold of five, a supported five-point match can move the threshold to six for this request. A ten-point match requires the specific extension pair and can move it to eleven. The original score and rules remain available. The `turing_wall calibrated collision` log records the rule, field role, extension flag, original risk, adjusted threshold and header novelty against its cutoff. It omits matched values. An attack that shares these characteristics can pass. Compare paired decisions on separate traffic, including anomalies, before considering this mode. Select `shape` to disable only the extra adjustments.

**Optional negotiation checks.** With `-header-evidence`, the same two input streams can include `accept_encoding` and `accept_language` arrays. Each entry represents a field line. Omit a field from training to leave its grammar disabled. Existing profiles have both checks disabled.

The trainer evaluates each field separately using the list and weight grammar in [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-12.5.3) and the basic language ranges in [RFC 4647](https://www.rfc-editor.org/rfc/rfc4647#section-2.1). It accepts unknown coding tokens and ignores empty list members. A grammar needs 1,000 nonempty observations on distinct method, target and form combinations in each split, with overlap counted only once. A single trusted counterexample in either split disables that field. The trainer discards its support set and disables the field if it would exceed 65,536 combinations.

In shape mode a confirmed grammar violation prevents any credit for a different field on that request. CRS and existing denials retain priority. Additional denials use rule 10010 with reason `grammar_accept_encoding` or `grammar_accept_language`. Shadow mode records the field and aggregate support counts only. Missing headers do not imply a violation. A new client with unconventional syntax can cause false positives even when every approved observation conformed. Include rare clients in independent validation.

Start in `shadow` with the new profile. To enable the extra denials, explicitly select `TW_PROFILE_MODE=shape`. This mode inherits the existing precision policy and its risks. It refuses profiles without valid shape calibration. `precision` alone ignores the additional dictionaries. Returning to `shadow` stops all profile denials and restores standard CRS behavior. No mode changes HTTP parsing, request targets, body limits or URI error handling.

The detector reads the existing Coraza buffers. It cannot combine weak evidence across fields. Logs identify the field category, unseen count and cutoff. Rule 10010 returns 403 only for an additional shape denial after CRS evaluation. Existing profile blocks retain rule 10008. Unsupported shape input cannot authorize a CRS reduction. The gateway never sends cookie values to the controller or a model for this decision. This feature applies to the standalone Caddy gateway. Redacted NGINX logs cannot reconstruct the inputs.

Route checks require at least 100 samples and at most eight distinct layouts. Field checks require 100 field observations. The trainer tracks up to 4,096 method and path pairs. Sparse, variable and new routes still receive the site-wide syntax check. The profile skips inputs over 64 KiB or 256 fields and does not inspect non-form bodies. Existing CRS checks still apply. The profile contains class counts, bitsets and hashed metadata. Treat it as sensitive. Live requests never update it.

These are deterministic anomaly checks. They provide no probability estimate. In enforcement mode a blocking profile match returns 403 under rule 10008, independently of the control plane's temporary rule modes, model approvals and emergency stop. The profile defaults to off. Keep it in observation until local false positives are acceptable.

#### Advisory header review

Retrain with `-header-evidence` to add advisory User-Agent and Accept-Language dictionaries. Existing profiles continue to work. The `shadow`, `shape` and `context` modes can collect observations. The advisory report never adjusts the enforcement score. Context mode independently checks header novelty as a veto. Shape mode still applies its existing enforcement and calibrated credits.

Each field needs at least 1,000 nonempty fit and 1,000 nonempty calibration records. Fit stores character classes in separate five-gram dictionaries. Use the larger unseen count across the two fields. The joint cutoff follows the existing strict upper quantile for a 0.1% calibration budget, with a minimum cutoff of five. The calibration data cannot introduce patterns. A field exceeding its dictionary bound is omitted. Test on held-out client families and independent sites. A new or rare client can look unusual.

Cookie context support uses a digest of the method, exact path, case-sensitive cookie name and coarse value class. It requires five distinct approved method, target and form combinations followed by two additional combinations in calibration. Repetition, overlap and ambiguous duplicate cookies cannot supply support. Exceeding the bounded training context set disables this signal. No cookie value enters the profile. Context evidence alone grants no exception.

The Caddy JSON log adds `header_review` for relevant transactions. Keep the connector's generated transaction IDs and leave its client-selected ID header unset. The bounded, one-shot correlation table can drop observations during overload or after one minute. The final HTTP status stays separate. The record carries the field category, first relevant rule ID, inbound score, normal evidence and novelty measurements. Several matches in the same field count as one source. A zero rule ID indicates no attributed header signature.

- `novel` records new structure. `uncertain` records an isolated signal without normal support.
- `familiar` identifies a recurring capture or confirmed cookie context. `conflict` flags support accompanied by other risks.
- `corroborated` records other risk evidence alongside the header finding. No category proves intent.

The overview shows up to 20 groups from the latest nonempty window within 14 days. DuckDB compares each group with its prior ten minutes. Grouping uses the site, field category, rule ID, normal support and observation type. Clients may be unrelated. A 403 can also come from the origin.

Set `HEADER_MODEL_REVIEW=true` only with approved outbound model access. In addition to existing traffic reviews, the controller may review the first uncertain or conflicting group per scan, with two parallel assessments and an independent third assessment on a split. Only the group category, field, rule, support, window, counts and maximum score enter this additional review. It omits the host, client identifiers, request values and ground truth. Model errors leave the local evidence visible. These results cannot generate a rule, alter a score or approve an action. Defaults keep this additional model review off.

## Configuration

Start with [.env.example](../.env.example). Leave the model URL, webhook URL and PagerDuty routing key empty for local-only operation.

| Setting | Behavior |
| --- | --- |
| `SITE_ADDRESS` | Defaults to `http://:8090`. For JA4, terminate TLS at this gateway and configure a certificate and matching port mapping. |
| `TW_PROFILE_FILE`, `TW_PROFILE_MODE` | Optional, default `off` and `shadow`. Use an operator-controlled, versioned path. Enforcing without a profile or selecting an invalid mode fails configuration validation. |
| `TW_FORM_CHARSET` | Defaults to `utf-8`. Only use `iso-8859-1` on a site that actually decodes Latin-1 query and form values. |
| `TW_ALLOW_PUT` | Defaults to `0`. Set to `1` only if the site supports PUT and the origin authorizes it. This extends the CRS method list on the whole site. |
| `ASN_DB`, `COUNTRY_DB` | Optional MaxMind-compatible databases. Mount files from `data/geoip/` and set container paths under `/geoip/`. Unknown ASNs are zero and unknown countries are empty. |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | Optional OpenAI-compatible chat endpoint with strict JSON Schema support. Include `/v1` in the base URL and set the exact provider model ID. There is no automatic fallback to a different model. The images contain no model weights. |
| `WEBHOOK_URL`, `WEBHOOK_KIND`, `CONSOLE_URL` | For Slack or Feishu, use `slack` or `feishu` and a webhook URL. Use an HTTPS console URL reachable by operators. Links require authentication. |
| `SLACK_TEAM_ID`, `SLACK_SIGNING_SECRET`, `SLACK_APPROVERS` | Optional Slack interaction settings. Supply all three to enable signed challenge approvals. |
| `PAGERDUTY_ROUTING_KEY` | Required when `WEBHOOK_KIND=pagerduty`. Leave `WEBHOOK_URL` empty. |
| `SHADOW_DAYS` | Defaults to 7, adjustable up to 28. Each site needs consecutive active days, sufficient elapsed time, and fresh traffic before leaving observation. |
| `ANALYSIS_WINDOW_SECONDS` | Defaults to 120 seconds. Existing explicit values continue to apply. Choose 60, 120, 300 or 600. The same span applies to the seven daily baselines. Shorter windows can miss slow activity or increase review volume. Approval freshness remains 20 minutes. |
| `TOP_N`, `MIN_REQUESTS`, `SCRIPT_JA4` | Review up to 5 candidates per window by default. The usual group minimum is 20 requests. [Cross-window review](#cross-window-review) also admits smaller groups for inspection. List known script fingerprints separated by commas. |
| `SAMPLING_ENABLED` | Off by default. When enabled, sample only selected site, JA4, and ASN combinations for five minutes. Inspect at most the first 2 KiB consumed by the upstream handler. Complete JSON and form bodies yield redacted key structure. Plain text and truncated bodies yield a redaction marker. Multipart, binary and encoded payloads are skipped. |
| `LOG_DIR`, `STATE_DB`, `CADDY_ADMIN`, `CONTROL_LISTEN` | Override the log directory, SQLite file, gateway admin endpoint, and console listener for standalone operation. |

## Alerts and approvals

Slack and Feishu cards link to the authenticated event. PagerDuty uses the Events API v2 with the event ID as the deduplication key. The card contains aggregate evidence and, when applicable, both replay ratios and the masked proposal. Treat webhook URLs, routing keys and app signing secrets as credentials.

For one-click Slack challenges, configure the Slack app's incoming webhook and interactivity for the same workspace. Set `SLACK_APPROVERS` to comma-separated Slack member IDs. Route only `POST /callbacks/slack` to the control plane over HTTPS, preserving the raw form body and Slack signature headers. Keep the rest of the console private. If the callback is unavailable, leave these three settings empty and use the authenticated console.

The callback verifies the signing secret, five-minute request timestamp, workspace, member and pending decision. It can approve a two-hour challenge in Review mode. A second click cannot extend the rule. Block decisions stay on the authenticated administration interface.

## Administration

Trusted automation can use `Authorization: Bearer <ADMIN_TOKEN>` on the same POST endpoints as the console. Keep this credential away from models and chat integrations. Operators have 20 minutes from the end of the analysis window to approve a pending rule. The server rechecks the event, site, mode, and replay result before activation.

| POST endpoint | Effect |
| --- | --- |
| `/actions/mode/{shadow,review,autonomous}` | Change mode. Shadow clears temporary rules. |
| `/actions/{challenge,block,benign}/{event_id}` | Approve an action or trust the fingerprint combination |
| `/actions/{revoke,extend}/{rule_id}` | Revoke a rule or extend it by two hours |
| `/actions/emergency/all` | Withdraw pending events, clear rules, and stay in Shadow |
