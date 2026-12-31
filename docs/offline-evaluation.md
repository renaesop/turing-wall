# Offline evaluation

[Quickstart](../README.md#quickstart) · [Operations](operations.md) · [Evaluator source](../internal/logs/offline.go)

The offline command reads local files in isolation. It never contacts a model or changes the gateway. Keep datasets outside the project and live log directory. Check the license before use and never replay recorded requests against a network service.

Run these commands from the repository root with Go 1.26, Make, and a C/C++ toolchain. Replace the sample paths with your own.

```sh
make control
bin/turing-wall offline --normal /path/to/benchmarks \
  --expression 'asn == 64512 && path.contains(".jsp")'
bin/turing-wall offline --zeek /path/to/http.log --limit-bytes 2400000
```

## Prepare complete datasets

Use the [Go preparation tool](../cmd/prepare-benchmarks/) to stage a new private directory. Choose a location outside the repository and the gateway log directory. The parent directory must exist.

```sh
CGO_ENABLED=0 go run -mod=readonly ./cmd/prepare-benchmarks \
  -out "$HOME/tw-benchmarks" -fetch-waf
```

`-fetch-waf` downloads the five original HTTP files from the [pinned benchmark mirror](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets). Use `-waf-dir /path/to/local-copy` instead for a fully offline run with a flat directory or a checkout of the mirror. Both modes check file sizes and SHA-256 digests, then preserve the original bytes in `waf/`. Treat the files as untrusted data. Never send these requests to a server.

| Source | Split | Records |
| --- | --- | ---: |
| HTTP CSIC 2010 | Normal training | 36,000 |
| HTTP CSIC 2010 | Normal test | 36,000 |
| HTTP CSIC 2010 | Anomalous test | 25,065 |
| ECML/PKDD 2007 | Training | 24,504 |
| ECML/PKDD 2007 | Test, all classes | 25,612 |

For the [licensed ARTEX dataset](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain/tree/6193e56b7fd294bab218f93a7854e87d08b048c4), obtain the HTTP recorder export and a single Zeek observation point through your own authorized access. Provide one or both local JSONL inputs. No Hugging Face or model credential is required by the tool.

```sh
CGO_ENABLED=0 go run -mod=readonly ./cmd/prepare-benchmarks \
  -out "$HOME/tw-recordings" \
  -artex "/path/to/Artex Logs/HTTP Traffic/traffic_exchanges.jsonl" \
  -zeek "/path/to/web01/http.log"
```

The recorder and sensor write separate `artex/records.jsonl` and `zeek/records.jsonl` files. The tool retains timestamps, methods, status codes, host aliases, masked paths and available client aliases. It discards queries, headers and bodies. It omits unknown fingerprints and labels. A recorder entry establishes provenance only. Never add the two sources together to estimate traffic volume.

Check `benchmark-manifest.json` for input digests, totals, emitted counts and skipped rows by reason. The tool recognizes the published v1.1.0 recorder export by its SHA-256 digest. A different digest is recorded as a generic ARTEX input. An existing destination is left untouched.

Pass the staged `waf/` directory to `offline --normal` for the normal-only projection below. Use `evaluate --logs` with one staged JSONL directory at a time. The `evaluate`, `timeline` and `offline --zeek` commands accept `--window-seconds` of 60, 120, 300 or 600, defaulting to 120. Use 300 to reproduce a five-minute window. Raw benchmark files retain their original labels and splits for separate WAF scoring.

## Measure WAF detection and false positives

From the repository root, run the Go benchmark against the verified `waf/` directory produced above.

```sh
CGO_ENABLED=0 go run -mod=readonly ./cmd/waf-benchmark \
  -waf-dir "$HOME/tw-benchmarks/waf"
```

The command checks file sizes and digests, fits a separate [request profile](operations.md#request-profiles) on each normal training split and freezes it before scoring test records. It loads the gateway's embedded Coraza and CRS rules using the directives in `gateway/Caddyfile` and enables profile enforcement only in memory for evaluation. It uses no network, LLM, live gateway or persistent model. A parsing or engine error fails the run.

The benchmark reports three views over exactly the same test records. The `source` track retains recorded header fields. The `uniform` track keeps the method, target, body and applicable content type, supplies standard Host, User-Agent and Accept fields and recalculates the length. The `encoded` view applies the same headers and additionally encodes literal spaces and stray percent signs in the target, as a client constructing a URL would. It preserves valid escapes. Identical transactions reuse their `uniform` result. This is a separate sensitivity analysis. The gateway never makes these edits. All three are logical transactions. Some original headers would be rejected by an HTTP parser. Report all three tracks, particularly for ECML where the original header fields can dominate the classification.

- Read `all_anomalies.blocked_fraction` as detection rate and `Valid.blocked_fraction` as the false-positive rate. Both use the full matching class as denominator. The per-class anomalies are already included in `all_anomalies`.
- `base_blocked` counts interruptions before the profile. `profile_only` counts additional interruptions by rule 10008. Add them to obtain `blocked`. Misses equal `total - blocked`.
- Select `-dataset csic` or `-dataset ecml` for one corpus. The default site settings are strict UTF-8 and no PUT. The options `-form-charset iso-8859-1` and `-allow-put` measure different site contracts. Change only a capability the intended service actually supports.
- The `http1` breakdown under `uniform` applies Go’s `http.ReadRequest` to each original request line with uniform headers. It separates records rejected before a gateway handler could run. The conditional rate uses accepted requests only. Full-class totals still include every record. `interruption_rules` counts the rule that interrupted each transaction, without saving request values.
- Add `-precision` to fit and evaluate the opt-in calibration in memory. It uses only the trusted normal training split. Compare with a separate run using the same site settings and no calibration. In this mode `base_blocked` includes the effect of calibration on CRS scoring.

These public corpora are development benchmarks. Their scores do not estimate production accuracy or ARTEX recall. Validate a deployment candidate on independent traffic before enforcement.

### Exercise the gateway handler

With `-gateway headers` or `-gateway context`, each class can include `header_shadow`. Keys combine the advisory category, field, normal support and actual response decision. The separate `novelty_total/passed` and `novelty_total/blocked` entries overlap those categories. Never add them to detections. Compare each class against the same frozen profile and site settings. Count newly flagged normal traffic, missed attacks flagged for review and already blocked requests separately. The raw transaction track has no Caddy correlation ID.

Use `-gateway headers` to train a shape profile with the optional header evidence, `-gateway shape` to measure the same policy without that option, or `-gateway precision` for the baseline. The headers experiment selects shape enforcement. Use `-gateway context` for the same training procedure with the additional [context checks](operations.md#shape-enforcement) enabled. `collision_signals` counts confirmed method-specific keys, including keys that never affect a verdict. All modes use the same Caddyfile, pinned connector, public splits and site options. For a direct comparison keep the same site contract across runs.

```sh
CGO_ENABLED=0 go run -mod=readonly ./cmd/waf-benchmark \
  -waf-dir "$HOME/tw-benchmarks/waf" -dataset ecml -allow-put -gateway shape
CGO_ENABLED=0 go run -mod=readonly ./cmd/waf-benchmark \
  -waf-dir "$HOME/tw-benchmarks/waf" -dataset csic -form-charset iso-8859-1 -gateway shape
```

The benchmark serializes the trained profile and reloads it through the gateway operator. The extra syntax dictionaries use only the first four fifths of approved normal requests. The last fifth calibrates their cutoff. All modes train the precision model on the entire normal split. No test record changes the policy. See [shape enforcement](operations.md#shape-enforcement) for the decision order and safety limits.

| Result | Request path |
| --- | --- |
| `uniform_raw_target` | Direct Coraza transaction with uniform headers and the original logical target. Includes URI errors such as rule 200009. |
| `caddy_http1` | Original HTTP/1 request line and uniform headers through Go's request parser, then the actual Caddy Coraza handler and an in-memory terminal handler. |
| `caddy_http1_client_encoded` | Diagnostic copy of the uniform track. Reuse each admitted decision. For a rejected origin-form target with spaces or an invalid path escape, encode spaces and stray percent signs on the client and repeat parsing and WAF evaluation. Keep all remaining rejections. |
| `client_retry_by_cause` | Outcomes for the original HTTP/1 rejections only, grouped by the target's observed syntax and class. The groups partition the rejected records. `other` includes targets that stay unchanged. |
| `caddy_http1_with_cookies` | Same path with the recorded Cookie fields restored for both CRS and the profile. These results cannot be attributed to shape checks alone. |
| `caddy_http1_restored_headers` | Restores the recorded Cookie, User-Agent, Accept-Encoding and Accept-Language fields where present. Host and request framing stay under benchmark control. |
| `caddy_http1_restored_unique` | Same restored fields with the method, target and form overlap check. Differences in headers alone do not make a request unique. |
| `caddy_http1_unique_new_inputs` | Secondary view of `caddy_http1` excluding training overlap and repeated method, target and form combinations. |

Keep `caddy_http1` as the primary original-target view. For full recall divide `waf_blocked` by `total` for anomalies. For normal requests use `not_passed_per_total` so a rejected request cannot silently disappear. Compare the restored view separately. The `header_signals` count describes confirmed training signals. When present, `accept_encoding` and `accept_language` report fit and calibration support for each [enabled grammar](operations.md#shape-enforcement). These counts are independent of the number of changed verdicts. The uniform view does not carry those recorded fields. Use the restored view to measure their effect.

For each header policy, report the following measures together. Keep the original request targets and retain every test record in the full-class measures.

| Measure | JSON field | Denominator |
| --- | --- | --- |
| HTTP/1 parse failure rate | `http1_rejected_per_total` | All records of that class |
| WAF false-positive rate | `Valid.blocked_per_inspected` | Normal requests reaching the handler, null if none |
| Full detection rate | `all_anomalies.waf_blocked_per_total` | All anomalies, including parser failures |
| End-to-end normal failure rate | `Valid.not_passed_per_total` | All normal requests, including parser failures |

Count `http1_rejected`, `waf_blocked` and `passed` separately. Their sum must equal `total`. Use `not_passed_per_total` to include every parser rejection. Use `blocked_per_inspected` only for the conditional WAF rate. An HTTP parser rejection gives no evidence of application attack detection. Report both denominators. Rule 10010 distinguishes additional shape blocks from existing profile and CRS blocks. The handler runs without a network listener, live origin, controller or temporary rules. It uses the connector's own URL handling after parsing. The raw logical view never changes the target.

The client diagnostic preserves valid escapes, parameter order, repeated keys, the method and the body. It never adds a leading slash or changes a live request. The same transformation applies to every label. A retry that reaches the WAF can still be blocked. Never substitute its outcome for the original or add it to the primary denominator. See [RFC 9112 section 3](https://www.rfc-editor.org/rfc/rfc9112#section-3) for the rules on invalid request lines.

To understand the effect of structure checks, keep the model inputs fixed and compare final actions on the same records. The site profile can already account for a structural alert. CRS blocking evaluation also precedes rule 10010. A zero count for that final rule alone cannot tell you how often the detector evaluated, alerted, or overlapped another decision.

### Calibrate a separate request anomaly detector

Run the [Go shape detector](../internal/requestprofile/shape.go) on the same pinned splits to measure application alerts independently of HTTP parsing and gateway interruptions.

```sh
CGO_ENABLED=0 go run -mod=readonly ./cmd/waf-benchmark \
  -waf-dir "$HOME/tw-benchmarks/waf" -shape
```

This mode runs entirely in memory. It has no model calls, automatic actions or gateway policy options. Keep the original gateway results alongside it. An alert cannot allow or deny a request. The [OWASP CRS tuning guide](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/) explains why false positives need context. Protocol checks and CRS thresholds stay in effect in the gateway.

1. For each site, fit the existing route contracts and separate dictionaries of five adjacent byte classes on the first four fifths of approved normal records. Use the last fifth only for calibration. Both sets need at least 1,000 rows. A non-normal training label fails the run.
2. Measure the largest number of unseen sequences **within one field**. Keep the path, argument names, argument values, cookie names and cookie values separate. Stable parameter layout and character class violations rank above syntax novelty. An extra optional parameter alone carries no such priority.
3. Compare `target_and_form` with `with_cookies`. Each view has its own fit and cutoff. Split [Cookie pairs](https://www.rfc-editor.org/rfc/rfc6265#section-4.2.1) before a single percent decoding pass. Ignore opaque identifier shapes in cookies. Header order, browser versions and language preferences contribute no score. Never store raw cookie values in a profile or send them to a model. The default redacted access logs cannot reconstruct these inputs.
4. Use the [split conformal outlier cutoff](https://arxiv.org/abs/2107.07511) at sorted rank `ceil((n+1) × 0.992)` among the calibration scores. Flag only scores strictly above the cutoff. Require more than five unseen sequences for syntax alone, since a single byte substitution can change five overlapping sequences. The 0.8% calibration budget assumes exchangeable normal traffic. Site changes and repeated public benchmark use invalidate any production guarantee.

Read `shape_alerts.<dataset>[0]` for the primary result. The other four entries rotate the calibration block across the same training file. All five reuse the same test records. Never select the best run or pool them as independent tests.

- In `classes`, divide `alerts` by `total` for `all_anomalies` and `Valid`. Unsupported test inputs remain in the denominators and produce no alert. Check `unsupported` for both classes. Each alert has one static reason.
- In `unique_new_inputs`, exclude training overlap and keep the first test occurrence of each method, target and URL-encoded form. Cookie rotation does not create new inputs in this diagnostic. Distinct incidents can share an input.
- Inspect per-class misses, test legitimate site changes and repeat on independent labeled traffic before drawing conclusions. ARTEX recorder provenance and LLM group scores do not supply request-level labels.

## Normal traffic

For the [pinned benchmark mirror](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets), place all four files in one directory. The evaluator verifies SHA-256 checksums and extracts only the methods and paths of normal requests. Use training data for tuning and report test results separately. The example projects the rule onto known fields and omits the unavailable ASN.

| Dataset | Training file and normal requests | Test file and normal requests | Test paths containing `.jsp` |
| --- | --- | --- | --- |
| HTTP CSIC 2010 | `normalTrafficTraining.txt` 36,000 | `normalTrafficTest.txt` 36,000 | 26,000 / 36,000 |
| ECML/PKDD 2007 | `xml_train.txt` 24,504 | `xml_test.txt` 10,502 | 295 / 10,502 |

The ECML/PKDD files are in `ecml_pkdd/dataset_ecml_pkdd_train_test/`. Only `class: Valid` records count. Path overlap cannot establish a site's actual false-positive rate.

## Zeek logs

[ARTEX vs Mizan Chain](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) by Renzon Cruz (AIR-DS-2026-001 v1.1.0) is licensed under CC BY-NC 4.0 for noncommercial use. Where authorized, use `Network Logs & PCAPs/20261206T1848Z/zeek/pcap-20261206T1848Z-web01/http.log`. Analyze one Zeek JSON observation point at a time to avoid duplicates. Results cover complete windows only. Missing responses, fingerprints, or labels limit conclusions about accuracy. This repository does not distribute datasets, credentials, forensic archives, or models.

The byte limit above selects complete lines in the first 2,400,000 bytes. Omit it for the whole file. The first window starts from the earliest valid timestamp rounded down to an integer second. The evaluator removes queries and replaces hosts, IPs and private path segments with aliases before staging metadata.

## Labeled traffic

Use `offline --labeled` with a local JSON array or newline-delimited JSON. Normalize input to the [gateway fields](../gateway/edge.go) and include a verified `host` and ground-truth `label` on every row. The four labels are `benign`, `artex`, `scanner` and `manual`. Preserve the source and revision separately. Never invent a missing fingerprint, label or timestamp.

```sh
bin/turing-wall offline --labeled /path/to/labeled.jsonl \
  --expression 'asn == 64512 && path.startsWith("/api/")'
```

The output groups results by site alias and label. It reports total requests, comparable requests, missing fields, hits and a hit fraction. The denominator excludes rows missing a field required by the expression. With no comparable requests, the rate is `null`. Only labeled benign traffic can provide a false-positive estimate.

## Replay a mixed timeline

Use the recorder JSONL from `prepare-benchmarks` and the four verified normal splits. Select a host alias that occurs in the trace. The alias places normal traffic on the same site as the recorded traffic.

```sh
bin/turing-wall timeline \
  --trace "$HOME/tw-recordings/artex/records.jsonl" \
  --normal "$HOME/tw-benchmarks/waf" --site host_1 --window-seconds 120
```

The command sorts the trace by event time with stable ties. It projects both streams to timestamp, site, method, query-free path and status. It preserves every recorded site's alias. The normal corpora lack observed arrival times and responses. Each split retains its order and uses uniformly spaced arrivals with an assumed 200 response. Training fills the seven days preceding the first UTC window. Held-out normal traffic spans the trace. This is a simulated workload. Its request rate depends on trace duration.

Fixed-duration windows run sequentially in accelerated event time, including the partial windows at both ends. A record at the exclusive cutoff belongs to the next window. Only the prefix available at each cutoff reaches DuckDB. Source labels stay outside the detector and model. No recorded request goes to an HTTP service. A temporary local directory holds the projected prefix until the run finishes.

Each JSONL output row gives one window's `window_seconds`, exclusive Unix `end`, `trace` and `normal` counts, plus the selected `candidates`. A group's source counts describe membership. The [traffic groups](operations.md#traffic-groups) partition anonymous traffic by activity and route history. Source attribution follows that same partition after model review, including routes outside the shortlist. Normal and recorder rows can still share a group. Never count its entire membership as detected attacks or false blocks. For measured false positives, use normal labels and actual rule hits.

- The `evidence` object identifies cross-window candidates with `recurring` and small related groups with `cluster`. A `prior` object counts matching activity before the window. The broader `context` may contain unrelated traffic. Mixed path counts cover both periods. See [cross-window review](operations.md#cross-window-review).
- When present, each `sequence` row contains a masked route, first and last offsets in seconds relative to the window start, prior and current counts, and three booleans for read before write, write before read, and success after error. Count arrays contain reads, writes and errors. An error can overlap a read or write.
- For manual review, `ordered` reports strict time comparisons. The first two counts describe templates with a current success following an error or a denial. The maximum number of prior slots with errors is taken over individual templates. The successful write counts include both periods, except for `current_write_2xx_after_both`. These sets overlap.
- `family_60_to_10_minutes_ago` describes an earlier interval ending where `prior` begins. Only shortlisted families with earlier activity have these counts. Optional details can be omitted to fit the summary budget. A missing field gives no evidence of an empty history.
- `linked_write_review` marks a local analyst cue for a current 2xx write in a family following a failed read on that template and a denial on its immediate parent. It remains available if the model fails. Count this separately from model confidence bands. A successful HTTP response does not demonstrate an unauthorized write.
- An optional `write_review` contains single-path counts, relative offsets, the number of linked writes and a separate set of scores. The review time is included in the parent timing. Check its own `model_failed` flag. The group band and aggregate high-group counts never inherit the path score. Report linked writes separately, excluding every other member of a mixed group.
- When comparing slices, apply the same exclusion to the numerator and denominator after review. Keep the complete replay for context. Count a request only when its own window is scored. Track missing verdicts and report candidate coverage separately from high alerts.
- `band`, `assessment`, `arbitration`, `confidence`, `disputed`, `status` and `reason` distinguish scored, observed, failed and manually reviewed cases. See the [decision policy](operations.md#confidence-and-review).
- `review_ms` covers the parallel assessments and any independent third review. `analysis_ms` includes evidence extraction and any drafting and rule replay. `ready_ms` also includes snapshot preparation and earlier candidates in the same window.
- `first_trace_delay_ms`, `trace_p50_ms` and `trace_p95_ms` include the recorded wait to the cutoff plus `ready_ms`. These nearest-rank group estimates exclude live scheduler polling and network transit to the gateway. Filter by review status when reporting model latency. Never average group percentiles to get a request percentile.

By default the command runs locally without model calls. The same explicit `--with-model` settings as `evaluate` apply to **every** window. Each window selects up to `--top` candidates (default five). A long trace can incur many calls. The command never starts the control service, publishes rules or sends webhooks.

## Check a recorded holdout

Freeze the detector, model, prompt and retry policy first. Reserve a later period or separate sites and keep each incident on one side of the split. Include normal business activity on the same routes as investigated requests. Keep status codes, arrival bursts, legitimate writes and release-related changes. Validate label quality independently of the detector.

```sh
bin/turing-wall timeline --holdout /private/traffic.jsonl \
  --start 1798156800 --window-seconds 120 --summary
```

Use JSONL with numeric Unix `ts`, `host`, `method`, origin-form `path`, numeric `status` and optional trusted numeric `asn` and `ja4`. Provide consistent site aliases and remove sensitive data before staging. Use an aligned Unix window boundary for `--start`. Earlier rows build history only. Every row from that boundary onward requires a verified `label` of `benign` or `malicious`. The command checks the input before reviewing any windows. It drops query strings and keeps labels out of the logs and reviewer input. No timestamps, hosts or responses are synthesized. The simulated trace flags and recorded holdout flags are mutually exclusive.

`--summary` works for both timeline modes. It reports first-pass totals, selected groups, failed calls at group level, completed assessments, high or very-high groups and the largest high group's trace membership. The `trace` count refers to verified malicious rows in holdout mode and recorder rows in simulated mode. The `normal` count refers to benign rows or the projected normal splits respectively. A failed tie-break has no final score. A draft failure after a completed verdict counts in both scored and failed groups. Without `--with-model` the scored denominator is empty.

Report normal and trace membership at each stage separately. Compare high group counts alongside request-weighted coverage and inspect the largest groups. A mixed group exposes both classes to a group alert. Measuring false blocks requires the actual rule decisions. Omit `--summary` for the per-window evidence and timing needed to examine specific incidents.

## Evaluate a complete review window

The separate `evaluate` command reads a dedicated directory of gateway JSONL or Parquet snapshots. Supply an exclusive Unix end time and include the preceding seven days if available. The command returns masked evidence and baseline readiness, without opening the live state database, sending alerts or publishing rules.

```sh
bin/turing-wall evaluate --logs /path/to/isolated-logs --end 1798156800
```

To test the full model and replay path, set `LLM_BASE_URL`, `LLM_MODEL` and any required `LLM_API_KEY` in the process environment. Add `--with-model` only when the reviewer is authorized to receive masked metadata. This opt-in sends up to three requests per selected candidate. Set `--top 1` to limit the review to one candidate. This command ignores local `.env` files. Without the flag it makes no model calls.

Run `make smoke` to verify the entire approval path locally with synthetic metadata, a test reviewer, and a real TLS gateway. The test checks the pre-approval response, the approved challenge and the emergency rollback.
