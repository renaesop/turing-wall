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

## Normal traffic

For the [pinned benchmark mirror](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets), place all four files in one directory. The evaluator verifies SHA-256 checksums and extracts only the methods and paths of normal requests. Use training data for tuning and report test results separately. The example projects the rule onto known fields and omits the unavailable ASN.

| Dataset | Training file and normal requests | Test file and normal requests | Test paths containing `.jsp` |
| --- | --- | --- | --- |
| HTTP CSIC 2010 | `normalTrafficTraining.txt` 36,000 | `normalTrafficTest.txt` 36,000 | 26,000 / 36,000 |
| ECML/PKDD 2007 | `xml_train.txt` 24,504 | `xml_test.txt` 10,502 | 295 / 10,502 |

The ECML/PKDD files are in `ecml_pkdd/dataset_ecml_pkdd_train_test/`. Only `class: Valid` records count. Path overlap cannot establish a site's actual false-positive rate.

## Zeek logs

[ARTEX vs Mizan Chain](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) by Renzon Cruz (AIR-DS-2026-001 v1.1.0) is licensed under CC BY-NC 4.0 for noncommercial use. Where authorized, use `Network Logs & PCAPs/20261206T1848Z/zeek/pcap-20261206T1848Z-web01/http.log`. Analyze one Zeek JSON observation point at a time to avoid duplicates. Results cover complete ten-minute windows only. Missing responses, fingerprints, or labels limit conclusions about accuracy. This repository does not distribute datasets, credentials, forensic archives, or models.

The byte limit above selects complete lines in the first 2,400,000 bytes. Omit it for the whole file. Each ten-minute window starts from the earliest valid timestamp rounded down to an integer second. The evaluator removes queries and replaces hosts, IPs and private path segments with aliases before staging metadata.

## Labeled traffic

Use `offline --labeled` with a local JSON array or newline-delimited JSON. Normalize input to the [gateway fields](../gateway/edge.go) and include a verified `host` and ground-truth `label` on every row. The four labels are `benign`, `artex`, `scanner` and `manual`. Preserve the source and revision separately. Never invent a missing fingerprint, label or timestamp.

```sh
bin/turing-wall offline --labeled /path/to/labeled.jsonl \
  --expression 'asn == 64512 && path.startsWith("/api/")'
```

The output groups results by site alias and label. It reports total requests, comparable requests, missing fields, hits and a hit fraction. The denominator excludes rows missing a field required by the expression. With no comparable requests, the rate is `null`. Only labeled benign traffic can provide a false-positive estimate.

## Evaluate a complete review window

The separate `evaluate` command reads a dedicated directory of gateway JSONL or Parquet snapshots. Supply an exclusive Unix end time and include the preceding seven days if available. The command returns masked evidence and baseline readiness, without opening the live state database, sending alerts or publishing rules.

```sh
bin/turing-wall evaluate --logs /path/to/isolated-logs --end 1798156800
```

To test the full model and replay path, set `LLM_BASE_URL`, `LLM_MODEL` and any required `LLM_API_KEY` in the process environment. Add `--with-model` only when the reviewer is authorized to receive masked metadata. This opt-in sends up to three requests per selected candidate. Set `--top 1` to limit the review to one candidate. This command ignores local `.env` files. Without the flag it makes no model calls.

Run `make smoke` to verify the entire approval path locally with synthetic metadata, a test reviewer, and a real TLS gateway. The test checks the pre-approval response, the approved challenge and the emergency rollback.
