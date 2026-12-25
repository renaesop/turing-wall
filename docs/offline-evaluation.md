# Offline evaluation

[Quickstart](../README.md#quickstart) · [Operations](operations.md) · [Evaluator source](../internal/logs/offline.go)

The offline command reads local files in isolation. It never contacts a model or changes the gateway. Keep datasets outside the project and live log directory. Check the license before use and never replay recorded requests against a network service.

Run these commands from the repository root with Go 1.26, Make, and a C/C++ toolchain. Replace the sample paths with your own.

```sh
make control
bin/turing-wall offline --normal /path/to/benchmarks \
  --expression 'asn == 64512 && path.contains(".jsp")'
bin/turing-wall offline --zeek /path/to/http.log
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
