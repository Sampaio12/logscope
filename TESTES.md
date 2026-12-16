# Test matrix — LogScope 1.0.0

Runner: `python3 -m unittest discover -s tests -v` — **20 tests, 20 passed, 0 failed** (Python 3.12.3, 2026-12-16).

| ID | Feature | Expected | Procedure | Obtained | Status |
|----|---------|----------|-----------|----------|--------|
| T01 | Combined log parsing | ip/status/path/size/timestamp extracted | test_combined | as expected | PASSOU |
| T02 | JSON lines parsing | latency and fields extracted | test_json | as expected | PASSOU |
| T03 | Syslog parsing | host/message recognized | test_syslog | as expected | PASSOU |
| T04 | Malformed input | returns None, never raises (incl. broken JSON, JSON array) | test_malformed_returns_none | as expected | PASSOU |
| T05 | Skipped-line counting | 1 garbage line in 3 counted | test_parse_lines_counts_skipped | as expected | PASSOU |
| T06 | `-` size in combined log | size = 0 | test_dash_size | as expected | PASSOU |
| T07 | Brute-force alert | fires at ≥10 × 401/403 from one IP | test_brute_force_alert | as expected | PASSOU |
| T08 | Below threshold | no brute-force alert at 3 failures | test_no_alert_below_threshold | as expected | PASSOU |
| T09 | Empty input | total 0, no alerts, no crash | test_empty | as expected | PASSOU |
| T10 | Invalid thresholds | ValueError for 0 / out-of-range values | test_invalid_thresholds | as expected | PASSOU |
| T11 | Counts & bytes | totals match input exactly | test_counts | as expected | PASSOU |
| T12 | HTML XSS safety | `<script>` in a log path is escaped, never raw | test_html_escapes_log_content | as expected | PASSOU |
| T13 | JSON report | round-trips, total correct | test_json_roundtrip | as expected | PASSOU |
| T14 | Text report | shows skipped count | test_text_contains_totals | as expected | PASSOU |
| T15 | CLI on sample log | exit 0, brute-force alert in output | test_sample_log | as expected | PASSOU |
| T16 | `--fail-on-alert` | exit 2 when a high alert fires | test_fail_on_alert_exit_2 | as expected | PASSOU |
| T17 | Missing file | exit 2 with error on stderr | test_missing_file_exit_2 | as expected | PASSOU |
| T18 | `--format json` on sample | valid JSON, total = 89 | test_json_format | as expected | PASSOU |
| T19 | Unknown config key | exit 2 (allow-list enforced) | test_bad_config_exit_2 | as expected | PASSOU |
| T20 | `--output` HTML file | file written with report markup | test_output_file | as expected | PASSOU |

Negative/edge cases covered: malformed lines, broken JSON, empty input,
invalid thresholds, unknown config keys, missing files, XSS payload in a log
path, `-` byte counts. No test is PENDENTE or BLOQUEADO in this release.
