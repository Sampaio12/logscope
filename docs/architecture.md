# Architecture

```
log files ──▶ parsers.py ──▶ analyze.py ──▶ report.py ──▶ text / JSON / HTML
 (untrusted)   per-line       statistics      escaping at
               format detect  + alerts        render time
                    │
               cli.py: files/stdin, --since/--until filters,
               threshold config, exit codes (0 ok · 2 error or
               high alert with --fail-on-alert)
```

- **parsers.py** — one `parse_line()` per line; returns `None` for malformed
  input instead of raising, so one bad line never loses a whole file.
  Formats: Apache/Nginx combined (optional trailing latency in microseconds),
  JSON lines (`timestamp/time/@timestamp`, `ip/remote_addr`,
  `status/status_code`, `bytes/size`, `latency_ms/duration_ms`), syslog.
- **analyze.py** — pure statistics + threshold alerts; `Thresholds.validate()`
  rejects impossible values instead of silently never firing.
- **report.py** — renderers. HTML escapes every log-derived value: log
  content is attacker-controlled input and is never trusted as markup.
- **cli.py** — argument parsing, file/stdin reading with `errors="replace"`,
  time filtering (naive timestamps — in filters or log entries — are read as
  UTC so naive/aware mismatches never silently drop entries or crash),
  config loading with an allow-list of keys.

No network, no third-party dependencies, no telemetry. Python ≥ 3.10.
