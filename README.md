![LogScope banner](docs/banner.svg)

# LogScope

**Offline log analyzer and anomaly reporter.** Point it at a web-server or
system log and get, in one command: traffic statistics, the top paths and
IPs, and security/operations alerts — brute-force login attempts, 5xx error
bursts, one IP dominating your traffic, and slow requests. It runs 100%
offline with **zero dependencies** (Python standard library only), so logs
never leave the machine — no uploads, no SaaS, no telemetry.

![LogScope analyzing the bundled sample log](docs/terminal-output.svg)

## Who is it for?

- **Sysadmins and SREs** doing a first triage of an incident at 3 a.m.
- **Small teams and indie hosts** who don't run a full ELK/Grafana stack.
- **Security analysts** who need a fast, defensible read on auth failures
  and error bursts from raw logs, including in air-gapped environments.
- **CI pipelines** that should fail when a staging log shows a high-severity
  anomaly (`--fail-on-alert`).

## Supported formats (auto-detected per line)

| Format | Example source |
|--------|----------------|
| Apache / Nginx *combined* | `access.log` (optional trailing latency, µs) |
| JSON lines | structured app/gateway logs (`timestamp`, `ip`, `status`, `bytes`, `latency_ms` and common aliases) |
| Syslog | `auth.log`, `syslog` (RFC 3164 style) |

Malformed lines never crash a run: they are counted as *skipped* and
reported, so one corrupt line can't hide the rest of the file.

## Install

```bash
git clone https://github.com/Sampaio12/logscope.git
cd logscope
python3 -m logscope --help        # that's it — no pip install required
# optional:
pip install .                     # provides the `logscope` command
```

Requires Python 3.10+.

## Usage

```bash
# Basic report (text)
python3 -m logscope /var/log/nginx/access.log

# Several files at once, JSON report for tooling
python3 -m logscope --format json access.log access.log.1

# Self-contained HTML report to share with the team
python3 -m logscope --format html --output report.html access.log

# Only a time window
python3 -m logscope --since 2026-12-16T08:00:00+00:00 --until 2026-12-16T12:00:00+00:00 access.log

# Custom alert thresholds (see examples/config.example.json)
python3 -m logscope --config examples/config.example.json access.log

# CI gate: exit code 2 if any high-severity alert fires
python3 -m logscope --fail-on-alert access.log

# stdin works too
cat access.log | python3 -m logscope -
```

### Real output (bundled sample log, 89 requests)

```text
============================================================
LogScope report
============================================================
Requests parsed : 89
Lines skipped   : 1 (unrecognized / malformed)
Total bytes     : 283651
Formats         : {'combined': 87, 'json': 2}
Avg latency     : 1756.0 ms  | slow: 1

Status codes:
  200: 44
  301: 7
  401: 15
  404: 11
  500: 12

Alerts:
  [HIGH] Possible brute-force / credential stuffing from 198.51.100.99 — 15 requests with status 401/403 (threshold 10)
  [MEDIUM] 1 slow request(s) at or above 2000 ms — average latency 1756.0 ms over 2 timed requests
```

(The sample log in `examples/` deliberately contains a brute-force burst,
a 5xx burst (12 × status 500 — 13.5% of traffic, below the default 20%
alert threshold, so that alert does not fire on the sample) and a slow
request — try it yourself. The block above is an excerpt of the full
report, which also lists top paths and top IPs.)

## Alerts

| Alert | Default trigger | Severity |
|-------|-----------------|----------|
| Brute-force / credential stuffing | ≥ 10 responses 401/403 from one IP | high |
| High 5xx rate | ≥ 20% of requests are 5xx | high |
| Top-IP dominance | one IP ≥ 40% of traffic (min. 20 requests) | medium |
| Slow requests | any request ≥ 2000 ms (JSON/combined latency) | medium |

All thresholds are configurable via a JSON config file; unknown keys and
impossible values are rejected with a clear error instead of silently
never firing.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Report produced, no high-severity alert (or gate not enabled) |
| 2 | Unreadable file / invalid config or filter, **or** high-severity alert with `--fail-on-alert` |

## Security notes

- Log content is **untrusted, attacker-controlled input**: the HTML report
  escapes every log-derived value (a `<script>` in a request path renders
  as text, never markup — covered by a regression test).
- No network calls, no telemetry, no credentials anywhere. Files are read
  with replacement on undecodable bytes instead of crashing.
- Intended for logs you own or are authorized to analyze.

## Project structure

```
logscope/
  logscope/parsers.py    format detection & per-line parsing
  logscope/analyze.py    statistics + threshold alerts
  logscope/report.py     text / JSON / HTML renderers (escaping here)
  logscope/cli.py        arguments, filters, exit codes
  tests/                 20 tests (parsers, analysis, reports, CLI e2e)
  examples/              sample log with planted anomalies + config example
  docs/                  architecture, banner, real terminal output
  TESTES.md              full test matrix (MUSE ELITE format)
```

Architecture details: [docs/architecture.md](docs/architecture.md).

## Tests

```bash
python3 -m unittest discover -s tests -v
# 20 tests — parsers, alerts, thresholds, XSS escaping, CLI end-to-end
```

## Contributing

Issues and pull requests are welcome. Please include a sample log line
that reproduces the problem, keep the stdlib-only rule, and make sure the
full test suite passes.

## License

MIT — © 2026 Marcelo Sampaio Rego. See [LICENSE](LICENSE).

---

## Em português

O **LogScope** analisa logs de servidor web e de sistema **100% offline**,
sem nenhuma dependência além da biblioteca padrão do Python: estatísticas
de tráfego, principais caminhos e IPs, e alertas de segurança e operação —
tentativas de força bruta no login, explosões de erro 5xx, um único IP
dominando o tráfego e requisições lentas. Um comando, nenhum upload:
`python3 -m logscope access.log`. Ideal para triagem rápida de incidentes
e para equipes pequenas sem uma stack completa de observabilidade.
