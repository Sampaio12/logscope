# Changelog

## 1.0.0 — 2026-12-16
- Initial release: parsers for Apache/Nginx combined, JSON lines and syslog.
- Statistics (status, methods, top paths/IPs, bytes, hourly histogram, latency).
- Anomaly alerts: brute-force (401/403), high 5xx rate, top-IP dominance, slow requests.
- Text, JSON and HTML reports (HTML escapes untrusted log content).
- Time filters, threshold config file, `--fail-on-alert` CI exit code.
