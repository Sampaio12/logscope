
"""Terminal, JSON and HTML rendering of a Report. HTML output escapes
every value that came from a log line (log data is untrusted input)."""
from __future__ import annotations
import html, json

def to_json(report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)

def to_text(report) -> str:
    L = []
    L.append("=" * 60); L.append("LogScope report"); L.append("=" * 60)
    L.append(f"Requests parsed : {report.total}")
    L.append(f"Lines skipped   : {report.skipped} (unrecognized / malformed)")
    L.append(f"Total bytes     : {report.total_bytes}")
    L.append(f"Formats         : {report.formats or '-'}")
    if report.avg_latency_ms is not None:
        L.append(f"Avg latency     : {report.avg_latency_ms} ms  | slow: {report.slow_requests}")
    L.append(""); L.append("Status codes:")
    for k, v in report.status_counts.items(): L.append(f"  {k}: {v}")
    L.append(""); L.append("Top paths:")
    for p, n in report.top_paths: L.append(f"  {n:>6}  {p}")
    L.append(""); L.append("Top IPs / hosts:")
    for ip, n in report.top_ips: L.append(f"  {n:>6}  {ip}")
    L.append(""); L.append("Alerts:")
    if report.alerts:
        for a in report.alerts: L.append(f"  [{a.severity.upper()}] {a.message} — {a.evidence}")
    else:
        L.append("  none")
    return "\n".join(L)

def to_html(report) -> str:
    def esc(x): return html.escape(str(x), quote=True)
    rows_status = "".join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in report.status_counts.items())
    rows_paths = "".join(f"<tr><td>{esc(p)}</td><td>{esc(n)}</td></tr>" for p, n in report.top_paths)
    rows_ips = "".join(f"<tr><td>{esc(ip)}</td><td>{esc(n)}</td></tr>" for ip, n in report.top_ips)
    alerts = "".join(f"<li><strong>[{esc(a.severity.upper())}] {esc(a.message)}</strong> — {esc(a.evidence)}</li>" for a in report.alerts) or "<li>none</li>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>LogScope report</title>
<style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}}table{{border-collapse:collapse;margin-bottom:1.5rem}}td,th{{border:1px solid #ccc;padding:.35rem .7rem;text-align:left}}</style>
</head><body><h1>LogScope report</h1>
<p>Requests parsed: <strong>{report.total}</strong> · Lines skipped: {report.skipped} · Total bytes: {report.total_bytes}</p>
<h2>Status codes</h2><table><tr><th>Status</th><th>Count</th></tr>{rows_status}</table>
<h2>Top paths</h2><table><tr><th>Path</th><th>Count</th></tr>{rows_paths}</table>
<h2>Top IPs / hosts</h2><table><tr><th>IP / host</th><th>Count</th></tr>{rows_ips}</table>
<h2>Alerts</h2><ul>{alerts}</ul>
<p><em>Generated offline by LogScope. Log content is treated as untrusted and escaped.</em></p>
</body></html>
"""
