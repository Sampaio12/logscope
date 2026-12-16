
"""Command-line interface: logscope [options] LOGFILE [LOGFILE ...]"""
from __future__ import annotations
import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path
from . import __version__
from .parsers import parse_lines
from .analyze import analyze, Thresholds
from .report import to_text, to_json, to_html

def _load_thresholds(path):
    th = Thresholds()
    if not path: return th
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict): raise ValueError("config must be a JSON object")
    allowed = {"brute_force_count", "error_rate_percent", "top_ip_share_percent", "slow_ms"}
    unknown = set(data) - allowed
    if unknown: raise ValueError(f"unknown config keys: {sorted(unknown)}")
    for k, v in data.items(): setattr(th, k, v)
    th.validate(); return th

def _parse_iso(s):
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    # A filter without an offset is read as UTC instead of silently
    # mismatching every timezone-aware log timestamp (audit fix).
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="logscope", description="Offline log analyzer and anomaly reporter (stdlib only).")
    ap.add_argument("files", nargs="+", help="log files to analyze ('-' reads stdin)")
    ap.add_argument("--format", choices=["text", "json", "html"], default="text")
    ap.add_argument("--output", help="write report to this file instead of stdout")
    ap.add_argument("--config", help="JSON file with alert thresholds (see examples/config.example.json)")
    ap.add_argument("--since", help="only entries at/after this ISO timestamp")
    ap.add_argument("--until", help="only entries at/before this ISO timestamp")
    ap.add_argument("--fail-on-alert", action="store_true", help="exit 2 when any high-severity alert fires (CI friendly)")
    ap.add_argument("--version", action="version", version=f"logscope {__version__}")
    args = ap.parse_args(argv)
    try:
        th = _load_thresholds(args.config)
        since = _parse_iso(args.since) if args.since else None
        until = _parse_iso(args.until) if args.until else None
    except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(f"error: invalid configuration/filter: {exc}", file=sys.stderr); return 2
    entries, skipped = [], 0
    for name in args.files:
        try:
            text = sys.stdin.read() if name == "-" else Path(name).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read {name}: {exc}", file=sys.stderr); return 2
        e, s = parse_lines(text.splitlines()); entries.extend(e); skipped += s
    if since or until:
        kept = []
        for e in entries:
            if e.timestamp is None: continue
            ts = e.timestamp
            if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
            try:
                if since and ts < since: continue
                if until and ts > until: continue
            except TypeError:
                continue  # naive vs aware mismatch: exclude rather than crash
            kept.append(e)
        entries = kept
    report = analyze(entries, skipped=skipped, thresholds=th)
    out = {"text": to_text, "json": to_json, "html": to_html}[args.format](report)
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr); return 2
        print(f"Report written to {args.output} ({report.total} requests, {len(report.alerts)} alert(s))")
    else:
        print(out)
    if args.fail_on_alert and any(a.severity == "high" for a in report.alerts): return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
