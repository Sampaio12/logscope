
"""Parsers for common log formats. Stdlib only, defensive: a malformed
line never raises — it returns None and the caller counts it as skipped."""
from __future__ import annotations
import json, re
from dataclasses import dataclass, field
from datetime import datetime, timezone

@dataclass
class LogEntry:
    timestamp: datetime | None
    ip: str = "-"
    method: str = "-"
    path: str = "-"
    status: int | None = None
    size: int = 0
    latency_ms: float | None = None
    source_format: str = "unknown"
    raw: str = field(default="", repr=False)

_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>[^"]*?) HTTP/[\d.]+" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "[^"]*" "[^"]*")?(?: (?P<lat>\d+))?\s*$')
_SYSLOG = re.compile(
    r'^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<hms>\d{2}:\d{2}:\d{2}) '
    r'(?P<host>\S+) (?P<proc>[^\[:]+)(?:\[\d+\])?: (?P<msg>.*)$')

def _parse_apache_time(s: str):
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

def parse_line(line: str) -> LogEntry | None:
    line = line.rstrip("\n")
    if not line.strip():
        return None
    # JSON lines
    if line.lstrip().startswith("{"):
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            return None
        if not isinstance(obj, dict):
            return None
        ts = None
        for key in ("timestamp", "time", "@timestamp"):
            if isinstance(obj.get(key), str):
                try:
                    ts = datetime.fromisoformat(obj[key].replace("Z", "+00:00"))
                    break
                except ValueError:
                    pass
        status = obj.get("status", obj.get("status_code"))
        try:
            status = int(status) if status is not None else None
        except (TypeError, ValueError):
            status = None
        size = obj.get("bytes", obj.get("size", 0))
        try:
            size = int(size) if size not in (None, "-") else 0
        except (TypeError, ValueError):
            size = 0
        lat = obj.get("latency_ms", obj.get("duration_ms"))
        try:
            lat = float(lat) if lat is not None else None
        except (TypeError, ValueError):
            lat = None
        return LogEntry(timestamp=ts, ip=str(obj.get("ip", obj.get("remote_addr", "-"))),
                         method=str(obj.get("method", "-")), path=str(obj.get("path", obj.get("url", "-"))),
                         status=status, size=size, latency_ms=lat, source_format="json", raw=line)
    m = _COMBINED.match(line)
    if m:
        size = 0 if m.group("size") == "-" else int(m.group("size"))
        lat = float(m.group("lat"))/1000.0 if m.group("lat") else None
        return LogEntry(timestamp=_parse_apache_time(m.group("time")), ip=m.group("ip"),
                        method=m.group("method"), path=m.group("path"), status=int(m.group("status")),
                        size=size, latency_ms=lat, source_format="combined", raw=line)
    m = _SYSLOG.match(line)
    if m:
        now = datetime.now(timezone.utc)
        try:
            ts = datetime.strptime(f"{m.group('mon')} {m.group('day')} {now.year} {m.group('hms')}",
                                   "%b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = None
        msg = m.group("msg")
        status = None
        sm = re.search(r"\b([1-5]\d\d)\b", msg)
        return LogEntry(timestamp=ts, ip=m.group("host"), method="-", path=msg[:200],
                        status=int(sm.group(1)) if sm else None, size=0,
                        source_format="syslog", raw=line)
    return None

def parse_lines(lines):
    """Yield (entries, skipped_count)."""
    entries, skipped = [], 0
    for line in lines:
        e = parse_line(line)
        if e is None:
            if line.strip():
                skipped += 1
        else:
            entries.append(e)
    return entries, skipped
