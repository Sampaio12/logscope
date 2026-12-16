
"""Statistics and anomaly detection over parsed log entries."""
from __future__ import annotations
from collections import Counter, defaultdict
from dataclasses import dataclass, field

@dataclass
class Thresholds:
    brute_force_count: int = 10        # failed auth (401/403) from one IP
    error_rate_percent: float = 20.0   # 5xx share that triggers an alert
    top_ip_share_percent: float = 40.0 # one IP share of all requests
    slow_ms: float = 2000.0            # latency considered slow
    def validate(self):
        if self.brute_force_count < 1: raise ValueError("brute_force_count must be >= 1")
        if not 0 < self.error_rate_percent <= 100: raise ValueError("error_rate_percent must be in (0,100]")
        if not 0 < self.top_ip_share_percent <= 100: raise ValueError("top_ip_share_percent must be in (0,100]")
        if self.slow_ms <= 0: raise ValueError("slow_ms must be > 0")

@dataclass
class Alert:
    kind: str; severity: str; message: str; evidence: str

@dataclass
class Report:
    total: int = 0; skipped: int = 0
    status_counts: dict = field(default_factory=dict)
    method_counts: dict = field(default_factory=dict)
    top_paths: list = field(default_factory=list)
    top_ips: list = field(default_factory=list)
    total_bytes: int = 0
    hourly: dict = field(default_factory=dict)
    formats: dict = field(default_factory=dict)
    slow_requests: int = 0
    avg_latency_ms: float | None = None
    alerts: list = field(default_factory=list)
    def to_dict(self):
        return {"total": self.total, "skipped": self.skipped, "status_counts": self.status_counts,
                "method_counts": self.method_counts, "top_paths": self.top_paths, "top_ips": self.top_ips,
                "total_bytes": self.total_bytes, "hourly": self.hourly, "formats": self.formats,
                "slow_requests": self.slow_requests, "avg_latency_ms": self.avg_latency_ms,
                "alerts": [a.__dict__ for a in self.alerts]}

def analyze(entries, skipped=0, thresholds: Thresholds | None = None) -> Report:
    th = thresholds or Thresholds(); th.validate()
    r = Report(total=len(entries), skipped=skipped)
    if not entries: return r
    sc, mc, paths, ips, fmts = Counter(), Counter(), Counter(), Counter(), Counter()
    failed_auth = Counter(); hourly = Counter(); lat = []
    for e in entries:
        if e.status is not None: sc[str(e.status)] += 1
        mc[e.method] += 1; paths[e.path] += 1; ips[e.ip] += 1; fmts[e.source_format] += 1
        r.total_bytes += max(e.size, 0)
        if e.timestamp is not None: hourly[e.timestamp.strftime("%Y-%m-%d %H:00")] += 1
        if e.status in (401, 403): failed_auth[e.ip] += 1
        if e.latency_ms is not None:
            lat.append(e.latency_ms)
            if e.latency_ms >= th.slow_ms: r.slow_requests += 1
    r.status_counts = dict(sorted(sc.items())); r.method_counts = dict(mc.most_common())
    r.top_paths = [[k, v] for k, v in paths.most_common(10)]
    r.top_ips = [[k, v] for k, v in ips.most_common(10)]
    r.hourly = dict(sorted(hourly.items())); r.formats = dict(fmts)
    if lat: r.avg_latency_ms = round(sum(lat)/len(lat), 2)
    # Alerts
    for ip, n in failed_auth.items():
        if n >= th.brute_force_count:
            r.alerts.append(Alert("brute_force", "high",
                f"Possible brute-force / credential stuffing from {ip}",
                f"{n} requests with status 401/403 (threshold {th.brute_force_count})"))
    five = sum(v for k, v in sc.items() if k.startswith("5"))
    if r.total and (five / r.total * 100) >= th.error_rate_percent and five > 0:
        r.alerts.append(Alert("high_5xx_rate", "high",
            "Server-error (5xx) rate is high",
            f"{five}/{r.total} requests = {five/r.total*100:.1f}% 5xx (threshold {th.error_rate_percent}%)"))
    if r.top_ips and r.total:
        ip, n = r.top_ips[0]
        share = n / r.total * 100
        if share >= th.top_ip_share_percent and r.total >= 20:
            r.alerts.append(Alert("top_ip_dominance", "medium",
                f"One IP dominates traffic: {ip}",
                f"{n}/{r.total} requests = {share:.1f}% (threshold {th.top_ip_share_percent}%)"))
    if r.slow_requests:
        r.alerts.append(Alert("slow_requests", "medium",
            f"{r.slow_requests} slow request(s) at or above {th.slow_ms:.0f} ms",
            f"average latency {r.avg_latency_ms} ms over {len(lat)} timed requests"))
    return r
