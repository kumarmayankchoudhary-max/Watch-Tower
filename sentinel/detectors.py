"""Detection rules. Each rule reads normalized events and returns Alert objects."""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus

from .incidents import build_incidents
from .mitre import tactic_for
from .parsers import load_events, load_events_from_texts

CONFIG = {
    "brute_window": 300, "brute_threshold": 8,     # 8+ failed logins in 5 minutes from one IP
    "spray_window": 600, "spray_users": 6,         # failed logins for 6+ different users in 10 minutes
    "compromise_window": 600, "compromise_fails": 5,  # success right after 5+ failures
    "scan_window": 120, "scan_ports": 15,          # 15+ different ports in 2 minutes
    "sensitive_ports": [22, 3389, 3306, 5432, 1433, 27017],
}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

WEB_RULES = [
    ("WEB-SQLI", "SQL injection attempt", "high", "T1190",
     re.compile(r"(?i)(union\s+select|\bor\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1|sleep\s*\(|information_schema|;\s*select\b)"),
     "path", "Requests contain SQL keywords used to read or change database content.",
     "Use parameterized queries, add a WAF rule, and block the source IP."),
    ("WEB-XSS", "Cross-site scripting attempt", "medium", "T1059.007",
     re.compile(r"(?i)(<script|onerror\s*=|javascript:)"),
     "path", "Requests try to inject script tags or event handlers into a page.",
     "Encode output, set a Content-Security-Policy header, and review the targeted page."),
    ("WEB-TRAVERSAL", "Path traversal attempt", "high", "T1190",
     re.compile(r"(?i)(\.\./|\.\.\\|/etc/passwd|win\.ini)"),
     "path", "Requests try to escape the web root to read system files.",
     "Validate file names against an allow-list and run the web app with minimal file permissions."),
    ("WEB-RECON", "Probing for sensitive files", "medium", "T1595.003",
     re.compile(r"(?i)(/\.env|/\.git/|/wp-admin|/phpmyadmin)"),
     "path", "The source requests admin panels and secret files that normal users never visit.",
     "Make sure those paths are not exposed and block repeat offenders."),
    ("WEB-SCANNER", "Automated scanner user-agent", "medium", "T1595.002",
     re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan)"),
     "ua", "The User-Agent header names a known vulnerability scanner.",
     "Rate-limit or block the source and check what it reached."),
]


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    source: str
    mitre: str
    ip: str
    first_seen: str
    last_seen: str
    count: int
    description: str
    recommendation: str
    evidence: list = field(default_factory=list)
    id: str = ""
    tactic: str = ""

    def to_dict(self):
        return asdict(self)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def _int(value, default=0):
    """int() that returns `default` for None or text that is not a number."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _alert(rule, title, severity, source, mitre, ip, evs, description, recommendation, count=None):
    evs = sorted(evs, key=lambda e: e["ts"])
    shown = evs if len(evs) <= 5 else evs[:3] + evs[-2:]
    return Alert(rule=rule, title=title, severity=severity, source=source, mitre=mitre, ip=ip,
                 first_seen=_iso(evs[0]["ts"]), last_seen=_iso(evs[-1]["ts"]),
                 count=count or len(evs), description=description, recommendation=recommendation,
                 evidence=[e["raw"] for e in shown])


def _group(events, key):
    groups = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    return groups


def find_bursts(events, window_s, threshold, distinct=None):
    """Sliding-window burst finder. `events` must be sorted by time.

    Returns merged [start, end] index ranges where the window holds at least
    `threshold` events (or `threshold` distinct values of distinct(event)).
    """
    ranges, left, counts = [], 0, {}
    for right, ev in enumerate(events):
        k = distinct(ev) if distinct else right
        counts[k] = counts.get(k, 0) + 1
        while (ev["ts"] - events[left]["ts"]).total_seconds() > window_s:
            kl = distinct(events[left]) if distinct else left
            counts[kl] -= 1
            if counts[kl] == 0:
                del counts[kl]
            left += 1
        if len(counts) >= threshold:
            if ranges and left <= ranges[-1][1]:
                ranges[-1][1] = right
            else:
                ranges.append([left, right])
    return ranges


def detect_ssh(events, cfg):
    out, auth = [], [e for e in events if e["source"] == "auth"]
    fails = _group([e for e in auth if e["type"] == "fail"], lambda e: e["ip"])
    for ip, evs in fails.items():
        for a, b in find_bursts(evs, cfg["brute_window"], cfg["brute_threshold"]):
            seg = evs[a:b + 1]
            out.append(_alert(
                "SSH-BRUTE", "SSH brute-force attack", "high", "auth", "T1110.001", ip, seg,
                f"{len(seg)} failed SSH logins from one address in a short time.",
                "Block the IP, enforce key-based login, and add fail2ban or rate limiting."))
        for a, b in find_bursts(evs, cfg["spray_window"], cfg["spray_users"], distinct=lambda e: e["user"]):
            seg = evs[a:b + 1]
            users = len({e["user"] for e in seg})
            out.append(_alert(
                "SSH-SPRAY", "Password spraying", "high", "auth", "T1110.003", ip, seg,
                f"Failed logins against {users} different accounts from one address - slow enough to dodge lockouts.",
                "Block the IP, require MFA, and check whether any of those accounts later succeeded."))
    seen = set()
    for e in (x for x in auth if x["type"] == "success"):
        prior = [f for f in fails.get(e["ip"], []) if 0 <= (e["ts"] - f["ts"]).total_seconds() <= cfg["compromise_window"]]
        if len(prior) >= cfg["compromise_fails"] and e["ip"] not in seen:
            seen.add(e["ip"])
            out.append(_alert(
                "SSH-COMPROMISE", f"Login succeeded after {len(prior)} failures", "critical", "auth", "T1078", e["ip"],
                prior[-2:] + [e],
                f"Account '{e['user']}' was accepted from an address that had just failed {len(prior)} times - treat as a likely break-in.",
                "Disable the account, kill its sessions, rotate credentials, and review everything done after this login.",
                count=len(prior) + 1))
    return out


def detect_portscan(events, cfg):
    out, fw = [], [e for e in events if e["source"] == "firewall"]
    for ip, evs in _group(fw, lambda e: e["ip"]).items():
        for a, b in find_bursts(evs, cfg["scan_window"], cfg["scan_ports"], distinct=lambda e: e["dport"]):
            seg = evs[a:b + 1]
            ports = len({e["dport"] for e in seg})
            out.append(_alert(
                "FW-PORTSCAN", "Port scan", "medium", "firewall", "T1046", ip, seg,
                f"One address touched {ports} different ports in under {cfg['scan_window']} seconds.",
                "Block the source at the perimeter and confirm no scanned port is unexpectedly open."))
    return out


def detect_web(events, cfg):
    out, web = [], [e for e in events if e["source"] == "web"]
    for rule, title, sev, mitre, pattern, field_, desc, rec in WEB_RULES:
        hits = defaultdict(list)
        for e in web:
            text = unquote_plus(e["path"]) if field_ == "path" else e["ua"]
            if pattern.search(text):
                hits[e["ip"]].append(e)
        for ip, evs in hits.items():
            out.append(_alert(rule, title, sev, "web", mitre, ip, evs, f"{len(evs)} request(s). {desc}", rec))
    return out


def detect_cloud(events, cfg):
    out = []
    for e in (x for x in events if x["source"] == "cloud"):
        name, p = e["name"], e["params"]
        if name == "ConsoleLogin" and e["utype"] == "Root" and e["extra"].get("MFAUsed") == "No":
            out.append(_alert("CLOUD-ROOT-NO-MFA", "Root console login without MFA", "critical", "cloud", "T1078.004",
                              e["ip"], [e], "The root account signed in without multi-factor authentication.",
                              "Enable MFA on root, stop using root for daily work, and check what it did next."))
        elif name in ("StopLogging", "DeleteTrail"):
            out.append(_alert("CLOUD-AUDIT-TAMPER", "Audit logging was turned off", "critical", "cloud", "T1562.008",
                              e["ip"], [e], f"{name} was called - an attacker hides their tracks this way.",
                              "Turn logging back on immediately and restrict who can change trails."))
        elif name in ("PutBucketAcl", "PutBucketPolicy") and (p.get("grantee") == "AllUsers" or p.get("principal") == "*"):
            out.append(_alert("CLOUD-PUBLIC-BUCKET", "Storage bucket made public", "high", "cloud", "T1530",
                              e["ip"], [e], f"Bucket '{p.get('bucketName', '?')}' now allows anyone on the internet.",
                              "Revert the change, enable block-public-access, and audit what was exposed."))
        elif name == "AuthorizeSecurityGroupIngress" and p.get("cidrIp") == "0.0.0.0/0" \
                and _int(p.get("fromPort")) in cfg["sensitive_ports"]:
            out.append(_alert("CLOUD-OPEN-SG", "Admin port opened to the whole internet", "high", "cloud", "T1562.007",
                              e["ip"], [e], f"Port {p.get('fromPort')} on {p.get('groupId', '?')} is open to 0.0.0.0/0.",
                              "Restrict the rule to a trusted IP range or use a VPN/bastion host."))
    return out


def correlate(alerts):
    """Same IP seen in two or more log sources = likely one attacker moving between systems."""
    out = []
    by_ip = _group([a for a in alerts if a.ip], lambda a: a.ip)
    for ip, group in by_ip.items():
        sources = {a.source for a in group}
        if len(sources) >= 2:
            first = min(a.first_seen for a in group)
            last = max(a.last_seen for a in group)
            out.append(Alert(
                rule="CORR-MULTISTAGE", title="Multi-stage attack from one address", severity="critical",
                source="correlation", mitre="TA0001-TA0040", ip=ip, first_seen=first, last_seen=last,
                count=len(group),
                description=f"{ip} triggered {len(group)} alerts across {len(sources)} log sources ({', '.join(sorted(sources))}).",
                recommendation="Treat as one incident: block the IP everywhere, then walk the timeline from first to last alert.",
                evidence=[f"{a.first_seen}  {a.rule}  ({a.source})" for a in sorted(group, key=lambda x: x.first_seen)][:8]))
    return out


def analyze(events, cfg=None):
    cfg = {**CONFIG, **(cfg or {})}
    alerts = []
    for detector in (detect_ssh, detect_portscan, detect_web, detect_cloud):
        alerts.extend(detector(events, cfg))
    alerts.extend(correlate(alerts))
    alerts.sort(key=lambda a: (-SEV_RANK[a.severity], a.first_seen))
    for i, a in enumerate(alerts, 1):
        a.id = f"A-{i:03d}"
        a.tactic = tactic_for(a.mitre)
    return alerts


BUCKET_SIZES = (60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400)


def activity(events, target_buckets=72, max_buckets=2000):
    """Events per source per time bucket, for the volume chart. Returns None for no events."""
    if not events:
        return None
    start = events[0]["ts"].replace(second=0, microsecond=0)
    span = (events[-1]["ts"] - start).total_seconds()
    bucket = next((b for b in BUCKET_SIZES if span / b < target_buckets), BUCKET_SIZES[-1])
    bucket = max(bucket, math.ceil(span / max_buckets))
    n = int(span // bucket) + 1
    counts = {}
    for e in events:
        row = counts.setdefault(e["source"], [0] * n)
        row[int((e["ts"] - start).total_seconds() // bucket)] += 1
    return {"start": _iso(start), "bucket_seconds": bucket, "counts": counts}


def summarize(events, alerts, stats):
    by_ip = _group([a for a in alerts if a.ip], lambda a: a.ip)
    top = sorted(({"ip": ip, "alerts": len(g), "severity": max((a.severity for a in g), key=SEV_RANK.get),
                   "rules": sorted({a.rule for a in g})} for ip, g in by_ip.items()),
                 key=lambda r: (-SEV_RANK[r["severity"]], -r["alerts"]))
    return {
        "events_total": len(events),
        "events_by_source": dict(Counter(e["source"] for e in events)),
        "alerts_total": len(alerts),
        "by_severity": {s: sum(1 for a in alerts if a.severity == s) for s in SEV_RANK},
        "by_rule": dict(Counter(a.rule for a in alerts)),
        "top_sources": top,
        "window": {"start": _iso(events[0]["ts"]), "end": _iso(events[-1]["ts"])} if events else None,
        "activity": activity(events),
        "files": stats["files"], "skipped_lines": stats["skipped_lines"],
        "file_details": stats.get("file_details", []),
    }


def _result(events, stats, cfg):
    alerts = analyze(events, cfg)
    alert_dicts = [a.to_dict() for a in alerts]
    return {
        "summary": summarize(events, alerts, stats),
        "alerts": alert_dicts,
        "incidents": build_incidents(alert_dicts),
        "config": {**CONFIG, **(cfg or {})},
    }


def run(log_dir, cfg=None):
    """Load logs from a folder, run every rule, return a JSON-ready result dict."""
    events, stats = load_events(log_dir)
    return _result(events, stats, cfg)


def run_texts(files, cfg=None):
    """Same as run(), for logs held in memory: `files` maps a file name to its text."""
    events, stats = load_events_from_texts(files)
    return _result(events, stats, cfg)
