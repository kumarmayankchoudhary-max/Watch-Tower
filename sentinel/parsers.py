"""Turn raw log text into normalized event dictionaries.

Every event has: ts (naive UTC datetime), source, ip, raw, plus source-specific fields.
A line that does not parse is counted and skipped - it never stops the analysis.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

AUTH_FAIL = re.compile(
    r"^(?P<ts>\S+) sshd\[\d+\]: Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
AUTH_OK = re.compile(
    r"^(?P<ts>\S+) sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
WEB = re.compile(
    r'^(?P<ip>\S+) - - \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+) "[^"]*" "(?P<ua>[^"]*)"\s*$'
)
FW = re.compile(
    r"^(?P<ts>\S+) (?P<action>ALLOW|DROP) SRC=(?P<ip>\S+) DST=(?P<dst>\S+) "
    r"PROTO=(?P<proto>\S+) DPT=(?P<dport>\d+)\s*$"
)

LOG_FILES = {
    "auth": "auth.log",
    "web": "web_access.log",
    "firewall": "firewall.log",
    "cloud": "cloud_audit.jsonl",
}
SNIFF_LINES = 200          # lines read from an unnamed file to guess its type
SNIFF_MIN_RATIO = 0.5      # share of sampled lines that must parse for the guess to count


def parse_ts(text: str) -> datetime:
    """Parse an ISO-8601 or Apache/nginx timestamp into a naive UTC datetime.

    Raises ValueError for anything else, so callers can skip the line.
    """
    text = text.strip()
    try:
        dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")  # 10/Oct/2026:13:55:36 +0000
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _raw(line: str) -> str:
    line = line.rstrip("\n")
    return line if len(line) <= 300 else line[:297] + "..."


class NoLogsFound(ValueError):
    """Raised when none of the supplied files is a recognisable log. Carries per-file details."""

    def __init__(self, message, file_details):
        super().__init__(message)
        self.file_details = file_details


def _lines(text):
    """Split on newlines only, so odd Unicode separators inside a log line do not break it."""
    return text.replace("\r\n", "\n").split("\n")


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def parse_auth(lines):
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        m = AUTH_FAIL.match(line)
        kind = "fail"
        if not m:
            m, kind = AUTH_OK.match(line), "success"
        if not m:
            skipped += 1
            continue
        try:
            ts = parse_ts(m["ts"])
        except ValueError:
            skipped += 1
            continue
        events.append({"ts": ts, "source": "auth", "type": kind,
                       "user": m["user"], "ip": m["ip"], "raw": _raw(line)})
    return events, skipped


def parse_web(lines):
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        m = WEB.match(line)
        if not m:
            skipped += 1
            continue
        try:
            ts = parse_ts(m["ts"])
        except ValueError:
            skipped += 1
            continue
        events.append({"ts": ts, "source": "web", "ip": m["ip"],
                       "method": m["method"], "path": m["path"], "status": int(m["status"]),
                       "ua": m["ua"], "raw": _raw(line)})
    return events, skipped


def parse_firewall(lines):
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        m = FW.match(line)
        if not m:
            skipped += 1
            continue
        try:
            ts = parse_ts(m["ts"])
        except ValueError:
            skipped += 1
            continue
        events.append({"ts": ts, "source": "firewall", "action": m["action"],
                       "ip": m["ip"], "dst": m["dst"], "dport": int(m["dport"]), "raw": _raw(line)})
    return events, skipped


def parse_cloud(lines):
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            d = json.loads(line)
            ident = _as_dict(d.get("userIdentity"))
            name = d["eventName"]
            if not isinstance(name, str):
                raise ValueError("eventName must be text")
            events.append({
                "ts": parse_ts(d["eventTime"]), "source": "cloud", "name": name,
                "ip": str(d.get("sourceIPAddress") or ""), "user": str(ident.get("userName") or ""),
                "utype": str(ident.get("type") or ""), "params": _as_dict(d.get("requestParameters")),
                "extra": _as_dict(d.get("additionalEventData")), "raw": _raw(line),
            })
        except (ValueError, KeyError, AttributeError, TypeError):
            skipped += 1
    return events, skipped


PARSERS = {"auth": parse_auth, "web": parse_web, "firewall": parse_firewall, "cloud": parse_cloud}


def detect_source(filename, lines):
    """Work out which log type a file is.

    The four standard file names win. Any other name is judged by its content: the type whose
    parser accepts at least half of the first lines is chosen. Returns None if nothing fits.
    """
    base = re.split(r"[\\/]", filename)[-1].lower()  # accept Windows and Unix style paths
    for source, known in LOG_FILES.items():
        if base == known:
            return source
    sample = [ln for ln in lines if ln.strip()][:SNIFF_LINES]
    if not sample:
        return None
    best, best_ratio = None, 0.0
    for source, parser in PARSERS.items():
        parsed, _ = parser(sample)
        ratio = len(parsed) / len(sample)
        if ratio > best_ratio:
            best, best_ratio = source, ratio
    return best if best_ratio >= SNIFF_MIN_RATIO else None


def _parse_file(name, lines, stats, events):
    """Parse one file's lines, add its events and record how it went in stats."""
    source = detect_source(name, lines)
    parsed, skipped = PARSERS[source](lines) if source else ([], sum(1 for ln in lines if ln.strip()))
    events.extend(parsed)
    stats["skipped_lines"] += skipped
    if source:
        stats["files"][name] = len(parsed)
    stats["file_details"].append({"name": name, "source": source, "parsed": len(parsed), "skipped": skipped})


def _new_stats():
    return {"files": {}, "skipped_lines": 0, "file_details": []}


def load_events_from_texts(files):
    """Analyse logs held in memory. `files` maps a file name to its text.

    Returns (events, stats). Files that match no log type are listed in stats["file_details"]
    with source None. Raises NoLogsFound (a ValueError) if no file could be recognised at all.
    """
    events, stats = [], _new_stats()
    for name, text in files.items():
        _parse_file(name, _lines(text), stats, events)
    if not stats["files"]:
        raise NoLogsFound("None of the files looked like a supported log (SSH auth, web access, firewall or cloud audit).",
                          stats["file_details"])
    events.sort(key=lambda e: e["ts"])
    return events, stats


def load_events(log_dir):
    """Read every known log file in log_dir. Returns (events, stats)."""
    log_dir = Path(log_dir)
    if not log_dir.is_dir():
        raise FileNotFoundError(f"Log folder not found: {log_dir}. Run 'python run.py generate' first.")
    events, stats = [], _new_stats()
    for filename in LOG_FILES.values():
        path = log_dir / filename
        if not path.exists():
            continue
        with path.open(encoding="utf-8", errors="replace") as fh:
            _parse_file(filename, _lines(fh.read()), stats, events)
    if not stats["files"]:
        raise FileNotFoundError(f"No log files found in {log_dir}. Expected: {', '.join(LOG_FILES.values())}")
    events.sort(key=lambda e: e["ts"])
    return events, stats
