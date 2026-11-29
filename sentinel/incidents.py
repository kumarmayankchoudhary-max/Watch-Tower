"""Group alerts into incidents: one incident per source address.

An incident is the story of one address - every alert it caused, in time order, across every
log source. It adds what a list of alerts cannot show: how far the attack got (which ATT&CK
tactics were reached), a single risk score to sort by, and one de-duplicated response list.

Works on alert dictionaries (Alert.to_dict()), so it has no dependency on the rules.
"""
from __future__ import annotations

from datetime import datetime

from .mitre import TACTIC_ORDER

CORRELATION_RULE = "CORR-MULTISTAGE"

# Risk score (0-100). This is a triage order, not a probability.
#   worst severity:           critical 60, high 40, medium 20, low 10
#   + 8 for each extra rule   (up to +24)
#   + 10 for each extra log source the address showed up in (up to +16)
RISK_BASE = {"critical": 60, "high": 40, "medium": 20, "low": 10}
EXTRA_RULE_POINTS, EXTRA_RULE_CAP = 8, 24
EXTRA_SOURCE_POINTS, EXTRA_SOURCE_CAP = 10, 16


def risk_score(severity, rule_count, source_count):
    extra_rules = min(EXTRA_RULE_CAP, EXTRA_RULE_POINTS * max(rule_count - 1, 0))
    extra_sources = min(EXTRA_SOURCE_CAP, EXTRA_SOURCE_POINTS * max(source_count - 1, 0))
    return min(100, RISK_BASE[severity] + extra_rules + extra_sources)


def _seconds_between(first, last):
    return int((datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds())


def build_incidents(alerts):
    """Return incidents sorted by risk, highest first. Alerts without an address are not grouped."""
    by_ip = {}
    for a in alerts:
        if a["ip"]:
            by_ip.setdefault(a["ip"], []).append(a)

    incidents = []
    for ip, group in by_ip.items():
        steps = [a for a in group if a["rule"] != CORRELATION_RULE] or group
        steps.sort(key=lambda a: (a["first_seen"], -RISK_BASE[a["severity"]]))
        severity = max((a["severity"] for a in group), key=RISK_BASE.get)
        rules = list(dict.fromkeys(a["rule"] for a in steps))
        sources = sorted({a["source"] for a in steps})
        tactics = {a["tactic"] for a in steps}
        first = min(a["first_seen"] for a in group)
        last = max(a["last_seen"] for a in group)

        actions = []
        for a in sorted(steps, key=lambda a: (-RISK_BASE[a["severity"]], a["first_seen"])):
            if a["recommendation"] not in actions:
                actions.append(a["recommendation"])

        incidents.append({
            "ip": ip,
            "severity": severity,
            "risk": risk_score(severity, len(rules), len(sources)),
            "first_seen": first,
            "last_seen": last,
            "duration_s": _seconds_between(first, last),
            "sources": sources,
            "rules": rules,
            "tactics": [t for t in TACTIC_ORDER if t in tactics],
            "multi_stage": any(a["rule"] == CORRELATION_RULE for a in group),
            "alert_ids": [a["id"] for a in sorted(group, key=lambda a: a["first_seen"])],
            "stages": [{
                "time": a["first_seen"], "end": a["last_seen"], "alert_id": a["id"], "rule": a["rule"],
                "title": a["title"], "source": a["source"], "severity": a["severity"],
                "mitre": a["mitre"], "tactic": a["tactic"], "count": a["count"],
            } for a in steps],
            "actions": actions,
        })

    incidents.sort(key=lambda i: (-i["risk"], i["first_seen"], i["ip"]))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{n:03d}"
    return incidents
