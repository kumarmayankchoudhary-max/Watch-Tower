"""What the detector knows about itself: the rule list, the tunable settings and their limits.

The dashboard builds its Rules page and its threshold form from this, so a new rule or setting
only has to be described here once. tests/test_catalog.py checks the catalog against the rules
that really fire, so the two cannot drift apart.
"""
from __future__ import annotations

from .detectors import CONFIG
from .mitre import tactic_for

SECONDS = "seconds"

# key -> which rule it tunes, how to label it, and the range the API accepts.
CONFIG_SPEC = {
    "brute_threshold": {"rule": "SSH-BRUTE", "label": "Failed logins", "unit": "logins", "min": 2, "max": 1000,
                        "help": "Failed SSH logins from one address needed to raise an alert."},
    "brute_window": {"rule": "SSH-BRUTE", "label": "Within", "unit": SECONDS, "min": 10, "max": 86400,
                     "help": "How close together those failures must be."},
    "spray_users": {"rule": "SSH-SPRAY", "label": "Different accounts", "unit": "accounts", "min": 2, "max": 1000,
                    "help": "Accounts one address must fail against."},
    "spray_window": {"rule": "SSH-SPRAY", "label": "Within", "unit": SECONDS, "min": 10, "max": 86400,
                     "help": "Time span for those failures. Spraying is slow, so this is longer than for brute force."},
    "compromise_fails": {"rule": "SSH-COMPROMISE", "label": "Failures first", "unit": "logins", "min": 1, "max": 1000,
                         "help": "Failures from an address before a successful login looks like a break-in."},
    "compromise_window": {"rule": "SSH-COMPROMISE", "label": "Within", "unit": SECONDS, "min": 10, "max": 86400,
                          "help": "How recently those failures must have happened."},
    "scan_ports": {"rule": "FW-PORTSCAN", "label": "Different ports", "unit": "ports", "min": 2, "max": 65535,
                   "help": "Distinct destination ports one address must touch."},
    "scan_window": {"rule": "FW-PORTSCAN", "label": "Within", "unit": SECONDS, "min": 5, "max": 86400,
                    "help": "Time span for the port touches."},
    "sensitive_ports": {"rule": "CLOUD-OPEN-SG", "label": "Admin ports", "unit": "ports", "kind": "ports",
                        "help": "Ports that must never be open to 0.0.0.0/0. Comma separated."},
}
for _key, _spec in CONFIG_SPEC.items():
    _spec["default"] = CONFIG[_key]

# {placeholders} in `detects` are filled from the active settings, so the text always matches.
RULES = [
    ("SSH-BRUTE", "SSH brute-force attack", "high", "auth", "T1110.001",
     "{brute_threshold} or more failed logins from one address within {brute_window}"),
    ("SSH-SPRAY", "Password spraying", "high", "auth", "T1110.003",
     "Failed logins for {spray_users} or more different accounts from one address within {spray_window}"),
    ("SSH-COMPROMISE", "Login succeeded after repeated failures", "critical", "auth", "T1078",
     "A successful login within {compromise_window} of {compromise_fails} or more failures from the same address"),
    ("FW-PORTSCAN", "Port scan", "medium", "firewall", "T1046",
     "{scan_ports} or more different ports touched by one address within {scan_window}"),
    ("WEB-SQLI", "SQL injection attempt", "high", "web", "T1190",
     "SQL keywords or always-true conditions in request URLs, such as UNION SELECT, OR 1=1 or SLEEP()"),
    ("WEB-XSS", "Cross-site scripting attempt", "medium", "web", "T1059.007",
     "Script tags, onerror handlers or javascript: in request URLs"),
    ("WEB-TRAVERSAL", "Path traversal attempt", "high", "web", "T1190",
     "../ sequences or requests for /etc/passwd and win.ini"),
    ("WEB-RECON", "Probing for sensitive files", "medium", "web", "T1595.003",
     "Requests for /.env, /.git/, /wp-admin or /phpmyadmin"),
    ("WEB-SCANNER", "Automated scanner user-agent", "medium", "web", "T1595.002",
     "A User-Agent naming sqlmap, nikto, nmap, masscan, dirbuster, gobuster or wpscan"),
    ("CLOUD-ROOT-NO-MFA", "Root console login without MFA", "critical", "cloud", "T1078.004",
     "The root account signs in to the console without multi-factor authentication"),
    ("CLOUD-AUDIT-TAMPER", "Audit logging was turned off", "critical", "cloud", "T1562.008",
     "A StopLogging or DeleteTrail call"),
    ("CLOUD-PUBLIC-BUCKET", "Storage bucket made public", "high", "cloud", "T1530",
     "A bucket ACL or policy that grants access to AllUsers or to the principal *"),
    ("CLOUD-OPEN-SG", "Admin port opened to the whole internet", "high", "cloud", "T1562.007",
     "One of the ports {sensitive_ports} opened to 0.0.0.0/0 in a security group"),
    ("CORR-MULTISTAGE", "Multi-stage attack from one address", "critical", "correlation", "TA0001-TA0040",
     "The same address raises alerts in two or more log sources"),
]


def _duration(seconds):
    for size, unit in ((3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def _ports(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 50:
        raise ValueError("sensitive_ports: give between 1 and 50 port numbers.")
    ports = []
    for p in value:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise ValueError("sensitive_ports: every port must be a whole number from 1 to 65535.")
        if p not in ports:
            ports.append(p)
    return ports


def validate_config(overrides):
    """Return the full settings with `overrides` applied. Raises ValueError on anything invalid."""
    if overrides is None:
        return dict(CONFIG)
    if not isinstance(overrides, dict):
        raise ValueError("config must be an object of settings.")
    clean = {}
    for key, value in overrides.items():
        spec = CONFIG_SPEC.get(key)
        if spec is None:
            raise ValueError(f"Unknown setting: {key}")
        if spec.get("kind") == "ports":
            clean[key] = _ports(value)
            continue
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        if isinstance(value, bool) or not isinstance(value, int) or not spec["min"] <= value <= spec["max"]:
            raise ValueError(f"{key}: enter a whole number from {spec['min']} to {spec['max']}.")
        clean[key] = value
    return {**CONFIG, **clean}


def describe_rules(cfg, alerts):
    """The rule list with its text filled in for `cfg` and how many alerts each rule raised."""
    shown = {k: (_duration(v) if CONFIG_SPEC[k].get("unit") == SECONDS else v) for k, v in cfg.items()}
    shown["sensitive_ports"] = ", ".join(str(p) for p in cfg["sensitive_ports"])
    hits = {}
    for a in alerts:
        hits[a["rule"]] = hits.get(a["rule"], 0) + 1
    return [{
        "id": rid, "title": title, "severity": sev, "source": source, "mitre": mitre,
        "tactic": tactic_for(mitre), "detects": detects.format(**shown), "hits": hits.get(rid, 0),
        "settings": [k for k, spec in CONFIG_SPEC.items() if spec["rule"] == rid],
    } for rid, title, sev, source, mitre, detects in RULES]
