"""MITRE ATT&CK lookups for the techniques the detection rules use."""
from __future__ import annotations

# Enterprise tactics in the order an attack usually moves through them.
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]

# Primary tactic for each technique used by a rule. Some techniques (T1078) serve several
# tactics; the one that fits how the rule uses it is listed.
TECHNIQUE_TACTIC = {
    "T1110.001": "Credential Access",
    "T1110.003": "Credential Access",
    "T1078": "Initial Access",
    "T1078.004": "Initial Access",
    "T1046": "Discovery",
    "T1190": "Initial Access",
    "T1059.007": "Execution",
    "T1595.002": "Reconnaissance",
    "T1595.003": "Reconnaissance",
    "T1562.007": "Defense Evasion",
    "T1562.008": "Defense Evasion",
    "T1530": "Collection",
}


def tactic_for(mitre: str) -> str:
    """Tactic name for a technique id; 'Multiple' for the correlation rule's tactic range."""
    if mitre in TECHNIQUE_TACTIC:
        return TECHNIQUE_TACTIC[mitre]
    return "Multiple" if mitre.startswith("TA") else ""
