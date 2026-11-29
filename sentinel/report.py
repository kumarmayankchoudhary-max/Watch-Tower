"""Write analysis results to disk: alerts.json and a readable report.md."""
from __future__ import annotations

import json
from pathlib import Path


def to_markdown(result) -> str:
    s, alerts = result["summary"], result["alerts"]
    sev = s["by_severity"]
    window = f"{s['window']['start']} to {s['window']['end']}" if s["window"] else "no events"
    lines = [
        "# SentinelLite incident report", "",
        f"Analysed {s['events_total']} events from {len(s['files'])} log sources ({window}).",
        f"**{s['alerts_total']} alerts:** {sev['critical']} critical, {sev['high']} high, "
        f"{sev['medium']} medium, {sev['low']} low.", "",
        "## Incidents, highest risk first", "",
        "| Incident | Address | Risk | Severity | Log sources | Tactics reached |", "|---|---|---|---|---|---|",
    ]
    for inc in result.get("incidents", []):
        lines.append(f"| {inc['id']} | {inc['ip']} | {inc['risk']} | {inc['severity']} | "
                     f"{', '.join(inc['sources'])} | {', '.join(inc['tactics']) or 'n/a'} |")
    lines += ["", "Risk is a 0-100 triage score: worst severity, plus points for extra rules and extra log sources.", ""]
    for inc in result.get("incidents", [])[:5]:
        lines += [f"### {inc['id']} - {inc['ip']} (risk {inc['risk']})", ""]
        lines += [f"{n}. {st['time'].replace('T', ' ')}  {st['title']} ({st['rule']}, {st['source']}, {st['severity']})"
                  for n, st in enumerate(inc["stages"], 1)]
        lines += ["", "What to do:", ""] + [f"- {a}" for a in inc["actions"]] + [""]
    lines += ["## Alerts", ""]
    for a in alerts:
        lines += [f"### {a['id']} - {a['title']} ({a['severity']})", "",
                  f"- **Rule:** {a['rule']}  |  **MITRE ATT&CK:** {a['mitre']}  |  **Source:** {a['source']}",
                  f"- **Address:** {a['ip'] or 'n/a'}  |  **Seen:** {a['first_seen']} to {a['last_seen']}  |  **Events:** {a['count']}",
                  f"- **What happened:** {a['description']}", f"- **What to do:** {a['recommendation']}", "",
                  "```text", *a["evidence"], "```", ""]
    return "\n".join(lines)


def write_outputs(result, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "alerts.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "report.md").write_text(to_markdown(result), encoding="utf-8")
    return out / "alerts.json", out / "report.md"
