# SentinelLite - mini SOC threat-detection lab

SentinelLite reads four kinds of logs (SSH logins, web server, firewall, cloud audit), detects attacks with
14 rules mapped to MITRE ATT&CK, and groups the alerts into **incidents**: one case per attacking address,
with a timeline, the ATT&CK tactics it reached, a risk score and a list of what to do. It has a web
dashboard, a small JSON API, a command line, and a written incident report.

No installs, no accounts, no internet: the Python side uses only the standard library, and the dashboard is
plain HTML, CSS and JavaScript with no build step. Fonts are bundled.

![Overview: event volume per log source with one row per suspicious address](docs/screenshots/overview.png)

| Incident detail | Dark theme |
|---|---|
| ![Incident detail with attack path](docs/screenshots/incident.png) | ![Overview in dark theme](docs/screenshots/overview-dark.png) |

## Run it

Needs Python 3.8 or newer. In this folder:

```
python run.py
```

That generates sample logs, analyses them, prints a summary, and opens the dashboard at
http://127.0.0.1:8000 (use `python3` instead of `python` on macOS/Linux if needed).

| Command | What it does |
|---|---|
| `python run.py generate` | Create sample logs in `data/logs/` (change them with `--seed 7 --hours 8`) |
| `python run.py analyze` | Analyse the logs, print alerts and incidents, write `output/alerts.json` and `output/report.md` |
| `python run.py serve` | Open the dashboard for the logs in `data/logs/` (`--port 9000`, `--no-browser`) |

Run the tests: `python -m unittest discover -v` (73 tests).

## The dashboard

| Page | What it is for |
|---|---|
| **Overview** | A headline, severity counts, and one chart: event volume per log source on top, one row per suspicious address below, on a shared time axis. Time slots that raised an alert are coloured by severity, so attacks stand out from normal traffic. |
| **Incidents** | Everything one address did across all log sources, sorted by risk: its path in time order, which ATT&CK tactics it reached, the raw log lines behind each step, and a de-duplicated response checklist. |
| **Alerts** | Every detection, filterable by severity, log source and free text, with evidence. |
| **Rules** | The 14 rules with their ATT&CK technique. Thresholds can be edited and the analysis re-run, to see what each one costs in missed attacks or extra noise. |
| **Analyze data** | Drop in your own log files (any names; the type is detected from the content) or load generated sample data with a chosen seed. Shows how many lines of each file were read and skipped. |

The header has **Report** (Markdown incident report) and **JSON** downloads, and a light/dark theme switch.
Severity is always shown with a shape and a word as well as a colour, the pages work with a keyboard, and the
typeface (Atkinson Hyperlegible) was designed so that characters in IP addresses cannot be confused.

## The API

One endpoint, used by the dashboard and open to scripts. Every request is analysed from scratch and nothing is stored.

```
GET  /api/alerts                    analyse the default data set (the log folder locally, sample data when hosted)
GET  /api/alerts?demo=1&seed=7      analyse freshly generated sample logs (seed 0-99999, hours 5-24)
POST /api/alerts                    JSON body, one of:
       {"files": {"any-name.log": "log text", ...}}      analyse these logs
       {"demo": {"seed": 7, "hours": 6}}                 analyse sample logs
       {}                                                the default data set
     optionally with  "config": {"brute_threshold": 12}  to change detection thresholds
```

```
curl -X POST http://127.0.0.1:8000/api/alerts -H "Content-Type: application/json" \
     -d '{"demo": {"seed": 3}, "config": {"scan_ports": 30}}'
```

The response holds `summary`, `alerts`, `incidents`, the active `config`, the `rules` catalog with live hit counts,
and a Markdown `report_md`. Bad input gets a 4xx with a plain-language `error`; a request over 20 MB gets 413.
The code is in `sentinel/api.py`; the local server and the Vercel function both call it, so they behave the same.

## What the sample logs contain

Six hours of normal traffic plus a scripted attack story. One attacker (203.0.113.45) brute-forces SSH,
logs in, then uses the cloud console to turn off logging, expose a storage bucket and open SSH to the
internet. Other addresses run a password spray, a port scan and web attacks. Every IP comes from a
documentation or benchmark range, so nothing points at real systems.

## Detection rules

| Rule | Looks for | Severity | MITRE ATT&CK |
|---|---|---|---|
| SSH-BRUTE | 8+ failed logins in 5 min from one IP | high | T1110.001 |
| SSH-SPRAY | failures for 6+ different users in 10 min from one IP | high | T1110.003 |
| SSH-COMPROMISE | successful login right after 5+ failures | critical | T1078 |
| FW-PORTSCAN | 15+ different ports in 2 min from one IP | medium | T1046 |
| WEB-SQLI / WEB-XSS / WEB-TRAVERSAL | attack patterns in request URLs | high / medium / high | T1190, T1059.007 |
| WEB-RECON / WEB-SCANNER | probing for `/.env`, `/wp-admin`; scanner user-agents | medium | T1595 |
| CLOUD-ROOT-NO-MFA | root console login without MFA | critical | T1078.004 |
| CLOUD-AUDIT-TAMPER | `StopLogging` / `DeleteTrail` | critical | T1562.008 |
| CLOUD-PUBLIC-BUCKET | bucket ACL or policy opened to everyone | high | T1530 |
| CLOUD-OPEN-SG | admin port opened to 0.0.0.0/0 | high | T1562.007 |
| CORR-MULTISTAGE | same IP triggers alerts in 2+ log sources | critical | multiple |

Default thresholds live in `CONFIG` at the top of `sentinel/detectors.py`; the dashboard and API can override them per run.

## Incidents and the risk score

An incident groups every alert that has the same source address. Its risk score (0-100) is a triage order, not
a probability: the worst severity sets the base (critical 60, high 40, medium 20, low 10), each extra rule adds 8
(up to 24) and each extra log source adds 10 (up to 16). The code is `sentinel/incidents.py`.

## Use your own logs

In the dashboard, open **Analyze data** and choose your files. From the command line, put files named
`auth.log`, `web_access.log`, `firewall.log` and `cloud_audit.jsonl` in a folder and run
`python run.py analyze --logs path/to/folder`.

- Files with other names are recognised by content: the log type whose parser accepts at least half of the first lines wins.
- A line that does not match is skipped and counted, never fatal. The skip counts are shown per file.
- Timestamps can be ISO 8601 (`2026-11-27T08:00:05`, with or without `Z` or an offset) or the Apache/nginx style
  (`27/Nov/2026:08:00:05 +0000`). Times with a zone are converted to UTC; others are shown as written.
- Line formats are the regular expressions at the top of `sentinel/parsers.py`. Classic syslog lines
  (`Nov 27 08:00:05 host sshd[...]`, no year) are not supported yet.

## Deploy to Vercel

The repo is laid out for Vercel without a build step: `public/` is the static site (set as the output directory in
`vercel.json`) and `api/alerts.py` is the serverless function. Hosted, there is no log folder, so the dashboard opens on
generated sample data and the Analyze page sends uploaded files to the function. Vercel limits a request body to about
4.5 MB. `vercel.json` also sets the same content-security policy the local server uses.

## Security notes

Log lines are attacker-controlled text, so:

- The dashboard builds every element with `textContent`, never `innerHTML`, and a test fails if that changes.
- A strict content-security policy allows only the page's own scripts, styles, fonts and requests.
- The local server listens on 127.0.0.1 only, rejects other `Host` headers (DNS rebinding), sends no CORS headers,
  requires `application/json` for POST, and serves only the `public/` folder (path traversal is tested).
- The API never echoes server paths and returns a generic message for unexpected errors, logging the detail server-side.

## Project layout

```
run.py                    command line
public/                   dashboard: index.html, css/, js/ (ES modules, no build), fonts/
api/alerts.py             Vercel function (thin wrapper around sentinel/api.py)
sentinel/api.py           the JSON API, shared by the local server and the Vercel function
sentinel/server.py        local server: serves public/ and the API (127.0.0.1 only)
sentinel/parsers.py       log text -> normalized events; log type detection
sentinel/detectors.py     rules, sliding-window burst finder, correlation, activity buckets
sentinel/incidents.py     groups alerts into incidents; risk score
sentinel/catalog.py       rule list, tunable settings and their limits, config validation
sentinel/mitre.py         ATT&CK technique -> tactic lookups
sentinel/loggen.py        synthetic log generator
sentinel/report.py        alerts.json + report.md
tests/                    unit, API, live-server, deploy-file and frontend-safety tests
.github/workflows/        CI: tests on Python 3.9 / 3.11 / 3.12 + report upload
```

## Add a rule

1. Write a function that takes `(events, cfg)` and returns a list of `_alert(...)` results, and add it to the tuple of
   detectors in `analyze()` in `sentinel/detectors.py`.
2. Describe it in `RULES` in `sentinel/catalog.py` (and in `CONFIG_SPEC` if it has thresholds). `tests/test_catalog.py`
   fails if a rule fires that the catalog does not describe, or if they disagree on severity, source or technique.
3. Add a test. The Rules page and the threshold form pick the new rule up automatically.

## Skills this project shows

| Area | Where it appears |
|---|---|
| Security operations and network security | Log analysis, brute-force/scan/web-attack rules, alert triage, incident correlation |
| Cloud security | Cloud audit rules: root without MFA, logging disabled, public bucket, open security group |
| Python and data structures/algorithms | Sliding-window burst finder with a hash map, grouping, sorting, time bucketing |
| Full-stack web | JSON API with input validation, dependency-free single-page dashboard, SVG charts, accessibility, light/dark themes |
| Secure development | CSP, no HTML injection, DNS-rebinding and path-traversal defences, each covered by tests |
| GitHub workflow | 73 automated tests and a CI workflow that runs on every push |
| Responsible handling of data | Synthetic data only; nothing uploaded is stored |

Resume line: *Built a dependency-free threat-detection platform in Python: parses SSH, web, firewall and cloud audit
logs, applies 14 MITRE ATT&CK-mapped rules, correlates alerts into scored multi-stage incidents, and serves them through a
validated JSON API and an accessible web dashboard, with 73 automated tests and GitHub Actions CI.*

## Limits

Educational project, tested on synthetic data. Real log formats vary, thresholds need tuning on real traffic, and it
does not block anything - it only reports. Analysis is in memory, so very large files (hundreds of MB) belong on the
command line rather than the hosted upload.
