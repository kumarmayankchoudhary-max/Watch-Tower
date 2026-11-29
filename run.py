#!/usr/bin/env python3
"""SentinelLite command line.

    python run.py            # same as: python run.py demo
    python run.py demo       # generate sample logs, analyse them, open the dashboard
    python run.py generate   # only create sample logs in data/logs
    python run.py analyze    # analyse logs, print a summary, write output/alerts.json + report.md
    python run.py serve      # open the dashboard for existing logs
"""
import argparse
from pathlib import Path

from sentinel import loggen, report, server
from sentinel.detectors import run

ROOT = Path(__file__).resolve().parent
DEFAULT_LOGS = ROOT / "data" / "logs"
DEFAULT_OUT = ROOT / "output"


def cmd_generate(args):
    paths = loggen.generate_files(args.logs, seed=args.seed, hours=args.hours)
    for name, path in paths.items():
        print(f"wrote {path}")


def cmd_analyze(args):
    result = run(args.logs)
    s = result["summary"]
    sev = s["by_severity"]
    print(f"\n{s['events_total']} events, {s['alerts_total']} alerts "
          f"(critical {sev['critical']}, high {sev['high']}, medium {sev['medium']}, low {sev['low']})\n")
    print(f"{'ID':<6}{'SEVERITY':<10}{'RULE':<20}{'ADDRESS':<17}{'EVENTS':<8}FIRST SEEN")
    for a in result["alerts"]:
        print(f"{a['id']:<6}{a['severity']:<10}{a['rule']:<20}{a['ip']:<17}{a['count']:<8}{a['first_seen']}")
    if result["incidents"]:
        print(f"\n{'INCIDENT':<9}{'RISK':<6}{'SEVERITY':<10}{'ADDRESS':<17}TACTICS REACHED")
        for inc in result["incidents"]:
            print(f"{inc['id']:<9}{inc['risk']:<6}{inc['severity']:<10}{inc['ip']:<17}{', '.join(inc['tactics'])}")
    json_path, md_path = report.write_outputs(result, args.out)
    print(f"\nSaved {json_path}\nSaved {md_path}")


def cmd_serve(args):
    server.serve(args.logs, args.port, open_browser=not args.no_browser)


def cmd_demo(args):
    cmd_generate(args)
    cmd_analyze(args)
    print()
    cmd_serve(args)


def main():
    p = argparse.ArgumentParser(description="SentinelLite - mini SOC detection lab")
    p.add_argument("command", nargs="?", default="demo", choices=["demo", "generate", "analyze", "serve"])
    p.add_argument("--logs", default=str(DEFAULT_LOGS), help="folder with log files (default: data/logs)")
    p.add_argument("--out", default=str(DEFAULT_OUT), help="folder for reports (default: output)")
    p.add_argument("--seed", type=int, default=42, help="random seed for generated logs")
    p.add_argument("--hours", type=int, default=6, help="hours of traffic to generate (min 5)")
    p.add_argument("--port", type=int, default=8000, help="dashboard port")
    p.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    args = p.parse_args()
    args.hours = max(args.hours, 5)
    try:
        {"demo": cmd_demo, "generate": cmd_generate, "analyze": cmd_analyze, "serve": cmd_serve}[args.command](args)
    except FileNotFoundError as exc:
        raise SystemExit(f"Error: {exc}")


if __name__ == "__main__":
    main()
