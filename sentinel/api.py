"""The HTTP API, written once and used by both the local server and the Vercel function.

    GET  /api/alerts                 analyse the default data set and return the result
    GET  /api/alerts?demo=1&seed=7   analyse freshly generated sample logs (seed 0-99999, hours 5-24)
    POST /api/alerts                 JSON body, any of:
                                       {"files": {"name": "log text", ...}}   analyse these logs
                                       {"demo": {"seed": 7, "hours": 6}}      analyse sample logs
                                       {}                                     analyse the default data set
                                     plus an optional {"config": {...}} to change detection thresholds

The default data set is the log folder when the local server has one, otherwise sample logs.
Nothing is stored: every request is analysed from scratch and nothing is written to disk.
"""
from __future__ import annotations

import json
import logging
import tempfile
from urllib.parse import parse_qs, urlsplit

from . import loggen, report
from .catalog import CONFIG_SPEC, describe_rules, validate_config
from .detectors import run, run_texts
from .mitre import TACTIC_ORDER
from .parsers import NoLogsFound

log = logging.getLogger("sentinel")

MAX_BODY_BYTES = 20 * 1024 * 1024
MAX_FILES = 20
MAX_FILENAME = 255
SEED_RANGE, HOURS_RANGE = (0, 99999), (5, 24)
DEFAULT_SEED, DEFAULT_HOURS = 42, 6
BODY_KEYS = {"files", "demo", "config"}


class ApiError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


def _bounded_int(value, name, low, high, default):
    if value is None:
        return default
    message = f"{name} must be a whole number from {low} to {high}."
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise ApiError(400, message)
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ApiError(400, message)
    if not low <= number <= high:
        raise ApiError(400, message)
    return number


def _demo_spec(raw):
    if raw is True or raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ApiError(400, "demo must be an object such as {\"seed\": 7, \"hours\": 6}.")
    return {"seed": _bounded_int(raw.get("seed"), "seed", *SEED_RANGE, DEFAULT_SEED),
            "hours": _bounded_int(raw.get("hours"), "hours", *HOURS_RANGE, DEFAULT_HOURS)}


def _check_files(files):
    if not isinstance(files, dict) or not files:
        raise ApiError(400, "files must be an object that maps file names to log text.")
    if len(files) > MAX_FILES:
        raise ApiError(400, f"Send at most {MAX_FILES} files per request.")
    for name, text in files.items():
        if not isinstance(text, str):
            raise ApiError(400, f"The content of '{name[:60]}' must be text.")
        if len(name) > MAX_FILENAME:
            raise ApiError(400, "A file name is too long.")
    return files


def _parse_request(method, parts, body):
    """Turn a request into (files, demo, config_overrides). One of files/demo may be None."""
    if method == "GET":
        query = parse_qs(parts.query, keep_blank_values=True)
        if "demo" not in query:
            return None, None, None
        pick = lambda key: (query.get(key) or [None])[0] or None  # noqa: E731  (blank counts as unset)
        return None, _demo_spec({"seed": pick("seed"), "hours": pick("hours")}), None
    if method != "POST":
        raise ApiError(405, "Use GET or POST.")
    if len(body) > MAX_BODY_BYTES:
        raise ApiError(413, f"The request is larger than {MAX_BODY_BYTES // (1024 * 1024)} MB.")
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        raise ApiError(400, "The request body is not valid JSON.")
    if not isinstance(data, dict):
        raise ApiError(400, "The request body must be a JSON object.")
    unknown = sorted(set(data) - BODY_KEYS)
    if unknown:
        raise ApiError(400, f"Unknown field: {unknown[0]}. Allowed fields: files, demo, config.")
    if "files" in data and "demo" in data:
        raise ApiError(400, "Send either files or demo, not both.")
    files = _check_files(data["files"]) if "files" in data else None
    demo = _demo_spec(data["demo"]) if "demo" in data else None
    return files, demo, data.get("config")


def _analyze(files, demo, overrides, log_dir):
    try:
        cfg = validate_config(overrides)
    except ValueError as exc:
        raise ApiError(400, str(exc))

    if files is not None:
        try:
            result = run_texts(files, cfg)
        except NoLogsFound as exc:
            raise ApiError(422, str(exc), file_details=exc.file_details)
        dataset = {"kind": "upload", "label": f"{len(files)} uploaded file{'' if len(files) == 1 else 's'}"}
    elif demo is not None or log_dir is None:
        demo = demo or _demo_spec(None)
        with tempfile.TemporaryDirectory() as tmp:
            loggen.generate_files(tmp, seed=demo["seed"], hours=demo["hours"], attacks=True)
            result = run(tmp, cfg)
        dataset = {"kind": "demo", "label": f"Sample data, seed {demo['seed']}, {demo['hours']} hours", **demo}
    else:
        result = run(log_dir, cfg)
        dataset = {"kind": "server", "label": "Logs on this computer"}

    result["dataset"] = dataset
    result["rules"] = describe_rules(result["config"], result["alerts"])
    result["config_spec"] = CONFIG_SPEC
    result["tactic_order"] = TACTIC_ORDER
    result["report_md"] = report.to_markdown(result)
    return result


def handle(method, target, body=b"", log_dir=None):
    """Handle one request. Returns (status, payload dict). Never raises."""
    try:
        parts = urlsplit(target)
        if parts.path.rstrip("/") != "/api/alerts":
            raise ApiError(404, "Unknown API route.")
        files, demo, overrides = _parse_request(method, parts, body)
        return 200, _analyze(files, demo, overrides, log_dir)
    except ApiError as exc:
        return exc.status, {"error": exc.message, **exc.extra}
    except FileNotFoundError as exc:
        return 404, {"error": str(exc)}
    except Exception:  # keep internals out of the response, but not out of the logs
        log.exception("analysis failed")
        return 500, {"error": "The analysis failed unexpectedly. Check the server log for details."}


# ---- HTTP glue shared by http.server handlers ------------------------------------------------

def send_json(handler, status, payload):
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(body)


def respond(handler, method, log_dir=None):
    """Read the request from a BaseHTTPRequestHandler, handle it, write the JSON response."""
    body = b""
    if method == "POST":
        if not (handler.headers.get("Content-Type") or "").lower().startswith("application/json"):
            return send_json(handler, 415, {"error": "Send the request as application/json."})
        try:
            length = int(handler.headers.get("Content-Length") or "")
        except ValueError:
            return send_json(handler, 411, {"error": "Content-Length is required."})
        if length > MAX_BODY_BYTES:
            handler.close_connection = True
            return send_json(handler, 413, {"error": f"The request is larger than {MAX_BODY_BYTES // (1024 * 1024)} MB."})
        body = handler.rfile.read(max(length, 0))
    status, payload = handle(method, handler.path, body, log_dir)
    send_json(handler, status, payload)
