"""Vercel serverless function: GET and POST /api/alerts.

All the logic lives in sentinel/api.py so the local server and this function behave the same.
Hosted, the function has no log folder, so GET returns freshly generated sample logs and POST
analyses whatever files the page sends. Nothing is stored.
"""
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

# the repo root is the working directory on Vercel; make the sentinel package importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinel import api  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        api.respond(self, "GET")

    def do_POST(self):
        api.respond(self, "POST")

    def log_message(self, fmt, *args):
        pass  # silence Vercel function logs
