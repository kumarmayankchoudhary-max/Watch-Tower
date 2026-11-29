"""Checks on the files that get deployed: the Vercel function and the static frontend."""
import http.client
import importlib.util
import json
import re
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"


class VercelFunctionTests(unittest.TestCase):
    """Run api/alerts.py exactly as Vercel would: a bare BaseHTTPRequestHandler with no log folder."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vercel_alerts", ROOT / "api" / "alerts.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.httpd = HTTPServer(("127.0.0.1", 0), module.handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, json.loads(data)

    def test_get_returns_sample_data(self):
        status, out = self.call("GET", "/api/alerts")
        self.assertEqual((status, out["dataset"]["kind"], out["summary"]["alerts_total"]), (200, "demo", 14))

    def test_post_analyses_uploaded_files_and_config(self):
        from sentinel import loggen
        files = {n: "\n".join(v) + "\n" for n, v in loggen.generate_lines(seed=5, hours=6).items()}
        body = json.dumps({"files": files, "config": {"scan_ports": 500}}).encode()
        status, out = self.call("POST", "/api/alerts", body, {"Content-Type": "application/json"})
        self.assertEqual((status, out["dataset"]["kind"]), (200, "upload"))
        self.assertNotIn("FW-PORTSCAN", {a["rule"] for a in out["alerts"]})

    def test_errors_are_json(self):
        status, out = self.call("POST", "/api/alerts", b"{bad", {"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        self.assertIn("error", out)


class FrontendSafetyTests(unittest.TestCase):
    """The page shows attacker-controlled log text under a strict content-security policy.
    These rules keep it that way as the code changes."""

    @staticmethod
    def code_only(source):
        """Drop /* block */ and whole-line // comments, so a comment that mentions a banned call is not flagged."""
        source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
        return re.sub(r"(?m)^\s*//.*$", "", source)

    @classmethod
    def setUpClass(cls):
        cls.js = {p: cls.code_only(p.read_text(encoding="utf-8")) for p in (PUBLIC / "js").rglob("*.js")}
        cls.html = (PUBLIC / "index.html").read_text(encoding="utf-8")
        cls.css = (PUBLIC / "css" / "app.css").read_text(encoding="utf-8")

    def test_no_way_to_turn_text_into_markup(self):
        banned = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\""]
        for path, src in self.js.items():
            for token in banned:
                self.assertNotIn(token, src, f"{path.name} uses {token}")

    def test_nothing_the_csp_would_block(self):
        self.assertNotRegex(self.html, r"<style|\sstyle=|\son\w+=")
        self.assertFalse(re.findall(r"<script(?![^>]*\ssrc=)[^>]*>", self.html), "inline script in index.html")
        for path, src in self.js.items():
            self.assertNotIn('setAttribute("style"', src, path.name)
            self.assertNotIn("cssText", src, path.name)
            self.assertNotRegex(src, r'\bstyle\s*:\s*[`"\']', f"{path.name} sets an inline style attribute")

    def test_every_import_and_asset_exists(self):
        for path, src in self.js.items():
            for target in re.findall(r'from\s+"(\.{1,2}/[^"]+)"', src):
                self.assertTrue((path.parent / target).resolve().is_file(), f"{path.name} imports missing {target}")
        for url in re.findall(r'(?:src|href)="(/[^"]+)"', self.html) + re.findall(r'url\("(/[^"]+)"\)', self.css):
            self.assertTrue((PUBLIC / url.lstrip("/")).is_file(), f"missing asset {url}")

    def test_external_links_open_safely(self):
        for path, src in self.js.items():
            if 'target: "_blank"' in src:
                self.assertIn("noopener", src, path.name)

    def test_font_licence_ships_with_the_fonts(self):
        self.assertTrue((PUBLIC / "fonts" / "LICENSE.txt").is_file())
        self.assertIn("SIL OPEN FONT LICENSE", (PUBLIC / "fonts" / "LICENSE.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
