import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from sentinel import api, loggen, server

ROOT = Path(__file__).resolve().parent.parent


def post(payload, **kw):
    return api.handle("POST", "/api/alerts", json.dumps(payload).encode("utf-8"), **kw)


class GetTests(unittest.TestCase):
    def test_default_without_a_log_folder_is_sample_data(self):
        status, out = api.handle("GET", "/api/alerts")
        self.assertEqual(status, 200)
        self.assertEqual(out["dataset"]["kind"], "demo")
        for key in ("summary", "alerts", "incidents", "rules", "config", "config_spec", "tactic_order", "report_md", "dataset"):
            self.assertIn(key, out)
        self.assertEqual(len(out["rules"]), 14)

    def test_seed_and_hours_are_used_and_validated(self):
        status, out = api.handle("GET", "/api/alerts?demo=1&seed=7&hours=8")
        self.assertEqual((status, out["dataset"]["seed"], out["dataset"]["hours"]), (200, 7, 8))
        for query in ("seed=100000", "seed=-1", "seed=abc", "seed=1.5", "hours=4", "hours=25"):
            self.assertEqual(api.handle("GET", f"/api/alerts?demo=1&{query}")[0], 400, query)

    def test_blank_demo_parameters_use_defaults(self):
        status, out = api.handle("GET", "/api/alerts?demo=1&seed=&hours=")
        self.assertEqual((status, out["dataset"]["seed"], out["dataset"]["hours"]), (200, 42, 6))

    def test_server_data_set_hides_the_folder_path(self):
        with tempfile.TemporaryDirectory() as d:
            loggen.generate_files(d, seed=42, hours=6, attacks=True)
            status, out = api.handle("GET", "/api/alerts", log_dir=d)
        self.assertEqual((status, out["dataset"]["kind"]), (200, "server"))
        self.assertNotIn(d, json.dumps(out))

    def test_missing_log_folder_is_a_404_with_a_message(self):
        status, out = api.handle("GET", "/api/alerts", log_dir="/nonexistent/sentinel-logs")
        self.assertEqual(status, 404)
        self.assertIn("generate", out["error"])

    def test_unknown_route_and_method(self):
        self.assertEqual(api.handle("GET", "/api/other")[0], 404)
        self.assertEqual(api.handle("PUT", "/api/alerts")[0], 405)
        self.assertEqual(api.handle("DELETE", "/api/alerts")[0], 405)


class PostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logs = {name: "\n".join(lines) + "\n" for name, lines in loggen.generate_lines(seed=42, hours=6).items()}

    def test_uploaded_logs_give_the_same_alerts_as_the_folder(self):
        status, out = post({"files": self.logs})
        _, demo = api.handle("GET", "/api/alerts?demo=1&seed=42&hours=6")
        self.assertEqual(status, 200)
        self.assertEqual(out["dataset"], {"kind": "upload", "label": "4 uploaded files"})
        self.assertEqual([(a["rule"], a["ip"]) for a in out["alerts"]], [(a["rule"], a["ip"]) for a in demo["alerts"]])

    def test_files_with_other_names_are_recognised_by_content(self):
        renamed = {f"export-{i}.txt": text for i, text in enumerate(self.logs.values())}
        status, out = post({"files": renamed})
        self.assertEqual(status, 200)
        self.assertEqual({d["source"] for d in out["summary"]["file_details"]}, {"auth", "web", "firewall", "cloud"})
        self.assertEqual(out["summary"]["alerts_total"], 14)

    def test_config_changes_what_is_detected_and_is_echoed_back(self):
        status, out = post({"files": self.logs, "config": {"brute_threshold": 500}})
        self.assertEqual(status, 200)
        self.assertNotIn("SSH-BRUTE", {a["rule"] for a in out["alerts"]})
        self.assertEqual(out["config"]["brute_threshold"], 500)
        self.assertIn("500 or more", next(r["detects"] for r in out["rules"] if r["id"] == "SSH-BRUTE"))

    def test_demo_and_empty_bodies(self):
        status, out = post({"demo": {"seed": 3, "hours": 5}})
        self.assertEqual((status, out["dataset"]["seed"]), (200, 3))
        status, out = post({}, log_dir=None)
        self.assertEqual((status, out["dataset"]["kind"]), (200, "demo"))
        self.assertEqual(api.handle("POST", "/api/alerts", b"")[0], 200)

    def test_bad_requests_are_400_with_a_reason(self):
        bad = [b"{nope", b"[1]", b'"x"', json.dumps({"surprise": 1}).encode(),
               json.dumps({"files": self.logs, "demo": {}}).encode(), json.dumps({"files": {}}).encode(),
               json.dumps({"files": []}).encode(), json.dumps({"files": {"auth.log": 5}}).encode(),
               json.dumps({"files": {f"f{i}": "x" for i in range(api.MAX_FILES + 1)}}).encode(),
               json.dumps({"files": {"x" * 300: "x"}}).encode(), json.dumps({"demo": "yes"}).encode(),
               json.dumps({"demo": {"seed": 10 ** 9}}).encode(), b"\xff\xfe"]
        for body in bad:
            status, out = api.handle("POST", "/api/alerts", body)
            self.assertEqual(status, 400, body[:60])
            self.assertTrue(out["error"], body[:60])

    def test_invalid_config_is_400(self):
        for config in ({"brute_threshold": 1}, {"nope": 1}, "x"):
            status, out = post({"files": self.logs, "config": config})
            self.assertEqual(status, 400, config)

    def test_unrecognisable_files_are_422_with_per_file_details(self):
        status, out = post({"files": {"notes.txt": "hello\nworld\n"}})
        self.assertEqual(status, 422)
        self.assertEqual(out["file_details"], [{"name": "notes.txt", "source": None, "parsed": 0, "skipped": 2}])

    def test_known_name_with_junk_content_is_a_result_not_an_error(self):
        status, out = post({"files": {"auth.log": "junk\nmore junk\n"}})
        self.assertEqual((status, out["summary"]["events_total"], out["summary"]["skipped_lines"]), (200, 0, 2))
        self.assertIsNone(out["summary"]["window"])
        self.assertIn("no events", out["report_md"])

    def test_oversized_body_is_413(self):
        self.assertEqual(api.handle("POST", "/api/alerts", b" " * (api.MAX_BODY_BYTES + 1))[0], 413)

    def test_hostile_log_text_is_returned_as_data_not_markup(self):
        line = '9.9.9.9 - - [2026-11-27T10:00:00] "GET /<script>alert(1)</script> HTTP/1.1" 200 5 "-" "x"'
        status, out = post({"files": {"web_access.log": line + "\n"}})
        self.assertEqual(status, 200)
        self.assertIn("<script>", json.dumps(out))  # kept verbatim; the page renders it with textContent


class LiveServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        loggen.generate_files(cls.tmp.name, seed=42, hours=6, attacks=True)
        cls.httpd = server.make_server(cls.tmp.name, 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res, data

    def test_dashboard_page_and_assets_are_served_with_security_headers(self):
        res, data = self.request("GET", "/")
        self.assertEqual(res.status, 200)
        self.assertTrue(res.getheader("Content-Type").startswith("text/html"))
        self.assertEqual(res.getheader("Content-Security-Policy"), server.CSP)
        self.assertEqual(res.getheader("X-Content-Type-Options"), "nosniff")
        self.assertIn(b"SentinelLite", data)
        for path in set(__import__("re").findall(rb'(?:src|href)="(/[^"]+)"', data)):
            res, _ = self.request("GET", path.decode())
            self.assertEqual(res.status, 200, path)

    def test_api_get_and_post(self):
        res, data = self.request("GET", "/api/alerts")
        self.assertEqual((res.status, json.loads(data)["dataset"]["kind"]), (200, "server"))
        body = json.dumps({"demo": {"seed": 9}}).encode()
        res, data = self.request("POST", "/api/alerts", body, {"Content-Type": "application/json"})
        self.assertEqual((res.status, json.loads(data)["dataset"]["seed"]), (200, 9))

    def test_post_must_be_json(self):
        res, _ = self.request("POST", "/api/alerts", b"{}", {"Content-Type": "text/plain"})
        self.assertEqual(res.status, 415)
        res, _ = self.request("POST", "/api/alerts", b"{}")
        self.assertEqual(res.status, 415)

    def test_oversized_declared_length_is_413_without_reading_it(self):
        res, _ = self.request("POST", "/api/alerts", None,
                              {"Content-Type": "application/json", "Content-Length": str(api.MAX_BODY_BYTES + 1)})
        self.assertEqual(res.status, 413)

    def test_path_traversal_cannot_leave_the_public_folder(self):
        for path in ("/../run.py", "/%2e%2e/run.py", "/..%2frun.py", "/js/../../run.py",
                     "/%2e%2e%2f%2e%2e%2fetc/passwd", "/..\\run.py", "/%00", "//etc/passwd"):
            res, data = self.request("GET", path)
            self.assertIn(res.status, (400, 404), path)
            self.assertNotIn(b"SentinelLite command line", data, path)
            self.assertNotIn(b"root:", data, path)

    def test_other_hostnames_are_refused(self):
        for host in ("evil.example", "evil.example:80", "127.0.0.1.evil.example", ""):
            res, _ = self.request("GET", "/api/alerts", headers={"Host": host})
            self.assertEqual(res.status, 403, host)
        res, _ = self.request("GET", "/", headers={"Host": f"localhost:{self.port}"})
        self.assertEqual(res.status, 200)

    def test_no_cors_headers_are_sent(self):
        res, _ = self.request("GET", "/api/alerts")
        self.assertIsNone(res.getheader("Access-Control-Allow-Origin"))

    def test_unknown_paths_and_methods(self):
        self.assertEqual(self.request("GET", "/nothing-here.js")[0].status, 404)
        self.assertEqual(self.request("POST", "/", b"{}", {"Content-Type": "application/json"})[0].status, 405)


class DeployConfigTests(unittest.TestCase):
    def test_vercel_csp_matches_the_local_server(self):
        cfg = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
        headers = {h["key"]: h["value"] for rule in cfg["headers"] for h in rule["headers"]}
        self.assertEqual(headers["Content-Security-Policy"], server.CSP)
        self.assertEqual(cfg["outputDirectory"], "public")

    def test_vercel_function_exposes_a_handler_class(self):
        source = (ROOT / "api" / "alerts.py").read_text(encoding="utf-8")
        self.assertIn("class handler(BaseHTTPRequestHandler):", source)  # the form Vercel looks for


if __name__ == "__main__":
    unittest.main()
