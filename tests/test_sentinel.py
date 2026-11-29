import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from sentinel import loggen
from sentinel.detectors import find_bursts, run
from sentinel.parsers import parse_auth, parse_cloud, parse_firewall, parse_web


def evs(seconds, **extra):
    base = datetime(2026, 1, 1)
    return [{"ts": base + timedelta(seconds=s), **extra} for s in seconds]


class BurstTests(unittest.TestCase):
    def test_count_threshold(self):
        self.assertEqual(find_bursts(evs([0, 10, 20, 30]), 60, 4), [[0, 3]])
        self.assertEqual(find_bursts(evs([0, 100, 200, 300]), 60, 2), [])

    def test_distinct_threshold(self):
        events = [{**e, "u": u} for e, u in zip(evs([0, 5, 10, 15]), "aabb")]
        self.assertEqual(find_bursts(events, 60, 3, distinct=lambda e: e["u"]), [])
        self.assertEqual(find_bursts(events, 60, 2, distinct=lambda e: e["u"]), [[0, 3]])

    def test_separate_bursts_stay_separate(self):
        self.assertEqual(len(find_bursts(evs([0, 1, 2, 1000, 1001, 1002]), 10, 3)), 2)


class ParserTests(unittest.TestCase):
    def test_auth(self):
        lines = ["2026-11-27T10:00:00 sshd[1]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2",
                 "2026-11-27T10:00:05 sshd[1]: Accepted password for bob from 1.2.3.4 port 22 ssh2", "garbage"]
        events, skipped = parse_auth(lines)
        self.assertEqual([e["type"] for e in events], ["fail", "success"])
        self.assertEqual(events[0]["user"], "bob")
        self.assertEqual(skipped, 1)

    def test_web_firewall_cloud(self):
        web, _ = parse_web(['9.9.9.9 - - [2026-11-27T10:00:00] "GET /x?a=1 HTTP/1.1" 404 12 "-" "curl/8"'])
        fw, _ = parse_firewall(["2026-11-27T10:00:00 DROP SRC=9.9.9.9 DST=10.0.0.5 PROTO=TCP DPT=22"])
        cloud, bad = parse_cloud(['{"eventTime":"2026-11-27T10:00:00Z","eventName":"StopLogging"}', "{broken"])
        self.assertEqual((web[0]["status"], fw[0]["dport"], cloud[0]["name"], bad), (404, 22, "StopLogging", 1))


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        loggen.generate_files(cls.tmp.name, seed=42, hours=6, attacks=True)
        cls.result = run(cls.tmp.name)
        cls.pairs = {(a["rule"], a["ip"]) for a in cls.result["alerts"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_scripted_attack_is_found(self):
        expected = {
            ("SSH-BRUTE", loggen.BRUTE_IP), ("SSH-COMPROMISE", loggen.BRUTE_IP),
            ("SSH-SPRAY", loggen.SPRAY_IP), ("FW-PORTSCAN", loggen.SCAN_IP),
            ("WEB-SQLI", loggen.SQLI_IP), ("WEB-SCANNER", loggen.SQLI_IP),
            ("WEB-XSS", loggen.XSS_IP), ("WEB-TRAVERSAL", loggen.XSS_IP), ("WEB-RECON", loggen.RECON_IP),
            ("CLOUD-ROOT-NO-MFA", loggen.BRUTE_IP), ("CLOUD-AUDIT-TAMPER", loggen.BRUTE_IP),
            ("CLOUD-PUBLIC-BUCKET", loggen.BRUTE_IP), ("CLOUD-OPEN-SG", loggen.BRUTE_IP),
            ("CORR-MULTISTAGE", loggen.BRUTE_IP),
        }
        self.assertTrue(expected <= self.pairs, expected - self.pairs)

    def test_no_alerts_for_normal_addresses(self):
        flagged = {ip for _, ip in self.pairs}
        self.assertFalse([ip for ip in flagged if ip.startswith(("10.", "198.18."))])

    def test_alerts_are_sorted_by_severity(self):
        ranks = [{"critical": 4, "high": 3, "medium": 2, "low": 1}[a["severity"]] for a in self.result["alerts"]]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_clean_logs_produce_no_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            loggen.generate_files(d, seed=7, hours=6, attacks=False)
            self.assertEqual(run(d)["alerts"], [])

    def test_threshold_is_configurable(self):
        with tempfile.TemporaryDirectory() as d:
            loggen.generate_files(d, seed=42, hours=6, attacks=True)
            rules = {a["rule"] for a in run(d, cfg={"brute_threshold": 500})["alerts"]}
            self.assertNotIn("SSH-BRUTE", rules)

    def test_missing_folder_raises(self):
        with self.assertRaises(FileNotFoundError):
            run(Path(self.tmp.name) / "nope")


if __name__ == "__main__":
    unittest.main()
