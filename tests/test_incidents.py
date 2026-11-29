import tempfile
import unittest

from sentinel import loggen
from sentinel.detectors import run
from sentinel.incidents import build_incidents, risk_score


class IncidentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            loggen.generate_files(d, seed=42, hours=6, attacks=True)
            cls.result = run(d)
        cls.incidents = cls.result["incidents"]
        cls.by_ip = {i["ip"]: i for i in cls.incidents}

    def test_one_incident_per_address_and_every_alert_belongs_to_one(self):
        self.assertEqual(len(self.by_ip), len(self.incidents))
        listed = [aid for i in self.incidents for aid in i["alert_ids"]]
        self.assertEqual(sorted(listed), sorted(a["id"] for a in self.result["alerts"] if a["ip"]))

    def test_the_scripted_attacker_is_the_top_multi_stage_incident(self):
        top = self.incidents[0]
        self.assertEqual((top["id"], top["ip"], top["severity"], top["multi_stage"]),
                         ("INC-001", loggen.BRUTE_IP, "critical", True))
        self.assertEqual(top["sources"], ["auth", "cloud"])
        self.assertTrue({"Credential Access", "Defense Evasion", "Collection", "Initial Access"} <= set(top["tactics"]))
        self.assertGreater(top["risk"], max(i["risk"] for i in self.incidents[1:]))

    def test_single_source_incidents_are_not_multi_stage(self):
        scan = self.by_ip[loggen.SCAN_IP]
        self.assertFalse(scan["multi_stage"])
        self.assertEqual((scan["sources"], scan["tactics"], scan["risk"]), (["firewall"], ["Discovery"], 20))

    def test_steps_are_in_time_order_and_leave_out_the_correlation_alert(self):
        for inc in self.incidents:
            times = [s["time"] for s in inc["stages"]]
            self.assertEqual(times, sorted(times))
            self.assertNotIn("CORR-MULTISTAGE", [s["rule"] for s in inc["stages"]])
        self.assertEqual([s["rule"] for s in self.incidents[0]["stages"]][:2], ["SSH-BRUTE", "SSH-COMPROMISE"])

    def test_incidents_are_sorted_by_risk_and_numbered(self):
        risks = [i["risk"] for i in self.incidents]
        self.assertEqual(risks, sorted(risks, reverse=True))
        self.assertEqual([i["id"] for i in self.incidents], [f"INC-{n:03d}" for n in range(1, len(risks) + 1)])

    def test_actions_are_not_repeated(self):
        for inc in self.incidents:
            self.assertEqual(len(inc["actions"]), len(set(inc["actions"])))
            self.assertTrue(inc["actions"])

    def test_risk_formula(self):
        self.assertEqual(risk_score("critical", 1, 1), 60)
        self.assertEqual(risk_score("medium", 3, 1), 36)       # 20 + 2 extra rules * 8
        self.assertEqual(risk_score("high", 2, 2), 58)         # 40 + 8 + 10
        self.assertEqual(risk_score("critical", 20, 9), 100)   # capped

    def test_alerts_without_an_address_are_not_grouped(self):
        self.assertEqual(build_incidents([{"ip": "", "rule": "X", "severity": "high"}]), [])
        self.assertEqual(build_incidents([]), [])


if __name__ == "__main__":
    unittest.main()
