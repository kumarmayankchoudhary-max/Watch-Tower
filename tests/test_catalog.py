import tempfile
import unittest

from sentinel import loggen
from sentinel.catalog import CONFIG_SPEC, RULES, describe_rules, validate_config
from sentinel.detectors import CONFIG, run


class CatalogMatchesTheRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            loggen.generate_files(d, seed=42, hours=6, attacks=True)
            cls.result = run(d)
        cls.catalog = {r[0]: r for r in RULES}

    def test_every_alert_is_described_by_the_catalog(self):
        for a in self.result["alerts"]:
            rid, title, sev, source, mitre, _ = self.catalog[a["rule"]]
            self.assertEqual((sev, source, mitre), (a["severity"], a["source"], a["mitre"]), a["rule"])
            if rid != "SSH-COMPROMISE":  # its alert title includes the failure count
                self.assertEqual(title, a["title"], rid)

    def test_every_catalog_rule_fires_on_the_sample_logs(self):
        self.assertEqual(set(self.catalog), {a["rule"] for a in self.result["alerts"]})

    def test_settings_and_defaults_stay_in_sync(self):
        self.assertEqual(set(CONFIG_SPEC), set(CONFIG))
        for key, spec in CONFIG_SPEC.items():
            self.assertEqual(spec["default"], CONFIG[key], key)
            self.assertIn(spec["rule"], self.catalog, key)

    def test_rule_text_follows_the_active_settings(self):
        text = {r["id"]: r["detects"] for r in describe_rules({**CONFIG, "brute_threshold": 12, "brute_window": 120,
                                                               "sensitive_ports": [22, 2222]}, [])}
        self.assertIn("12 or more failed logins", text["SSH-BRUTE"])
        self.assertIn("2 minutes", text["SSH-BRUTE"])
        self.assertIn("22, 2222", text["CLOUD-OPEN-SG"])

    def test_hits_count_alerts_per_rule(self):
        hits = {r["id"]: r["hits"] for r in describe_rules(CONFIG, self.result["alerts"])}
        self.assertEqual(sum(hits.values()), len(self.result["alerts"]))


class ConfigValidation(unittest.TestCase):
    def test_none_and_empty_give_defaults(self):
        self.assertEqual(validate_config(None), CONFIG)
        self.assertEqual(validate_config({}), CONFIG)

    def test_valid_overrides_are_applied(self):
        cfg = validate_config({"brute_threshold": 20, "scan_ports": 30.0, "sensitive_ports": [22, 22, 3389]})
        self.assertEqual((cfg["brute_threshold"], cfg["scan_ports"], cfg["sensitive_ports"]), (20, 30, [22, 3389]))
        self.assertEqual(cfg["spray_users"], CONFIG["spray_users"])

    def test_invalid_overrides_are_rejected(self):
        bad = [{"nope": 1}, {"brute_threshold": 1}, {"brute_threshold": 1001}, {"brute_threshold": True},
               {"brute_threshold": "8"}, {"brute_threshold": 8.5}, {"brute_threshold": None},
               {"sensitive_ports": []}, {"sensitive_ports": [0]}, {"sensitive_ports": [70000]},
               {"sensitive_ports": ["22"]}, {"sensitive_ports": 22}, [1, 2], "x"]
        for overrides in bad:
            with self.assertRaises(ValueError, msg=repr(overrides)):
                validate_config(overrides)


if __name__ == "__main__":
    unittest.main()
