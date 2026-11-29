"""Bad or unusual input must be skipped and counted, never crash the analysis."""
import unittest
from datetime import datetime

from sentinel import loggen
from sentinel.detectors import analyze
from sentinel.parsers import (NoLogsFound, detect_source, load_events_from_texts, parse_auth, parse_cloud,
                              parse_firewall, parse_ts, parse_web)


class TimestampTests(unittest.TestCase):
    def test_every_supported_form_becomes_naive_utc(self):
        expected = datetime(2026, 11, 27, 10, 0, 0)
        for text in ("2026-11-27T10:00:00", "2026-11-27T10:00:00Z", "2026-11-27T12:00:00+02:00",
                     "27/Nov/2026:10:00:00 +0000", "27/Nov/2026:05:00:00 -0500"):
            self.assertEqual(parse_ts(text), expected, text)

    def test_garbage_raises_value_error(self):
        for text in ("foo", "", "2026-13-45T00:00:00", "27/Nov/2026"):
            with self.assertRaises(ValueError):
                parse_ts(text)

    def test_mixed_timezone_styles_sort_together(self):
        events, _ = load_events_from_texts({
            "cloud_audit.jsonl": '{"eventTime":"2026-11-27T10:00:00Z","eventName":"A"}\n'
                                 '{"eventTime":"2026-11-27T09:00:00+00:00","eventName":"B"}\n',
            "auth.log": "2026-11-27T09:30:00 sshd[1]: Accepted password for bob from 1.2.3.4 port 22 ssh2\n"})
        self.assertEqual([e["source"] for e in events], ["cloud", "auth", "cloud"])


class SkipDontCrashTests(unittest.TestCase):
    def test_unparseable_timestamps_are_skipped(self):
        self.assertEqual(parse_auth(["foo sshd[1]: Failed password for bob from 1.2.3.4 port 22 ssh2"]), ([], 1))
        self.assertEqual(parse_web(['1.2.3.4 - - [not a time] "GET / HTTP/1.1" 200 5 "-" "x"']), ([], 1))
        self.assertEqual(parse_firewall(["yesterday DROP SRC=1.2.3.4 DST=10.0.0.5 PROTO=TCP DPT=22"]), ([], 1))
        self.assertEqual(parse_cloud(['{"eventTime":"later","eventName":"X"}']), ([], 1))

    def test_real_nginx_line_parses(self):
        events, skipped = parse_web(['203.0.113.9 - - [10/Oct/2026:13:55:36 +0200] "GET /a HTTP/1.1" 200 2326 "-" "curl/8"'])
        self.assertEqual((skipped, events[0]["ts"]), (0, datetime(2026, 10, 10, 11, 55, 36)))

    def test_odd_cloud_values_do_not_crash_the_rules(self):
        lines = [
            '{"eventTime":"2026-11-27T10:00:00Z","eventName":"PutBucketAcl","requestParameters":"oops"}',
            '{"eventTime":"2026-11-27T10:00:01Z","eventName":"AuthorizeSecurityGroupIngress",'
            '"requestParameters":{"cidrIp":"0.0.0.0/0","fromPort":null}}',
            '{"eventTime":"2026-11-27T10:00:02Z","eventName":"AuthorizeSecurityGroupIngress",'
            '"requestParameters":{"cidrIp":"0.0.0.0/0","fromPort":"ssh"}}',
            '{"eventTime":"2026-11-27T10:00:03Z","eventName":["not","text"]}',
            '[1, 2, 3]', 'null',
        ]
        events, skipped = parse_cloud(lines)
        self.assertEqual((len(events), skipped), (3, 3))
        self.assertEqual(analyze(events), [])

    def test_blank_lines_are_ignored_not_counted(self):
        self.assertEqual(parse_auth(["", "   ", "\n"]), ([], 0))


class SourceDetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = {name: text.splitlines() for name, text in
                     ((n, "\n".join(v)) for n, v in loggen.generate_lines(seed=3, hours=5).items())}

    def test_standard_names_win(self):
        for name, source in (("auth.log", "auth"), ("web_access.log", "web"),
                             ("firewall.log", "firewall"), ("cloud_audit.jsonl", "cloud")):
            self.assertEqual(detect_source(name, []), source)
        self.assertEqual(detect_source("C:\\logs\\AUTH.LOG", []), "auth")

    def test_other_names_are_judged_by_content(self):
        for real, source in (("auth.log", "auth"), ("web_access.log", "web"),
                             ("firewall.log", "firewall"), ("cloud_audit.jsonl", "cloud")):
            self.assertEqual(detect_source("whatever-export.txt", self.lines[real]), source, real)

    def test_unrecognisable_content_returns_none(self):
        self.assertIsNone(detect_source("notes.txt", ["hello", "world", "nothing to see"]))
        self.assertIsNone(detect_source("empty.log", []))

    def test_unknown_files_are_reported_and_do_not_block_known_ones(self):
        events, stats = load_events_from_texts({"x.txt": "just words\n", "access.log": "\n".join(self.lines["web_access.log"])})
        detail = {d["name"]: d for d in stats["file_details"]}
        self.assertIsNone(detail["x.txt"]["source"])
        self.assertEqual(detail["x.txt"]["skipped"], 1)
        self.assertEqual(detail["access.log"]["source"], "web")
        self.assertEqual(len(events), detail["access.log"]["parsed"])

    def test_nothing_recognisable_raises_with_details(self):
        with self.assertRaises(NoLogsFound) as ctx:
            load_events_from_texts({"a.txt": "nope\n", "b.txt": "nope\n"})
        self.assertEqual([d["name"] for d in ctx.exception.file_details], ["a.txt", "b.txt"])


if __name__ == "__main__":
    unittest.main()
