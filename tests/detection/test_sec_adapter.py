# tests/detection/test_sec_adapter.py

"""SEC adapter (sigmadft/analyses/detection/adapters/sec.py): SEC rule files
(*.conf, reconsec web-attack-rules.conf) used as SigmaDFT rules with -s sec.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import csv
import re
import tempfile
import textwrap
import unittest
from pathlib import Path

from sigmadft import pipeline
from sigmadft.analyses.detection.adapters import sec
from sigmadft.analyses.detection.adapters.base import set_rules_root

HEADER = ["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"]
WEB = ("Recorded Time", "LOG", "Apache Access Log")


def web_row(when, message, display="EXT:/var/log/apache2/access.log"):
    return [when, *WEB, message, "text/apache_access", display, "-"]


ROWS = [
    # 1: 404 from a reconsec-style evidence path
    web_row("2022-01-15T08:00:00.000000+00:00",
            "http_request: GET /x HTTP/1.1 from: 10.0.0.1 code: 404 user_agent: curl/7.58.0",
            "OS:evidences\\\\apache2\\\\access.log"),
    # 2: 404 from another display_name (EXT:, no evidences folder)
    web_row("2022-01-15T08:00:01.000000+00:00",
            "http_request: GET /y HTTP/1.1 from: 10.0.0.1 code: 404 user_agent: curl/7.58.0"),
    # 3-4: pair: GET then POST from the same IP within the window
    web_row("2022-01-15T08:01:00.000000+00:00",
            "http_request: GET /?p=5 HTTP/1.1 from: 10.0.0.2 code: 200 user_agent: Mozilla/5.0"),
    web_row("2022-01-15T08:01:05.000000+00:00",
            "http_request: POST /wp-admin/admin-ajax.php HTTP/1.1 from: 10.0.0.2 code: 200 user_agent: Mozilla/5.0"),
    # 5: POST from another IP: not part of a pair
    web_row("2022-01-15T08:01:06.000000+00:00",
            "http_request: POST /wp-admin/admin-ajax.php HTTP/1.1 from: 10.0.0.3 code: 200 user_agent: Mozilla/5.0"),
    # 6: POST from the first IP but after the window
    web_row("2022-01-15T08:03:00.000000+00:00",
            "http_request: POST /wp-admin/admin-ajax.php HTTP/1.1 from: 10.0.0.2 code: 200 user_agent: Mozilla/5.0"),
    # 7: command in a query value: [RCE: ...] tag
    web_row("2022-01-15T08:04:00.000000+00:00",
            "http_request: GET /shell.php?cmd=cat+/etc/passwd HTTP/1.1 from: 10.0.0.4 code: 200 user_agent: curl/7.58.0"),
    # 8: POST with a scripting user agent ((?i) in the middle of the pattern)
    web_row("2022-01-15T08:05:00.000000+00:00",
            "http_request: POST /login HTTP/1.1 from: 10.0.0.5 code: 200 user_agent: python-requests/2.25"),
    # 9: an ordinary request
    web_row("2022-01-15T08:06:00.000000+00:00",
            "http_request: GET / HTTP/1.1 from: 10.0.0.6 code: 200 user_agent: Mozilla/5.0"),
]

CONF = textwrap.dedent(r"""
    # comment
    type=Single
    ptype=RegExp
    desc=Apache single 404
    pattern=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+\d{2}:\d{2})\s+\S+\s+(?:OS|GZIP):.*evidences[\\/](\S+)\s+http_request:.*\s+from:\s+(\S+)\s+code:\s+404
    action=write out.log $1 [RECON: dirb_scan] (source: $2) 404 from $3

    type=Single
    ptype=RegExp
    desc=RCE tag
    pattern=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2})?).*?evidences[\\/](\S+).*?http_request:\s*(.+?)\s+from:\s*(\d{1,3}(?:\.\d{1,3}){3}).*?\[RCE:\s*"([^\]]+)"\]
    action=write out.log $1 [EXPLOIT: rce_suspicious] (source: $2) from $4 rce_payload="$5"

    type=Single
    ptype=RegExp
    desc=Suspicious POST
    pattern=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+\d{2}:\d{2})\s+\S+\s+(?:OS|GZIP):.*evidences[\\/](\S+)\s+http_request:\s+POST\b.*\sfrom:\s+(\d{1,3}(?:\.\d{1,3}){3})\b.*user_agent:\s+((?i)\S*(?:python|curl)\S*)
    action=write out.log $1 [RECON: suspicious_post] (source: $2) POST from $3

    type=PairWithWindow
    ptype=RegExp
    desc=Event 1
    pattern=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+\d{2}:\d{2}).*http_request:\s+GET\s+/\?p=5.*from:\s+(\S+)
    action=continue
    ptype2=RegExp
    desc2=Event 2
    pattern2=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+\d{2}:\d{2}).*http_request:\s+POST\s+/wp-admin/admin-ajax\.php.*from:\s+(\S+)
    action2=event $1 SEQ_MATCH_UPLOAD from %2
    window=10

    type=SingleWithThreshold
    ptype=RegExp
    desc=Count SEQ_MATCH_UPLOAD events
    pattern=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+\d{2}:\d{2}) SEQ_MATCH_UPLOAD from (\S+)
    window=10
    thresh=1
    action=write out.log $1 [RECON: webshell_upload_seq] webshell upload sequences detected from $2

    type=Calendar
    time=0 * * * *
    desc=Not supported
    action=none
    """)


class SecPatternTest(unittest.TestCase):

    def test_inline_flag_becomes_scoped(self):
        self.assertEqual(sec.fix_inline_flags(r"a ((?i)\S*(?:x|y)\S*) b"), r"a ((?i:\S*(?:x|y)\S*)) b")
        re.compile(sec.fix_inline_flags(r"x: ((?i)\S*(?:python|-)\S*)"))

    def test_evidence_path_becomes_any_display_name(self):
        self.assertEqual(sec.generalize_path(r"\s+\S+\s+(?:OS|GZIP):.*evidences[\\/](\S+)\s+x"),
                         r"\s+\S+\s+" + sec.GENERIC_PATH + r"\s+x")
        self.assertEqual(sec.generalize_path(r"(t).*?evidences[\\/](\S+).*?x"),
                         r"(t).*?" + sec.GENERIC_PATH + r".*?x")
        self.assertEqual(sec.generalize_path(r"(?:OS|GZIP):[^\n]*?evidences[\\/](\S+)"), sec.GENERIC_PATH)

    def test_required_literals(self):
        self.assertEqual(set(sec.required_literals(r"(\d+)code:\s+404\b((?i)Xyz)")), {"code:", "404", "xyz"})
        # an alternation, an optional or a lookahead part is never required
        self.assertEqual(sec.required_literals(r"abcd|efgh"), ())
        self.assertEqual(set(sec.required_literals(r"(?:abcd)? (?!wxyz)efgh")), {"efgh"})
        self.assertEqual(set(sec.required_literals(r"https?://x\?p=5")), {"http", "://x?p=5"})
        self.assertEqual(set(sec.required_literals(r"code:\s*(200)\b(?:\s+user_agent:\s*(.+))?")),
                         {"code:", "200"})
        self.assertEqual(set(sec.required_literals(r"(?:abcd){0,2}(?:efgh){1,}(ijkl)*")), {"efgh"})

    def test_rce_tag(self):
        self.assertEqual(sec.rce_tag("http_request: GET /a.php?cmd=cat+/etc/passwd HTTP/1.1 from: 1.2.3.4"),
                         ' [RCE: "cmd=cat /etc/passwd"]')
        self.assertEqual(sec.rce_tag("http_request: GET /a.php?c=whoami%20-a HTTP/1.1"), ' [RCE: "c=whoami -a"]')
        # a bare keyword (no argument) and a longer word are not commands
        self.assertEqual(sec.rce_tag("http_request: GET /a.php?cmd=ls HTTP/1.1"), "")
        self.assertEqual(sec.rce_tag("http_request: GET /a.php?q=lsof+x HTTP/1.1"), "")
        self.assertEqual(sec.rce_tag("http_request: GET /index.html HTTP/1.1"), "")


class SecAdapterTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "rules" / "sec").mkdir(parents=True)
        (root / "rules" / "sec" / "test.conf").write_text(CONF, encoding="utf-8")
        cls.csv = root / "log.csv"
        with open(cls.csv, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            writer.writerows(ROWS)
        set_rules_root(str(root / "rules"))
        messages = []
        cls.rules = pipeline.load_rules("sec", log=messages.append)
        cls.messages = messages
        low = pipeline.build_low_timeline(str(cls.csv), decode=False)
        cls.events = {e.id: e for e in pipeline.detect(low, cls.rules).events}

    @classmethod
    def tearDownClass(cls):
        set_rules_root(None)
        cls.tmp.cleanup()

    def test_rules_loaded(self):
        # 3 Single + 1 pair; the counting rule of the pair and Calendar are not rules
        self.assertEqual(len(self.rules), 4)
        self.assertEqual([r.rule_file for r in self.rules],
                         ["sec/test.conf#L3", "sec/test.conf#L9", "sec/test.conf#L15", "sec/test.conf#L21"])
        self.assertTrue(any("type Calendar not supported" in m for m in self.messages))
        dirb = self.rules[0]
        self.assertEqual((dirb.title, dirb.category, dirb.level, dirb.source),
                         ("Apache single 404", "RECON", "medium", "sec"))
        self.assertEqual(self.rules[1].level, "high")
        pair = self.rules[3]
        self.assertEqual((pair.title, pair.category), ("webshell upload sequences detected", "RECON"))

    def type_of(self, line_id):
        return self.events[line_id].type

    def test_any_display_name(self):
        self.assertEqual(self.type_of(1), "Apache single 404")
        self.assertEqual(self.type_of(2), "Apache single 404")

    def test_pair_same_ip_within_window(self):
        self.assertEqual(self.type_of(3), "webshell upload sequences detected")
        self.assertEqual(self.type_of(4), "webshell upload sequences detected")
        self.assertEqual(self.type_of(5), pipeline.UNRECOGNIZED)
        self.assertEqual(self.type_of(6), pipeline.UNRECOGNIZED)

    def test_rce_and_inline_flag(self):
        self.assertEqual(self.type_of(7), "RCE tag")
        self.assertEqual(self.type_of(8), "Suspicious POST")
        self.assertEqual(self.type_of(9), pipeline.UNRECOGNIZED)

    def test_candidates_and_keys(self):
        event = self.events[7]
        self.assertEqual(event.type_candidate,
                         {"sec/test.conf#L9": {"type": "RCE tag", "source": "sec", "level": "high"}})
        self.assertEqual(event.keys.get("Source_IP"), "10.0.0.4")


if __name__ == "__main__":
    unittest.main()
