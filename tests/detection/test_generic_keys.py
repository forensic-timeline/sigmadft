# tests/detection/test_generic_keys.py

"""Generic keys (sigmadft/analyses/detection/generic_keys.py): an atlas rule without
high_level_event.keys gets the keys of the kind of log line (syslog: Process, PID,
Message; web: the web profile; other lines: Message), so a new rule needs no new
extractor function.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import csv
import tempfile
import textwrap
import unittest
from pathlib import Path

from sigmadft import pipeline
from sigmadft.analyses.detection.adapters.base import set_rules_root
from sigmadft.analyses.detection.extractors import Utils
from sigmadft.core.events import LowLevelEvent

HEADER = ["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"]

ROWS = [
    ["2022-01-15T06:28:52.000000+00:00", "Content Modification Time", "LOG", "Log File",
     "[systemd-timesyncd  pid: 4706] Synchronized to time server 91.189.91.157:123 (ntp.ubuntu.com).",
     "text/syslog_traditional", "OS:/var/log/syslog.5", "-"],
    ["2025-04-02T17:28:59.398530+00:00", "Content Modification Time", "LOG", "Systemd journal",
     "kuncen [systemd-timesyncd  pid: 644] Contacted time server 185.125.190.57:123 (ntp.ubuntu.com).",
     "systemd_journal", "EXT:/var/log/journal/system.journal", "-"],
    ["2022-01-15T06:28:51.000000+00:00", "Content Modification Time", "LOG", "Log File",
     "[kernel] [80979.990289] systemd-timesyncd[1]: time server test line",
     "text/syslog_traditional", "OS:/var/log/syslog.5", "-"],
    ["2022-01-15T06:20:26.000000+00:00", "Recorded Time", "LOG", "Apache Access Log",
     "http_request: GET /time-server HTTP/1.1 from: 10.35.35.202 code: 200 user_agent: curl/7.58.0",
     "text/apache_access", "OS:/var/log/apache2/access.log", "-"],
    ["2022-01-15T06:20:27.000000+00:00", "Content Modification Time", "FILE", "File stat",
     "/etc/time-server.conf Type: file", "fs/stat", "OS:/etc/time-server.conf", "-"],
]

RULE = textwrap.dedent("""\
    title: Test Generic Keys
    id: 00000000-0000-4000-8000-000000000001
    status: test
    description: A rule without keys
    logsource:
      product: linux
    detection:
      keywords:
        '|re':
          - '(?i)time.server'
      condition: keywords
    level: informational
    category: Test
    high_level_event:
      type: Test Generic Keys
      description: "{keys[Process]} (pid {keys[PID]}): {keys[Message]}"
    """)


def event(message, parser="text/syslog"):
    ev = LowLevelEvent()
    ev.evidence = message
    ev.plugin = f"LOG-Log File-{parser}"
    return ev


class GenericSyslogExtractorTest(unittest.TestCase):
    """The three generic syslog extractors."""

    def check(self, message, process, pid, text):
        ev = event(message)
        self.assertEqual(Utils.extract_syslog_process(ev), process)
        self.assertEqual(Utils.extract_syslog_pid(ev), pid)
        self.assertEqual(Utils.extract_syslog_message(ev), text)

    def testSyslog(self):
        self.check("[CRON  pid: 1234] (root) CMD (run-parts)", "CRON", "1234", "(root) CMD (run-parts)")

    def testJournal(self):
        self.check("kuncen [dbus-daemon  pid: 2234] [session uid=1000 pid=2234] Reloaded configuration",
                   "dbus-daemon", "2234", "[session uid=1000 pid=2234] Reloaded configuration")

    def testBracketPid(self):
        self.check("[postfix/qmgr] [2381]: 3F2A41C0E5: removed", "postfix/qmgr", "2381", "3F2A41C0E5: removed")

    def testKernel(self):
        self.check("[kernel] [69551.694350] systemd[1]: Detected architecture x86-64.",
                   "systemd", "1", "Detected architecture x86-64.")
        self.check("[kernel] [    0.000000] Linux version 5.4.0", "kernel", "", "Linux version 5.4.0")

    def testOther(self):
        self.check("/etc/passwd Type: file", "", "", "/etc/passwd Type: file")


class AtlasRuleWithoutKeysTest(unittest.TestCase):
    """An atlas rule without keys, run through the pipeline."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "atlas" / "rules").mkdir(parents=True)
        (root / "atlas" / "rules" / "test_generic_keys.yml").write_text(RULE, encoding="utf-8")
        data = root / "test.csv"
        with open(data, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            writer.writerows(ROWS)
        set_rules_root(str(root))
        try:
            rules = pipeline.load_rules("atlas")
            merged = pipeline.detect(pipeline.build_low_timeline(str(data), decode=False), rules)
        finally:
            set_rules_root(None)
        cls.rows = {row["id"]: row for row in pipeline.timeline_rows(merged).values()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def testAllLinesRecognized(self):
        self.assertEqual(sorted(self.rows), [1, 2, 3, 4, 5])
        self.assertTrue(all(row["type"] == "Test Generic Keys" for row in self.rows.values()))

    def testSyslogKeys(self):
        row = self.rows[1]
        self.assertEqual(row["keys"], {"Process": "systemd-timesyncd", "PID": "4706",
                                       "Message": "Synchronized to time server 91.189.91.157:123 (ntp.ubuntu.com)."})
        self.assertEqual(row["description"],
                         "systemd-timesyncd (pid 4706): Synchronized to time server 91.189.91.157:123 (ntp.ubuntu.com).")
        self.assertEqual(self.rows[2]["keys"]["Process"], "systemd-timesyncd")
        self.assertEqual(self.rows[3]["keys"]["PID"], "1")

    def testWebKeys(self):
        keys = self.rows[4]["keys"]
        self.assertEqual(set(keys), {"Request_URI", "HTTP_Method", "Source_IP", "Response_Code", "User_Agent"})
        self.assertEqual(keys["Source_IP"], "10.35.35.202")

    def testOtherKeys(self):
        self.assertEqual(self.rows[5]["keys"], {"Message": "/etc/time-server.conf Type: file"})


if __name__ == "__main__":
    unittest.main()
