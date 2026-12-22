# tests/detection/test_wazuh_adapter.py

"""Wazuh adapter (sigmadft/analyses/detection/adapters/wazuh.py): Wazuh 4 XML and
Wazuh 5 YAML rules used with -s wazuh. The rules here are written for the test.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import csv
import tempfile
import unittest
from pathlib import Path

from sigmadft import pipeline
from sigmadft.analyses.detection.adapters.base import set_rules_root
from sigmadft.analyses.detection.adapters.wazuh import compile_pattern, level_name

HEADER = ["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"]
BROWSER = "Mozilla/5.0"


def web(uri, code=200, ua=BROWSER):
    return (f"http_request: GET {uri} HTTP/1.1 from: 10.0.0.1 code: {code} user_agent: {ua}",
            "text/apache_access", "OS:/var/log/apache2/access.log")


def syslog(message):
    return message, "text/syslog_traditional", "OS:/var/log/auth.log"


NONE = pipeline.UNRECOGNIZED
# (row, expected type)
ROWS = [
    (syslog("[sshd  pid: 1] Failed password for root from 10.0.0.2 port 1 ssh2"), "sshd: failed."),
    (syslog("[sshd] [1]: Failed password for invalid user bob from 10.0.0.2 port 1"), "sshd: invalid user."),
    (syslog("[sshd  pid: 1] Server listening on :: port 22."), NONE),              # only the noalert parent
    (syslog("[app  pid: 1] Failed password for root"), "Bad word."),               # not sshd
    (syslog("[app  pid: 1] an ERROR that is known"), NONE),                        # child of level 0
    (syslog("[sshd  pid: 1] pam_unix(sshd:session): session opened for user mail by (uid=0)"), "System user."),
    (syslog("[sshd  pid: 1] pam_unix(sshd:session): session opened for user bob by (uid=0)"), "PAM opened."),
    (syslog("host1 [sudo  pid: 1]   bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"), "sudo to root."),
    (syslog("Cron ran: echo failed for user: root pid: 7"), "Cron command."),
    (web("/index.html"), NONE),                                                    # simple request, level 0
    (web("/a.php?x=1"), NONE),                                                     # level 0 parent
    (web("/missing", 404), "Web 400 error."),
    (web("/missing.png", 404), NONE),                                              # ignored extension
    (web("/a.php?id=1%20UNION%20select", 404), "SQL injection."),                  # higher level first
    (web("/a.php?id=1%20union%20select"), "SQL injection, code 200."),             # child of the attack
    (web("/index.html", ua="ZmEu"), "Bad agent."),
    (("status installed bash:amd64 5.0", "text/dpkg", "OS:/var/log/dpkg.log"), "Package installed."),
    (("install bash:amd64 <none> 5.0", "text/dpkg", "OS:/var/log/dpkg.log"), NONE),
    (("/var/log/error Type: file", "filestat", "OS:/var/log/error"), NONE),        # not a log line
]

SYSLOG_XML = r"""
<!-- <rule id="9" level="9"><description>Commented out.</description></rule> -->
<var name="BAD">error|failed </var>
<var name="BAD_USERS">^mail$|^www$</var>
<group name="syslog,errors,">
  <rule id="1002" level="2"><match>$BAD</match><description>Bad word.</description></rule>
  <rule id="1009" level="0"><if_sid>1002</if_sid><match>is known|</match>
    <match>is expected</match><description>Known.</description></rule>
  <rule id="1010" level="3"><program_name>^cron$</program_name><regex>^\(\w+\) CMD \(\.+\)$</regex>
    <description>Cron command.</description></rule>
</group>
<group name="syslog,sshd,">
  <rule id="5700" level="0" noalert="1"><decoded_as>sshd</decoded_as><description>Parent.</description></rule>
  <rule id="5716" level="5"><if_sid>5700</if_sid><match>^Failed</match>
    <description>sshd: </description><description>failed.</description>
    <mitre><id>T1110</id></mitre><group>authentication_failed,</group></rule>
  <rule id="5710" level="10"><if_sid>5700</if_sid><match>invalid user</match>
    <description>sshd: invalid user.</description></rule>
  <rule id="5712" level="10" frequency="8" timeframe="120"><if_matched_sid>5710</if_matched_sid>
    <same_source_ip /><description>Brute force.</description></rule>
  <rule id="5500" level="0" noalert="1"><decoded_as>pam</decoded_as><description>Parent.</description></rule>
  <rule id="5501" level="3"><if_sid>5500</if_sid><match>session opened</match>
    <description>PAM opened.</description><group>authentication_success,</group></rule>
  <rule id="5400" level="0" noalert="1"><decoded_as>sudo</decoded_as><description>Parent.</description></rule>
  <rule id="5402" level="3"><if_sid>5400</if_sid><regex> ; USER=root ; COMMAND=| ; TSID=\S+ ;</regex>
    <description>sudo to root.</description></rule>
  <rule id="2900" level="0"><decoded_as>dpkg-decoder</decoded_as><description>dpkg.</description></rule>
  <rule id="2902" level="7"><if_sid>2900</if_sid><field name="dpkg_status">^status installed$</field>
    <description>Package installed.</description></rule>
  <rule id="6000" level="5"><if_sid>99999</if_sid><description>No parent.</description></rule>
  <rule id="6001" level="5"><time>6 pm - 8 am</time><description>Time.</description></rule>
</group>
"""

WEB_XML = r"""
<group name="web,accesslog,">
  <rule id="31100" level="0"><category>web-log</category><description>Parent.</description></rule>
  <rule id="31108" level="0"><if_sid>31100</if_sid><id>^2|^3</id>
    <compiled_rule>is_simple_http_request</compiled_rule><description>Simple.</description></rule>
  <rule id="31101" level="5"><if_sid>31100</if_sid><id>^4</id><description>Web 400 error.</description></rule>
  <rule id="31102" level="0"><if_sid>31101</if_sid><url>.jpg$|.png$</url><description>Ignored.</description></rule>
  <rule id="31103" level="7"><if_sid>31100,31108</if_sid><url>%20union%20</url>
    <description>SQL injection.</description></rule>
  <rule id="31106" level="6"><if_sid>31103</if_sid><id>^200</id>
    <description>SQL injection, code 200.</description></rule>
  <rule id="31109" level="6"><if_sid>31108</if_sid><match>"ZmEu"</match><description>Bad agent.</description></rule>
</group>
<group name="syslog,attacks,">
  <rule id="40101" level="12"><if_group>authentication_success</if_group><user>$USERS</user>
    <description>System user.</description></rule>
</group>
<var name="USERS">^mail$|^www$</var>
"""


class WazuhAdapterTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        folder = root / "rules" / "wazuh" / "v4"
        folder.mkdir(parents=True)
        (folder / "0010-syslog.xml").write_text(SYSLOG_XML, encoding="utf-8")
        (folder / "0020-web.xml").write_text(WEB_XML, encoding="utf-8")
        with open(root / "log.csv", "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            for i, ((message, parser, path), _) in enumerate(ROWS):
                writer.writerow([f"2022-01-15T08:00:{i:02d}.000000+00:00", "Recorded Time", "LOG", "Log",
                                 message, parser, path, "-"])
        set_rules_root(str(root / "rules"))
        cls.log = []
        cls.rules = pipeline.load_rules("wazuh", log=cls.log.append)
        cls.all_rules = pipeline.load_rules("all")
        low = pipeline.build_low_timeline(str(root / "log.csv"))
        cls.events = {e.id: e for e in pipeline.detect(low, cls.rules).events}

    @classmethod
    def tearDownClass(cls):
        set_rules_root(None)
        cls.tmp.cleanup()

    def test_types(self):
        for i, (row, expected) in enumerate(ROWS, 1):
            with self.subTest(message=row[0]):
                self.assertEqual(self.events[i].type, expected)

    def test_output(self):
        event = self.events[1]
        self.assertEqual(event.type_candidate, {"wazuh/v4/0010-syslog.xml#5716": {
            "type": "sshd: failed.", "source": "wazuh", "level": "low"}})
        self.assertEqual(event.description, "sshd: failed. (Wazuh rule 5716, level 5)")
        self.assertEqual(event.category, "sshd")
        self.assertEqual(event.keys.get("Source_IP"), "10.0.0.2")

    def test_loaded_and_skipped(self):
        # level 0 and noalert rules are in the tree but are not rules of their own
        self.assertEqual({r.id for r in self.rules}, {f"wazuh:{i}" for i in (
            1002, 1010, 5716, 5710, 5501, 5402, 2902, 31101, 31103, 31106, 31109, 40101)})
        log = "\n".join(self.log)
        for text in ("1 rules skipped, they need earlier lines (correlation, first time seen): 5712",
                     "rule 6000 skipped: parent rule not found",
                     "rule 6001 skipped: condition not supported: time"):
            self.assertIn(text, log)
        self.assertEqual(self.all_rules, [])

    def test_levels(self):
        self.assertEqual([level_name(n) for n in range(17)],
                         [None] + ["informational"] * 3 + ["low"] * 3 + ["medium"] * 3 + ["high"] * 4
                         + ["critical"] * 3)

    def test_patterns(self):
        for pattern, kind, text, expected in (
                ("^abc|xyz$", "osmatch", "ABC def", True),
                ("^abc|xyz$", "osmatch", "1abc xyz1", False),
                ("a.c", "osmatch", "abc", False),              # . is a plain character
                ("!abc", "osmatch", "abc", False),
                ("I/O error, dev", "osmatch", "I/O error  dev", True),   # Plaso: comma -> space
                (r"^port \d+$", "osregex", "port 22", True),
                (r"^port \d+$", "osregex", "port 22a", False),
                (r"[\d+]: a+b", "osregex", "x[12]: a+b", True),  # [ ] and a bare + are plain
                (r"a\.c", "osregex", "axc", True),
                (r"\(\)\s*{", "osregex", "() {", True),
                (r"\w+", "osregex", " - ", True),              # \w has - @ _
                (r"(?i)POST|get", "pcre2", "GET", True),
                ("get", "pcre2", "GET", False)):
            with self.subTest(pattern=pattern, text=text):
                self.assertEqual(compile_pattern(pattern, kind)(text), expected)
        with self.assertRaises(ValueError):
            compile_pattern(r"\q", "osregex")


V5_ROWS = [
    syslog("[useradd  pid: 1] new user: name=bob  UID=1004  GID=1004"),              # 1
    syslog("[useradd  pid: 1] New user: name=bob"),                                  # 2 other case
    syslog("[app  pid: 1] a new user: name=bob"),                                    # 3 not at the start
    syslog("host1 [sudo  pid: 1] bob : TTY=pts/0 ; COMMAND=/bin/ls"),                # 4
    web("/search?q=needle"),                                                         # 5
    web("/needle", ua="needle"),                                                     # 6 in other fields
    web("/broken", code=503),                                                        # 7
    ("new user", "filestat", "OS:/new user"),                                        # 8 not a log line
]
# name -> (level, logsource, title, detection)
V5_RULES = {
    "user": ("medium", "{product: linux, service: useradd}", "New user",
             "{s: {'message|startswith': [new user, new account]}, condition: s}"),
    "useradd": ("low", "{product: linux}", "useradd ran",
                "{s: {process.name: useradd}, f: {'message|contains': 'name=bob, UID'}, condition: s and f}"),
    "sudo": ("low", "{product: linux}", "Sudo",
             "{s: {process.name: sudo, 'message|re': 'COMMAND=/bin/[a-z]+$'}, condition: s}"),
    "query": ("low", "{product: apache, category: webserver}", "Needle from {{ source.ip }}",
              "{s: {'url.query|contains': needle, 'source.ip|cidr': 10.0.0.0/8}, condition: s}"),
    "status": ("high", "{product: apache}", "Server error",
               "{s: {'http.response.status_code|gte': 500, 'http.request.referrer|exists': false}, condition: s}"),
    "not": ("low", "{product: linux}", "Not a log", "{s: {'message|exists': true}, condition: not s}"),
    "keyword": ("low", "{product: linux}", "Keyword", "{keywords: [useradd, name=bob], condition: keywords}"),
    "decoder": ("low", "{product: linux}", "Needs a decoder", "{s: {event.action: x}, condition: s}"),
    "modifier": ("low", "{product: linux}", "Modifier", "{s: {'message|nope': x}, condition: s}"),
}


class Wazuh5RulesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        folder = root / "rules" / "wazuh" / "v5"
        folder.mkdir(parents=True)
        for name, (level, logsource, title, detection) in V5_RULES.items():
            (folder / f"{name}.yaml").write_text(
                f"id: 3b0b5c0e-6f0e-4d0c-9a53-0d6a5a2f1c01\nstatus: test\nlevel: {level}\n"
                f"logsource: {logsource}\ndetection: {detection}\nmetadata: {{title: \"{title}\"}}\n",
                encoding="utf-8")
        text = (folder / "not.yaml").read_text(encoding="utf-8")
        (folder / "disabled.yml").write_text(text + "enabled: false\n", encoding="utf-8")
        (folder / "no_level.yml").write_text(text.replace("level: low\n", ""), encoding="utf-8")
        (folder.parent / "v4.xml").write_text(
            '<group name="syslog,"><rule id="5902" level="8"><match>^new user</match>'
            "<description>New user (4).</description></rule></group>", encoding="utf-8")
        with open(root / "log.csv", "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            for i, (message, parser, path) in enumerate(V5_ROWS):
                writer.writerow([f"2022-01-15T08:00:{i:02d}.000000+00:00", "Recorded Time", "LOG", "Log",
                                 message, parser, path, "-"])
        set_rules_root(str(root / "rules"))
        cls.log = []
        rules = pipeline.load_rules("wazuh", log=cls.log.append)
        low = pipeline.build_low_timeline(str(root / "log.csv"))
        cls.events = {e.id: e for e in pipeline.detect(low, rules).events}

    @classmethod
    def tearDownClass(cls):
        set_rules_root(None)
        cls.tmp.cleanup()

    def test_matches(self):
        expected = [
            {"New user (4).", "New user", "useradd ran", "Keyword"},   # both versions, independently
            {"New user (4).", "Keyword"},                              # Wazuh 4 ignores case, Wazuh 5 does not
            set(), {"Sudo"}, {"Needle from"}, set(), {"Server error"}, set()]
        for i, types in enumerate(expected, 1):
            candidates = self.events[i].type_candidate
            found = {c["type"] for c in candidates.values()} if isinstance(candidates, dict) else set()
            with self.subTest(message=V5_ROWS[i - 1][0]):
                self.assertEqual(found, types)

    def test_output(self):
        self.assertEqual(self.events[1].type_candidate["wazuh/v5/user.yaml"],
                         {"type": "New user", "source": "wazuh", "level": "medium"})

    def test_skipped(self):
        log = "\n".join(self.log)
        for name, reason in (("decoder.yaml", "field not available in a Plaso line: event.action"),
                             ("modifier.yaml", ""), ("disabled.yml", "the rule is disabled"),
                             ("no_level.yml", "required field missing: level")):
            self.assertIn(f"{name} skipped: {reason}", log)


if __name__ == "__main__":
    unittest.main()
