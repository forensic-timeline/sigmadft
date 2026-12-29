# tests/detection/test_crs_adapter.py

"""OWASP CRS adapter (sigmadft/analyses/detection/adapters/crs.py): SecLang rules used
with -s crs. The rules here are written for the test.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import base64
import csv
import tempfile
import unittest
from pathlib import Path

from sigmadft import pipeline
from sigmadft.analyses.detection.adapters.base import set_rules_root
from sigmadft.analyses.detection.adapters.crs import TRANSFORMATIONS, compile_operator, python_regex

HEADER = ["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"]


def web(uri, ua="Mozilla/5.0", referer=""):
    referer = f" referer: {referer}" if referer else ""
    return (f"http_request: GET {uri} HTTP/1.1 from: 10.0.0.1 code: 200{referer} user_agent: {ua}",
            "text/apache_access", "OS:/var/log/apache2/access.log")


PAYLOAD = base64.b64encode(b'["cat", "/etc/passwd"]').decode()
# (row, ids of the rules that match)
ROWS = [
    (web("/index.html?id=1"), set()),
    (web("/a?id=1%20UNION%20SELECT%202"), {"1"}),
    (web("/a?id=1+union+select+2"), {"1"}),
    (web("/union%20select"), {"8"}),                      # the path is decoded, but is not an argument
    (web("/a?union%20select=1"), {"1"}),                  # name of an argument
    (web("/a", ua="sqlmap/1.5"), {"2"}),
    (web("/a?q=sqlmap"), set()),                          # not the User-Agent
    (web("/a?f=%252Fetc%252Fpasswd"), {"3"}),             # encoded twice, phrase from the .data file
    (web("/a?x=select%20user()"), {"4"}),                 # chain on MATCHED_VARS
    (web("/a?x=select&y=user()"), set()),                 # in two arguments: not the matched one
    (web("/a?x=user()%20exec%20z"), set()),               # chain on the stored text: not after exec
    (web("/a?x=exec%20user("), {"5"}),
    (web("/a", referer="http://x/evil"), {"6"}),
    (web("/a", ua="evil"), set()),                        # the User-Agent is excluded from rule 6
    (web("/a?list=a b c"), {"7"}),                        # Plaso wrote the commas as spaces
    (web(f"/a?wp_meta={PAYLOAD}"), {"3"}),                # payload decoded by -d
    (("[app  pid: 1] GET /a?id=1 union select", "text/syslog_traditional", "OS:/var/log/syslog"), set()),
]

RULES = r"""
# SecRule ARGS "@rx commented" "id:99,tag:'paranoia-level/1'"
SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 1" "id:11,phase:1,pass,skipAfter:END"
SecRule REQUEST_COOKIES|ARGS_NAMES|ARGS|XML:/* "@rx (?i)union\s+select" \
    "id:1,\
    phase:2,\
    t:none,t:urlDecodeUni,\
    msg:'SQL Injection, \'union\'',\
    tag:'attack-sqli',\
    tag:'paranoia-level/1',\
    severity:'CRITICAL',\
    setvar:'tx.score=+%{tx.critical_anomaly_score}'"
SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto" \
    "id:2,t:none,msg:'Scanner',tag:'attack-reputation-scanner',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule ARGS "@pmFromFile files.data" \
    "id:3,t:none,t:urlDecodeUni,msg:'File',tag:'attack-lfi',tag:'paranoia-level/1',severity:'WARNING'"
SecRule ARGS "@rx select" \
    "id:4,t:none,msg:'Chain',tag:'attack-sqli',tag:'paranoia-level/1',severity:'NOTICE',chain"
    SecRule MATCHED_VARS "@pm ( )" "t:none"
SecRule ARGS "@rx exec.*" \
    "id:5,t:none,msg:'Stored',tag:'paranoia-level/1',severity:'CRITICAL',\
    setvar:'tx.5_rest_%{matched_var_name}=%{tx.0}',chain"
    SecRule TX:/^5_rest_/ "@rx user\(" "t:none"
SecRule REQUEST_HEADERS|!REQUEST_HEADERS:User-Agent "@rx evil$" "id:6,msg:'Referer',tag:'paranoia-level/1'"
SecRule QUERY_STRING "@rx a,b,c" "id:7,msg:'Commas',tag:'paranoia-level/1'"
SecRule REQUEST_FILENAME "@rx union select" "id:8,msg:'Path',tag:'paranoia-level/1'"
SecRule ARGS "@rx ." "id:20,msg:'Strict',tag:'paranoia-level/3'"
SecRule ARGS "@detectSQLi" "id:21,msg:'Library',tag:'paranoia-level/1'"
SecRule REQUEST_BODY|FILES|REQUEST_HEADERS:X-Filename "@rx ." "id:22,msg:'Body',tag:'paranoia-level/1'"
SecRule ARGS "@pmFromFile missing.data" "id:23,msg:'No file',tag:'paranoia-level/1'"
SecMarker "END"
"""


class CrsAdapterTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        folder = root / "rules" / "coreruleset"
        folder.mkdir(parents=True)
        (folder / "a.conf").write_text(RULES, encoding="utf-8")
        (folder / "files.data").write_text("# comment\n\netc/passwd\n", encoding="utf-8")
        with open(root / "log.csv", "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            for i, ((message, parser, path), _) in enumerate(ROWS):
                writer.writerow([f"2022-01-15T08:00:{i:02d}.000000+00:00", "Recorded Time", "LOG", "Log",
                                 message, parser, path, "-"])
        set_rules_root(str(root / "rules"))
        cls.log = []
        cls.rules = pipeline.load_rules("crs", log=cls.log.append)
        cls.all_rules = pipeline.load_rules("all")
        low = pipeline.build_low_timeline(str(root / "log.csv"), decode=True)
        cls.events = {e.id: e for e in pipeline.detect(low, cls.rules).events}

    @classmethod
    def tearDownClass(cls):
        set_rules_root(None)
        cls.tmp.cleanup()

    def test_matches(self):
        for i, (row, expected) in enumerate(ROWS, 1):
            candidates = self.events[i].type_candidate
            found = {k.split("#")[1] for k in candidates} if isinstance(candidates, dict) else set()
            with self.subTest(message=row[0]):
                self.assertEqual(found, expected)

    def test_output(self):
        event = self.events[2]
        self.assertEqual(event.type_candidate, {"coreruleset/a.conf#1": {
            "type": "SQL Injection, 'union'", "source": "crs", "level": "high"}})
        self.assertEqual(event.type, "SQL Injection, 'union'")
        self.assertEqual(event.description, "SQL Injection, 'union' (CRS rule 1, severity CRITICAL)")
        self.assertEqual(event.category, "attack-sqli")
        self.assertEqual(event.keys.get("Source_IP"), "10.0.0.1")

    def test_levels(self):
        levels = {r.id: r.level for r in self.rules}
        self.assertEqual([levels[f"crs:{i}"] for i in (1, 2, 3, 4)], ["high", "medium", "medium", "low"])

    def test_loaded_and_skipped(self):
        self.assertEqual({r.id for r in self.rules}, {f"crs:{i}" for i in range(1, 9)})
        log = "\n".join(self.log)
        for text in ("1 rules of paranoia level 2 to 4 skipped", "rule 21 skipped: @detectSQLi needs libinjection",
                     "access log does not have: 22", "rule 23 skipped: "):
            self.assertIn(text, log)
        self.assertEqual(self.all_rules, [])   # -s all does not include it

    def test_transformations(self):
        for name, text, expected in (
                ("urlDecodeUni", "%u0027%27+%zz%uff1c", "'' %zz<"),
                ("utf8toUnicode", "\xe2\x80\xa8a\xff", "%u2028a\xff"),
                ("htmlEntityDecode", "&lt;&#x61;&#98&amp;x", "<ab&x"),
                ("jsDecode", r"\x41\u0042\103\n\q", "ABC\nq"),
                ("cssDecode", r"\61 b\zc", "abzc"),
                ("base64Decode", "PHNjcmlwdD4", "<script>"),
                ("cmdLine", r"""C^at ,; "/etc" /x""", "cat/etc/x"),
                ("normalizePath", "/a/./b//../../../c/", "/c/"),
                ("normalizePath", "../a/../../b", "../../b"),
                ("normalizePathWin", r"a\b\..\c", "a/c"),
                ("replaceComments", "a/*b*/c/*d", "a c "),
                ("removeCommentsChar", "a/*b--c#", "abc")):
            with self.subTest(name=name, text=text):
                self.assertEqual(TRANSFORMATIONS[name](text), expected)

    def test_regex(self):
        self.assertEqual(python_regex(r"[^]$\]]\x{bc}\$a$"), r"[^]$\]]\xbc\$a\Z")
        operator = compile_operator("@rx a$", Path("."))
        self.assertIsNone(operator("a\n"))
        self.assertEqual(operator("ba"), "a")


if __name__ == "__main__":
    unittest.main()
