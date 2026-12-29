# src/sigmadft/analyses/detection/adapters/crs.py

"""Adapter for the OWASP CRS (rules-anomaly/coreruleset/*.conf, -s crs).

The CRS (https://github.com/coreruleset/coreruleset, Apache License 2.0) is a set of
web attack rules for a web application firewall, written in SecLang:
https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)

Only web access log lines are matched. The request is put together again from the
Plaso message, and a rule sees the parts a log line has: the request line, the path
and the arguments (URL-decoded, as in ModSecurity), the query string, the User-Agent
and the Referer. Cookies, other headers, the request body and uploaded files are not
in an access log. With -d the decoded payload is one more argument.

No anomaly score: every rule that matches a line marks it.

Text is handled as ModSecurity does, as bytes: a string here has one character (0-255)
per byte (UTF-8 bytes read as latin-1).

Skipped with a warning: rules of paranoia level 2 to 4 (many false positives), rules
that need libinjection (@detectSQLi, @detectXSS), rules that only look at parts an
access log does not have, and rules with something not supported here.
"""

import binascii
import re
import warnings as python_warnings
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Tuple

from sigmadft.analyses.detection.adapters.base import RuleAdapter
from sigmadft.analyses.detection.adapters.sigma import is_web_event
from sigmadft.analyses.detection.generic_keys import select_generic_keys
from sigmadft.analyses.detection.rule import DetectionDefinition, Rule

# The matched text of a value (%{TX.0} of ModSecurity), None if it does not match
Operator = Callable[[str], Optional[str]]

LEVELS = {"EMERGENCY": "high", "ALERT": "high", "CRITICAL": "high",
          "ERROR": "medium", "WARNING": "medium", "NOTICE": "low"}
# A scan is not an exploit: medium at most, like RECON of the SEC rules
_SCANNER_TAG = "attack-reputation-scanner"


# ----------------------------------------------------------------------
# Transformations (t:...), after ModSecurity v2 (re_tfns.c, msc_util.c)

def _code_point(code: int) -> str:
    """A code point as one byte; full width ASCII (U+FF01-FF5E) as its ASCII character."""
    return chr((code & 0xFF) + 0x20 if 0xFF01 <= code <= 0xFF5E else code & 0xFF)


_URL_RE = re.compile(r"%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})|\+")
_ARGUMENT_RE = re.compile(r"%([0-9a-fA-F]{2})|\+")


def _url_decode_uni(text: str) -> str:
    if "%" not in text and "+" not in text:
        return text
    return _URL_RE.sub(lambda m: _code_point(int(m[1], 16)) if m[1]
                       else chr(int(m[2], 16)) if m[2] else " ", text)


def _url_decode(text: str) -> str:
    """Also how ARGS are decoded before any transformation: %uXXXX stays as it is."""
    return _ARGUMENT_RE.sub(lambda m: chr(int(m[1], 16)) if m[1] else " ", text)


_UTF8_RE = re.compile("[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}")


def _utf8_to_unicode(text: str) -> str:
    def replace(match):
        try:
            return f"%u{ord(match[0].encode('latin-1').decode('utf-8')):04x}"
        except UnicodeDecodeError:
            return match[0]
    return text if text.isascii() else _UTF8_RE.sub(replace, text)


_HTML_RE = re.compile(r"&(?:#[xX]([0-9a-fA-F]+)|#([0-9]+)|(quot|amp|lt|gt|nbsp));?", re.IGNORECASE)
_HTML_NAMES = {"quot": '"', "amp": "&", "lt": "<", "gt": ">", "nbsp": "\xa0"}


def _html_entity_decode(text: str) -> str:
    if "&" not in text:
        return text
    return _HTML_RE.sub(lambda m: chr(int(m[1], 16) & 0xFF) if m[1]
                        else chr(int(m[2][-9:]) & 0xFF) if m[2] else _HTML_NAMES[m[3].lower()], text)


_JS_RE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-3][0-7]{0,2}|[4-7][0-7]?)|(.))", re.DOTALL)
_JS_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def _js_decode(text: str) -> str:
    if "\\" not in text:
        return text
    return _JS_RE.sub(lambda m: _code_point(int(m[1], 16)) if m[1] else chr(int(m[2], 16)) if m[2]
                      else chr(int(m[3], 8)) if m[3] else _JS_ESCAPES.get(m[4], m[4]), text)


_CSS_RE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})[ \t\n\r\f\v]?|\n|(.)|$)", re.DOTALL)


def _css_decode(text: str) -> str:
    if "\\" not in text:
        return text
    return _CSS_RE.sub(lambda m: _code_point(int(m[1], 16)) if m[1] else m[2] or "", text)


_BASE64_RE = re.compile(r"[A-Za-z0-9+/]*")


def _base64_decode(text: str) -> str:
    """Decodes up to the first character that is not base64."""
    body = _BASE64_RE.match(text)[0]
    if len(body) % 4 == 1:
        body = body[:-1]
    return binascii.a2b_base64(body + "=" * (-len(body) % 4)).decode("latin-1")


def _cmd_line(text: str) -> str:
    text = re.sub(r"""[\\"'^]""", "", text)
    text = re.sub(r"[\s,;]+", " ", text, flags=re.ASCII)
    return re.sub(r" (?=[/(])", "", text).lower()


def _normalize_path(text: str) -> str:
    """Without //, /./ and dir/../ ; a relative ../ with nothing before it stays."""
    if "//" not in text and "." not in text:
        return text
    absolute, names, parts = text.startswith("/"), text.split("/"), []
    for name in names:
        if name in ("", "."):
            continue
        if name == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif name != ".." or not absolute:
            parts.append(name)
    path = ("/" if absolute else "") + "/".join(parts)
    return path + "/" if parts and names[-1] in ("", ".", "..") else path


_COMMENT_RE = re.compile(r"/\*.*?(?:\*/|\Z)", re.DOTALL)
_COMMENT_CHARS_RE = re.compile(r"/\*|\*/|--|#")
_SPACE_RE = re.compile(r"[\s\xa0]+", re.ASCII)

TRANSFORMATIONS: Dict[str, Callable[[str], str]] = {
    "lowercase": str.lower,
    "urlDecode": _url_decode,
    "urlDecodeUni": _url_decode_uni,
    "utf8toUnicode": _utf8_to_unicode,
    "htmlEntityDecode": _html_entity_decode,
    "jsDecode": _js_decode,
    "cssDecode": _css_decode,
    "base64Decode": _base64_decode,
    "cmdLine": _cmd_line,
    "normalizePath": _normalize_path,
    "normalizePathWin": lambda text: _normalize_path(text.replace("\\", "/")),
    "removeNulls": lambda text: text.replace("\0", ""),
    "removeWhitespace": lambda text: _SPACE_RE.sub("", text),
    "compressWhitespace": lambda text: _SPACE_RE.sub(" ", text),
    "replaceComments": lambda text: _COMMENT_RE.sub(" ", text),
    "removeCommentsChar": lambda text: _COMMENT_CHARS_RE.sub("", text),
}


# ----------------------------------------------------------------------
# Operators

_WIDE_HEX_RE = re.compile(r"\\x\{([0-9a-fA-F]{1,2})\}")


def python_regex(pattern: str) -> str:
    r"""A PCRE pattern of the CRS for Python: \x{bc} -> \xbc, and $ only matches at
    the very end (ModSecurity sets PCRE_DOLLAR_ENDONLY)."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            wide = _WIDE_HEX_RE.match(pattern, i)
            out.append(f"\\x{int(wide[1], 16):02x}" if wide else pattern[i:i + 2])
            i = wide.end() if wide else i + 2
            continue
        if in_class:
            if pattern.startswith("[:", i):
                raise ValueError("POSIX character class not supported")
            in_class = char != "]"
        elif char == "[":
            in_class = True
            # A ] right after [ or [^ is a plain character
            char = re.match(r"\[\^?\]?", pattern[i:])[0]
            i += len(char) - 1
        elif char == "$":
            char = r"\Z"
        out.append(char)
        i += 1
    return "".join(out)


def _phrases(phrases: List[str]) -> Operator:
    phrases = [p.lower() for p in dict.fromkeys(phrases)]

    def test(text: str) -> Optional[str]:
        lowered = text.lower()
        return next((p for p in phrases if p in lowered), None)
    return test


def compile_operator(text: str, folder: Path) -> Operator:
    name, _, argument = text.partition(" ") if text.startswith("@") else ("@rx", "", text)
    if name == "@rx":
        with python_warnings.catch_warnings():
            python_warnings.simplefilter("ignore", FutureWarning)   # "[[" in a class
            regex = re.compile(python_regex(argument), re.DOTALL | re.ASCII)

        def search(value: str) -> Optional[str]:
            match = regex.search(value)
            return match[0] if match else None
        return search
    if name == "@pm":
        return _phrases(argument.split())
    if name == "@pmFromFile":
        lines = [line.strip() for file_name in argument.split()
                 for line in (folder / file_name).read_bytes().decode("latin-1").split("\n")]
        return _phrases([line for line in lines if line and not line.startswith("#")])
    if name in ("@detectSQLi", "@detectXSS"):
        raise ValueError(f"{name} needs libinjection")
    raise ValueError(f"operator {name} not supported")


# ----------------------------------------------------------------------
# The request of a log line

ARGS, ARGS_NAMES, FILENAME, QUERY, URI, LINE, METHOD, USER_AGENT, REFERER = (
    "ARGS", "ARGS_NAMES", "REQUEST_FILENAME", "QUERY_STRING", "REQUEST_URI_RAW", "REQUEST_LINE",
    "REQUEST_METHOD", "User-Agent", "Referer")
_HEADERS = {"user-agent": USER_AGENT, "referer": REFERER}
_VARIABLES = {name: (name,) for name in (ARGS, ARGS_NAMES, FILENAME, QUERY, URI, LINE, METHOD)}
_VARIABLES.update({"ARGS_GET": (ARGS,), "ARGS_GET_NAMES": (ARGS_NAMES,), "REQUEST_URI": (URI,),
                   "REQUEST_HEADERS": (USER_AGENT, REFERER)})
# Exists in a request or a response, but not in an access log
_NOT_IN_LOG = ("REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_BODY", "REQUEST_HEADERS_NAMES", "XML",
               "FILES", "FILES_NAMES", "MULTIPART_PART_HEADERS", "RESPONSE_BODY")

# As _APACHE_RE of the Sigma adapter, but the URI may have spaces: Plaso writes a comma
# as a space, and a URI cannot have a plain space
_REQUEST_RE = re.compile(
    r"^http_request:\s+(?P<method>\S+)\s(?P<uri>.*?)(?:\s(?P<protocol>HTTP/\S+))?"
    r"\s+from:\s+\S+\s+code:\s+\S+"
    r"(?:\s+referer:\s+(?P<referer>.*?))?(?:\s+user_agent:\s*(?P<agent>.*?))?\s*$", re.DOTALL)


def _bytes(text: str) -> str:
    return text if text.isascii() else text.encode("utf-8", "surrogatepass").decode("latin-1")


def request_values(event) -> List[Tuple[str, str]]:
    """(variable, value) pairs of a web log line; empty for other lines."""
    if not is_web_event(event):
        return []
    raw = getattr(event, "raw_evidence", None) or event.evidence or ""
    match = _REQUEST_RE.match(raw.strip())
    if not match:
        return []
    uri = _bytes(match["uri"].strip().replace(" ", ","))
    path, _, query = uri.partition("?")
    # The path is URL-decoded too, but a + stays a +
    values = [(FILENAME, _url_decode(path.replace("+", "%2B"))), (URI, uri), (METHOD, match["method"]),
              (LINE, f"{match['method']} {uri} {match['protocol'] or ''}".rstrip()), (QUERY, query)]
    for argument in query.split("&"):
        name, _, value = argument.partition("=")
        values += [(ARGS_NAMES, _url_decode(name)), (ARGS, _url_decode(value))]
    for kind, value in ((USER_AGENT, match["agent"]), (REFERER, match["referer"])):
        if value and value != "-":
            values.append((kind, _bytes(value)))
    if getattr(event, "decoded_payload", None):
        values.append((ARGS, _bytes(event.decoded_payload)))
    return [(kind, value) for kind, value in values if value]


# ----------------------------------------------------------------------
# SecLang

_SECRULE_RE = re.compile(
    r'SecRule\s+("(?:[^"\\]|\\.)*"|\S+)\s+"((?:[^"\\]|\\.)*)"(?:\s+"((?:[^"\\]|\\.)*)")?\s*$', re.DOTALL)
_ACTION_RE = re.compile(r"\s*([\w.]+)(?::('(?:[^'\\]|\\.)*'|[^,]*))?\s*(?:,|$)", re.DOTALL)


class Directive:
    """One SecRule."""

    def __init__(self, line: int, text: str):
        match = _SECRULE_RE.match(text)
        if not match:
            raise ValueError(f"line {line}: SecRule not understood")
        self.variables = match[1].strip('"').split("|")
        self.operator = match[2].replace('\\"', '"')
        self.actions: Dict[str, List[str]] = {}
        for name, value in _ACTION_RE.findall(match[3] or ""):
            value = value[1:-1].replace("\\'", "'").replace('\\"', '"') if value.startswith("'") else value.strip()
            self.actions.setdefault(name, []).append(value)

    def all(self, action: str) -> List[str]:
        return self.actions.get(action, [])

    def first(self, action: str) -> str:
        return self.actions.get(action, [""])[0]


def parse_directives(text: str) -> List[List[Directive]]:
    """The SecRules of a file; a rule and its chained rules are one list."""
    chains, open_chain, parts, start = [], False, [], 0
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not parts:
            if not line or line.startswith("#"):
                continue
            start = number
        parts.append(line[:-1] if line.endswith("\\") else line)
        if line.endswith("\\"):
            continue
        directive_text, parts = "".join(parts), []
        if not directive_text.startswith("SecRule "):
            continue
        directive = Directive(start, directive_text)
        if open_chain:
            chains[-1].append(directive)
        else:
            chains.append([directive])
        open_chain = "chain" in directive.actions
    return chains


class NotInLog(ValueError):
    """The rule only looks at parts of a request that an access log does not have."""


class _Step:
    """Transformations and operator of one SecRule."""

    def __init__(self, directive: Directive, folder: Path):
        self.transformations = []
        for name in directive.all("t"):
            if name == "none":
                self.transformations = []
            elif name in TRANSFORMATIONS:
                self.transformations.append(TRANSFORMATIONS[name])
            else:
                raise ValueError(f"transformation {name} not supported")
        # multiMatch: the operator is tried after every transformation
        self.each = "multiMatch" in directive.actions
        self.negate = directive.operator.startswith("!")
        self.operator = compile_operator(directive.operator[1:] if self.negate else directive.operator, folder)
        # The next rule of the chain may read the matched text that setvar keeps
        self.stores_match = any("%{tx.0}" in value.lower() for value in directive.all("setvar"))

    def run(self, value: str) -> Optional[Tuple[str, str]]:
        """(transformed value, matched text) if the value matches."""
        forms = [value]
        for transformation in self.transformations:
            value = transformation(value)
            if self.each and value != forms[-1]:
                forms.append(value)
        for form in forms if self.each else (value,):
            matched = self.operator(form)
            if (matched is not None) != self.negate:
                return form, matched or ""
        return None


class CrsRule:
    """A rule with its chained rules. Chained rules only read what the rule before them
    matched (MATCHED_VARS, or its stored text), so a rule is a test of one value."""

    def __init__(self, chain: List[Directive], folder: Path):
        head = chain[0]
        self.id = head.first("id")
        self.message = " ".join(head.first("msg").split()) or f"CRS rule {self.id}"
        self.severity = head.first("severity").upper()
        self.tags = head.all("tag")
        self.kinds = self._kinds(head.variables)
        self.steps = [(_Step(chain[0], folder), False)]
        for directive in chain[1:]:
            stored = self.steps[-1][0].stores_match and any(v.startswith("TX:/") for v in directive.variables)
            if not stored and "MATCHED_VARS" not in directive.variables:
                raise ValueError(f"chained rule on {'|'.join(directive.variables)} not supported")
            self.steps.append((_Step(directive, folder), stored))

    @staticmethod
    def _kinds(variables: List[str]) -> FrozenSet[str]:
        kinds, excluded = set(), set()
        for variable in variables:
            target = excluded if variable.startswith("!") else kinds
            name, _, part = variable.lstrip("!").partition(":")
            if name == "REQUEST_HEADERS" and part:
                if part.lower() in _HEADERS:
                    target.add(_HEADERS[part.lower()])
            elif name in _VARIABLES and not part:
                target.update(_VARIABLES[name])
            elif name not in _NOT_IN_LOG:
                raise ValueError(f"variable {variable} not supported")
        if not kinds - excluded:
            raise NotInLog()
        return frozenset(kinds - excluded)

    @property
    def level(self) -> str:
        level = LEVELS.get(self.severity, "medium")
        return "medium" if level == "high" and _SCANNER_TAG in self.tags else level

    @property
    def category(self) -> str:
        """Kind of attack: the first attack-... tag."""
        return next((t for t in self.tags if t.startswith("attack-")), "web")

    def matches(self, value: str) -> bool:
        matched = ""
        for step, reads_stored in self.steps:
            found = step.run(matched if reads_stored else value)
            if found is None:
                return False
            value, matched = found
        return True


def parse_rules(text: str, folder: Path) -> Tuple[List[CrsRule], List[str]]:
    """Rules of a file (folder: where its .data files are), and warnings for those skipped."""
    rules, warnings, higher, not_in_log = [], [], 0, []
    for chain in parse_directives(text):
        paranoia = next((t[-1] for t in chain[0].all("tag") if t.startswith("paranoia-level/")), None)
        rule_id = chain[0].first("id")
        if paranoia is None:
            continue    # controls the engine, detects nothing
        if paranoia != "1":
            higher += 1
            continue
        try:
            rules.append(CrsRule(chain, folder))
        except NotInLog:
            not_in_log.append(rule_id)
        except (ValueError, OSError, re.error) as e:
            warnings.append(f"rule {rule_id} skipped: {e}")
    if not_in_log:
        warnings.append(f"{len(not_in_log)} rules skipped, they check parts of a request that an "
                        f"access log does not have: {', '.join(not_in_log)}")
    if higher:
        warnings.append(f"{higher} rules of paranoia level 2 to 4 skipped")
    return rules, warnings


# ----------------------------------------------------------------------

# REQUEST-941 (rule 941010): its rules do not check a path of only these characters
_PLAIN_PATH_RE = re.compile(r"[\x14\-./0-9A-Z_a-z]*")
_PLAIN_PATH_TAG = "xss-perf-disable"


class RuleSet:
    """All rules of the source. A line is tested once, against every rule; results are
    cached per value, as many lines share a User-Agent, a path or an argument."""

    def __init__(self):
        self.by_kind: Dict[str, List[CrsRule]] = defaultdict(list)
        self._of_value = lru_cache(maxsize=50_000)(self._test)

    def add(self, rule: CrsRule) -> None:
        for kind in rule.kinds:
            self.by_kind[kind].append(rule)

    def _test(self, kind: str, value: str) -> FrozenSet[str]:
        rules = self.by_kind.get(kind, ())
        if kind == FILENAME and _PLAIN_PATH_RE.fullmatch(value):
            rules = [rule for rule in rules if _PLAIN_PATH_TAG not in rule.tags]
        return frozenset(rule.id for rule in rules if rule.matches(value))

    def matches(self, event) -> FrozenSet[str]:
        """Ids of the rules that match a line (cached on the event)."""
        cached = event.__dict__.get("_crs_rules")
        if cached is None or cached[0] is not self:
            ids = frozenset().union(*(self._of_value(kind, value) for kind, value in request_values(event)))
            cached = event.__dict__["_crs_rules"] = (self, ids)
        return cached[1]


class CrsAdapter(RuleAdapter):
    """OWASP CRS rule files stored in rules-anomaly/coreruleset/."""

    name = "crs"
    rules_subdir = "coreruleset"
    in_all = False

    def __init__(self):
        self.rule_set = RuleSet()

    def discover(self) -> List[str]:
        return sorted(str(f) for f in Path(self.rules_dir).rglob("*.conf"))

    def load(self, file_path: str) -> Rule:
        rules, _ = self.load_many(file_path)
        if not rules:
            raise ValueError("No usable CRS rule in the file")
        return rules[0]

    def load_many(self, file_path: str) -> Tuple[List[Rule], List[str]]:
        path = Path(file_path)
        parsed, warnings = parse_rules(path.read_text(encoding="utf-8"), path.parent)
        for rule in parsed:
            self.rule_set.add(rule)
        return [self._rule(rule) for rule in parsed], warnings

    def _rule(self, crs_rule: CrsRule) -> Rule:
        rule_set, rule_id = self.rule_set, crs_rule.id
        return Rule(
            title=crs_rule.message,
            id=f"crs:{rule_id}",
            description=f"{crs_rule.message} (CRS rule {rule_id}, severity {crs_rule.severity})",
            category=crs_rule.category,
            detection=DetectionDefinition(
                keywords=[], matcher=lambda text: True,
                event_filter=lambda event: rule_id in rule_set.matches(event)),
            status="stable",
            level=crs_rule.level,
            author="OWASP CRS project",
            tags=list(crs_rule.tags),
            is_sigma_rule=True,
            source=self.name,
            rule_file=f"#{rule_id}",
            key_selector=select_generic_keys,
        )
