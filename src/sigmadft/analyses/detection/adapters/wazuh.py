# src/sigmadft/analyses/detection/adapters/wazuh.py

"""Adapter for Wazuh rules (rules-anomaly/wazuh/, -s wazuh): Wazuh 4 (*.xml) and
Wazuh 5 (*.yaml, *.yml). The two versions match independently of each other.

WAZUH 4

The XML files of https://github.com/wazuh/wazuh (ruleset/rules, GPLv2) are used
unchanged. Syntax:
https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html

One winner per line. Wazuh rules depend on each other (if_sid, if_group), and a
line gets one rule at most: the rules form a tree, siblings are tried by level (0
first, then from high to low), and the first rule that matches wins unless one of
its children does. RuleTree does the same (analysisd/rules_list.c and rules.c), once
per line; a SigmaDFT Rule only asks whether it is the winner. A line won by a level 0
rule is not detected: in Wazuh level 0 means "no alert".

Decoders. In Wazuh, decoders turn a line into fields before the rules see it. Plaso
has already parsed the line, so decode() maps its message to those fields and to the
text the rules expect: for a web log line the Apache line is put together again (with
"-" for what Plaso does not keep), for syslog the text after "program[pid]: ". Only
web, syslog / journal and dpkg lines are matched. The decoded payloads of -d are not
seen by these rules, as Wazuh does not decode them.

Not supported, skipped with a warning: rules that need earlier lines (frequency,
if_matched_sid, if_matched_group, if_fts), and rules with a condition not listed in
_CONDITIONS.

WAZUH 5

One Sigma rule per file with Wazuh extensions (title, author, ... under "metadata"):
https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html
Every rule stands alone, so a line can match several. As in Wazuh, text is
case-sensitive and a field is compared only with its own value, not with the whole
line as for -s sigma. wcs_fields() fills the fields a Plaso line has; a rule that needs
another one (event.action, wazuh.integration.name, ...) is skipped with a warning,
because only a Wazuh decoder can fill it. In Wazuh the integration decides which logs
a rule sees; here logsource category / service does, as for Sigma rules.

Do not copy rules of the official Wazuh 5 feed here: the Wazuh CTI Terms of Use only
allow them in a registered Wazuh deployment.
"""

import re
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import yaml
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import (
    SigmaConditionError,
    SigmaDetectionError,
    SigmaModifierError,
    SigmaRegularExpressionError,
    SigmaTypeError,
    SigmaValueError,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaCompareExpression, SigmaExists, SigmaExpansion, SigmaNull, SigmaString

from sigmadft.analyses.detection.adapters.base import RuleAdapter
from sigmadft.analyses.detection.adapters.sigma import (
    UnsupportedSigmaFeature,
    _category,
    _field_string_pattern,
    _field_value_matcher,
    _level,
    _status,
    is_syslog_event,
    logsource_filter,
    web_fields,
)
from sigmadft.analyses.detection.generic_keys import parser_and_path, select_generic_keys
from sigmadft.analyses.detection.rule import DetectionDefinition, Rule

Test = Callable[[str], bool]


def level_name(level: int) -> Optional[str]:
    """SigmaDFT level of a Wazuh 4 level (0 = no detection): the table of the official
    guide for moving rules to Wazuh 5, "Step 3: Map severity levels",
    https://github.com/wazuh/wazuh/blob/v5.0.0/docs/guide/migration/rules-4x-to-5x.md"""
    for lowest, name in ((14, "critical"), (10, "high"), (7, "medium"), (4, "low"), (1, "informational")):
        if level >= lowest:
            return name
    return None


# ----------------------------------------------------------------------
# Patterns. Both syntaxes ignore case.
# https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/regex.html

_CLASSES = {
    "d": "[0-9]", "D": "[^0-9]",
    "w": "[A-Za-z0-9@_-]", "W": "[^A-Za-z0-9@_-]",
    "s": "[ ]", "S": "[^ ]",
    "p": r"""[()*+,\-.:;<=>?\[\]!"'#$%&|{}]""",
    ".": r"[\s\S]", "t": r"\t",
}
_FLAGS = re.IGNORECASE | re.ASCII


def _literal(char: str) -> str:
    # Plaso writes a comma of a message as a space
    return "[, ]" if char == "," else re.escape(char)


def _os_regex(pattern: str) -> str:
    """OS_Regex as a Python regex: + and * only repeat a backslash expression, and
    . [ ] { } ? are plain characters."""
    alternatives, part, i = [], [], 0
    start = True
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            i += 1
            if i == len(pattern):
                raise ValueError("pattern ends with a backslash")
            char = pattern[i]
            if char in _CLASSES:
                part.append(_CLASSES[char])
                if pattern[i + 1:i + 2] in ("+", "*"):
                    i += 1
                    part.append(pattern[i])
            elif char in "()\\|$<":
                part.append(re.escape(char))
            else:
                raise ValueError(f"unknown expression \\{char}")
        elif char == "|":
            alternatives.append("".join(part))
            part, start = [], True
            i += 1
            continue
        elif char == "^" and start:
            part.append(r"\A")
        elif char == "$" and pattern[i + 1:i + 2] in ("", "|"):
            part.append(r"\Z")
        elif char in "()":
            part.append(char)
        else:
            part.append(_literal(char))
        start = False
        i += 1
    alternatives.append("".join(part))
    return "|".join(f"(?:{a})" for a in alternatives)


def _os_match(pattern: str) -> str:
    """OS_Match (sregex) as a Python regex: plain text with ^, $ and |."""
    alternatives = []
    for text in pattern.split("|"):
        begin, end = text.startswith("^"), text.endswith("$")
        body = text[1:] if begin else text
        body = body[:-1] if end and body else body
        alternatives.append((r"\A" if begin else "") + "".join(map(_literal, body)) + (r"\Z" if end else ""))
    return "|".join(f"(?:{a})" for a in alternatives)


def compile_pattern(pattern: str, kind: str, negate: bool = False) -> Test:
    """Test of a condition; kind is osmatch, osregex or pcre2 (the type attribute)."""
    if kind == "osmatch":
        if pattern.startswith("!"):
            pattern, negate = pattern[1:], not negate
        regex = re.compile(_os_match(pattern), _FLAGS)
    elif kind == "osregex":
        regex = re.compile(_os_regex(pattern), _FLAGS)
    elif kind == "pcre2":
        regex = re.compile(pattern)
    else:
        raise ValueError(f"pattern type {kind} not supported")
    return lambda text: (regex.search(text) is not None) != negate


# ----------------------------------------------------------------------
# Decoders: fields of a line, named as in the rules. "log" is the text of match and
# regex. Based on ruleset/decoders of Wazuh 4.14.

WEB, SYSLOG = "web-log", "syslog"

# [host ][program  pid: N] text, [program] text, [program] [N]: text
_SYSLOG_LINE = re.compile(
    r"(?:(?P<host>[^\s\[]\S*) )?\[(?P<program>[^\]\s]*)(?:\s+pid:\s*\d+)?\]\s*(?:\[\d+\]:\s*)?(?P<log>.*)", re.DOTALL)
_CRON_LINE = re.compile(r"Cron ran: (?P<command>.*) for user: (?P<user>\S+) pid: \d+\s*$", re.DOTALL)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# (decoder, program, text): the first that matches names the line, in Wazuh's order
_DECODERS = [(name, compile_pattern(program, "osregex"), compile_pattern(text, "osregex"))
             for name, program, text in (
                 ("apache-errorlog", "^apache2|^httpd", ""),
                 ("openldap", "^slapd", ""),
                 ("pam", r"pam_unix\)$", ""),
                 ("pam", "", r"^pam_unix|^\(pam_unix\)"),
                 ("rshd", "^rshd$", ""),
                 ("sshd", "^sshd", ""),
                 ("su", "^su$", ""),
                 ("sudo", "^sudo", ""),
                 ("unix_chkpwd", "^unix_chkpwd", ""),
                 ("gpasswd", "gpasswd", ""),
                 ("perdition", "^perdition", ""),
             )]

# User of a line per decoder: the first pattern that matches
_USERS = {name: [re.compile(p) for p in patterns] for name, patterns in {
    "sshd": (r"^Accepted \S+ for (\S+) from ", r"^Failed \S+ for (?:invalid|illegal) user (\S+) from ",
             r"^Failed \S+ for (\S+) from ", r"^User (\S+) from ", r"^(?:Invalid|Illegal) user (\S+) from ",
             r"^error: PAM: Authentication \w+ for (\S+) from "),
    "pam": (r"\)\S* session \w+ for user (\S+)", r"password changed for (\S+)", r"\suser=(\S+)"),
    "su": (r"^FAILED su for (\S+) by ", r"^BAD SU \S+ to (\S+) on", r"^failed: \S+ changing from \S+ to (\S+)",
           r"^'su (\S+)' ", r"^[+-] \S+ \S+[^\w\s](\S+)$", r"^\S+ to (\S+) on "),
    "sudo": (r"^\s*(\S+)\s*:",),
}.items()}
_GPASSWD_GROUP = re.compile(r"user \S+ added by \S+ to group (\S+)")
_DPKG_ACTIONS = ("startup", "status", "remove", "configure", "install", "trigproc")


def _date(event) -> Tuple[str, str]:
    """Date and time of a line ("2022-01-18", "12:37:49")."""
    text = str(getattr(event, "date_time_min", "") or "")
    return text[:10], text[11:19]


def _decode_web(event, web: Dict[str, str]) -> Dict[str, str]:
    day, clock = _date(event)
    parts = day.split("-")
    if len(parts) == 3 and parts[1].isdigit() and 1 <= int(parts[1]) <= 12:
        day = f"{parts[2]}/{_MONTHS[int(parts[1]) - 1]}/{parts[0]}"
    url = web["uri"].split(" ", 1)[0]   # web_fields appends the decoded payload after a space
    request = f"{web['method']} {url} {web['protocol']}".strip()
    log = f'{web["client_ip"]} - - [{day}:{clock} +0000] "{request}" {web["status"]} -'
    if web["referer"] or web["user_agent"]:
        log += f' "{web["referer"] or "-"}" "{web["user_agent"] or "-"}"'
    return {"category": WEB, "decoder": "web-accesslog", "log": log, "url": url, "id": web["status"]}


def _decode_syslog(text: str) -> Dict[str, str]:
    fields = {"category": SYSLOG, "decoder": "", "log": text}
    cron = _CRON_LINE.match(text)
    line = None if cron else _SYSLOG_LINE.match(text)
    if cron:
        fields.update(program_name="CRON", log=f"({cron['user']}) CMD ({cron['command']})")
    elif line:
        fields.update(program_name=line["program"], log=line["log"].rstrip())
        if line["host"]:
            fields["hostname"] = line["host"]
    program, log = fields.get("program_name", ""), fields["log"]
    fields["decoder"] = next((name for name, p, t in _DECODERS if p(program) and t(log)), "")
    for pattern in _USERS.get(fields["decoder"], ()):
        found = pattern.search(log)
        if found:
            fields["user"] = found.group(1)
            break
    if fields["decoder"] == "gpasswd":
        found = _GPASSWD_GROUP.search(log)
        if found:
            fields["field:group"] = found.group(1)
    return fields


def _decode_dpkg(event, text: str) -> Dict[str, str]:
    words = text.split()
    fields = {"category": SYSLOG, "decoder": "", "log": " ".join((*_date(event), text))}
    if words and words[0] in _DPKG_ACTIONS:
        fields["decoder"] = "dpkg-decoder"
        fields["field:dpkg_status"] = " ".join(words[:2]) if words[0] == "status" else words[0]
    return fields


def decode(event) -> Optional[Dict[str, str]]:
    """Fields of a line, None if it is not a line of a log that Wazuh would read."""
    text = getattr(event, "raw_evidence", None) or event.evidence or ""
    web = web_fields(event)
    if web is not None:
        return _decode_web(event, web)
    if is_syslog_event(event):
        return _decode_syslog(text)
    if parser_and_path(event)[0] == "text/dpkg":
        return _decode_dpkg(event, text)
    return None


# ----------------------------------------------------------------------
# Rules

# element -> (field of decode(), default pattern type)
_CONDITIONS = {
    "match": ("log", "osmatch"),
    "regex": ("log", "osregex"),
    "program_name": ("program_name", "osmatch"),
    "hostname": ("hostname", "osmatch"),
    "id": ("id", "osmatch"),
    "url": ("url", "osmatch"),
    "user": ("user", "osmatch"),
    "status": ("status", "osmatch"),
    "action": ("action", "osmatch"),
}
_INFORMATION = {"description", "group", "mitre", "info", "options", "cve"}
_STRUCTURE = {"if_sid", "if_group", "decoded_as", "category", "compiled_rule", "field"}
_EARLIER_LINES = {"if_matched_sid", "if_matched_group", "if_fts"}

# compiled_rule: C functions of analysisd/compiled_rules/generic_samples.c
_CRAWLERS = ("66.249.", "72.14.", "209.85.", "65.55.", "207.46.", "74.6.", "72.30.", "67.195.")
_COMPILED = {
    "is_simple_http_request": lambda f: "url" in f and "?" not in f["url"],
    "is_valid_crawler": lambda f: f["log"].startswith(_CRAWLERS),
}

_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_VAR_RE = re.compile(r'<var name="([^"]+)">(.*?)</var>', re.DOTALL)
_GROUP_OR_RULE_RE = re.compile(r'<group name="([^"]*)">|<rule\s([^>]*)>(.*?)</rule>', re.DOTALL)
_ELEMENT_RE = re.compile(r"<(\w+)([^>]*?)(?:/>|>(.*?)</\1>)", re.DOTALL)
_ATTRIBUTE_RE = re.compile(r'(\w+)\s*=\s*"([^"]*)"')


class NeedsEarlierLines(ValueError):
    pass


class WazuhRule:
    """One <rule>: its place in the tree and its conditions (all must hold)."""

    def __init__(self, attributes: Dict[str, str], body: str, group: str, variables: Dict[str, str]):
        self.id = attributes["id"]
        self.level = int(attributes["level"])
        self.noalert = attributes.get("noalert") == "1"
        texts: Dict[tuple, str] = {}
        for name, attribute_text, content in _ELEMENT_RE.findall(body):
            extra = dict(_ATTRIBUTE_RE.findall(attribute_text))
            if name == "mitre":
                content = " ".join(re.findall(r"<id>\s*(\S+?)\s*</id>", content))
            for variable, value in variables.items():
                content = content.replace(f"${variable}", value)
            # Wazuh joins the text of a repeated element
            key = (name, extra.get("name", ""))
            texts[key] = texts.get(key, "") + content
            if extra.get("type"):
                texts[(name, extra.get("name", ""), "type")] = extra["type"]
            if extra.get("negate") == "yes":
                texts[(name, extra.get("name", ""), "negate")] = "yes"

        names = {key[0] for key in texts}
        if "frequency" in attributes or names & _EARLIER_LINES:
            raise NeedsEarlierLines()
        if attributes.get("overwrite") == "yes":
            raise ValueError("overwrite is not supported")
        unknown = sorted(names - set(_CONDITIONS) - _STRUCTURE - _INFORMATION)
        if unknown:
            raise ValueError(f"condition not supported: {', '.join(unknown)}")

        self.groups = [g.strip() for g in (group + "," + texts.get(("group", ""), "")).split(",") if g.strip()]
        self.file_groups = [g.strip() for g in group.split(",") if g.strip()]
        self.description = " ".join(texts.get(("description", ""), "").split()) or f"Wazuh rule {self.id}"
        self.mitre = texts.get(("mitre", ""), "").split()
        self.parents = re.findall(r"\d+", texts.get(("if_sid", ""), ""))
        self.parent_group = texts.get(("if_group", ""), "").strip()
        self.category = texts.get(("category", ""), SYSLOG).strip()
        self.decoded_as = texts.get(("decoded_as", ""), "").strip()
        self.maxsize = int(attributes.get("maxsize", 0))
        compiled = texts.get(("compiled_rule", ""), "").strip()
        if compiled and compiled not in _COMPILED:
            raise ValueError(f"compiled_rule {compiled} not supported")
        self.compiled = _COMPILED.get(compiled)
        self.tests: List[Tuple[str, Test]] = []
        for key, pattern in texts.items():
            if len(key) == 2 and (key[0] in _CONDITIONS or key[0] == "field"):
                field, kind = _CONDITIONS.get(key[0]) or (f"field:{key[1]}", "osregex")
                self.tests.append((field, compile_pattern(
                    pattern, texts.get((*key, "type"), kind).lower(), (*key, "negate") in texts)))

    def matches(self, fields: Dict[str, str]) -> bool:
        if self.decoded_as and self.decoded_as != fields["decoder"]:
            return False
        if len(fields["log"]) < self.maxsize:
            return False
        for field, test in self.tests:
            value = fields.get(field)
            if value is None or not test(value):
                return False
        return self.compiled is None or self.compiled(fields)


def parse_rules(text: str) -> Tuple[List[WazuhRule], List[str]]:
    """Rules of a file, and warnings for those skipped. The files are not well-formed
    XML (several roots, bare < and &), so the elements are read with regexes."""
    text = _COMMENT_RE.sub("", text)
    # Longest name first: $A must not replace the start of $AB
    variables = dict(sorted(_VAR_RE.findall(text), key=lambda v: -len(v[0])))
    rules, warnings, earlier, group = [], [], [], ""
    for new_group, attribute_text, body in _GROUP_OR_RULE_RE.findall(text):
        if not attribute_text:
            group = new_group
            continue
        attributes = dict(_ATTRIBUTE_RE.findall(attribute_text))
        try:
            rules.append(WazuhRule(attributes, body, group, variables))
        except NeedsEarlierLines:
            earlier.append(attributes["id"])
        except (KeyError, ValueError, re.error) as e:
            warnings.append(f"rule {attributes.get('id', '?')} skipped: {e}")
    if earlier:
        warnings.append(f"{len(earlier)} rules skipped, they need earlier lines "
                        f"(correlation, first time seen): {', '.join(earlier)}")
    return rules, warnings


class _Node:
    __slots__ = ("rule", "children")

    def __init__(self, rule: WazuhRule):
        self.rule = rule
        self.children: List["_Node"] = []


def _insert(nodes: List[_Node], rule: WazuhRule) -> None:
    """Level 0 first, then from high to low; the same level in the order of loading."""
    def rank(r):
        return r.level or 99
    at = next((i for i, n in enumerate(nodes) if rank(rule) > rank(n.rule)), len(nodes))
    nodes.insert(at, _Node(rule))


class RuleTree:
    """The rules of every file as Wazuh arranges them; winner(event) is cached."""

    def __init__(self):
        self.roots: Dict[str, List[_Node]] = {}

    def add(self, rule: WazuhRule) -> bool:
        """False if none of its parents exists."""
        if rule.parents:
            return any([self._add_to_parent(nodes, rule, sid)
                        for sid in rule.parents for nodes in self.roots.values()])
        if rule.parent_group:
            return any([self._add_to_group(nodes, rule) for nodes in self.roots.values()])
        _insert(self.roots.setdefault(rule.category, []), rule)
        return True

    def _add_to_parent(self, nodes: List[_Node], rule: WazuhRule, sid: str) -> bool:
        # A rule with two parents is in the tree twice; as in Wazuh a list of siblings
        # is searched up to the parent, so a child is added to each copy it reaches
        added = False
        for node in nodes:
            if node.rule.id == sid:
                _insert(node.children, rule)
                return True
            added = self._add_to_parent(node.children, rule, sid) or added
        return added

    def _add_to_group(self, nodes: List[_Node], rule: WazuhRule) -> bool:
        added = False
        for node in nodes:
            if node.rule is rule:
                continue
            added = self._add_to_group(node.children, rule) or added
            if rule.parent_group in node.rule.groups:
                _insert(node.children, rule)
                added = True
        return added

    def winner(self, event) -> Optional[WazuhRule]:
        cached = event.__dict__.get("_wazuh_winner")
        if cached is None or cached[0] is not self:
            fields = decode(event)
            rule = self._first(self.roots.get(fields["category"], ()), fields) if fields else None
            cached = event.__dict__["_wazuh_winner"] = (self, rule)
        return cached[1]

    def _first(self, nodes, fields) -> Optional[WazuhRule]:
        for node in nodes:
            if node.rule.matches(fields):
                rule = self._first(node.children, fields) or (None if node.rule.noalert else node.rule)
                if rule is not None:
                    return rule
        return None


# ----------------------------------------------------------------------
# Wazuh 5 rules

# Field of the Wazuh Common Schema -> field of web_fields() (adapters/sigma.py)
_WCS_WEB = {
    "url.original": "uri",
    "url.path": "uri_stem",
    "url.query": "uri_query",
    "url.extension": "uri_extension",
    "http.request.method": "method",
    "http.request.referrer": "referer",
    "http.response.status_code": "status",
    "user_agent.original": "user_agent",
    "source.ip": "client_ip",
}
_WCS_FIELDS = {*_WCS_WEB, "message", "process.name"}
_REQUIRED = ("id", "status", "level", "detection", "logsource", "metadata")
# pySigma errors that change what a rule detects (others, e.g. of a tag, do not)
_DETECTION_ERRORS = (SigmaConditionError, SigmaDetectionError, SigmaModifierError,
                     SigmaRegularExpressionError, SigmaTypeError, SigmaValueError)
_PLACEHOLDER_RE = re.compile(r"\{\{.*?\}\}")

FieldsTest = Callable[[Dict[str, str]], bool]


class SkippedRule(ValueError):
    """The rule cannot be used; the message says why."""


def wcs_fields(event) -> Dict[str, str]:
    """Wazuh 5 fields of a line that have a value (cached); empty for other logs."""
    cached = event.__dict__.get("_wazuh_wcs")
    if cached is None:
        decoded = decode(event) or {}
        cached = {"message": decoded.get("log"), "process.name": decoded.get("program_name")}
        if decoded.get("category") == WEB:
            web = web_fields(event)
            # web_fields appends the payload decoded by -d after a space
            cached.update({name: web[key].split(" ", 1)[0] if key in ("uri", "uri_query") else web[key]
                           for name, key in _WCS_WEB.items()})
        cached = {name: value for name, value in cached.items() if value}
        event.__dict__["_wazuh_wcs"] = cached
    return cached


def _value_test(value) -> Test:
    if isinstance(value, SigmaExpansion):
        tests = [_value_test(v) for v in value.values]
        return lambda text: any(t(text) for t in tests)
    if isinstance(value, SigmaString):
        # Plaso writes a comma of a message as a space
        regex = re.compile(_field_string_pattern(value).replace(",", "[, ]"), re.DOTALL)
        return lambda text: regex.fullmatch(text) is not None
    if isinstance(value, SigmaCompareExpression):
        operators, limit = SigmaCompareExpression.CompareOperators, float(value.number.number)
        compare = {operators.LT: limit.__gt__, operators.LTE: limit.__ge__,
                   operators.GT: limit.__lt__, operators.GTE: limit.__le__}.get(value.op)
        if compare is None:
            raise UnsupportedSigmaFeature(f"operator {value.op}")
        return lambda text: re.fullmatch(r"\d+(\.\d+)?", text) is not None and compare(float(text))
    return _field_value_matcher(value)


def _compile(node) -> FieldsTest:
    """Test of a Sigma condition on wcs_fields()."""
    if isinstance(node, (ConditionAND, ConditionOR)):
        tests, combine = [_compile(a) for a in node.args], all if isinstance(node, ConditionAND) else any
        return lambda fields: combine(t(fields) for t in tests)
    if isinstance(node, ConditionNOT):
        negated = _compile(node.args[0])
        return lambda fields: not negated(fields)
    if isinstance(node, ConditionValueExpression):
        # A keyword is compared with the whole value of every field (migration guide)
        keyword = _value_test(node.value)
        return lambda fields: any(keyword(v) for v in fields.values())
    if not isinstance(node, ConditionFieldEqualsValueExpression):
        raise UnsupportedSigmaFeature(f"condition {type(node).__name__}")
    name, value = node.field, node.value
    if name not in _WCS_FIELDS:
        raise SkippedRule(f"field not available in a Plaso line: {name}")
    if isinstance(value, SigmaExists):
        wanted = bool(value)
        return lambda fields: (name in fields) == wanted
    if isinstance(value, SigmaNull):
        return lambda fields: name not in fields
    test = _value_test(value)
    return lambda fields: name in fields and test(fields[name])


def load_yaml_rule(file_path: str) -> Rule:
    """Rule of a Wazuh 5 file; SkippedRule if it cannot be used."""
    data = yaml.safe_load(Path(file_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SkippedRule("not a rule")
    missing = [name for name in _REQUIRED if not data.get(name)]
    if missing:
        raise SkippedRule(f"required field missing: {', '.join(missing)}")
    metadata = data["metadata"]
    # Placeholders ({{ source.ip }}) are removed: the title is the event type, which
    # must be the same for every line of a rule to group them into high-level events
    title = metadata.get("title") if isinstance(metadata, dict) else None
    title = " ".join(_PLACEHOLDER_RE.sub("", str(title or "")).split()).strip(" -:")
    if not title:
        raise SkippedRule("required field missing: metadata.title")
    if data.get("enabled") is False:
        raise SkippedRule("the rule is disabled (enabled: false)")
    try:
        sigma_rule = SigmaRule.from_dict(
            {**{name: data[name] for name in _REQUIRED if name != "metadata"}, "title": title},
            collect_errors=True)
        for error in sigma_rule.errors:
            if isinstance(error, _DETECTION_ERRORS):
                raise error
        tests = [_compile(c.parsed) for c in sigma_rule.detection.parsed_condition]
    except (UnsupportedSigmaFeature, *_DETECTION_ERRORS) as e:
        raise SkippedRule(str(e))

    def matcher(text) -> bool:
        fields = wcs_fields(text.event)
        return bool(fields) and any(t(fields) for t in tests)

    return Rule(
        title=title,
        id=str(data["id"]),
        description=str(metadata.get("description") or title).strip(),
        category=_category(sigma_rule),
        detection=DetectionDefinition(keywords=[], matcher=matcher, event_filter=logsource_filter(sigma_rule)),
        status=_status(sigma_rule),
        level=_level(sigma_rule),
        author=metadata.get("author"),
        references=list(metadata.get("references") or []),
        tags=[str(t) for t in (data.get("tags") or [])],
        is_sigma_rule=True,
        source=WazuhAdapter.name,
        key_selector=select_generic_keys,
    )


class WazuhAdapter(RuleAdapter):
    """Wazuh 4 and 5 rule files stored in rules-anomaly/wazuh/."""

    name = "wazuh"
    rules_subdir = "wazuh"
    in_all = False

    def __init__(self):
        self._files: Optional[Dict[str, Tuple[List[Rule], List[str]]]] = None

    def discover(self) -> List[str]:
        return sorted(str(f) for f in Path(self.rules_dir).rglob("*")
                      if f.suffix in (".xml", ".yaml", ".yml"))

    def load(self, file_path: str) -> Rule:
        rules, _ = self.load_many(file_path)
        if not rules:
            raise ValueError("No usable Wazuh rule in the file")
        return rules[0]

    def load_many(self, file_path: str) -> Tuple[List[Rule], List[str]]:
        """Rules of a file that can be the type of a line (Wazuh 4: not level 0, not
        noalert), and warnings for those skipped."""
        if not file_path.endswith(".xml"):
            try:
                return [load_yaml_rule(file_path)], []
            except SkippedRule as reason:
                return [], [f"skipped: {reason}"]
        if self._files is None:
            self._files = self._load_files()   # a parent may be in another file
        return self._files[file_path]

    def _load_files(self) -> Dict[str, Tuple[List[Rule], List[str]]]:
        tree, files = RuleTree(), {}
        for path in (p for p in self.discover() if p.endswith(".xml")):
            parsed, warnings = parse_rules(Path(path).read_text(encoding="utf-8", errors="replace"))
            rules = []
            for wazuh_rule in parsed:
                if not tree.add(wazuh_rule):
                    warnings.append(f"rule {wazuh_rule.id} skipped: parent rule not found")
                elif wazuh_rule.level and not wazuh_rule.noalert:
                    rules.append(self._rule(tree, wazuh_rule))
            files[path] = (rules, warnings)
        return files

    def _rule(self, tree: RuleTree, wazuh_rule: WazuhRule) -> Rule:
        title = wazuh_rule.description
        return Rule(
            title=title,
            id=f"wazuh:{wazuh_rule.id}",
            description=f"{title} (Wazuh rule {wazuh_rule.id}, level {wazuh_rule.level})",
            category=next((g for g in wazuh_rule.file_groups if g != "syslog"), "syslog"),
            detection=DetectionDefinition(
                keywords=[], matcher=lambda text: True,
                event_filter=lambda event: tree.winner(event) is wazuh_rule),
            status="stable",
            level=level_name(wazuh_rule.level),
            author="Wazuh, Inc.",
            tags=[f"attack.{m.lower()}" for m in wazuh_rule.mitre],
            is_sigma_rule=True,
            source=self.name,
            rule_file=f"#{wazuh_rule.id}",
            key_selector=select_generic_keys,
        )
