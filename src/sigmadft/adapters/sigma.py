# src/sigmadft/adapters/sigma.py

"""Adapter for SigmaHQ-style rules (https://github.com/SigmaHQ/sigma).

Rules are parsed with pySigma (condition parsing, modifiers, `1 of` / `all of`
expansion are handled by the library). The parsed condition tree is then
compiled into a Python matcher that runs against the same per-row text that
SigmaDFT already uses for atlas rules:

    "{timestamp_desc}-{source} {message} {source}-{source_long}-{parser}"

Field mapping is LOOSE: a Plaso CSV row has no structured fields (Image,
CommandLine, cs-uri-query, ...), so field names are ignored and every value
is searched anywhere in the row text. Consequences:
  - Exact values and `|startswith` / `|endswith` are searched anywhere, but
    the anchored side must be on a token boundary (not glued to [A-Za-z0-9_-]).
  - A value may match text that belongs to a different "field".
  - `field: ''` and `field: null` cannot be evaluated and never match.
  - `?` and `*` in plain values are Sigma wildcards (escape with `\\`).
String matching follows Sigma semantics (case-insensitive unless `|cased`).

Field mapping for web log lines (web_fields): on a Plaso Apache access line
the common web fields (c-useragent / cs-user-agent, c-uri, cs-uri-query,
cs-uri-stem, c-uri-extension, cs-method, sc-status, c-ip, cs-referer) are
matched against their own part of the message only (exact = the whole
value). Other fields, and other lines, keep the loose matching above.

Logsource gating (logsource_filter): a rule whose logsource is a web log
(category proxy / webserver) is matched only against web log lines, and one
whose logsource is sshd / syslog / auth / cron only against syslog-type lines
(Plaso parser, file path as fallback except for filestat rows), and one whose
logsource is host telemetry (process_creation, file_event,
network_connection, auditd) against every line except web log lines. Any
other logsource is matched against every line.
"""

import ipaddress
import re
from typing import Callable, List, Optional

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from sigmadft.adapters.base import RuleAdapter
from sigmadft.rules.Rule import DetectionDefinition, KeyDefinition, Rule

Matcher = Callable[[str], bool]

# Characters treated as part of a token for exact/startswith/endswith boundaries
_WORD_CHAR = re.compile(r"[A-Za-z0-9_\-]")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}")


class UnsupportedSigmaFeature(Exception):
    pass


def _never(_: str) -> bool:
    return False


def _string_matcher(value: SigmaString, keyword: bool = False) -> Matcher:
    tokens = list(value.s)
    if not tokens:
        # Exact empty value (e.g. `c-useragent: ''`): emptiness of a field
        # cannot be proven from free text.
        return _never
    # Loose mapping: the value may appear anywhere in the row. Leading/trailing
    # `*` (from contains/startswith/endswith) are dropped; a side WITHOUT `*`
    # (exact match, startswith, endswith) must sit on a token boundary, so that
    # short exact values such as 'M', 'x' or '_' do not match inside other
    # tokens (token chars: [A-Za-z0-9_-]).
    # Keywords (no field) are full-text search: plain contains, no anchoring.
    anchored_left = not keyword and tokens[0] != SpecialChars.WILDCARD_MULTI
    anchored_right = not keyword and tokens[-1] != SpecialChars.WILDCARD_MULTI
    while tokens and tokens[0] == SpecialChars.WILDCARD_MULTI:
        tokens.pop(0)
    while tokens and tokens[-1] == SpecialChars.WILDCARD_MULTI:
        tokens.pop()
    parts = []
    for part in tokens:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:  # placeholder (%name%): unknown value, accept anything
            parts.append(".*")
    pattern = "".join(parts)
    if not pattern:  # value was only wildcards (`*`): any value
        return lambda text: True
    if anchored_left and isinstance(tokens[0], str) and _WORD_CHAR.match(tokens[0][:1]):
        pattern = r"(?<![A-Za-z0-9_\-])" + pattern
    if anchored_right and isinstance(tokens[-1], str) and _WORD_CHAR.match(tokens[-1][-1:]):
        pattern = pattern + r"(?![A-Za-z0-9_\-])"
    flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    regex = re.compile(pattern, flags)
    return lambda text: regex.search(text) is not None


def _regex_matcher(value: SigmaRegularExpression) -> Matcher:
    flags = 0
    for flag in value.flags:
        flags |= value.sigma_to_python_flags[flag]
    regex = re.compile(str(value.regexp), flags)
    return lambda text: regex.search(text) is not None


def _cidr_matcher(value: SigmaCIDRExpression) -> Matcher:
    network = value.network
    finder = _IPV4_RE if network.version == 4 else _IPV6_RE

    def match(text: str) -> bool:
        for candidate in finder.findall(text):
            try:
                if ipaddress.ip_address(candidate) in network:
                    return True
            except ValueError:
                continue
        return False

    return match


# ----------------------------------------------------------------------
# Field mapping for web log lines (Plaso text/apache_access message:
# "http_request: METHOD URI PROTOCOL from: IP code: STATUS [referer: R]
# user_agent: UA"). A rule field listed here is matched against that part of
# the line only (exact = whole value, startswith / endswith = start / end of
# the value, contains = anywhere in it). Other fields, and lines that are not
# web log lines (or whose message does not parse), keep the loose matching.

_WEB_FIELDS = {
    "user_agent": ("c-useragent", "cs-user-agent", "cs(user-agent)", "useragent", "user-agent",
                   "user_agent", "http_user_agent"),
    "uri": ("c-uri", "cs-uri", "uri", "url", "request", "request_uri"),
    "uri_stem": ("c-uri-stem", "cs-uri-stem", "uri_path"),
    "uri_query": ("c-uri-query", "cs-uri-query", "uri_query"),
    "uri_extension": ("c-uri-extension", "uri_extension"),
    "method": ("cs-method", "c-method", "method", "http_method", "request_method"),
    "status": ("sc-status", "status", "status_code", "response_code"),
    "client_ip": ("c-ip", "src_ip", "client_ip", "clientip", "source_ip"),
    "referer": ("cs-referer", "cs-referrer", "cs(referer)", "referer", "referrer", "http_referer"),
}
_WEB_FIELD_OF = {name: key for key, names in _WEB_FIELDS.items() for name in names}

_APACHE_RE = re.compile(
    r"^http_request:\s+(?P<method>\S+)\s+(?P<uri>\S+)(?:\s+(?P<protocol>HTTP/\S+))?"
    r"\s+from:\s+(?P<client_ip>\S+)\s+code:\s+(?P<status>\S+)"
    r"(?:\s+referer:\s+(?P<referer>.*?))?(?:\s+user_agent:\s*(?P<user_agent>.*?))?\s*$",
    re.DOTALL)
_WEB_FIELDS_CACHE = "_sigma_web_fields"


def web_fields(event) -> Optional[dict]:
    """Fields of a web log line (cached on the event), None if it is not one.

    Parsed from the original message (raw_evidence). With -d the decoded
    payload ("[DECODED: ...]" appended to evidence) comes from the request,
    so it is added to the uri and uri_query fields.
    """
    if event is None:
        return None
    cached = event.__dict__.get(_WEB_FIELDS_CACHE, False)
    if cached is not False:
        return cached
    fields = None
    if is_web_event(event):
        raw = getattr(event, "raw_evidence", None) or event.evidence or ""
        match = _APACHE_RE.match(raw.strip())
        if match:
            fields = {k: v or "" for k, v in match.groupdict().items()}
            stem, _, query = fields["uri"].partition("?")
            name = stem.rsplit("/", 1)[-1]
            fields["uri_stem"] = stem
            fields["uri_query"] = query
            fields["uri_extension"] = name.rsplit(".", 1)[-1] if "." in name else ""
            evidence = event.evidence or ""
            decoded = evidence[len(raw):].strip() if evidence.startswith(raw) else ""
            if decoded:
                fields["uri"] += " " + decoded
                fields["uri_query"] += " " + decoded
    event.__dict__[_WEB_FIELDS_CACHE] = fields
    return fields


def _field_string_matcher(value: SigmaString) -> Callable[[str], bool]:
    """Match a Sigma string against ONE field value (anchored at both ends
    unless the value starts / ends with `*`)."""
    tokens = list(value.s)
    if not tokens:
        return lambda v: v == ""
    parts = []
    for part in tokens:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:  # placeholder: unknown value
            parts.append(".*")
    flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    regex = re.compile("".join(parts), flags)
    return lambda v: regex.fullmatch(v) is not None


def _field_value_matcher(value) -> Callable[[str], bool]:
    if isinstance(value, SigmaString):
        return _field_string_matcher(value)
    if isinstance(value, SigmaRegularExpression):
        return _regex_matcher(value)
    if isinstance(value, SigmaNumber):
        number = str(value.number)
        return lambda v: v.strip() == number
    if isinstance(value, SigmaCIDRExpression):
        network = value.network

        def in_network(v: str) -> bool:
            try:
                return ipaddress.ip_address(v.strip()) in network
            except ValueError:
                return False
        return in_network
    if isinstance(value, SigmaExpansion):
        subs = [_field_value_matcher(v) for v in value.values]
        return lambda v: any(m(v) for m in subs)
    if isinstance(value, SigmaNull):
        return lambda v: False
    raise UnsupportedSigmaFeature(f"value type {type(value).__name__}")


def _field_matcher(field: Optional[str], value) -> Matcher:
    """Matcher of `field: value`: on a web log line a mapped field is matched
    against its own value; otherwise the loose matcher on the whole text."""
    loose = _value_matcher(value)
    key = _WEB_FIELD_OF.get((field or "").lower())
    if key is None:
        return loose
    exact = _field_value_matcher(value)

    def match(text: str) -> bool:
        fields = web_fields(getattr(text, "event", None))
        if fields is None:
            return loose(text)
        return exact(fields[key])

    return match


def _value_matcher(value, keyword: bool = False) -> Matcher:
    if isinstance(value, SigmaString):  # includes SigmaCasedString
        return _string_matcher(value, keyword)
    if isinstance(value, SigmaRegularExpression):
        return _regex_matcher(value)
    if isinstance(value, SigmaNumber):
        regex = re.compile(rf"(?<!\d){re.escape(str(value.number))}(?!\d)")
        return lambda text: regex.search(text) is not None
    if isinstance(value, SigmaCIDRExpression):
        return _cidr_matcher(value)
    if isinstance(value, SigmaExpansion):
        subs = [_value_matcher(v, keyword) for v in value.values]
        return lambda text: any(m(text) for m in subs)
    if isinstance(value, SigmaNull):
        return _never
    raise UnsupportedSigmaFeature(f"value type {type(value).__name__}")


def _compile(node) -> Matcher:
    if isinstance(node, ConditionAND):
        subs = [_compile(a) for a in node.args]
        return lambda text: all(m(text) for m in subs)
    if isinstance(node, ConditionOR):
        subs = [_compile(a) for a in node.args]
        return lambda text: any(m(text) for m in subs)
    if isinstance(node, ConditionNOT):
        sub = _compile(node.args[0])
        return lambda text: not sub(text)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        # Web log field mapping, otherwise the field name is ignored (loose)
        return _field_matcher(node.field, node.value)
    if isinstance(node, ConditionValueExpression):  # keyword search
        return _value_matcher(node.value, keyword=True)
    raise UnsupportedSigmaFeature(f"condition node {type(node).__name__}")


def build_matcher(sigma_rule: SigmaRule) -> Matcher:
    """Compile all conditions of a Sigma rule into one matcher (conditions are OR-ed)."""
    matchers = [_compile(c.parsed) for c in sigma_rule.detection.parsed_condition]
    if len(matchers) == 1:
        return matchers[0]
    return lambda text: any(m(text) for m in matchers)


# ----------------------------------------------------------------------
# Generic keys
# ----------------------------------------------------------------------
# Sigma rules have no high_level_event, so keys are chosen per EVENT (one
# Sigma rule may match lines from different logs) from the Plaso parser,
# falling back to the source file path (display_name). Sources are extractor
# functions in utils/util.py, as for atlas rules.

WEB_KEYS = [
    KeyDefinition("Request_URI", "extract_http_request_uri"),
    KeyDefinition("HTTP_Method", "extract_webshell_http_method"),
    KeyDefinition("Source_IP", "extract_webshell_source_ip"),
    KeyDefinition("Response_Code", "extract_webshell_response_code"),
    KeyDefinition("User_Agent", "extract_webshell_user_agent"),
]

AUTH_KEYS = [
    KeyDefinition("Target_User", "extract_generic_target_user"),
    KeyDefinition("Source_IP", "extract_auth_source_ip"),
    KeyDefinition("Service", "extract_auth_service"),
]

_WEB_PARSERS = ("text/apache_access",)
_WEB_FILES = ("access.log", "access_log")
_AUTH_PARSERS = ("text/syslog", "text/syslog_traditional", "systemd_journal")
_AUTH_FILES = ("auth.log", "syslog")


def _parser_and_path(low_level_event):
    # plugin = "{source}-{source_long}-{parser}" (LowLevelTimeline)
    parser = (getattr(low_level_event, "plugin", "") or "").rsplit("-", 1)[-1]
    path = (getattr(low_level_event, "path", "") or "").lower()
    return parser, path


def select_generic_keys(low_level_event) -> List[KeyDefinition]:
    """Pick the generic key profile for an event (web, auth/syslog, or none)."""
    parser, path = _parser_and_path(low_level_event)
    if parser in _WEB_PARSERS or any(f in path for f in _WEB_FILES):
        return WEB_KEYS
    if parser in _AUTH_PARSERS or any(f in path for f in _AUTH_FILES):
        return AUTH_KEYS
    return []


# ----------------------------------------------------------------------
# Logsource gating: a rule whose logsource names a log type is matched only
# against lines of that type (Plaso parser; the file path is a fallback for
# other text parsers, never for file-system rows such as filestat, whose
# message is a file's metadata, not a log line). Any other logsource
# (process_creation, auditd, Windows, ...) is matched against every line.

_WEB_CATEGORIES = ("proxy", "webserver")
_SYSLOG_CATEGORIES = ("sshd",)
_SYSLOG_SERVICES = ("sshd", "syslog", "auth", "cron")
_NOT_A_LOG_LINE = ("filestat",)
# Host telemetry (process / file / network events): never matched against web
# log lines, where a value such as Image|endswith '/dirb' would only hit a
# requested URI (e.g. "GET /dirb"); every other line is still matched.
_HOST_CATEGORIES = ("process_creation", "file_event", "network_connection")
_HOST_SERVICES = ("auditd",)


def is_web_event(low_level_event) -> bool:
    parser, path = _parser_and_path(low_level_event)
    return parser in _WEB_PARSERS or (
        parser not in _NOT_A_LOG_LINE and any(f in path for f in _WEB_FILES))


def is_syslog_event(low_level_event) -> bool:
    parser, path = _parser_and_path(low_level_event)
    return parser in _AUTH_PARSERS or (
        parser not in _NOT_A_LOG_LINE and any(f in path for f in _AUTH_FILES))


def logsource_filter(sigma_rule: SigmaRule):
    """Event filter for the rule's logsource (None = every line)."""
    ls = sigma_rule.logsource
    category = (ls.category or "").lower()
    service = (ls.service or "").lower()
    if category in _WEB_CATEGORIES:
        return is_web_event
    if category in _SYSLOG_CATEGORIES or service in _SYSLOG_SERVICES:
        return is_syslog_event
    if category in _HOST_CATEGORIES or service in _HOST_SERVICES:
        return _not_web_event
    return None


def _not_web_event(low_level_event) -> bool:
    return not is_web_event(low_level_event)


def _category(sigma_rule: SigmaRule) -> str:
    ls = sigma_rule.logsource
    return ls.category or ls.service or ls.product or "Unknown"


def _level(sigma_rule: SigmaRule) -> Optional[str]:
    return sigma_rule.level.name.lower() if sigma_rule.level else None


def _status(sigma_rule: SigmaRule) -> str:
    return sigma_rule.status.name.lower() if sigma_rule.status else "experimental"


class SigmaAdapter(RuleAdapter):
    """SigmaHQ rules stored in src/sigmadft/rules/sigma/."""

    name = "sigma"
    rules_subdir = "sigma"

    def load(self, file_path: str) -> Rule:
        with open(file_path, "r", encoding="utf-8") as f:
            text = f.read()

        # collect_errors: tolerate metadata issues (non-namespaced tags,
        # non-UUID id) that do not affect detection.
        sigma_rule = SigmaRule.from_yaml(text, collect_errors=True)
        matcher = build_matcher(sigma_rule)

        return Rule(
            title=sigma_rule.title or "",
            id=str(sigma_rule.id) if sigma_rule.id else "",
            description=(sigma_rule.description or "").strip(),
            category=_category(sigma_rule),
            detection=DetectionDefinition(keywords=[], matcher=matcher,
                                          event_filter=logsource_filter(sigma_rule)),
            status=_status(sigma_rule),
            level=_level(sigma_rule),
            author=sigma_rule.author,
            date=sigma_rule.date,
            modified=sigma_rule.modified,
            references=list(sigma_rule.references or []),
            tags=[str(t) for t in (sigma_rule.tags or [])],
            is_sigma_rule=True,
            source=self.name,
            key_selector=select_generic_keys,
        )
