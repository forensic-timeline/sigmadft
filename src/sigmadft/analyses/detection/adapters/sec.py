# src/sigmadft/analyses/detection/adapters/sec.py

"""Adapter for SEC (Simple Event Correlator, https://simple-evcorr.github.io/)
rule files, as written for reconsec
(https://github.com/forensic-timeline/reconsec/blob/main/web-attack-rules.conf).

One *.conf file in rules-anomaly/sec/ holds many rules; every rule becomes one
SigmaDFT Rule, named <file>#L<line of its type= line> in type_candidate.

The line each pattern is matched against is rebuilt like reconsec's
log-decoder.py does it from a Plaso CSV row:

    "<datetime without fraction> <parser> <display_name> <message>"

where <message> is the SigmaDFT evidence (with " [DECODED: ...]" under -d),
plus the reconsec annotation ' [RCE: "<decoded query>"]' when a query value
starts with a command (inserted before " [DECODED: ...]", so that the patterns
that end with a decoded payload still see it at the end of the line).

Changes made to the patterns when they are loaded (the file is not changed):
  - "((?i)...)": Perl allows an inline flag anywhere, Python only at the start,
    so it becomes "((?i:...))".
  - The reconsec evidence path "(?:OS|GZIP):.*evidences[\\/](\\S+)" (and its
    variants) becomes "[A-Z]+:(\\S++)": any Plaso display_name (possessive, see
    GENERIC_PATH).

Rule types:
  - Single, SingleWithSuppress: every matching line is marked (SEC reports
    SingleWithSuppress once per window; SigmaDFT marks each line).
  - PairWithWindow: the lines of pattern and pattern2 are marked only when a
    pattern line is followed, within `window` seconds, by a pattern2 line of
    the same source IP (the from: value of the request). Its type and category
    come from the SingleWithThreshold rule that counts the pair's
    "action2=event ..." text; that rule is not loaded on its own.
  - SingleWithThreshold with thresh <= 1 (not used by a pair): as Single.
  - Anything else is skipped with a warning.

Speed: each pattern keeps the literals every match must contain (required_literals,
case ignored); a line whose rebuilt SEC line lacks one is skipped without running
the regex. The check is on the SEC line itself, so it cannot change a result.

Output: type = desc, category = the class of the "[CLASS: name]" tag of the
action (EXPLOIT, RECON, PRIV_ESC), level from that class (LEVELS), keys = the
generic keys of the kind of log line (generic_keys.select_generic_keys).
"""

import os
import re
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from sigmadft.analyses.detection.adapters.base import RuleAdapter
from sigmadft.analyses.detection.generic_keys import select_generic_keys
from sigmadft.analyses.detection.rule import DetectionDefinition, Rule

# Level of a rule from the class of its action tag; other classes: DEFAULT_LEVEL
LEVELS = {"EXPLOIT": "high", "PRIV_ESC": "high", "RECON": "medium"}
DEFAULT_LEVEL = "medium"

# Rule types handled as one regex per line
_SINGLE_TYPES = {"Single", "SingleWithSuppress"}

_TAG = re.compile(r"\[([A-Z_]+):\s*([^\]\s]+)\s*\]")

# reconsec's COMMAND_KEYWORDS (log-decoder.py), used for the [RCE: ...] tag; its
# missing comma that merged "ss" and "docker" into "ssdocker" is fixed, as in
# core/decoder.py
RCE_KEYWORDS = [
    "id", "whoami", "uname", "date", "cal", "uptime", "who", "w", "last", "finger",
    "lsb_release", "clear", "netstat", "ip", "ifconfig", "ss", "netcat", "ls", "find",
    "chmod", "chown", "rm", "mv", "echo", "base64", "dir", "cp", "cd", "cat", "head",
    "tail", "less", "more", "strings", "last", "wget", "curl", "fetch", "ps", "top",
    "tmux", "screen", "mysql", "psql", "pgsql", "mongo", "redis-cli", "tar", "zip",
    "unzip", "7z", "rar", "bash", "sh", ".sh", "perl", "python", "python3", "php",
    "ruby", "lua", "gcc", "nc", "socat", "ssh", "nmap", "masscan", "tcpdump",
    "wireshark", "tshark", "ettercap", "dsniff", "iptables", "ufw", "firewalld",
    "hydra", "medusa", "john", "hashcat", "gdb", "strace", "ltrace", "systemctl",
    "service", "init.d", "rc.d", "pwd", "dpkg", "ps", "ss", "docker", "kubectl", "helm",
    "git", "svn", "hg",
]
_ESCAPED = sorted((re.escape(k) for k in dict.fromkeys(RCE_KEYWORDS)), key=len, reverse=True)
_CMD_START_DECODED = re.compile(r"^(?:" + "|".join(_ESCAPED) + r")\s", re.IGNORECASE)
_CMD_START_RAW = re.compile(r"^(?:" + "|".join(_ESCAPED) + r")(?:\+|%20|\s)", re.IGNORECASE)
_HTTP_URI = re.compile(r"http_request:\s*(?:GET|POST|PUT|DELETE|HEAD)\s+([^ ]*)", re.IGNORECASE)
_ANY_QUERY_URI = re.compile(r"(/[^\s\"']*\?[^\s\"']*)")
_FROM = re.compile(r"\bfrom:\s*(\S+)")
_FRACTION = re.compile(r"\.\d+(?=(?:[+-]\d\d:\d\d|Z)?$)")

# Attributes caching the SEC line of an event and its lowercase form
_SEC_LINE = "_sec_line"
_SEC_LOWER = "_sec_lower"


# --------------------------------------------------------------------------- file

def parse_conf(path: str) -> List[Dict[str, str]]:
    """The rules of a SEC file: one dict of key=value per rule ('type=' starts a
    rule), plus '_line' = line number of its type= line. Comments (#) and blank
    lines are skipped; a line ending in a backslash continues on the next one."""
    rules: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    pending = ""
    pending_line = 0
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\r\n")
            if not pending and (not line.strip() or line.lstrip().startswith("#")):
                continue
            if line.endswith("\\") and not line.endswith("\\\\"):
                if not pending:
                    pending_line = number
                pending += line[:-1]
                continue
            if pending:
                line, number, pending = pending + line, pending_line, ""
            key, sep, value = line.strip().partition("=")
            if not sep:
                continue
            key = key.strip()
            if key == "type":
                current = {"_line": str(number)}
                rules.append(current)
            if current is not None:
                current[key] = value
    return rules


# ----------------------------------------------------------------------- patterns

def fix_inline_flags(pattern: str) -> str:
    """'((?i)X)' -> '((?i:X))': Python accepts global inline flags only at the start."""
    while True:
        start = pattern.find("((?i)")
        if start < 0:
            return pattern
        depth, i = 0, start
        while i < len(pattern):
            ch = pattern[i]
            if ch == "\\":
                i += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        else:
            return pattern  # unbalanced: leave it, re.compile reports it
        pattern = pattern[:start] + "((?i:" + pattern[start + 5:i] + "))" + pattern[i + 1:]


# "(?:OS|GZIP):<wildcard>evidences[\\/](\S+)" and "<wildcard>evidences[\\/](\S+)"
_WILD = r"(?:\.\*\??|\[\^\\n\]\*\??)"
_EVIDENCE = r"evidences\[\\\\/\]\(\\S\+\)"
_PREFIXED_PATH = re.compile(r"\(\?:OS\|GZIP\):" + _WILD + _EVIDENCE)
_BARE_PATH = re.compile(r"(" + _WILD + r")" + _EVIDENCE)
# Possessive (\S++): what follows the path in every pattern starts with \s, .*, .*? or
# [^\n]*, so giving characters back never makes a match possible; without it
# Python backtracks through the path for each failing line (30x slower on wheeler)
GENERIC_PATH = r"[A-Z]+:(\S++)"


def generalize_path(pattern: str) -> str:
    """The reconsec evidence folder in a pattern becomes any Plaso display_name."""
    pattern = _PREFIXED_PATH.sub(lambda m: GENERIC_PATH, pattern)
    return _BARE_PATH.sub(lambda m: m.group(1) + GENERIC_PATH, pattern)


# Shortest literal kept by the prefilter (shorter ones skip too few lines)
_MIN_LITERAL = 3


def _required(pattern: str, i: int = 0, close: bool = False) -> Tuple[Optional[str], int]:
    """(text, end): the literal characters every match of pattern[i:] contains, in
    order, with NUL between parts that need not be adjacent; text None when the
    level has a '|' (then nothing is certain). Stops at ')' when close."""
    out: List[str] = []
    alternation = False
    n = len(pattern)

    def optional_last():
        if out:
            out[-1] = "\0"

    while i < n:
        ch = pattern[i]
        if ch == ")" and close:
            break
        if ch == "\\":
            nxt = pattern[i + 1] if i + 1 < n else ""
            out.append(nxt if (nxt and not nxt.isalnum()) else "\0")
            i += 2
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            out.append("\0")
            i = j + 1
        elif ch == "(":
            j = i + 1
            look = pattern.startswith(("?=", "?!", "?<=", "?<!"), j)
            if pattern.startswith("?", j):  # (?:  (?i:  (?P<n>  lookarounds
                k = j + 1
                while k < n and pattern[k] not in ":)" and not (pattern[k] == ">" and pattern[j + 1] == "P"):
                    k += 1
                j = k + 1 if k < n and pattern[k] in ":>" else k
            inner, j = _required(pattern, j, close=True)
            i = j + 1  # after ')'
            out.append("\0")
            # A group followed by ?, * or {0,...} may be absent
            if i < n and pattern[i] in "?*":
                optional = True
            elif i < n and pattern[i] == "{":
                end = pattern.find("}", i)
                optional = pattern[i + 1:end if end >= 0 else n].split(",")[0].strip() in ("", "0")
            else:
                optional = False
            if not look and not optional and inner is not None:
                out.append(inner)
                out.append("\0")
        elif ch == "|":
            alternation = True
            i += 1
        elif ch in "?*":
            optional_last()
            i += 1
        elif ch == "{":
            end = pattern.find("}", i)
            end = n if end < 0 else end
            if pattern[i + 1:end].split(",")[0].strip() in ("", "0"):
                optional_last()
            i = end + 1
        elif ch == "+":
            i += 1
        elif ch in ".^$":
            out.append("\0")
            i += 1
        else:
            out.append(ch)
            i += 1
    return (None if alternation else "".join(out)), i


def required_literals(pattern: str) -> Tuple[str, ...]:
    """Lowercase literals of at least _MIN_LITERAL characters that every line a
    pattern matches contains (case ignored, so that (?i:...) parts are safe)."""
    text, _ = _required(pattern)
    if not text:
        return ()
    runs = {run.lower() for run in text.split("\0") if len(run) >= _MIN_LITERAL}
    return tuple(sorted(runs, key=len, reverse=True))


class SecPattern:
    """One compiled SEC pattern with its prefilter, matched against an event."""

    def __init__(self, pattern: str):
        source = generalize_path(fix_inline_flags(pattern))
        self.regex = re.compile(source)
        self.literals = required_literals(source)

    def matches(self, event) -> bool:
        if self.literals:
            lowered = sec_line_lower(event)
            if any(lit not in lowered for lit in self.literals):
                return False
        return self.regex.search(sec_line(event)) is not None


# -------------------------------------------------------------------------- lines

def rce_tag(message: str) -> str:
    """reconsec's ' [RCE: "<decoded query>"]' annotation (log-decoder.py
    detect_rce_query_simple) or ''. Set when a value of the query of the first
    request URI starts with a command keyword followed by whitespace."""
    try:
        m = _HTTP_URI.search(message)
        raw_uri = m.group(1) if m else None
        if not raw_uri:
            m2 = _ANY_QUERY_URI.search(message)
            raw_uri = m2.group(1) if m2 else None
        if not raw_uri or "?" not in raw_uri:
            return ""
        raw_uri = raw_uri.replace("~", "%")
        query = urllib.parse.urlparse(raw_uri).query or ""
        if not query:
            return ""
        values = urllib.parse.parse_qs(query, keep_blank_values=True)
        for vals in values.values():
            for raw_val in vals:
                decoded = urllib.parse.unquote_plus(raw_val).strip()
                if _CMD_START_DECODED.match(decoded) or _CMD_START_RAW.match(raw_val):
                    return f' [RCE: "{urllib.parse.unquote_plus(query)}"]'
    except Exception:
        return ""
    return ""


def sec_line(event) -> str:
    """The line SEC would see for this event (built once, cached on the event)."""
    line = event.__dict__.get(_SEC_LINE)
    if line is not None:
        return line
    row = (event.provenance or {}).get("raw_entry") or []
    when = _FRACTION.sub("", row[0]) if len(row) > 0 else (event.date_time_min or "")
    parser = row[5] if len(row) > 5 else ""
    display = row[6] if len(row) > 6 else (event.path or "")
    raw = getattr(event, "raw_evidence", None)
    raw = event.evidence if raw is None else raw
    message = event.evidence or ""
    tag = rce_tag(raw)
    if tag:
        # Before the decoded payload: patterns expect " [DECODED: ...]" at the end
        message = raw + tag + message[len(raw):] if message.startswith(raw) else message + tag
    line = f"{when} {parser} {display} {message}"
    event.__dict__[_SEC_LINE] = line
    return line


def sec_line_lower(event) -> str:
    lowered = event.__dict__.get(_SEC_LOWER)
    if lowered is None:
        lowered = sec_line(event).lower()
        event.__dict__[_SEC_LOWER] = lowered
    return lowered


# ------------------------------------------------------------------- correlation

def _time(event) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(event.date_time_min).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _source_ip(event) -> Optional[str]:
    raw = getattr(event, "raw_evidence", None) or event.evidence or ""
    m = _FROM.search(raw)
    return m.group(1) if m else None


def pair_correlator(first: SecPattern, second: SecPattern, window: float) -> Callable[[list], list]:
    """Keeps, of the events matching either pattern, those of a pair: a first
    event followed (time, then line order) within `window` seconds by a second
    event of the same source IP. Both events of every pair are kept."""

    def correlate(events: list) -> list:
        dated = []
        for e in events:
            t = _time(e)
            if t is not None:
                dated.append((t, e.id if isinstance(e.id, int) else 0, e))
        dated.sort(key=lambda x: (x[0], x[1]))
        keep = set()
        open_first: Dict[Optional[str], list] = {}  # ip -> [(time, event)] of first events
        for t, _, e in dated:
            ip = _source_ip(e)
            if second.matches(e):
                starts = open_first.get(ip, [])
                starts[:] = [(t0, e0) for t0, e0 in starts if (t - t0).total_seconds() <= window]
                if starts:
                    keep.add(id(e))
                    keep.update(id(e0) for _, e0 in starts)
            if first.matches(e):
                open_first.setdefault(ip, []).append((t, e))
        return [e for e in events if id(e) in keep]

    return correlate


# ------------------------------------------------------------------------ adapter

def _tag(action: str) -> Tuple[Optional[str], Optional[str]]:
    m = _TAG.search(action or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def _message(action: str) -> str:
    """Readable text of a write action: after its tag, without $n / %n variables."""
    text = _TAG.split(action or "", maxsplit=1)[-1] if _TAG.search(action or "") else ""
    text = re.sub(r"\s*(?:from\s+)?[$%]\d+\b.*$", "", text).strip(" -—:")
    return text


def _event_text(action2: str) -> Optional[str]:
    """The constant word of an 'event ...' action, e.g. SEQ_MATCH_CYBERPANEL."""
    m = re.search(r"\bevent\b(.*)", action2 or "")
    if not m:
        return None
    words = [w for w in m.group(1).split() if not re.fullmatch(r"[$%]\d+", w) and w != "from"]
    return words[0] if words else None


class SecAdapter(RuleAdapter):
    """SEC rule files (*.conf) stored in rules-anomaly/sec/."""

    name = "sec"
    rules_subdir = "sec"

    def discover(self) -> List[str]:
        path = Path(self.rules_dir)
        if not path.exists():
            return []
        return sorted(str(f) for f in path.rglob("*.conf"))

    def load(self, file_path: str) -> Rule:
        rules, _ = self.load_many(file_path)
        if not rules:
            raise ValueError("No usable SEC rule in the file")
        return rules[0]

    def load_many(self, file_path: str) -> Tuple[List[Rule], List[str]]:
        """Every usable rule of a SEC file, and warnings for those skipped."""
        entries = parse_conf(file_path)
        warnings: List[str] = []
        # Threshold rules that count the synthetic event of a pair
        pair_events = {_event_text(e.get("action2", "")) for e in entries
                       if e.get("type") == "PairWithWindow"}
        pair_events.discard(None)
        counters = {}
        for e in entries:
            if e.get("type") == "SingleWithThreshold":
                for word in pair_events:
                    if word in e.get("pattern", ""):
                        counters[word] = e

        rules: List[Rule] = []
        for e in entries:
            kind, where = e.get("type", ""), f"line {e['_line']}"
            try:
                if e.get("ptype", "RegExp") != "RegExp" or e.get("ptype2", "RegExp") != "RegExp":
                    warnings.append(f"{where}: ptype {e.get('ptype')} not supported, skipped")
                    continue
                if kind in _SINGLE_TYPES:
                    rules.append(self._single(e))
                elif kind == "SingleWithThreshold":
                    if any(word in e.get("pattern", "") for word in pair_events):
                        continue  # reporting stage of a pair (used by the pair rule)
                    if int(e.get("thresh", "1") or 1) <= 1:
                        rules.append(self._single(e))
                    else:
                        warnings.append(f"{where}: SingleWithThreshold thresh > 1 not supported, skipped")
                elif kind == "PairWithWindow":
                    rules.append(self._pair(e, counters.get(_event_text(e.get("action2", "")))))
                else:
                    warnings.append(f"{where}: type {kind} not supported, skipped")
            except (re.error, ValueError) as ex:
                warnings.append(f"{where}: {ex}, skipped")
        return rules, warnings

    def _rule(self, entry, title, description, klass, name, detection) -> Rule:
        return Rule(
            title=title,
            id=f"sec:{name or 'rule'}:L{entry['_line']}",
            description=description,
            category=klass or "Unknown",
            detection=detection,
            status="experimental",
            level=LEVELS.get(klass, DEFAULT_LEVEL),
            tags=[f"sec.{klass}.{name}"] if klass else [],
            is_sigma_rule=True,
            source=self.name,
            rule_file=f"#L{entry['_line']}",
            key_selector=select_generic_keys,
        )

    def _single(self, entry) -> Rule:
        if "pattern" not in entry:
            raise ValueError("no pattern")
        pattern = SecPattern(entry["pattern"])
        klass, name = _tag(entry.get("action", ""))
        desc = (entry.get("desc") or name or "SEC rule").strip()
        detection = DetectionDefinition(
            keywords=[],
            matcher=lambda text, p=pattern: p.matches(text.event),
        )
        description = f"{desc} (SEC {klass}: {name})" if klass else desc
        return self._rule(entry, desc, description, klass, name, detection)

    def _pair(self, entry, counter) -> Rule:
        if "pattern" not in entry or "pattern2" not in entry:
            raise ValueError("pair without pattern2")
        first, second = SecPattern(entry["pattern"]), SecPattern(entry["pattern2"])
        window = float(entry.get("window", "0") or 0)
        action = (counter or {}).get("action", "")
        klass, name = _tag(action)
        desc1, desc2 = (entry.get("desc") or "").strip(), (entry.get("desc2") or "").strip()
        title = _message(action) or f"{desc1} / {desc2}"
        detection = DetectionDefinition(
            keywords=[],
            matcher=lambda text, a=first, b=second: a.matches(text.event) or b.matches(text.event),
            correlate=pair_correlator(first, second, window),
        )
        description = (f"{desc1} followed within {window:g} s by {desc2} from the same IP"
                       + (f" (SEC {klass}: {name})" if klass else ""))
        return self._rule(entry, title, description, klass, name, detection)
