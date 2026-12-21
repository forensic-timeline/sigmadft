# src/sigmadft/analyses/detection/generic_keys.py

# Generic keys: key profiles chosen per EVENT from the kind of log line, so a
# rule does not need its own extractor functions.
#
# - Sigma rules have no high_level_event: every matched line gets the Sigma
#   profile (web, or auth/syslog), see select_generic_keys.
# - Atlas rules that give no high_level_event.keys get the atlas profile (web,
#   or syslog: Process, PID, Message), see select_atlas_generic_keys. Their
#   description template can use these keys, e.g.
#   "{keys[Process]} (pid {keys[PID]}): {keys[Message]}".
#
# The kind of log line comes from the Plaso parser (end of plugin), falling back
# to the source file path (display_name). Sources are extractor functions in
# extractors.py (class Utils), as for atlas rules.

from typing import List

from sigmadft.analyses.detection.rule import KeyDefinition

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

SYSLOG_KEYS = [
    KeyDefinition("Process", "extract_syslog_process"),
    KeyDefinition("PID", "extract_syslog_pid"),
    KeyDefinition("Message", "extract_syslog_message"),
]

# Any other line (file system rows, browser history, Windows, ...)
OTHER_KEYS = [
    KeyDefinition("Message", "extract_syslog_message"),
]

WEB_PARSERS = ("text/apache_access",)
WEB_FILES = ("access.log", "access_log")
SYSLOG_PARSERS = ("text/syslog", "text/syslog_traditional", "systemd_journal")
SYSLOG_FILES = ("auth.log", "syslog")


def parser_and_path(low_level_event):
    # plugin = "{source}-{source_long}-{parser}" (LowLevelTimeline)
    parser = (getattr(low_level_event, "plugin", "") or "").rsplit("-", 1)[-1]
    path = (getattr(low_level_event, "path", "") or "").lower()
    return parser, path


def _kind(low_level_event) -> str:
    parser, path = parser_and_path(low_level_event)
    if parser in WEB_PARSERS or any(f in path for f in WEB_FILES):
        return "web"
    if parser in SYSLOG_PARSERS or any(f in path for f in SYSLOG_FILES):
        return "syslog"
    return "other"


def select_generic_keys(low_level_event) -> List[KeyDefinition]:
    """Sigma profile for an event: web, auth/syslog, or none."""
    kind = _kind(low_level_event)
    if kind == "web":
        return WEB_KEYS
    if kind == "syslog":
        return AUTH_KEYS
    return []


def select_atlas_generic_keys(low_level_event) -> List[KeyDefinition]:
    """Atlas profile for an event of a rule without keys: web, syslog, or the message only."""
    kind = _kind(low_level_event)
    if kind == "web":
        return WEB_KEYS
    if kind == "syslog":
        return SYSLOG_KEYS
    return OTHER_KEYS
