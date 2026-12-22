# tests/detection/test_sigma_gating.py

"""Logsource gating of Sigma rules (sigmadft/analyses/detection/adapters/sigma.py):
an auditd rule is matched only against Linux Audit records, wherever they were
logged (audit.log, syslog, journal), not against other lines.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import unittest
from types import SimpleNamespace

from sigma.rule import SigmaRule

from sigmadft.analyses.detection.adapters.sigma import is_audit_event, logsource_filter

AUDIT = ('[kernel] audit: type=1400 audit(1743606542.703:108): apparmor="DENIED" '
         'operation="mknod" class="file" profile="ubuntu_pro_apt_news"')
SUDO = "[sudo] jhall : TTY=pts/1 ; PWD=/var/www/uploads ; USER=root ; COMMAND=list"


def event(message, parser, path):
    return SimpleNamespace(evidence=message, raw_evidence=message,
                           plugin=f"LOG-Log File-{parser}", path=path)


class AuditGatingTest(unittest.TestCase):

    def test_audit_records(self):
        for parser, path in (("text/syslog", "EXT:/var/log/kern.log.1"),
                             ("text/syslog_traditional", "OS:/var/log/syslog"),
                             ("systemd_journal", "EXT:/var/log/journal/system.journal")):
            self.assertTrue(is_audit_event(event(AUDIT, parser, path)), parser)
        self.assertTrue(is_audit_event(event(
            "[TTY pid: 10] uid=0 data=6C73", "text/selinux", "EXT:/var/log/audit/audit.log")))

    def test_other_lines(self):
        self.assertFalse(is_audit_event(event(SUDO, "text/syslog_traditional", "OS:/var/log/auth.log")))
        self.assertFalse(is_audit_event(event(
            "http_request: GET /?q=audit(1743606542.703:108) from: 10.0.0.1 code: 200",
            "text/apache_access", "OS:/var/log/apache2/access.log")))
        self.assertFalse(is_audit_event(event(
            "/var/log/audit/audit.log Type: file", "filestat", "EXT:/var/log/audit/audit.log")))

    def test_auditd_rule_uses_the_gate(self):
        rule = SigmaRule.from_yaml("""
title: Audit rule
logsource: {product: linux, service: auditd}
detection:
    selection: {type: TTY}
    condition: selection
""")
        self.assertIs(logsource_filter(rule), is_audit_event)


if __name__ == "__main__":
    unittest.main()
