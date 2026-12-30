# src/sigmadft/analyses/detection/extractors.py

# Extractors: each keys[].source of a rule is a method of Utils with that name.

import ast
import re
from urllib.parse import urlparse
from sigmadft.core.events import LowLevelEvent


class Utils:
    """Utility functions for extracting information from events - standardized to use LowLevelEvent"""
        
    @staticmethod
    def get_file_path(low_level_event: LowLevelEvent) -> str:
        """Extract file path from the low level event"""
        return low_level_event.path
    
    @staticmethod
    def get_timestamp(low_level_event: LowLevelEvent) -> str:
        """Extract timestamp from the low level event"""
        return low_level_event.date_time_min
    
    @staticmethod
    def get_event_type(low_level_event: LowLevelEvent) -> str:
        """Extract event type from the low level event"""
        return low_level_event.type
    
    @staticmethod
    def get_plugin_name(low_level_event: LowLevelEvent) -> str:
        """Extract plugin name from the low level event"""
        return low_level_event.plugin
    
    @staticmethod
    def get_evidence(low_level_event: LowLevelEvent) -> str:
        """Extract evidence from the low level event"""
        return low_level_event.evidence

    @staticmethod
    def get_browser(low_level_event: LowLevelEvent) -> str:
        """Extract browser information from plugin string"""
        browsers = {
            "firefox": "Mozilla Firefox",
            "chrome": "Chromium based Browser",
            "edge": "Microsoft Edge",
            "safari": "Safari",
        }
        
        # Get plugin from the low level event
        plugin = low_level_event.plugin
        if not plugin:
            return "Unknown Browser"
            
        plugin_lower = plugin.lower()
        for key, value in browsers.items():
            if key in plugin_lower:
                return value
        return "Unknown Browser"

    @staticmethod
    def extract_url(low_level_event: LowLevelEvent) -> str:
        """Extract URL from evidence string"""
        evidence = low_level_event.evidence
            
        # First try to get URL before any parentheses
        url_match = evidence.split(" (")[0].strip()
        if url_match.startswith(("http://", "https://", "www.")):
            return url_match

        # If that fails, try to find URL in the full string
        url_pattern = r'https?://[^\s()"]+'
        match = re.search(url_pattern, evidence)
        if match:
            return match.group(0)

        return ""
    
    @staticmethod
    def extract_domain_from_url(low_level_event: LowLevelEvent) -> str:
        """Extract URL from evidence string"""
        url = Utils.extract_url(low_level_event)
        if url:
            # Parse the URL and extract the domain (netloc)
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            # Remove 'www.' prefix if present
            if domain.startswith('www.'):
                domain = domain[4:]
                
            return domain

        return ""
    
    @staticmethod
    def extract_youtube_video_title(low_level_event: LowLevelEvent) -> str:
        """Extract YouTube video title from evidence string"""
        evidence = low_level_event.evidence 
        
        # Plaso history format: "<URL> (<Title>) [count: N] ..."
        # Take everything between the first " (" after the URL and ") [count:",
        # so titles containing parentheses, e.g. "Mangu (Lyrics) - YouTube", stay intact.
        match = re.search(r'^\S+\s+\((.*?)\)\s+\[count:', evidence)
        if match:
            return match.group(1).strip()

        # Fallback: first parenthesised text
        # Pattern: (Title - YouTube) or (Title)
        title_pattern = r'\(([^)]+(?:\s*-\s*YouTube)?)\)'
        match = re.search(title_pattern, evidence)
        
        if match:
            title = match.group(1)
            return title.strip()
        
        return ""
    
    @staticmethod
    def extract_google_search_term(low_level_event: LowLevelEvent) -> str:
        """Extract search term from Google search URL"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for Google search: q=SEARCH_TERM
        search_match = re.search(r'[?&]q=([^&\s]+)', evidence)
        if search_match:
            search_term = search_match.group(1)
            # URL decode the search term
            search_term = search_term.replace('%20', ' ').replace('%22', '"').replace('%27', "'")
            search_term = search_term.replace('+', ' ')  # Google uses + for spaces
            return search_term
        
        return ""
    
    @staticmethod
    def extract_bing_search_term(low_level_event: LowLevelEvent) -> str:
        """Extract search term from Bing search URL"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for Bing search: q=SEARCH_TERM
        search_match = re.search(r'[?&]q=([^&\s]+)', evidence)
        if search_match:
            search_term = search_match.group(1)
            # URL decode the search term
            search_term = search_term.replace('%20', ' ').replace('%22', '"').replace('%27', "'")
            search_term = search_term.replace('+', ' ')  # Bing also uses + for spaces
            search_term = search_term.replace('%2B', '+')  # Handle encoded plus signs
            return search_term
        
        return ""
    
    @staticmethod
    def extract_useradd_activity_type(low_level_event: LowLevelEvent) -> str:
        """Extract the type of useradd activity (new user, new group, failed)"""
        evidence = low_level_event.evidence
        
        if 'new user:' in evidence:
            return "User Created"
        elif 'new group:' in evidence:
            return "Group Created"
        elif 'failed adding user' in evidence:
            return "User Creation Failed"
        elif re.search(r'COMMAND=\S*useradd\b', evidence):
            return "User Add Command"

        return "Unknown Activity"
    
    @staticmethod
    def extract_useradd_username(low_level_event: LowLevelEvent) -> str:
        """Extract username from useradd log entry"""
        evidence = low_level_event.evidence
        
        # Pattern for new user: name=username
        user_match = re.search(r'name=([^\s]+)', evidence)
        if user_match:
            return user_match.group(1)
        
        # Pattern for failed adding user 'username'
        failed_match = re.search(r"failed adding user '([^']+)'", evidence)
        if failed_match:
            return failed_match.group(1)

        # Pattern for sudo command: COMMAND=/usr/sbin/useradd [options] username
        command_match = re.search(r'COMMAND=\S*useradd\b.*\s([^\s]+)\s*$', evidence)
        if command_match:
            return command_match.group(1)

        return ""
    
    @staticmethod
    def extract_useradd_creator(low_level_event: LowLevelEvent) -> str:
        """Extract the user who created the new user (from sudo logs)"""
        evidence = low_level_event.evidence
        
        # Look for sudo log pattern: username : TTY=pts/0 ; PWD=/path ; USER=root ; COMMAND=/usr/sbin/useradd
        sudo_match = re.search(r'(\w+)\s*:\s*TTY=.*COMMAND=\S*useradd\b', evidence)
        if sudo_match:
            return sudo_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_useradd_uid(low_level_event: LowLevelEvent) -> str:
        """Extract UID from useradd log entry"""
        evidence = low_level_event.evidence
        
        uid_match = re.search(r'UID=(\d+)', evidence)
        if uid_match:
            return uid_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_useradd_gid(low_level_event: LowLevelEvent) -> str:
        """Extract GID from useradd log entry"""
        evidence = low_level_event.evidence
        
        gid_match = re.search(r'GID=(\d+)', evidence)
        if gid_match:
            return gid_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_useradd_home(low_level_event: LowLevelEvent) -> str:
        """Extract home directory from useradd log entry"""
        evidence = low_level_event.evidence
        
        home_match = re.search(r'home=([^\s]+)', evidence)
        if home_match:
            return home_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_useradd_shell(low_level_event: LowLevelEvent) -> str:
        """Extract shell from useradd log entry"""
        evidence = low_level_event.evidence
        
        shell_match = re.search(r'shell=([^\s]+)', evidence)
        if shell_match:
            return shell_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_useradd_exit_code(low_level_event: LowLevelEvent) -> str:
        """Extract exit code from failed useradd attempts"""
        evidence = low_level_event.evidence
        
        exit_code_match = re.search(r'exit code:\s*(\d+)', evidence)
        if exit_code_match:
            return exit_code_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_usermod_activity_type(low_level_event: LowLevelEvent) -> str:
        """Extract the type of usermod activity"""
        evidence = low_level_event.evidence
        
        if 'add' in evidence and 'to group' in evidence:
            if 'shadow group' in evidence:
                return "Added to Shadow Group"
            else:
                return "Added to Group"
        elif 'COMMAND=' in evidence and 'usermod' in evidence:
            return "User Modification Command"
        elif 'usermod' in evidence:
            return "User Modified"
        
        return "Unknown Modification"
    
    @staticmethod
    def extract_usermod_target_user(low_level_event: LowLevelEvent) -> str:
        """Extract the target username being modified"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: add 'username' to group 'groupname'
        add_group_match = re.search(r"add '([^']+)' to (?:shadow )?group", evidence)
        if add_group_match:
            return add_group_match.group(1)
        
        # Pattern for sudo command: COMMAND=/usr/sbin/usermod -aG group username
        command_match = re.search(r'COMMAND=.*usermod.*\s+([^\s]+)', evidence)
        if command_match:
            return command_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_usermod_creator(low_level_event: LowLevelEvent) -> str:
        """Extract the user who executed the usermod command"""
        evidence = low_level_event.evidence
        
        # Look for sudo log pattern: username : TTY=pts/0 ; PWD=/path ; USER=root ; COMMAND=/usr/sbin/usermod
        sudo_match = re.search(r'(\w+)\s*:\s*TTY=.*COMMAND=.*usermod', evidence)
        if sudo_match:
            return sudo_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_usermod_group(low_level_event: LowLevelEvent) -> str:
        """Extract the group name from usermod activity"""
        evidence = low_level_event.evidence
        
        # Pattern for: add 'username' to group 'groupname'
        group_match = re.search(r"to (?:shadow )?group '([^']+)'", evidence)
        if group_match:
            return group_match.group(1)
        
        # Pattern for command arguments: -aG groupname
        command_group_match = re.search(r'-aG\s+([^\s]+)', evidence)
        if command_group_match:
            return command_group_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_usermod_group_type(low_level_event: LowLevelEvent) -> str:
        """Extract whether it's a regular or shadow group"""
        evidence = low_level_event.evidence
        
        if 'shadow group' in evidence:
            return "shadow"
        elif 'to group' in evidence:
            return "regular"
        
        return ""
    
    @staticmethod
    def extract_usermod_command_args(low_level_event: LowLevelEvent) -> str:
        """Extract the full command arguments from usermod command"""
        evidence = low_level_event.evidence
        
        # Extract arguments from COMMAND=/usr/sbin/usermod [args]
        command_match = re.search(r'COMMAND=.*usermod\s+(.+)', evidence)
        if command_match:
            return command_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_auth_failure_type(low_level_event: LowLevelEvent) -> str:
        """Extract the type of authentication failure"""
        evidence = low_level_event.evidence
        
        if 'Failed password for invalid user' in evidence:
            return "Failed Password (Invalid User)"
        elif 'Failed password for' in evidence:
            return "Failed Password"
        elif 'authentication failure' in evidence:
            return "Authentication Failure"
        elif 'PAM' in evidence and 'authentication failure' in evidence:
            return "PAM Authentication Failure"
        elif 'Disconnected from' in evidence and 'preauth' in evidence:
            return "Disconnected (Preauth)"
        
        return "Unknown Auth Failure"
    
    @staticmethod
    def extract_auth_target_user(low_level_event: LowLevelEvent) -> str:
        """Extract the target username from authentication attempt"""
        evidence = low_level_event.evidence
        
        # Pattern for: Failed password for [invalid user] username
        failed_password_match = re.search(r'Failed password for (?:invalid user )?([^\s]+)', evidence)
        if failed_password_match:
            return failed_password_match.group(1)
        
        # Pattern for: Disconnected from invalid user username
        disconnected_match = re.search(r'Disconnected from (?:invalid user )?([^\s]+)', evidence)
        if disconnected_match:
            return disconnected_match.group(1)
        
        # Pattern for PAM auth failure: user=username
        pam_match = re.search(r'user=([^\s]+)', evidence)
        if pam_match:
            return pam_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_auth_source_ip(low_level_event: LowLevelEvent) -> str:
        """Extract source IP address from authentication attempt"""
        evidence = low_level_event.evidence
        
        # Pattern for: from IP_ADDRESS port
        ip_port_match = re.search(r'from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', evidence)
        if ip_port_match:
            return ip_port_match.group(1)
        
        # Pattern for: rhost=IP_ADDRESS
        rhost_match = re.search(r'rhost=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', evidence)
        if rhost_match:
            return rhost_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_auth_source_port(low_level_event: LowLevelEvent) -> str:
        """Extract source port from authentication attempt"""
        evidence = low_level_event.evidence
        
        # Pattern for: from IP port PORT_NUMBER
        port_match = re.search(r'port (\d+)', evidence)
        if port_match:
            return port_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_auth_service(low_level_event: LowLevelEvent) -> str:
        """Extract the service/daemon that handled the authentication"""
        evidence = low_level_event.evidence
        
        # Extract service from log format: [service_name pid: ####]
        service_match = re.search(r'\[([^\s\]]+)', evidence)
        if service_match:
            return service_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_auth_user_validity(low_level_event: LowLevelEvent) -> str:
        """Extract whether the user is valid or invalid"""
        evidence = low_level_event.evidence
        
        if 'invalid user' in evidence:
            return "invalid"
        elif 'Failed password for' in evidence or 'authentication failure' in evidence:
            return "valid"
        
        return ""
    
    @staticmethod
    def extract_auth_tty(low_level_event: LowLevelEvent) -> str:
        """Extract TTY information from authentication attempt"""
        evidence = low_level_event.evidence
        
        # Pattern for: tty=TTY_VALUE
        tty_match = re.search(r'tty=([^\s]+)', evidence)
        if tty_match:
            return tty_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_auth_remote_host(low_level_event: LowLevelEvent) -> str:
        """Extract remote host information"""
        evidence = low_level_event.evidence
        
        # Pattern for: rhost=HOSTNAME (usually same as IP for direct connections)
        rhost_match = re.search(r'rhost=([^\s]+)', evidence)
        if rhost_match and rhost_match.group(1):
            return rhost_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_session_target_user(low_level_event: LowLevelEvent) -> str:
        """Extract the target user for whom the session is opened"""
        evidence = low_level_event.evidence
        
        
        # Pattern for: session opened for user USERNAME by
        target_match = re.search(r'session opened for user ([^\s]+)', evidence)
        if target_match:
            return target_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_session_executor_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user who initiated the session"""
        evidence = low_level_event.evidence
        
        
        # Pattern for: by USERNAME(uid=####)
        executor_match = re.search(r'by ([^\s\(]+)(?:\(uid=\d+\))?', evidence)
        if executor_match:
            executor = executor_match.group(1)
            # Handle cases where 'by' is followed by (uid=###) without username
            if executor.startswith('(uid='):
                return "system"
            return executor
        
        # If no specific user mentioned, it's likely a system-initiated session
        if 'by (uid=' in evidence:
            return "system"
        
        return ""
    
    @staticmethod
    def extract_session_service_name(low_level_event: LowLevelEvent) -> str:
        """Extract the service that opened the session"""
        evidence = low_level_event.evidence
        
        # Extract service from log format: [service_name pid: ####]
        service_match = re.search(r'\[([^\s\]]+)', evidence)
        if service_match:
            return service_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_session_executor_uid(low_level_event: LowLevelEvent) -> str:
        """Extract the UID of the user who initiated the session"""
        evidence = low_level_event.evidence
        
        
        # Pattern for: by username(uid=####) or by (uid=####)
        uid_match = re.search(r'uid=(\d+)', evidence)
        if uid_match:
            return uid_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_session_type(low_level_event: LowLevelEvent) -> str:
        """Extract the type of session based on the service"""
        
        service = Utils.extract_session_service_name(low_level_event)
        
        if service == 'sudo':
            return "Privilege Escalation"
        elif service == 'sshd':
            return "SSH Login"
        elif 'systemd-logind' in service or 'gdm' in service:
            return "System Login"
        elif service == 'su':
            return "User Switch"
        elif service == 'cron' or 'CRON' in service:
            return "Scheduled Task"
        else:
            return "Other Session"

    @staticmethod
    def extract_cron_session_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user of a cron PAM session (opened or closed)"""
        evidence = low_level_event.evidence

        # Pattern for: session opened/closed for user USERNAME[(uid=####)]
        user_match = re.search(r'session (?:opened|closed) for user ([^\s(]+)', evidence)
        if user_match:
            return user_match.group(1)

        return ""

    @staticmethod
    def extract_cron_session_action(low_level_event: LowLevelEvent) -> str:
        """Extract whether the cron PAM session was opened or closed"""
        evidence = low_level_event.evidence

        action_match = re.search(r'session (opened|closed) for user', evidence)
        if action_match:
            return action_match.group(1)

        return ""

    @staticmethod
    def extract_cron_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the cron process id from [CRON  pid: ####]"""
        evidence = low_level_event.evidence

        pid_match = re.search(r'CRON\s+pid:\s*(\d+)', evidence)
        if pid_match:
            return pid_match.group(1)

        return ""

    # Plaso cron syslog line: "Cron ran: COMMAND for user: USER pid: PID"
    _CRON_RAN_RE = re.compile(r'Cron ran: (.*) for user: (\S+) pid: (\d+)', re.DOTALL)
    # the line of cron itself: "[CRON  pid: 1749] (root) CMD (cd / && run-parts ...)"
    _CRON_CMD_RE = re.compile(r'\[CRON\s+pid: (?P<pid>\d+)\] \((?P<user>\S+)\) CMD \((?P<command>.*)\)', re.DOTALL)

    @staticmethod
    def _cron_job(low_level_event: LowLevelEvent):
        """(command, user, pid) of a cron job, or None"""
        match = Utils._CRON_RAN_RE.search(low_level_event.evidence)
        if match:
            return match.groups()
        match = Utils._CRON_CMD_RE.search(low_level_event.evidence)
        return match.group('command', 'user', 'pid') if match else None

    @staticmethod
    def extract_cron_ran_command(low_level_event: LowLevelEvent) -> str:
        """Extract the command run by cron (Plaso "Cron ran:" line)"""
        job = Utils._cron_job(low_level_event)
        return job[0].strip() if job else ""

    @staticmethod
    def extract_cron_ran_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user the cron job ran as (Plaso "Cron ran:" line)"""
        job = Utils._cron_job(low_level_event)
        return job[1] if job else ""

    @staticmethod
    def extract_cron_ran_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of the cron job (Plaso "Cron ran:" line)"""
        job = Utils._cron_job(low_level_event)
        return job[2] if job else ""

    # systemd unit status line: "[systemd  pid: 1] Starting <Description>...",
    # "... Started <Description>." or, in newer systemd,
    # "... Starting <unit> - <Description>..." / "... Finished <unit> - <Description>."
    # (also Stopping / Stopped)
    _SYSTEMD_UNIT_RE = re.compile(
        r'\[systemd\s+pid:\s*(\d+)\]\s+(Starting|Started|Finished|Stopping|Stopped) (?:(\S+) - )?(.+?)\.*$')

    # systemd: "[systemd  pid: 1] phpsessionclean.service: Deactivated successfully."
    _SYSTEMD_DEACTIVATED_RE = re.compile(
        r'\[systemd\s+pid:\s*(\d+)\]\s+(\S+): (Deactivated) successfully\.')

    @staticmethod
    def _systemd_parts(evidence: str):
        """(pid, action, unit name, unit description) of a systemd unit line; without a description the unit name"""
        match = Utils._SYSTEMD_UNIT_RE.search(evidence)
        if match:
            return match.group(1), match.group(2), match.group(3) or "", match.group(4)
        match = Utils._SYSTEMD_DEACTIVATED_RE.search(evidence)
        if match:
            return match.group(1), match.group(3), match.group(2), match.group(2)
        return "", "", "", ""

    @staticmethod
    def extract_systemd_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the systemd process id from [systemd  pid: ####]"""
        return Utils._systemd_parts(low_level_event.evidence)[0]

    @staticmethod
    def extract_systemd_action(low_level_event: LowLevelEvent) -> str:
        """Extract the systemd action: Starting, Started, Finished, Stopping, Stopped or Deactivated"""
        return Utils._systemd_parts(low_level_event.evidence)[1]

    @staticmethod
    def extract_systemd_unit_name(low_level_event: LowLevelEvent) -> str:
        """Extract the unit name (e.g. motd-news.service), only written by newer systemd"""
        return Utils._systemd_parts(low_level_event.evidence)[2]

    @staticmethod
    def extract_systemd_unit(low_level_event: LowLevelEvent) -> str:
        """Extract the unit description from "Starting [<unit> - ]<Description>..." and similar lines"""
        return Utils._systemd_parts(low_level_event.evidence)[3]

    # Output of the Ubuntu motd-news script: "[50-motd-news  pid: N] <news line>"
    _MOTD_NEWS_RE = re.compile(r'\[50-motd-news\s+pid:\s*(\d+)\]\s*(.*?)\s*$')

    @staticmethod
    def extract_motd_news_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of the 50-motd-news script"""
        match = Utils._MOTD_NEWS_RE.search(low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_motd_news_text(low_level_event: LowLevelEvent) -> str:
        """Extract the news line written by the 50-motd-news script"""
        match = Utils._MOTD_NEWS_RE.search(low_level_event.evidence)
        return match.group(2) if match else ""

    # apport SysV init script (log_daemon_msg + log_end_msg):
    # "[apport  pid: N] * Starting automatic crash report generation: apport", "[apport  pid: N] ...done."
    _APPORT_INIT_RE = re.compile(
        r'\[apport\s+pid:\s*(\d+)\]\s+(?:\* (Starting|Stopping) .+?: apport|\.\.\.(done)\.)')

    @staticmethod
    def extract_apport_process(low_level_event: LowLevelEvent) -> str:
        """Extract who wrote the apport line: apport (init script) or systemd (apport.service)"""
        if Utils._APPORT_INIT_RE.search(low_level_event.evidence):
            return "apport"
        if Utils._SYSTEMD_UNIT_RE.search(low_level_event.evidence):
            return "systemd"
        return ""

    @staticmethod
    def extract_apport_action(low_level_event: LowLevelEvent) -> str:
        """Extract the action: Starting, Stopping, Done (init script) or the systemd action"""
        match = Utils._APPORT_INIT_RE.search(low_level_event.evidence)
        if match:
            return match.group(2) or "Done"
        return Utils.extract_systemd_action(low_level_event)

    @staticmethod
    def extract_apport_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of the apport init script or of systemd"""
        match = Utils._APPORT_INIT_RE.search(low_level_event.evidence)
        if match:
            return match.group(1)
        return Utils.extract_systemd_pid(low_level_event)

    # OpenSSH sshd listen_on_addrs(): "Server listening on %s port %s%s%s." (optional " rdomain X")
    _SSHD_LISTEN_RE = re.compile(
        r'\[sshd\s+pid:\s*(\d+)\]\s+Server listening on (\S+) port (\d+)(?: rdomain (\S+?))?\.?$')

    # systemd status line of ssh.service: "Starting OpenBSD Secure Shell server..." (older systemd) or
    # "Starting ssh.service - OpenBSD Secure Shell server..." (newer systemd)
    _SSH_SERVICE_RE = re.compile(
        r'\[systemd\s+pid:\s*(\d+)\]\s+(Starting|Started|Stopping|Stopped) (?:ssh\.service - )?OpenBSD Secure Shell server\.')

    # OpenSSH sshd sigterm_handler(): "Received signal %d; terminating."
    _SSHD_STOP_RE = re.compile(r'\[sshd\s+pid:\s*(\d+)\]\s+(Received signal \d+); terminating\.')

    @staticmethod
    def extract_ssh_server_process(low_level_event: LowLevelEvent) -> str:
        """Extract who wrote the SSH server line: sshd or systemd (ssh.service)"""
        if (Utils._SSHD_LISTEN_RE.search(low_level_event.evidence)
                or Utils._SSHD_STOP_RE.search(low_level_event.evidence)):
            return "sshd"
        if Utils._SSH_SERVICE_RE.search(low_level_event.evidence):
            return "systemd"
        return ""

    @staticmethod
    def extract_ssh_server_action(low_level_event: LowLevelEvent) -> str:
        """Extract the action: "Listening on <addr> port <port>" or "Received signal 15" (sshd),
        or the systemd action"""
        match = Utils._SSHD_LISTEN_RE.search(low_level_event.evidence)
        if match:
            return f"Listening on {match.group(2)} port {match.group(3)}"
        match = (Utils._SSH_SERVICE_RE.search(low_level_event.evidence)
                 or Utils._SSHD_STOP_RE.search(low_level_event.evidence))
        return match.group(2) if match else ""

    @staticmethod
    def extract_ssh_server_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of sshd or of systemd"""
        match = (Utils._SSHD_LISTEN_RE.search(low_level_event.evidence)
                 or Utils._SSHD_STOP_RE.search(low_level_event.evidence)
                 or Utils._SSH_SERVICE_RE.search(low_level_event.evidence))
        return match.group(1) if match else ""

    @staticmethod
    def extract_sshd_listen_address(low_level_event: LowLevelEvent) -> str:
        """Extract the address sshd listens on (0.0.0.0 = all IPv4, :: = all IPv6)"""
        match = Utils._SSHD_LISTEN_RE.search(low_level_event.evidence)
        return match.group(2) if match else ""

    @staticmethod
    def extract_sshd_listen_port(low_level_event: LowLevelEvent) -> str:
        """Extract the port sshd listens on"""
        match = Utils._SSHD_LISTEN_RE.search(low_level_event.evidence)
        return match.group(3) if match else ""

    # dbus-daemon: the bus prefix is "[system] " or "[session uid=N pid=N] " (bus.c log_prefix)
    _DBUS_PREFIX_RE = re.compile(
        r'\[dbus-daemon\s+pid:\s*(\d+)\]\s+(?:message repeated (\d+) times: \[ )?\[(system|session[^\]]*)\] ')
    # activation.c: "Activating via systemd: service name='%s' unit='%s' requested by '%s' (%s)",
    # "Activating systemd to hand-off: service name=...", "Activating service name='%s' requested by ...",
    # "Successfully activated service '%s'"
    _DBUS_ACTIVATION_RE = re.compile(
        r"\] (?:(Activating via systemd|Activating systemd to hand-off|Activating)(?:: | )service name='([^']*)'"
        r"|Successfully (activated) service '([^']*)')")

    @staticmethod
    def extract_dbus_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the dbus-daemon process id"""
        match = Utils._DBUS_PREFIX_RE.search(low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_dbus_bus(low_level_event: LowLevelEvent) -> str:
        """Extract the bus: system, or session with the uid and pid of its owner"""
        match = Utils._DBUS_PREFIX_RE.search(low_level_event.evidence)
        return match.group(3) if match else ""

    @staticmethod
    def extract_dbus_repeat_count(low_level_event: LowLevelEvent) -> str:
        """Extract how many times the line was written (rsyslog "message repeated N times"), 1 if not repeated"""
        match = Utils._DBUS_PREFIX_RE.search(low_level_event.evidence)
        if not match:
            return ""
        return match.group(2) or "1"

    @staticmethod
    def extract_dbus_activation_action(low_level_event: LowLevelEvent) -> str:
        """Extract the activation step: Activating via systemd, Activating systemd to hand-off, Activating or Activated"""
        match = Utils._DBUS_ACTIVATION_RE.search(low_level_event.evidence)
        if not match:
            return ""
        return match.group(1) or "Activated"

    @staticmethod
    def extract_dbus_service_name(low_level_event: LowLevelEvent) -> str:
        """Extract the D-Bus service name, e.g. org.freedesktop.hostname1"""
        match = Utils._DBUS_ACTIVATION_RE.search(low_level_event.evidence)
        if not match:
            return ""
        return match.group(2) or match.group(4) or ""

    @staticmethod
    def extract_dbus_unit(low_level_event: LowLevelEvent) -> str:
        """Extract the systemd unit started for the service (only for activation via systemd)"""
        match = re.search(r"unit='([^']*)' requested by", low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_dbus_requester_command(low_level_event: LowLevelEvent) -> str:
        """Extract the command of the process that asked for the service (comm="...")"""
        match = re.search(r'requested by .*?comm="+([^"]*)"', low_level_event.evidence)
        return match.group(1).strip() if match else ""

    @staticmethod
    def extract_dbus_requester_uid(low_level_event: LowLevelEvent) -> str:
        """Extract the uid of the process that asked for the service"""
        match = re.search(r"requested by '[^']*' \(uid=(\d+)", low_level_event.evidence)
        return match.group(1) if match else ""

    # systemd manager (PID 1) start or re-execution, written as "[systemd  pid: 1] ..." or, through
    # the kernel log, "systemd[1]: ..." (src/core/main.c):
    # log_notice("Reexecuting."), log_info(PACKAGE_STRING " running in %ssystem mode. (...)"),
    # log_info("Detected virtualization %s."), log_info("Detected architecture %s.")
    _SYSTEMD_MANAGER_RE = re.compile(
        r'(?:systemd\[(\d+)\]:|\[systemd\s+pid:\s*(\d+)\]) (?:(Reexecuting)\.|systemd (\S+) running in system mode'
        r'|Detected (virtualization|architecture) (\S+?)\.)')
    # kernel ratelimit of writes to /dev/kmsg (include/linux/ratelimit.h):
    # "%s: %d output lines suppressed due to ratelimiting"
    _KMSG_RATELIMIT_RE = re.compile(r'\] (\S+): (\d+) output lines suppressed due to ratelimiting')

    @staticmethod
    def extract_systemd_manager_action(low_level_event: LowLevelEvent) -> str:
        """Extract the step: Reexecuting, Running, Detected virtualization/architecture or Output lines suppressed"""
        match = Utils._SYSTEMD_MANAGER_RE.search(low_level_event.evidence)
        if match:
            if match.group(3):
                return "Reexecuting"
            if match.group(4):
                return "Running"
            return f"Detected {match.group(5)}"
        if Utils._KMSG_RATELIMIT_RE.search(low_level_event.evidence):
            return "Output lines suppressed"
        return ""

    @staticmethod
    def extract_systemd_manager_detail(low_level_event: LowLevelEvent) -> str:
        """Extract the detail: systemd version, virtualization, architecture or number of suppressed lines"""
        match = Utils._SYSTEMD_MANAGER_RE.search(low_level_event.evidence)
        if match:
            return match.group(4) or match.group(6) or ""
        match = Utils._KMSG_RATELIMIT_RE.search(low_level_event.evidence)
        return f"{match.group(2)} lines" if match else ""

    @staticmethod
    def extract_systemd_manager_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of systemd (1)"""
        match = Utils._SYSTEMD_MANAGER_RE.search(low_level_event.evidence)
        return (match.group(1) or match.group(2)) if match else ""

    # systemd-journald.service (Description=Journal Service) started or stopped by systemd,
    # and journald receiving the stop signal (src/basic/log.c: "Received SIG%s from PID %"PRIu32" (%s).")
    _JOURNALD_UNIT_RE = re.compile(
        r'(?:systemd\[(\d+)\]:|\[systemd\s+pid:\s*(\d+)\]) (Starting|Started|Finished|Stopping|Stopped) '
        r'(?:systemd-journal(?:d|-flush)\.service - )?(Journal Service|Flush Journal to Persistent Storage)')

    @staticmethod
    def extract_journald_unit(low_level_event: LowLevelEvent) -> str:
        """Extract the unit description: Journal Service or Flush Journal to Persistent Storage"""
        match = Utils._JOURNALD_UNIT_RE.search(low_level_event.evidence)
        return match.group(4) if match else ""
    _JOURNALD_SIGNAL_RE = re.compile(
        r'(?:systemd-journald\[(\d+)\]:|\[systemd-journald\s+pid:\s*(\d+)\]) Received (SIG\w+) from PID (\d+) \(([^)]*)\)')

    @staticmethod
    def extract_journald_process(low_level_event: LowLevelEvent) -> str:
        """Extract who wrote the line: systemd (unit start/stop) or systemd-journald (signal)"""
        if Utils._JOURNALD_SIGNAL_RE.search(low_level_event.evidence):
            return "systemd-journald"
        if Utils._JOURNALD_UNIT_RE.search(low_level_event.evidence):
            return "systemd"
        return ""

    @staticmethod
    def extract_journald_action(low_level_event: LowLevelEvent) -> str:
        """Extract the action: Starting, Started, Stopping, Stopped or Received SIGTERM"""
        match = Utils._JOURNALD_SIGNAL_RE.search(low_level_event.evidence)
        if match:
            return f"Received {match.group(3)}"
        match = Utils._JOURNALD_UNIT_RE.search(low_level_event.evidence)
        return match.group(3) if match else ""

    @staticmethod
    def extract_journald_signal_sender(low_level_event: LowLevelEvent) -> str:
        """Extract who sent the signal, e.g. "systemd (PID 1)" or "systemd-shutdow (PID 1)" at shutdown"""
        match = Utils._JOURNALD_SIGNAL_RE.search(low_level_event.evidence)
        return f"{match.group(5)} (PID {match.group(4)})" if match else ""

    @staticmethod
    def extract_journald_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of systemd-journald (signal line) or of systemd (unit line)"""
        match = (Utils._JOURNALD_SIGNAL_RE.search(low_level_event.evidence)
                 or Utils._JOURNALD_UNIT_RE.search(low_level_event.evidence))
        return (match.group(1) or match.group(2)) if match else ""

    # systemd network daemons: Description= of the unit file -> unit name
    _SYSTEMD_NETWORK_UNITS = {
        "Network Name Resolution": "systemd-resolved.service",
        "Network Service": "systemd-networkd.service",
        "Network Time Synchronization": "systemd-timesyncd.service",
    }

    @staticmethod
    def extract_systemd_network_unit(low_level_event: LowLevelEvent) -> str:
        """Extract the unit name of a systemd network daemon, also for the old format without it"""
        match = Utils._SYSTEMD_UNIT_RE.search(low_level_event.evidence)
        if not match:
            return ""
        return match.group(3) or Utils._SYSTEMD_NETWORK_UNITS.get(match.group(4), "")

    # systemd-networkd link configuration (networkd.c, networkd-link.c, networkd-dhcp4.c) and
    # systemd-hostnamed host name change (hostnamed.c)
    _NETWORKD_RE = re.compile(
        r'\[(systemd-networkd|systemd-hostnamed)\s+pid:\s*(\d+)\]\s+(?:(\S+): )?'
        r'(Enumeration completed|Configured|Gained IPv6LL|IPv6 successfully enabled'
        r'|DHCPv4 address (\S+?)/(\d+)(?: via (\S+))?|Changed host name to \'([^\']*)\''
        r'|Link UP|Link DOWN|Gained carrier|Lost carrier|DHCPv[46] lease lost|Configuring with \S+)')

    # kernel driver of the network card: "[kernel] e1000e 0000:02:00.0 ens160: NIC Link is Down"
    _NIC_LINK_RE = re.compile(r'\[(kernel)\] (?:\[\s*\d+\.\d+\] )?e1000e \S+ (\S+): (NIC Link is (?:Up|Down))')

    @staticmethod
    def extract_networkd_process(low_level_event: LowLevelEvent) -> str:
        """Extract the daemon: systemd-networkd or systemd-hostnamed"""
        nic = Utils._NIC_LINK_RE.search(low_level_event.evidence)
        if nic:
            return nic.group(1)
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_networkd_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the daemon process id"""
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        return match.group(2) if match else ""

    @staticmethod
    def extract_networkd_interface(low_level_event: LowLevelEvent) -> str:
        """Extract the network interface, e.g. ens3 (empty for messages about all links)"""
        nic = Utils._NIC_LINK_RE.search(low_level_event.evidence)
        if nic:
            return nic.group(2)
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        return (match.group(3) or "") if match else ""

    @staticmethod
    def extract_networkd_event(low_level_event: LowLevelEvent) -> str:
        """Extract the event: Enumeration completed, Configured, DHCPv4 address, Gained IPv6LL, IPv6 enabled, Host name changed"""
        nic = Utils._NIC_LINK_RE.search(low_level_event.evidence)
        if nic:
            return nic.group(3)
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        if not match:
            return ""
        if match.group(5):
            return "DHCPv4 address"
        if match.group(8) is not None:
            return "Host name changed"
        return match.group(4)

    @staticmethod
    def extract_networkd_ip_address(low_level_event: LowLevelEvent) -> str:
        """Extract the DHCPv4 address with its prefix length, e.g. 10.143.2.4/17"""
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        return f"{match.group(5)}/{match.group(6)}" if match and match.group(5) else ""

    @staticmethod
    def extract_networkd_gateway(low_level_event: LowLevelEvent) -> str:
        """Extract the DHCPv4 gateway"""
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        return (match.group(7) or "") if match else ""

    @staticmethod
    def extract_networkd_host_name(low_level_event: LowLevelEvent) -> str:
        """Extract the new host name set by systemd-hostnamed"""
        match = Utils._NETWORKD_RE.search(low_level_event.evidence)
        return (match.group(8) or "") if match else ""

    # systemd-resolved start-up output (resolved-dns-trust-anchor.c, resolved-manager.c)
    _RESOLVED_STARTUP_RE = re.compile(
        r'\[systemd-resolved\s+pid:\s*(\d+)\]\s+(?:(\. IN DS) (\d+)|(Positive Trust Anchors):'
        r'|(Negative trust anchors): (.*?)\s*$|(Using system hostname) \'([^\']*)\')')

    @staticmethod
    def extract_resolved_startup_item(low_level_event: LowLevelEvent) -> str:
        """Extract the item: Positive trust anchor (DS), Positive Trust Anchors, Negative trust anchors or Using system hostname"""
        match = Utils._RESOLVED_STARTUP_RE.search(low_level_event.evidence)
        if not match:
            return ""
        if match.group(2):
            return "Positive trust anchor (DS)"
        return match.group(4) or match.group(5) or match.group(7)

    @staticmethod
    def extract_resolved_startup_detail(low_level_event: LowLevelEvent) -> str:
        """Extract the detail: DS key tag, number of negative trust anchors or the host name"""
        match = Utils._RESOLVED_STARTUP_RE.search(low_level_event.evidence)
        if not match:
            return ""
        if match.group(3):
            return f"key tag {match.group(3)}"
        if match.group(6) is not None:
            return f"{len(match.group(6).split())} domains"
        return match.group(8) or ""

    @staticmethod
    def extract_resolved_startup_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the systemd-resolved process id"""
        match = Utils._RESOLVED_STARTUP_RE.search(low_level_event.evidence)
        return match.group(1) if match else ""

    # systemd-timesyncd (timesyncd-manager.c): "Synchronized to time server %s (%s)." (v237),
    # "Contacted time server %s (%s)." (newer), "Network configuration changed, trying to establish connection."
    _TIMESYNCD_RE = re.compile(
        r'\[systemd-timesyncd\s+pid:\s*(\d+)\]\s+(?:(Synchronized|Contacted)(?: to)? time server (\S+) \(([^)]*)\)'
        r'|(Network configuration changed)\W+trying to establish connection)')

    @staticmethod
    def extract_timesyncd_action(low_level_event: LowLevelEvent) -> str:
        """Extract the action: Synchronized, Contacted or Network configuration changed"""
        match = Utils._TIMESYNCD_RE.search(low_level_event.evidence)
        return (match.group(2) or match.group(5)) if match else ""

    @staticmethod
    def extract_timesyncd_server(low_level_event: LowLevelEvent) -> str:
        """Extract the time server address and port, e.g. 91.189.89.198:123"""
        match = Utils._TIMESYNCD_RE.search(low_level_event.evidence)
        return (match.group(3) or "") if match else ""

    @staticmethod
    def extract_timesyncd_server_name(low_level_event: LowLevelEvent) -> str:
        """Extract the time server name, e.g. ntp.ubuntu.com"""
        match = Utils._TIMESYNCD_RE.search(low_level_event.evidence)
        return (match.group(4) or "") if match else ""

    @staticmethod
    def extract_timesyncd_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the systemd-timesyncd process id"""
        match = Utils._TIMESYNCD_RE.search(low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_apache_dummy_server(low_level_event: LowLevelEvent) -> str:
        """Extract the server description sent in the Apache internal dummy connection, e.g. Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1"""
        match = re.search(r'user_agent: (.+?) \(internal dummy connection\)', low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_web_browser(low_level_event: LowLevelEvent) -> str:
        """Extract the browser and its version from the user agent, e.g. HeadlessChrome/97.0.4692.71 (or WordPress/5.8.3).

        Edge, Opera, Samsung Browser and the iPhone browsers also name Chrome or Safari, so they are looked for first;
        Safari writes its version as Version/N.
        """
        user_agent = low_level_event.evidence.partition('user_agent: ')[2]
        match = re.match(r'Mozilla/5\.0 \(.*?\b((?:Edg|EdgA|EdgiOS|OPR|SamsungBrowser|CriOS|FxiOS|GSA)/[\d.]+)', user_agent)
        if match:
            return match.group(1)
        match = re.match(r'Mozilla/5\.0 \([^)]*\) AppleWebKit/[\d.]+ \([^)]*\) Version/([\d.]+) (?:Mobile/\w+ )?Safari/',
                         user_agent)
        if match:
            return f"Safari/{match.group(1)}"
        match = re.search(r'user_agent: (?:Mozilla/5\.0 \(.*?\b(?=(?:Headless)?Chrome|Firefox))?'
                          r'((?:Headless)?Chrome|Firefox|WordPress)/([\d.]+)',
                          low_level_event.evidence)
        return f"{match.group(1)}/{match.group(2)}" if match else ""

    # Generic syslog keys (generic_keys.py SYSLOG_KEYS), for atlas rules without keys.
    # Plaso syslog / journal: "[process  pid: N] message" (journal lines start with the host name);
    # kernel log: "[kernel] [uptime] process[N]: message" or "[kernel] [uptime] message".
    _SYSLOG_LINE_RE = re.compile(r'\[([^\]\s]+)\s+pid:\s*(\d+)\]\s+(.*)$', re.DOTALL)
    # "[process] [N]: message", syslog lines whose process id Plaso leaves in the message
    _SYSLOG_BRACKET_RE = re.compile(r'^\[([^\]\s]+)\]\s+\[(\d+)\]:\s+(.*)$', re.DOTALL)
    _KERNEL_LINE_RE = re.compile(
        r'\[kernel\]\s+(?:\[\s*[\d.]+\]\s+)?(?:([^\s\[\]:]+)\[(\d+)\]:\s+)?(.*)$', re.DOTALL)

    @staticmethod
    def _syslog_parts(evidence: str):
        match = (Utils._SYSLOG_BRACKET_RE.search(evidence)
                 or Utils._SYSLOG_LINE_RE.search(evidence))
        if match:
            return match.group(1), match.group(2), match.group(3)
        match = Utils._KERNEL_LINE_RE.search(evidence)
        if match:
            return match.group(1) or "kernel", match.group(2) or "", match.group(3)
        return "", "", evidence.strip()

    @staticmethod
    def extract_syslog_process(low_level_event: LowLevelEvent) -> str:
        """Extract the process that wrote the log line, e.g. systemd-timesyncd (kernel for kernel lines)"""
        return Utils._syslog_parts(low_level_event.evidence)[0]

    @staticmethod
    def extract_syslog_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the process id of the process that wrote the log line"""
        return Utils._syslog_parts(low_level_event.evidence)[1]

    @staticmethod
    def extract_syslog_message(low_level_event: LowLevelEvent) -> str:
        """Extract the log message without the process prefix (the whole text for other lines)"""
        return Utils._syslog_parts(low_level_event.evidence)[2].strip()

    # systemd-resolved: "Grace period over, resuming full feature set (X) for DNS server S."
    # (Plaso shows the comma as two spaces)
    _RESOLVED_GRACE_RE = re.compile(
        r'\[systemd-resolved\s+pid:\s*(\d+)\]\s+Grace period over\W+resuming full feature set '
        r'\(([^)]*)\) for DNS server (\S+?)\.?$')

    @staticmethod
    def extract_resolved_pid(low_level_event: LowLevelEvent) -> str:
        """Extract the systemd-resolved process id"""
        match = Utils._RESOLVED_GRACE_RE.search(low_level_event.evidence)
        return match.group(1) if match else ""

    @staticmethod
    def extract_resolved_feature_set(low_level_event: LowLevelEvent) -> str:
        """Extract the resumed DNS feature set, e.g. UDP+EDNS0"""
        match = Utils._RESOLVED_GRACE_RE.search(low_level_event.evidence)
        return match.group(2) if match else ""

    @staticmethod
    def extract_resolved_dns_server(low_level_event: LowLevelEvent) -> str:
        """Extract the DNS server address"""
        match = Utils._RESOLVED_GRACE_RE.search(low_level_event.evidence)
        return match.group(3) if match else ""

    @staticmethod
    def extract_webshell_command(low_level_event: LowLevelEvent) -> str:
        """Extract the command executed in web shell request"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: ?cmd=COMMAND or &cmd=COMMAND
        cmd_match = re.search(r'[?&]cmd=([^&\s]+)', evidence)
        if cmd_match:
            command = cmd_match.group(1)
            # URL decode basic characters
            command = command.replace('%20', ' ').replace('%2F', '/').replace('%3D', '=')
            return command
        
        # Pattern for: ?command=COMMAND
        command_match = re.search(r'[?&]command=([^&\s]+)', evidence)
        if command_match:
            command = command_match.group(1)
            command = command.replace('%20', ' ').replace('%2F', '/').replace('%3D', '=')
            return command
        
        return ""
    
    @staticmethod
    def extract_webshell_php_file(low_level_event: LowLevelEvent) -> str:
        """Extract the PHP file name from the request"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: GET /filename.php or POST /filename.php
        php_match = re.search(r'(?:GET|POST)\s+(/[^\s?]+\.php)', evidence)
        if php_match:
            return php_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_webshell_source_ip(low_level_event: LowLevelEvent) -> str:
        """Extract source IP address from HTTP request"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: from: IP_ADDRESS
        ip_match = re.search(r'from:\s+([^\s]+)', evidence)
        if ip_match:
            return ip_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_webshell_http_method(low_level_event: LowLevelEvent) -> str:
        """Extract HTTP method from the request"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: http_request: METHOD
        method_match = re.search(r'http_request:\s+(GET|POST|PUT|DELETE|HEAD|OPTIONS)', evidence)
        if method_match:
            return method_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_webshell_response_code(low_level_event: LowLevelEvent) -> str:
        """Extract HTTP response code"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: code: ###
        code_match = re.search(r'code:\s+(\d+)', evidence)
        if code_match:
            return code_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_webshell_user_agent(low_level_event: LowLevelEvent) -> str:
        """Extract User-Agent from the request"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        # Pattern for: user_agent: AGENT_STRING
        ua_match = re.search(r'user_agent:\s+(.+)', evidence)
        if ua_match:
            return ua_match.group(1)
        
        return ""
    
    @staticmethod
    def extract_webshell_attack_type(low_level_event: LowLevelEvent) -> str:
        """Classify the type of web shell attack"""
        evidence = getattr(low_level_event, 'evidence', '')
        if not evidence:
            return ""
        
        command = Utils.extract_webshell_command(low_level_event).lower()
        
        if any(func in command for func in ['eval', 'base64_decode', 'system', 'exec', 'shell_exec']):
            return "Code Injection"
        elif any(cmd in command for cmd in ['whoami', 'uname', 'systeminfo', 'ifconfig', 'netstat']):
            return "System Reconnaissance"
        elif any(cmd in command for cmd in ['ls', 'dir', 'pwd', 'cat']):
            return "File System Reconnaissance"
        elif any(cmd in command for cmd in ['ps', 'tasklist']):
            return "Process Reconnaissance"
        elif any(cmd in command for cmd in ['wget', 'curl', 'nc', 'netcat']):
            return "Network Activity"
        elif any(cmd in command for cmd in ['chmod', 'chown', 'passwd', 'useradd', 'sudo']):
            return "Privilege Escalation"
        elif any(cmd in command for cmd in ['ping']):
            return "Network Reconnaissance"
        else:
            return "Command Execution"

    # ------------------------------------------------------------------
    # Web requests (Plaso "text/apache_access" parser) and decoded payloads
    # ------------------------------------------------------------------
    # Message example:
    #   http_request: GET /path.php?wp_meta=WyJpZCJd HTTP/1.1 from: 172.17.130.196
    #   code: 200 user_agent: python-requests/2.27.1

    @staticmethod
    def extract_http_request_uri(low_level_event: LowLevelEvent) -> str:
        """Extract the requested URI (path and query string) of an HTTP request"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        uri_match = re.search(r'http_request:\s+\S+\s+(\S+)', evidence)
        return uri_match.group(1) if uri_match else ""

    @staticmethod
    def extract_decoded_payload(low_level_event: LowLevelEvent) -> str:
        """Extract the payload decoded by -d/--decode (the text of [DECODED: ...])"""
        return getattr(low_level_event, 'decoded_payload', None) or ""

    # ------------------------------------------------------------------
    # sudo (Plaso "text/syslog", "text/syslog_traditional", "systemd_journal")
    # ------------------------------------------------------------------
    # Message examples:
    #   [sudo] phopkins : TTY=pts/1 ; PWD=/var/www/... ; USER=root ; COMMAND=/bin/cat /etc/shadow
    #   kuncen [sudo  pid: 11629] testuser : TTY=pts/0 ; PWD=/home/testuser ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow

    @staticmethod
    def extract_sudo_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user who ran sudo"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        user_match = re.search(r'(\S+)\s+:\s+TTY=', evidence)
        return user_match.group(1) if user_match else ""

    @staticmethod
    def extract_sudo_tty(low_level_event: LowLevelEvent) -> str:
        """Extract the terminal sudo was run from"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        tty_match = re.search(r'TTY=([^\s;]+)', evidence)
        return tty_match.group(1) if tty_match else ""

    @staticmethod
    def extract_sudo_pwd(low_level_event: LowLevelEvent) -> str:
        """Extract the working directory sudo was run from"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        pwd_match = re.search(r'PWD=([^;]+?)\s*;', evidence)
        return pwd_match.group(1) if pwd_match else ""

    @staticmethod
    def extract_sudo_run_as(low_level_event: LowLevelEvent) -> str:
        """Extract the user the sudo command runs as"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        user_match = re.search(r';\s*USER=([^\s;]+)', evidence)
        return user_match.group(1) if user_match else ""

    @staticmethod
    def extract_sudo_command(low_level_event: LowLevelEvent) -> str:
        """Extract the command executed with sudo"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        command_match = re.search(r'COMMAND=(.+)$', evidence)
        return command_match.group(1).strip() if command_match else ""

    # ------------------------------------------------------------------
    # Logins (sshd, systemd-logind, PAM)
    # ------------------------------------------------------------------
    # Message examples:
    #   [sshd] [943610]: Accepted password for root from 243.23.54.175 port 37190 ssh2
    #   [systemd-logind  pid: 623] New session 44433 of user root.
    #   [sshd] [951322]: Failed password for root from 71.238.128.110 port 54700 ssh2
    #   [sshd  pid: 10808] pam_unix(sshd:auth): authentication failure; ... rhost=127.0.0.1  user=root

    @staticmethod
    def extract_login_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user of a login or login attempt"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        patterns = [
            r'Accepted \S+ for (\S+)',
            r'New session \S+ of user ([^\s.]+)',
            r'Failed password for (?:invalid user )?(\S+)',
            r'Invalid user (\S+)',
            r'authentication failure;.*\buser=(\S+)',
        ]
        for pattern in patterns:
            user_match = re.search(pattern, evidence)
            if user_match:
                return user_match.group(1)
        return ""

    @staticmethod
    def extract_generic_target_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user account an auth/syslog line is about (generic, any service).

        Used by the Sigma adapter's generic keys. Patterns are tried in order;
        for sudo the invoking user is returned (the run-as user is USER=).
        """
        evidence = getattr(low_level_event, 'evidence', '') or ''
        sudo_user = Utils.extract_sudo_user(low_level_event)
        if sudo_user:
            return sudo_user
        patterns = [
            r'(?:Accepted|Failed) \S+ for (?:invalid user )?(\S+)',
            r'Invalid user (\S+)',
            r'Disconnected from (?:invalid |authenticating )?user (\S+)',
            r'New session \S+ of user ([^\s.]+)',
            r'session (?:opened|closed) for user (\S+)',
            r'password changed for (\S+)',
            r'(?:new user|delete user|change user)[:\s]+(?:name=)?\'?([^\s\',]+)',
            r'\buser=([^\s,]+)',
        ]
        for pattern in patterns:
            user_match = re.search(pattern, evidence)
            if user_match:
                return user_match.group(1)
        return ""

    @staticmethod
    def extract_login_method(low_level_event: LowLevelEvent) -> str:
        """Extract how the user logged in (password, publickey, session)"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        method_match = re.search(r'Accepted (\S+) for', evidence)
        if method_match:
            return method_match.group(1)
        if 'New session' in evidence:
            return "session"
        return ""

    # ------------------------------------------------------------------
    # Account management (passwd, userdel)
    # ------------------------------------------------------------------
    # Message examples:
    #   [passwd] [951308]: pam_unix(passwd:chauthtok): password changed for webadmin_cyberpanel
    #   [userdel  pid: 1234] delete user 'bob'

    @staticmethod
    def extract_password_change_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user whose password was changed"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        user_match = re.search(r'password (?:changed|updated|reset) for (\S+)', evidence)
        return user_match.group(1) if user_match else ""

    @staticmethod
    def extract_password_change_action(low_level_event: LowLevelEvent) -> str:
        """Extract the password action (changed, updated, reset)"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        action_match = re.search(r'password (changed|updated|reset)', evidence)
        return action_match.group(1) if action_match else ""

    @staticmethod
    def extract_userdel_username(low_level_event: LowLevelEvent) -> str:
        """Extract the deleted user (or the user owning a removed group)"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        user_match = re.search(r"(?:delete|deleted|remove|removed) user '?([^'\s]+)", evidence)
        if user_match:
            return user_match.group(1)
        group_match = re.search(r"removed (?:shadow )?group '([^']+)'", evidence)
        return group_match.group(1) if group_match else ""

    @staticmethod
    def extract_userdel_activity_type(low_level_event: LowLevelEvent) -> str:
        """Classify the user deletion log line"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        if 'shadow group' in evidence:
            return "Shadow Group Removed"
        if re.search(r'(?:delete|deleted|remove|removed) user', evidence):
            return "User Deleted"
        return ""

    # Message example (permission denied):
    #   [python3  pid: 6020] ... file '/run/ubuntu-advantage//aptnews.json' couldn't be
    #   accessed by user '_apt'. - pkgAcquire::Run (13: Permission denied)

    @staticmethod
    def extract_permission_denied_target(low_level_event: LowLevelEvent) -> str:
        """Extract the path that could not be accessed (first quoted or bare absolute path)"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        path_match = (re.search(r"['\"](/[^'\"]+)['\"]", evidence)
                      or re.search(r'(?<![\w.])(/[^\s:;,()]+)', evidence))
        return path_match.group(1) if path_match else ""

    @staticmethod
    def extract_permission_denied_user(low_level_event: LowLevelEvent) -> str:
        """Extract the user that was denied access, if logged"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        user_match = re.search(r"by user '([^']+)'", evidence)
        return user_match.group(1) if user_match else ""

    # ------------------------------------------------------------------
    # Windows Prefetch (Plaso "prefetch" parser)
    # ------------------------------------------------------------------
    # Message example:
    #   Prefetch [MSEDGE.EXE] was executed - run count 3 path hints:
    #   \PROGRAM FILES (X86)\MICROSOFT\EDGE\APPLICATION\MSEDGE.EXE
    #   hash: 0xF6B373B3 volume: 1 [serial number: ...  device path: ...]

    @staticmethod
    def extract_win_prefetch_process_name(low_level_event: LowLevelEvent) -> str:
        """Executable name recorded in a Prefetch entry, e.g. MSEDGE.EXE"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        name_match = re.search(r'Prefetch \[([^\]]+)\] was executed', evidence)
        return name_match.group(1) if name_match else ""

    @staticmethod
    def extract_win_prefetch_process_path(low_level_event: LowLevelEvent) -> str:
        """Executable path from the Prefetch path hints"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        path_match = re.search(r'path hints: (.+?) hash:', evidence)
        return path_match.group(1).strip() if path_match else ""

    @staticmethod
    def extract_win_prefetch_run_count(low_level_event: LowLevelEvent) -> str:
        """Run count stored in the Prefetch file"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        count_match = re.search(r'was executed - run count (\d+)', evidence)
        return count_match.group(1) if count_match else ""

    # ---- Windows Security event 4688 (A new process has been created) ----
    # Plaso winevtx message: "[4688 / 0x1250] Provider identifier: {...} Source Name:
    # Microsoft-Windows-Security-Auditing Strings: ['v0'  'v1'  ...] Computer Name: ..."
    # Strings follow the EventData order documented by Microsoft (version 2):
    # 0 SubjectUserSid, 1 SubjectUserName, 2 SubjectDomainName, 3 SubjectLogonId,
    # 4 NewProcessId, 5 NewProcessName, 6 TokenElevationType, 7 ProcessId,
    # 8 CommandLine, 9 TargetUserSid, 10 TargetUserName, 11 TargetDomainName,
    # 12 TargetLogonId, 13 ParentProcessName, 14 MandatoryLabel
    @staticmethod
    def _win_evtx_strings(low_level_event: LowLevelEvent) -> list:
        """Parse the Strings list of a Plaso winevtx message into a list of values"""
        evidence = getattr(low_level_event, 'evidence', '') or ''
        block = re.search(r"Strings: \[(.*)\] Computer Name:", evidence, re.DOTALL)
        if not block:
            return []
        values = []
        # Each value is a Python-repr string literal ('...' or "..."), e.g. 'C:\\Windows\\explorer.exe'
        for m in re.finditer(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", block.group(1)):
            try:
                values.append(ast.literal_eval(m.group(0)))
            except (ValueError, SyntaxError):
                values.append(m.group(0)[1:-1])
        return values

    @staticmethod
    def _win_evtx_string_at(low_level_event: LowLevelEvent, index: int) -> str:
        values = Utils._win_evtx_strings(low_level_event)
        value = values[index] if index < len(values) else ""
        return "" if value == "-" else value

    @staticmethod
    def extract_win_4688_new_process_name(low_level_event: LowLevelEvent) -> str:
        """NewProcessName: full path of the created process"""
        return Utils._win_evtx_string_at(low_level_event, 5)

    @staticmethod
    def extract_win_4688_creator_process_name(low_level_event: LowLevelEvent) -> str:
        """ParentProcessName (Creator Process Name, event version 2)"""
        return Utils._win_evtx_string_at(low_level_event, 13)

    @staticmethod
    def extract_win_4688_command_line(low_level_event: LowLevelEvent) -> str:
        """CommandLine (empty unless 'Include command line in process creation events' is enabled)"""
        return Utils._win_evtx_string_at(low_level_event, 8)

    @staticmethod
    def extract_win_4688_subject_user(low_level_event: LowLevelEvent) -> str:
        """Creator Subject as DOMAIN\\Account"""
        user = Utils._win_evtx_string_at(low_level_event, 1)
        domain = Utils._win_evtx_string_at(low_level_event, 2)
        return f"{domain}\\{user}" if domain and user else user

    @staticmethod
    def extract_win_4688_token_elevation_type(low_level_event: LowLevelEvent) -> str:
        """TokenElevationType mapped to its documented meaning"""
        value = Utils._win_evtx_string_at(low_level_event, 6)
        mapping = {
            '%%1936': 'Type 1 (full token)',
            '%%1937': 'Type 2 (elevated token)',
            '%%1938': 'Type 3 (limited token)',
        }
        return mapping.get(value, value)
