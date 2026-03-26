"""
log_parser.py
Parses raw log files into structured LogEvent objects.
Supports SSH auth logs, Apache access logs, and syslog format.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class LogEvent:
    """Represents a single parsed log entry."""
    raw_line: str
    log_type: str
    timestamp: Optional[datetime] = None
    source_ip: Optional[str] = None
    username: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "raw": self.raw_line,
            "type": self.log_type,
            "timestamp": str(self.timestamp) if self.timestamp else None,
            "source_ip": self.source_ip,
            "username": self.username,
            "action": self.action,
            "status": self.status,
            "extra": self.extra,
        }


class LogParser:
    """
    Detects log format and parses entries into LogEvent objects.
    """

    # Regex patterns for common log formats
    SSH_PATTERNS = {
        "failed_password": re.compile(
            r"(?P<timestamp>\w+ \d+ \d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
        ),
        "accepted_password": re.compile(
            r"(?P<timestamp>\w+ \d+ \d+:\d+:\d+).*Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
        ),
        "invalid_user": re.compile(
            r"(?P<timestamp>\w+ \d+ \d+:\d+:\d+).*Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
        ),
        "sudo": re.compile(
            r"(?P<timestamp>\w+ \d+ \d+:\d+:\d+).*sudo.*USER=(?P<user>\S+).*COMMAND=(?P<command>.+)"
        ),
    }

    APACHE_PATTERN = re.compile(
        r'(?P<ip>\d+\.\d+\.\d+\.\d+).*\[(?P<timestamp>[^\]]+)\] "(?P<method>\w+) (?P<path>\S+)[^"]*" (?P<status>\d+)'
    )

    def parse_file(self, filepath: str) -> list[LogEvent]:
        """Read a log file and return a list of parsed LogEvent objects."""
        events = []
        log_type = self._detect_log_type(filepath)

        with open(filepath, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                event = self._parse_line(line, log_type)
                if event:
                    events.append(event)

        print(f"[Parser] Detected format: {log_type} | Parsed {len(events)} events from {len(events)} lines")
        return events

    def _detect_log_type(self, filepath: str) -> str:
        """Sniff the first few lines to determine log format."""
        with open(filepath, "r", errors="replace") as f:
            sample = "".join([f.readline() for _ in range(5)])

        if "sshd" in sample or "Failed password" in sample or "Accepted password" in sample:
            return "ssh"
        if re.search(r'\d+\.\d+\.\d+\.\d+.*\[.*\].*"(GET|POST|PUT|DELETE)', sample):
            return "apache"
        return "generic"

    def _parse_line(self, line: str, log_type: str) -> Optional[LogEvent]:
        """Route line to the correct parser based on log type."""
        if log_type == "ssh":
            return self._parse_ssh(line)
        if log_type == "apache":
            return self._parse_apache(line)
        return LogEvent(raw_line=line, log_type="generic", action=line)

    def _parse_ssh(self, line: str) -> Optional[LogEvent]:
        for action, pattern in self.SSH_PATTERNS.items():
            match = pattern.search(line)
            if match:
                groups = match.groupdict()
                return LogEvent(
                    raw_line=line,
                    log_type="ssh",
                    timestamp=self._parse_timestamp(groups.get("timestamp")),
                    source_ip=groups.get("ip"),
                    username=groups.get("user"),
                    action=action,
                    status="failure" if "failed" in action or "invalid" in action else "success",
                    extra={"command": groups.get("command")} if "command" in groups else {},
                )
        # Return as generic SSH line if no pattern matched
        if "sshd" in line:
            return LogEvent(raw_line=line, log_type="ssh", action="unknown_ssh_event")
        return None

    def _parse_apache(self, line: str) -> Optional[LogEvent]:
        match = self.APACHE_PATTERN.search(line)
        if match:
            g = match.groupdict()
            status = g.get("status", "")
            return LogEvent(
                raw_line=line,
                log_type="apache",
                timestamp=self._parse_timestamp(g.get("timestamp")),
                source_ip=g.get("ip"),
                action=f'{g.get("method")} {g.get("path")}',
                status="error" if status.startswith(("4", "5")) else "success",
                extra={"http_status": status, "path": g.get("path"), "method": g.get("method")},
            )
        return None

    def _parse_timestamp(self, ts_str: Optional[str]) -> Optional[datetime]:
        if not ts_str:
            return None
        formats = [
            "%b %d %H:%M:%S",
            "%d/%b/%Y:%H:%M:%S %z",
            "%Y-%m-%d %H:%M:%S",
        ]
        for fmt in formats:
            try:
                return datetime.strptime(ts_str.strip(), fmt)
            except ValueError:
                continue
        return None
