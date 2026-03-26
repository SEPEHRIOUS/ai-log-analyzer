"""
threat.py
Data models for security threat findings.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def label(self) -> str:
        return self.name

    def emoji(self) -> str:
        return {
            "LOW": "🟡",
            "MEDIUM": "🟠",
            "HIGH": "🔴",
            "CRITICAL": "🚨",
        }[self.name]

    def color(self) -> str:
        return {
            "LOW": "\033[93m",       # Yellow
            "MEDIUM": "\033[38;5;208m",  # Orange
            "HIGH": "\033[91m",      # Red
            "CRITICAL": "\033[95m",  # Magenta
        }[self.name]


@dataclass
class Threat:
    """Represents a single detected security threat."""
    severity: Severity
    threat_type: str
    description: str
    why_suspicious: str
    recommendation: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    mitre_technique: Optional[str] = None
    affected_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "severity": self.severity.name,
            "threat_type": self.threat_type,
            "source_ip": self.source_ip,
            "username": self.username,
            "description": self.description,
            "why_suspicious": self.why_suspicious,
            "recommendation": self.recommendation,
            "mitre_technique": self.mitre_technique,
            "affected_lines": self.affected_lines,
        }
