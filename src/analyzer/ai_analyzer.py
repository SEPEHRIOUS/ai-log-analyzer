"""
ai_analyzer.py
Sends parsed log events to the Claude API for threat analysis.
Returns structured threat findings with severity and explanations.
"""

import json
import os
from dataclasses import dataclass
from typing import Optional

import anthropic

from src.models.threat import Threat, Severity
from src.analyzer.log_parser import LogEvent


SYSTEM_PROMPT = """You are an expert cybersecurity SOC analyst specializing in log analysis and threat detection.

Your job is to analyze log events and identify security threats. For each threat found, you must respond with a JSON array of threat objects.

Each threat object must have exactly these fields:
{
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "threat_type": "short name of the threat (e.g., Brute Force Attack)",
  "source_ip": "IP address if relevant, else null",
  "username": "username if relevant, else null",
  "description": "1-2 sentence plain English explanation of what happened",
  "why_suspicious": "specific reason this is a threat based on the log data",
  "recommendation": "concrete action to take",
  "mitre_technique": "MITRE ATT&CK technique ID if applicable, else null",
  "affected_lines": [list of raw log line snippets that triggered this finding]
}

Rules:
- Only flag genuine threats. Not every log entry is suspicious.
- Look for patterns across multiple lines (e.g., repeated failures from same IP).
- Be specific. Reference actual IPs, usernames, counts, and timestamps from the logs.
- If no threats are found, return an empty array: []
- Respond ONLY with valid JSON. No markdown, no explanation outside the JSON.
"""


@dataclass
class AnalysisResult:
    threats: list[Threat]
    total_events: int
    model_used: str
    raw_response: str


class AIAnalyzer:
    """
    Sends log events to Claude API and parses threat findings.
    """

    def __init__(self, api_key: Optional[str] = None, model: str = "claude-opus-4-6"):
        self.client = anthropic.Anthropic(
            api_key=api_key or os.environ.get("ANTHROPIC_API_KEY")
        )
        self.model = model
        self.max_events_per_batch = 200  # Avoid hitting context limits

    def analyze(self, events: list[LogEvent]) -> AnalysisResult:
        """
        Analyze a list of parsed log events and return detected threats.
        Splits large log files into batches automatically.
        """
        all_threats = []

        # Split into batches to handle large log files
        batches = self._batch_events(events, self.max_events_per_batch)
        print(f"[Analyzer] Sending {len(events)} events in {len(batches)} batch(es) to AI...")

        last_response = ""
        for i, batch in enumerate(batches):
            print(f"[Analyzer] Processing batch {i + 1}/{len(batches)}...")
            threats, raw = self._analyze_batch(batch)
            all_threats.extend(threats)
            last_response = raw

        # Deduplicate threats by type + IP combo
        all_threats = self._deduplicate(all_threats)

        return AnalysisResult(
            threats=all_threats,
            total_events=len(events),
            model_used=self.model,
            raw_response=last_response,
        )

    def _analyze_batch(self, events: list[LogEvent]) -> tuple[list[Threat], str]:
        """Send a single batch of events to the API."""
        log_text = self._format_events_for_prompt(events)

        user_message = f"""Analyze these log entries and identify any security threats:

{log_text}

Return your findings as a JSON array. If no threats are found, return []."""

        response = self.client.messages.create(
            model=self.model,
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_message}],
        )

        raw_text = response.content[0].text.strip()
        threats = self._parse_response(raw_text)
        return threats, raw_text

    def _format_events_for_prompt(self, events: list[LogEvent]) -> str:
        """Convert log events into a readable text block for the prompt."""
        lines = []
        for i, event in enumerate(events, 1):
            lines.append(f"[{i}] {event.raw_line}")
        return "\n".join(lines)

    def _parse_response(self, raw_text: str) -> list[Threat]:
        """Parse JSON response from Claude into Threat objects."""
        # Strip any accidental markdown fences
        cleaned = raw_text.strip().lstrip("```json").lstrip("```").rstrip("```").strip()

        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError as e:
            print(f"[Analyzer] Warning: Could not parse AI response as JSON: {e}")
            print(f"[Analyzer] Raw response: {raw_text[:300]}...")
            return []

        threats = []
        for item in data:
            try:
                threat = Threat(
                    severity=Severity[item.get("severity", "LOW")],
                    threat_type=item.get("threat_type", "Unknown Threat"),
                    source_ip=item.get("source_ip"),
                    username=item.get("username"),
                    description=item.get("description", ""),
                    why_suspicious=item.get("why_suspicious", ""),
                    recommendation=item.get("recommendation", ""),
                    mitre_technique=item.get("mitre_technique"),
                    affected_lines=item.get("affected_lines", []),
                )
                threats.append(threat)
            except (KeyError, ValueError) as e:
                print(f"[Analyzer] Warning: Skipping malformed threat entry: {e}")

        return threats

    def _batch_events(self, events: list[LogEvent], batch_size: int) -> list[list[LogEvent]]:
        return [events[i:i + batch_size] for i in range(0, len(events), batch_size)]

    def _deduplicate(self, threats: list[Threat]) -> list[Threat]:
        """Remove duplicate threat findings across batches."""
        seen = set()
        unique = []
        for threat in threats:
            key = (threat.threat_type, threat.source_ip, threat.username)
            if key not in seen:
                seen.add(key)
                unique.append(threat)
        return unique
