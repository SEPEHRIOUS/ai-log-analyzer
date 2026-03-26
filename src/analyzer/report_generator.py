"""
report_generator.py
Generates structured markdown incident reports from threat findings.
"""

from datetime import datetime
from src.models.threat import Threat, Severity
from src.analyzer.ai_analyzer import AnalysisResult


class ReportGenerator:
    """Converts analysis results into a formatted incident report."""

    def generate(self, result: AnalysisResult, source_file: str) -> str:
        """Build and return a full markdown report string."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        threats = sorted(result.threats, key=lambda t: t.severity.value, reverse=True)

        sections = [
            self._header(now, source_file),
            self._executive_summary(result, threats),
            self._threat_details(threats),
            self._recommendations(threats),
            self._footer(result),
        ]
        return "\n\n---\n\n".join(sections)

    def _header(self, timestamp: str, source_file: str) -> str:
        return f"""# 🔍 Security Incident Report

**Generated:** {timestamp}  
**Source File:** `{source_file}`  
**Tool:** AI-Powered Log Analyzer  
"""

    def _executive_summary(self, result: AnalysisResult, threats: list[Threat]) -> str:
        counts = {s: 0 for s in Severity}
        for t in threats:
            counts[t.severity] += 1

        summary = f"""## 📊 Executive Summary

| Metric | Value |
|--------|-------|
| Total Log Events Analyzed | {result.total_events} |
| Total Threats Detected | {len(threats)} |
| 🚨 Critical | {counts[Severity.CRITICAL]} |
| 🔴 High | {counts[Severity.HIGH]} |
| 🟠 Medium | {counts[Severity.MEDIUM]} |
| 🟡 Low | {counts[Severity.LOW]} |
| AI Model Used | {result.model_used} |
"""
        if not threats:
            summary += "\n✅ **No threats detected.** Log file appears clean.\n"
        elif counts[Severity.CRITICAL] > 0:
            summary += "\n⚠️ **IMMEDIATE ACTION REQUIRED.** Critical threats detected.\n"
        elif counts[Severity.HIGH] > 0:
            summary += "\n⚠️ **High severity threats require prompt attention.**\n"

        return summary

    def _threat_details(self, threats: list[Threat]) -> str:
        if not threats:
            return "## 🛡️ Threat Details\n\nNo threats detected."

        lines = ["## 🛡️ Threat Details\n"]
        for i, threat in enumerate(threats, 1):
            mitre = f" | MITRE: `{threat.mitre_technique}`" if threat.mitre_technique else ""
            lines.append(f"### {i}. {threat.severity.emoji()} [{threat.severity.name}] {threat.threat_type}{mitre}\n")

            if threat.source_ip:
                lines.append(f"- **Source IP:** `{threat.source_ip}`")
            if threat.username:
                lines.append(f"- **Username:** `{threat.username}`")

            lines.append(f"\n**What happened:**  \n{threat.description}\n")
            lines.append(f"**Why it's suspicious:**  \n{threat.why_suspicious}\n")
            lines.append(f"**Recommendation:**  \n> {threat.recommendation}\n")

            if threat.affected_lines:
                lines.append("**Relevant log entries:**")
                lines.append("```")
                for line in threat.affected_lines[:5]:  # Show up to 5 lines
                    lines.append(line)
                lines.append("```\n")

        return "\n".join(lines)

    def _recommendations(self, threats: list[Threat]) -> str:
        if not threats:
            return ""

        seen = set()
        unique_recs = []
        for threat in threats:
            if threat.recommendation not in seen:
                seen.add(threat.recommendation)
                unique_recs.append((threat.severity, threat.recommendation))

        unique_recs.sort(key=lambda x: x[0].value, reverse=True)

        lines = ["## ✅ Action Items (Priority Order)\n"]
        for i, (severity, rec) in enumerate(unique_recs, 1):
            lines.append(f"{i}. **[{severity.name}]** {rec}")

        return "\n".join(lines)

    def _footer(self, result: AnalysisResult) -> str:
        return f"""## ℹ️ Report Metadata

- **Analysis Engine:** Claude API (`{result.model_used}`)
- **Report Format:** Markdown v1.0
- **Project:** [ai-log-analyzer](https://github.com/YOUR_USERNAME/ai-log-analyzer)

*This report was generated automatically. Always verify findings with a qualified security professional.*
"""
