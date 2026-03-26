"""
main.py
CLI entry point for the AI-Powered Log Analyzer.

Usage:
    python main.py --file logs/samples/ssh_auth.log
    python main.py --file logs/samples/ssh_auth.log --output report.md
    python main.py --file logs/samples/ssh_auth.log --verbose
"""

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

from src.analyzer.log_parser import LogParser
from src.analyzer.ai_analyzer import AIAnalyzer
from src.analyzer.report_generator import ReportGenerator
from src.models.threat import Severity

load_dotenv()

RESET = "\033[0m"
BOLD = "\033[1m"
GREEN = "\033[92m"
CYAN = "\033[96m"
RED = "\033[91m"


def print_banner():
    print(f"""
{CYAN}{BOLD}
  ██████  ██████   ██████     ██       ██████   ██████      █████  ███    ██  █████  ██      
 ██       ██   ██ ██         ██      ██    ██  ██          ██   ██ ████   ██ ██   ██ ██      
 ███████  ██████  ██         ██      ██    ██  ██   ████   ███████ ██ ██  ██ ███████ ██      
      ██  ██   ██ ██         ██      ██    ██  ██    ██    ██   ██ ██  ██ ██ ██   ██ ██      
 ███████  ██   ██  ██████    ███████  ██████    ██████     ██   ██ ██   ████ ██   ██ ███████ 
{RESET}
{CYAN}  AI-Powered Security Log Analyzer | github.com/YOUR_USERNAME/ai-log-analyzer{RESET}
""")


def print_threat_summary(threats):
    if not threats:
        print(f"\n{GREEN}✅ No threats detected. Log file appears clean.{RESET}\n")
        return

    print(f"\n{BOLD}{'━' * 60}{RESET}")
    print(f"{BOLD}  🚨 THREATS DETECTED: {len(threats)}{RESET}")
    print(f"{BOLD}{'━' * 60}{RESET}\n")

    sorted_threats = sorted(threats, key=lambda t: t.severity.value, reverse=True)

    for i, threat in enumerate(sorted_threats, 1):
        color = threat.severity.color()
        print(f"{color}{BOLD}[{threat.severity.name}] {threat.severity.emoji()} {threat.threat_type}{RESET}")

        if threat.source_ip:
            print(f"  Source IP  : {threat.source_ip}")
        if threat.username:
            print(f"  User       : {threat.username}")
        if threat.mitre_technique:
            print(f"  MITRE      : {threat.mitre_technique}")

        print(f"  Why        : {threat.why_suspicious}")
        print(f"  Action     : {threat.recommendation}")
        print()


def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="AI-Powered Security Log Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--file", "-f", required=True, help="Path to the log file to analyze")
    parser.add_argument("--output", "-o", help="Save report to this file (e.g., report.md)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show verbose output")
    parser.add_argument("--model", default="claude-opus-4-6", help="Claude model to use")

    args = parser.parse_args()

    # Validate API key
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print(f"{RED}❌ Error: ANTHROPIC_API_KEY not set. Copy .env.example to .env and add your key.{RESET}")
        sys.exit(1)

    # Validate file
    log_path = Path(args.file)
    if not log_path.exists():
        print(f"{RED}❌ Error: File not found: {args.file}{RESET}")
        sys.exit(1)

    print(f"📂 Analyzing: {BOLD}{args.file}{RESET}")
    print(f"🤖 Model: {args.model}\n")

    # Step 1: Parse logs
    parser_obj = LogParser()
    events = parser_obj.parse_file(str(log_path))
    print(f"📋 Parsed {BOLD}{len(events)}{RESET} log events\n")

    if not events:
        print("⚠️  No parseable events found. Check that the log format is supported.")
        sys.exit(0)

    if args.verbose:
        print(f"{'━' * 60}")
        print("Sample parsed events (first 5):")
        for e in events[:5]:
            print(f"  [{e.log_type}] {e.action} | IP: {e.source_ip} | User: {e.username}")
        print(f"{'━' * 60}\n")

    # Step 2: AI Analysis
    analyzer = AIAnalyzer(model=args.model)
    result = analyzer.analyze(events)

    # Step 3: Print summary
    print_threat_summary(result.threats)

    # Step 4: Generate report
    generator = ReportGenerator()
    report_md = generator.generate(result, args.file)

    if args.output:
        output_path = Path(args.output)
        output_path.write_text(report_md, encoding="utf-8")
        print(f"📄 Full report saved to: {BOLD}{args.output}{RESET}")
    else:
        # Auto-save with timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        auto_path = f"report_{timestamp}.md"
        Path(auto_path).write_text(report_md, encoding="utf-8")
        print(f"📄 Report auto-saved to: {BOLD}{auto_path}{RESET}")

    print(f"\n{GREEN}✅ Analysis complete.{RESET}\n")


if __name__ == "__main__":
    main()
