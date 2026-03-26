# 🔍 AI-Powered Log Analyzer

> An intelligent security log analysis tool that uses LLMs to detect anomalies, flag suspicious activity, and explain threats in plain English.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

---

## 📌 Overview

Traditional log analysis tools generate thousands of alerts with no context. This tool uses an LLM (Claude API) to:

- Parse raw server, SSH, and auth logs
- Detect anomalous patterns (brute force, privilege escalation, unusual access times, etc.)
- Explain **why** something is suspicious in plain English
- Assign a **threat severity score** (Low / Medium / High / Critical)
- Generate a structured incident report

This is the kind of tool a SOC analyst would want on day one.

---

## 🎯 Features

| Feature | Description |
|---|---|
| 🧠 AI Analysis | Uses Claude API to reason about log entries |
| 🔎 Pattern Detection | Identifies brute force, privilege escalation, port scans |
| 📊 Severity Scoring | Rates threats from Low to Critical |
| 📝 Incident Reports | Auto-generates structured markdown reports |
| 🗂️ Multi-format Support | Parses SSH, Apache, auth, syslog formats |
| ⚡ CLI Interface | Simple command-line usage |

---

## 🗂️ Project Structure

```
ai-log-analyzer/
├── src/
│   ├── analyzer/
│   │   ├── __init__.py
│   │   ├── log_parser.py        # Parses raw log files into structured data
│   │   ├── ai_analyzer.py       # Sends logs to LLM and processes response
│   │   └── report_generator.py  # Builds markdown incident reports
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── file_handler.py      # File reading and validation
│   │   └── formatter.py         # Output formatting helpers
│   └── models/
│       ├── __init__.py
│       └── threat.py            # Threat data models
├── tests/
│   ├── test_parser.py
│   ├── test_analyzer.py
│   └── test_report.py
├── logs/
│   └── samples/                 # Sample log files for testing
│       ├── ssh_auth.log
│       ├── apache_access.log
│       └── syslog_sample.log
├── docs/
│   └── architecture.md          # System design notes
├── scripts/
│   └── generate_sample_logs.py  # Script to generate fake logs for testing
├── main.py                      # CLI entry point
├── config.py                    # Configuration (API keys, thresholds)
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.10+
- An Anthropic API key ([get one here](https://console.anthropic.com))

### Installation

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/ai-log-analyzer.git
cd ai-log-analyzer

# Create a virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

### Usage

```bash
# Analyze a log file
python main.py --file logs/samples/ssh_auth.log

# Analyze with verbose output
python main.py --file logs/samples/ssh_auth.log --verbose

# Save report to file
python main.py --file logs/samples/ssh_auth.log --output report.md

# Generate sample logs for testing
python scripts/generate_sample_logs.py
```

### Example Output

```
🔍 AI Log Analyzer — Scanning: ssh_auth.log
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📋 Log entries parsed: 142
🚨 Threats detected: 3

[CRITICAL] Brute Force Attack Detected
  Source IP: 192.168.1.105
  Attempts: 47 failed logins in 3 minutes
  Why suspicious: Rapid repeated failed authentication from single IP
  Recommendation: Block IP, review account lockout policies

[HIGH] Unusual Login Time
  User: admin
  Time: 03:14 AM
  Why suspicious: Account has never logged in outside 9AM-6PM
  Recommendation: Verify with account owner, check for credential theft

[MEDIUM] Privilege Escalation Attempt
  User: john_doe
  Command: sudo su -
  Why suspicious: User has no prior sudo history
  Recommendation: Review sudo permissions, audit user activity

📄 Full report saved to: report_2026-03-19.md
```

---

## 🏗️ Architecture

```
Log File → Parser → Structured Events → AI Analyzer → Threats → Report Generator
```

The analyzer works in three stages:

1. **Parse**: Raw logs are read and converted into structured event objects (IP, timestamp, user, action, status)
2. **Analyze**: Events are batched and sent to the Claude API with a security-focused system prompt
3. **Report**: AI findings are formatted into a severity-ranked incident report

---

## 🧪 Running Tests

```bash
pytest tests/ -v
```

---

## 📈 Roadmap

- [x] Basic SSH log parsing
- [x] AI-powered threat analysis
- [x] Incident report generation
- [ ] Apache/Nginx access log support
- [ ] Real-time log watching (tail mode)
- [ ] Web dashboard (Flask)
- [ ] Slack/email alert integration
- [ ] MITRE ATT&CK technique mapping
- [ ] Docker support

---

## 🤝 Contributing

Pull requests are welcome. For major changes, please open an issue first.

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
