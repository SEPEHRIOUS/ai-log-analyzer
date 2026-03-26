# 🗺️ Build Plan: AI-Powered Log Analyzer

**Time budget:** 15+ hrs/week  
**Target:** Internship/job-ready GitHub portfolio project  
**Duration:** 4 weeks to a polished, feature-complete v1.0

---

## Week 1 — Foundation (Days 1–7)

**Goal:** Get the project running end-to-end with SSH logs.

### Tasks
- [ ] Clone/init repo, push initial scaffold to GitHub
- [ ] Set up virtual environment and install dependencies
- [ ] Run `scripts/generate_sample_logs.py` to create test data
- [ ] Get `main.py` running against the sample log
- [ ] Verify AI analysis returns real threat findings
- [ ] Write your first 3 tests in `tests/test_parser.py`
- [ ] Push at least 5 commits (one per task above)

### Suggested Commit Messages
```
feat: initial project scaffold and folder structure
feat: add SSH log parser with regex pattern matching
feat: integrate Claude API for threat analysis
feat: add CLI entry point with argparse
test: add unit tests for log parser
docs: complete README with usage examples
```

### Definition of Done
Running `python main.py --file logs/samples/ssh_auth.log` produces real threat output.

---

## Week 2 — Expand & Harden (Days 8–14)

**Goal:** Add Apache log support, improve output quality, handle edge cases.

### Tasks
- [ ] Add Apache/Nginx access log parsing to `log_parser.py`
- [ ] Improve AI prompt with more specific threat categories
- [ ] Add MITRE ATT&CK technique mapping to threat output
- [ ] Add `--verbose` mode showing parsed events before analysis
- [ ] Handle large files gracefully (batching already built in)
- [ ] Write tests for `report_generator.py`
- [ ] Add `docs/architecture.md` with a system diagram

### Suggested Commit Messages
```
feat: add Apache access log parser
feat: map threats to MITRE ATT&CK techniques
feat: add verbose mode to CLI
fix: handle encoding errors in log files
test: add report generator unit tests
docs: add architecture diagram and system design notes
```

### Definition of Done
Tool handles both SSH and Apache logs, output includes MITRE tags.

---

## Week 3 — Polish & Professional Features (Days 15–21)

**Goal:** Add features that make this look production-ready.

### Tasks
- [ ] Add real-time log watching with `--watch` flag (tail mode)
- [ ] Add severity filtering: `--min-severity HIGH`
- [ ] Add JSON output option: `--format json`
- [ ] Create a GitHub Actions CI workflow (`.github/workflows/tests.yml`)
- [ ] Add a `config.py` for configurable thresholds
- [ ] Write integration test with a real sample log file
- [ ] Add screenshots/demo GIF to README

### Suggested Commit Messages
```
feat: add --watch flag for real-time log monitoring
feat: add --min-severity filter for threat output
feat: add JSON output format option
ci: add GitHub Actions workflow for automated tests
refactor: extract config to config.py
docs: add demo GIF and screenshots to README
```

### Definition of Done
GitHub Actions runs green on every push. README has visual demo.

---

## Week 4 — Stretch Goals & Launch (Days 22–28)

**Goal:** Make it shareable. Add one "wow" feature.

**Pick ONE of these stretch goals:**

### Option A: Web Dashboard (Flask)
- Simple Flask app that accepts log file uploads
- Displays threat report in browser with color-coded severity
- Add `requirements-web.txt` and `app.py`

### Option B: Slack/Email Alerts
- Send threat summary to Slack webhook or email on Critical/High findings
- Add `--alert-slack WEBHOOK_URL` flag

### Option C: Docker Support
- Add `Dockerfile` and `docker-compose.yml`
- Document how to run with `docker run`

### Final Tasks (All options)
- [ ] Tag release `v1.0.0` on GitHub
- [ ] Write a blog post or LinkedIn post about what you built
- [ ] Add project to your resume and LinkedIn

---

## GitHub Activity Strategy

With 15+ hrs/week, aim for **1 commit per day minimum**. Here's how:

| Day Type | Activity |
|---|---|
| Feature days | Push 2–4 commits as you build |
| Learning days | Push notes/docs/research to `docs/` |
| Stuck days | Push a failing test, then the fix |
| Review days | Push refactors, comments, README updates |

**Never push everything at once.** Split work into small, meaningful commits. Employers look at your commit history.

---

## What This Project Proves to Employers

| Skill | Where It Shows |
|---|---|
| Python proficiency | All source files |
| Security domain knowledge | Threat categories, MITRE mapping |
| API integration | Claude API usage |
| Software architecture | Clean module separation |
| Testing discipline | `tests/` directory |
| Documentation | README, docstrings, architecture.md |
| CI/CD awareness | GitHub Actions workflow |
| Git workflow | Meaningful commits, branching |
