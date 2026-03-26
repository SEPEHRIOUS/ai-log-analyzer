"""
generate_sample_logs.py
Generates realistic sample SSH auth log files for testing the analyzer.
Includes normal activity mixed with suspicious patterns.
"""

import random
from datetime import datetime, timedelta
from pathlib import Path


NORMAL_USERS = ["alice", "bob", "carol", "dave", "sysadmin"]
ATTACKER_IPS = ["192.168.1.105", "10.0.0.42", "172.16.5.99"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.20", "10.0.0.5"]
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def random_timestamp(base: datetime, offset_minutes: int = 0) -> str:
    ts = base + timedelta(minutes=offset_minutes)
    return ts.strftime(f"{MONTHS[ts.month - 1]} {ts.day:2d} %H:%M:%S")


def generate_ssh_log(output_path: str):
    lines = []
    base = datetime(2026, 3, 19, 9, 0, 0)

    # Normal successful logins during business hours
    for i, user in enumerate(NORMAL_USERS):
        ip = random.choice(NORMAL_IPS)
        ts = random_timestamp(base, offset_minutes=i * 30)
        lines.append(f"{ts} server sshd[1234]: Accepted password for {user} from {ip} port 52341 ssh2")

    # === BRUTE FORCE ATTACK ===
    # 50 rapid failed attempts from attacker IP
    attacker_ip = ATTACKER_IPS[0]
    brute_start = base + timedelta(hours=2)
    for i in range(50):
        ts = random_timestamp(brute_start, offset_minutes=i // 10)
        user = random.choice(["root", "admin", "ubuntu", "pi", "test"])
        lines.append(f"{ts} server sshd[2201]: Failed password for invalid user {user} from {attacker_ip} port {random.randint(40000, 60000)} ssh2")

    # One successful login right after the brute force (successful compromise)
    ts = random_timestamp(brute_start, offset_minutes=6)
    lines.append(f"{ts} server sshd[2201]: Accepted password for root from {attacker_ip} port 54321 ssh2")

    # === UNUSUAL ADMIN LOGIN (3 AM) ===
    night_ts = random_timestamp(base.replace(hour=3, minute=14), 0)
    lines.append(f"{night_ts} server sshd[3301]: Accepted password for admin from {ATTACKER_IPS[1]} port 61234 ssh2")

    # === PRIVILEGE ESCALATION ===
    lines.append(f"{random_timestamp(base, 180)} server sudo: john_doe : TTY=pts/0 ; PWD=/home/john_doe ; USER=root ; COMMAND=/bin/su -")
    lines.append(f"{random_timestamp(base, 181)} server sudo: john_doe : TTY=pts/0 ; PWD=/home/john_doe ; USER=root ; COMMAND=/usr/bin/passwd root")

    # === PORT SCAN FINGERPRINT (many failed connections) ===
    scan_ip = ATTACKER_IPS[2]
    scan_start = base + timedelta(hours=4)
    for port in range(22, 100, 3):
        ts = random_timestamp(scan_start, offset_minutes=0)
        lines.append(f"{ts} server sshd[4401]: Connection closed by {scan_ip} port {port} [preauth]")

    # More normal activity
    for i in range(10):
        user = random.choice(NORMAL_USERS)
        ip = random.choice(NORMAL_IPS)
        ts = random_timestamp(base, offset_minutes=300 + i * 15)
        lines.append(f"{ts} server sshd[5000]: Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")

    # Shuffle to make it realistic
    random.shuffle(lines)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text("\n".join(lines) + "\n")
    print(f"✅ Generated {len(lines)} log lines → {output_path}")


if __name__ == "__main__":
    generate_ssh_log("logs/samples/ssh_auth.log")
    print("\nRun the analyzer with:")
    print("  python main.py --file logs/samples/ssh_auth.log")
