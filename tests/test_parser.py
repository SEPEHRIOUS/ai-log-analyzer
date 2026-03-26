"""
test_parser.py
Unit tests for the LogParser module.
"""

import pytest
from src.analyzer.log_parser import LogParser, LogEvent


@pytest.fixture
def parser():
    return LogParser()


class TestSSHParsing:
    def test_parses_failed_password(self, parser, tmp_path):
        log_content = "Mar 19 10:23:01 server sshd[1234]: Failed password for root from 192.168.1.105 port 52341 ssh2"
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        events = parser.parse_file(str(log_file))

        assert len(events) == 1
        assert events[0].source_ip == "192.168.1.105"
        assert events[0].username == "root"
        assert events[0].status == "failure"
        assert events[0].action == "failed_password"

    def test_parses_accepted_password(self, parser, tmp_path):
        log_content = "Mar 19 09:00:00 server sshd[5678]: Accepted password for alice from 10.0.0.5 port 44321 ssh2"
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        events = parser.parse_file(str(log_file))

        assert len(events) == 1
        assert events[0].username == "alice"
        assert events[0].status == "success"

    def test_parses_invalid_user(self, parser, tmp_path):
        log_content = "Mar 19 11:00:00 server sshd[999]: Invalid user hacker from 172.16.5.99 port 54321 ssh2"
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        events = parser.parse_file(str(log_file))

        assert len(events) == 1
        assert events[0].username == "hacker"
        assert events[0].source_ip == "172.16.5.99"
        assert events[0].action == "invalid_user"

    def test_parses_multiple_lines(self, parser, tmp_path):
        log_content = """Mar 19 09:00:00 server sshd[1]: Accepted password for alice from 10.0.0.5 port 44321 ssh2
Mar 19 09:01:00 server sshd[2]: Failed password for root from 192.168.1.105 port 52341 ssh2
Mar 19 09:01:01 server sshd[3]: Failed password for root from 192.168.1.105 port 52342 ssh2"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        events = parser.parse_file(str(log_file))
        assert len(events) == 3

    def test_empty_file_returns_empty_list(self, parser, tmp_path):
        log_file = tmp_path / "empty.log"
        log_file.write_text("")
        events = parser.parse_file(str(log_file))
        assert events == []


class TestLogTypeDetection:
    def test_detects_ssh_format(self, parser, tmp_path):
        log_file = tmp_path / "auth.log"
        log_file.write_text("Mar 19 10:00:00 server sshd[1]: Failed password for root from 1.1.1.1 port 22 ssh2")
        detected = parser._detect_log_type(str(log_file))
        assert detected == "ssh"

    def test_detects_apache_format(self, parser, tmp_path):
        log_file = tmp_path / "access.log"
        log_file.write_text('192.168.1.1 - - [19/Mar/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 1234')
        detected = parser._detect_log_type(str(log_file))
        assert detected == "apache"
