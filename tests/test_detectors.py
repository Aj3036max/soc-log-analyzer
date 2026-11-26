from datetime import datetime, timedelta

from soc_analyzer import detectors
from soc_analyzer.models import AuthEvent, Severity, WebEvent
from soc_analyzer.parsers import parse_access_log, parse_auth_log

T0 = datetime(2026, 11, 26, 10, 0, 0)


def fail(ip, user="root", sec=0):
    return AuthEvent(T0 + timedelta(seconds=sec), "srv", user, ip, success=False)


def ok(ip, user="root", sec=0):
    return AuthEvent(T0 + timedelta(seconds=sec), "srv", user, ip, success=True)


def test_parse_auth_log():
    lines = [
        "Nov 26 10:15:01 srv01 sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 4242 ssh2",
        "Nov  6 10:15:09 srv01 sshd[1235]: Accepted publickey for alice from 10.0.0.6 port 4243 ssh2",
        "Nov 26 10:15:10 srv01 CRON[99]: pam_unix(cron:session): session opened",
    ]
    events = list(parse_auth_log(lines, year=2026))
    assert len(events) == 2
    assert events[0].invalid_user and events[0].user == "admin" and not events[0].success
    assert events[1].success and events[1].timestamp.day == 6


def test_parse_access_log_decodes_url():
    line = '1.2.3.4 - - [26/Nov/2026:10:00:00 +0000] "GET /p?id=1%20UNION%20SELECT HTTP/1.1" 200 10 "-" "curl/8"'
    (event,) = parse_access_log([line])
    assert event.path == "/p?id=1 UNION SELECT"
    assert event.status == 200


def test_bruteforce_detected_within_window():
    events = [fail("6.6.6.6", sec=i * 10) for i in range(6)]
    (alert,) = detectors.detect_ssh_bruteforce(events, threshold=5)
    assert alert.src_ip == "6.6.6.6" and alert.count == 6 and "T1110.001" in alert.mitre


def test_bruteforce_ignores_slow_failures():
    events = [fail("6.6.6.6", sec=i * 600) for i in range(10)]  # 1 essai / 10 min
    assert detectors.detect_ssh_bruteforce(events, threshold=5) == []


def test_password_spraying():
    events = [fail("7.7.7.7", user=u, sec=i) for i, u in enumerate(["a", "b", "c", "d", "e"])]
    (alert,) = detectors.detect_password_spraying(events)
    assert alert.details["distinct_users"] == 5


def test_success_after_failures_is_critical():
    events = [fail("8.8.8.8", "deploy", i) for i in range(4)] + [ok("8.8.8.8", "deploy", 10)]
    (alert,) = detectors.detect_success_after_failures(events)
    assert alert.severity is Severity.CRITICAL
    assert alert.details["compromised_user"] == "deploy"


def test_legit_typo_not_flagged():
    events = [fail("192.168.1.10", "alice", 0), ok("192.168.1.10", "alice", 5)]
    assert detectors.detect_success_after_failures(events) == []


def web_event(path, status=200, ip="9.9.9.9", ua="Mozilla/5.0"):
    return WebEvent(T0, ip, "GET", path, status, ua)


def test_web_attacks_signatures():
    events = [
        web_event("/p?id=1' OR '1'='1"),
        web_event("/dl?f=../../etc/passwd", 403),
        web_event("/s?q=<script>alert(1)</script>"),
        web_event("/ping?h=1;cat /etc/shadow", 500),
        web_event("/products?id=3"),
    ]
    titles = {a.title for a in detectors.detect_web_attacks(events)}
    assert titles == {
        "Web attack: SQL injection",
        "Web attack: Path traversal",
        "Web attack: Cross-site scripting",
        "Web attack: Command injection",
    }


def test_web_attack_severity_depends_on_status():
    high = detectors.detect_web_attacks([web_event("/p?id=1 UNION SELECT 1", 200)])
    medium = detectors.detect_web_attacks([web_event("/p?id=1 UNION SELECT 1", 403)])
    assert high[0].severity is Severity.HIGH
    assert medium[0].severity is Severity.MEDIUM


def test_scanner_user_agent():
    (alert,) = detectors.detect_scanners([web_event("/", ua="sqlmap/1.8")])
    assert alert.details["tools"] == ["sqlmap"]
