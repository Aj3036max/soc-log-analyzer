"""Règles de détection. Chaque détecteur reçoit une liste d'évènements et renvoie des alertes.

Les identifiants MITRE ATT&CK permettent de relier chaque alerte à une technique connue.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta

from .models import Alert, AuthEvent, Severity, WebEvent


def _sliding_window_max(times: list, window: timedelta) -> tuple[int, int, int]:
    """Renvoie (taille max, index début, index fin) de la plus grande rafale dans `window`."""
    best, best_i, best_j = 0, 0, 0
    i = 0
    for j, t in enumerate(times):
        while t - times[i] > window:
            i += 1
        if j - i + 1 > best:
            best, best_i, best_j = j - i + 1, i, j
    return best, best_i, best_j


def detect_ssh_bruteforce(
    events: Sequence[AuthEvent], threshold: int = 5, window: timedelta = timedelta(minutes=5)
) -> list[Alert]:
    """N échecs SSH ou plus depuis la même IP dans une fenêtre glissante (T1110.001)."""
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if not e.success:
            by_ip[e.src_ip].append(e)

    alerts = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        count, i, j = _sliding_window_max([e.timestamp for e in evs], window)
        if count >= threshold:
            burst = evs[i : j + 1]
            alerts.append(
                Alert(
                    rule_id="SOC-001",
                    title="SSH brute force",
                    severity=Severity.HIGH if count >= threshold * 4 else Severity.MEDIUM,
                    src_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=count,
                    mitre=["T1110.001"],
                    details={"targeted_users": sorted({e.user for e in burst})},
                )
            )
    return alerts


def detect_password_spraying(events: Sequence[AuthEvent], min_users: int = 4) -> list[Alert]:
    """Une IP qui essaie beaucoup de comptes différents, peu de fois chacun (T1110.003)."""
    users_by_ip: dict[str, set[str]] = defaultdict(set)
    fails_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if not e.success:
            users_by_ip[e.src_ip].add(e.user)
            fails_by_ip[e.src_ip].append(e)

    alerts = []
    for ip, users in users_by_ip.items():
        if len(users) >= min_users:
            evs = sorted(fails_by_ip[ip], key=lambda e: e.timestamp)
            alerts.append(
                Alert(
                    rule_id="SOC-002",
                    title="Password spraying",
                    severity=Severity.HIGH,
                    src_ip=ip,
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    count=len(evs),
                    mitre=["T1110.003"],
                    details={"distinct_users": len(users), "users": sorted(users)},
                )
            )
    return alerts


def detect_success_after_failures(events: Sequence[AuthEvent], min_failures: int = 3) -> list[Alert]:
    """Connexion réussie après plusieurs échecs depuis la même IP : compte probablement compromis (T1078)."""
    alerts = []
    failures: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.timestamp):
        if not e.success:
            failures[e.src_ip].append(e)
            continue
        prior = failures.pop(e.src_ip, [])
        if len(prior) >= min_failures:
            alerts.append(
                Alert(
                    rule_id="SOC-003",
                    title="Successful login after repeated failures",
                    severity=Severity.CRITICAL,
                    src_ip=e.src_ip,
                    first_seen=prior[0].timestamp,
                    last_seen=e.timestamp,
                    count=len(prior) + 1,
                    mitre=["T1110", "T1078"],
                    details={"compromised_user": e.user, "host": e.host, "failures_before": len(prior)},
                )
            )
    return alerts


# Signatures volontairement simples et lisibles ; en prod on utiliserait un WAF / Sigma / Suricata.
WEB_SIGNATURES: dict[str, tuple[re.Pattern, list[str]]] = {
    "SQL injection": (
        re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+\d+=\d+|'\s*or\s*'|sleep\(\d+\)|information_schema)", re.I),
        ["T1190"],
    ),
    "Cross-site scripting": (re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=)", re.I), ["T1190"]),
    "Path traversal": (re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I), ["T1190", "T1083"]),
    "Command injection": (re.compile(r"(;|\||`|\$\()\s*(cat|id|whoami|wget|curl|nc|bash)\b", re.I), ["T1190", "T1059"]),
}

SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|zgrab)", re.I)


def detect_web_attacks(events: Sequence[WebEvent]) -> list[Alert]:
    """Payloads d'attaque connus dans l'URL, agrégés par (IP, type d'attaque)."""
    hits: dict[tuple[str, str], list[WebEvent]] = defaultdict(list)
    for e in events:
        for name, (pattern, _) in WEB_SIGNATURES.items():
            if pattern.search(e.path):
                hits[(e.src_ip, name)].append(e)

    alerts = []
    for (ip, name), evs in hits.items():
        evs.sort(key=lambda e: e.timestamp)
        succeeded = [e for e in evs if 200 <= e.status < 300]
        alerts.append(
            Alert(
                rule_id="SOC-010",
                title=f"Web attack: {name}",
                # Un payload qui reçoit un 2xx mérite une investigation prioritaire.
                severity=Severity.HIGH if succeeded else Severity.MEDIUM,
                src_ip=ip,
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                count=len(evs),
                mitre=WEB_SIGNATURES[name][1],
                details={"sample_paths": [e.path for e in evs[:3]], "2xx_responses": len(succeeded)},
            )
        )
    return alerts


def detect_scanners(events: Sequence[WebEvent], not_found_threshold: int = 20) -> list[Alert]:
    """Outils de scan identifiés par User-Agent, ou énumération (beaucoup de 404) (T1595)."""
    by_ip: dict[str, list[WebEvent]] = defaultdict(list)
    for e in events:
        by_ip[e.src_ip].append(e)

    alerts = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        tools = sorted({m.group(1).lower() for e in evs if (m := SCANNER_UA.search(e.user_agent))})
        not_found = sum(1 for e in evs if e.status == 404)
        if tools or not_found >= not_found_threshold:
            alerts.append(
                Alert(
                    rule_id="SOC-011",
                    title="Web reconnaissance / scanner",
                    severity=Severity.MEDIUM if tools else Severity.LOW,
                    src_ip=ip,
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    count=len(evs),
                    mitre=["T1595.002"] if tools else ["T1595.003"],
                    details={"tools": tools, "http_404": not_found},
                )
            )
    return alerts
