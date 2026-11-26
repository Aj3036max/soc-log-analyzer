"""Génère des logs d'exemple réalistes (déterministes) contenant des attaques simulées.

    python tools/generate_samples.py
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
rng = random.Random(42)
START = datetime(2026, 11, 26, 8, 0, 0)

LEGIT_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.25"]
LEGIT_USERS = ["alice", "bob", "deploy"]


def syslog(ts: datetime, msg: str, pid: int) -> str:
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} srv-web01 sshd[{pid}]: {msg}"


def auth_log() -> list[str]:
    lines: list[tuple[datetime, str]] = []
    # Trafic légitime toute la journée
    t = START
    while t < START + timedelta(hours=10):
        ip, user = rng.choice(LEGIT_IPS), rng.choice(LEGIT_USERS)
        if rng.random() < 0.1:  # faute de frappe occasionnelle
            lines.append((t, f"Failed password for {user} from {ip} port {rng.randint(40000, 65000)} ssh2"))
        lines.append((t + timedelta(seconds=5), f"Accepted publickey for {user} from {ip} port {rng.randint(40000, 65000)} ssh2"))
        t += timedelta(minutes=rng.randint(10, 40))

    # 1) Brute force sur root depuis 45.155.205.233 (60 essais en ~3 min)
    t = START + timedelta(hours=2)
    for _ in range(60):
        lines.append((t, f"Failed password for root from 45.155.205.233 port {rng.randint(40000, 65000)} ssh2"))
        t += timedelta(seconds=rng.randint(1, 4))

    # 2) Password spraying depuis 185.220.101.4
    t = START + timedelta(hours=4)
    for user in ["admin", "test", "oracle", "postgres", "ubuntu", "guest", "user", "ftp"]:
        lines.append((t, f"Failed password for invalid user {user} from 185.220.101.4 port {rng.randint(40000, 65000)} ssh2"))
        t += timedelta(seconds=rng.randint(20, 60))

    # 3) Compromission : échecs puis succès sur "deploy" depuis 103.75.190.12
    t = START + timedelta(hours=6)
    for _ in range(7):
        lines.append((t, f"Failed password for deploy from 103.75.190.12 port {rng.randint(40000, 65000)} ssh2"))
        t += timedelta(seconds=rng.randint(5, 15))
    lines.append((t, f"Accepted password for deploy from 103.75.190.12 port {rng.randint(40000, 65000)} ssh2"))

    lines.sort(key=lambda x: x[0])
    return [syslog(ts, msg, 1000 + i) for i, (ts, msg) in enumerate(lines)]


def web(ts: datetime, ip: str, req: str, status: int, ua: str) -> str:
    return f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{req} HTTP/1.1" {status} {rng.randint(200, 9000)} "-" "{ua}"'


def access_log() -> list[str]:
    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
    pages = ["/", "/index.html", "/about", "/products?id=3", "/css/style.css", "/js/app.js", "/contact"]
    lines: list[tuple[datetime, str]] = []
    t = START
    while t < START + timedelta(hours=10):
        lines.append((t, web(t, f"86.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}",
                             f"GET {rng.choice(pages)}", 200, browser)))
        t += timedelta(seconds=rng.randint(10, 120))

    # SQLi avec sqlmap (certaines réponses en 200 -> sévérité high)
    t = START + timedelta(hours=3)
    for payload in ["1%27%20OR%20%271%27%3D%271", "1%20UNION%20SELECT%20username,password%20FROM%20users--",
                    "1%20AND%20SLEEP(5)", "1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables"]:
        lines.append((t, web(t, "198.51.100.23", f"GET /products?id={payload}", 200, "sqlmap/1.8.2#stable")))
        t += timedelta(seconds=3)

    # Path traversal + XSS + command injection
    t = START + timedelta(hours=5)
    lines.append((t, web(t, "203.0.113.77", "GET /download?file=../../../../etc/passwd", 403, "curl/8.5.0")))
    lines.append((t, web(t, "203.0.113.77", "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200, "curl/8.5.0")))
    lines.append((t, web(t, "203.0.113.77", "GET /ping?host=127.0.0.1;cat%20/etc/shadow", 500, "curl/8.5.0")))

    # Énumération de répertoires (gobuster)
    t = START + timedelta(hours=7)
    for d in ["admin", "backup", ".git", ".env", "wp-admin", "phpmyadmin", "config", "old", "test", "api",
              "uploads", "private", "db", "logs", "tmp", "secret", "dev", "staging", "panel", "cgi-bin", "server-status"]:
        lines.append((t, web(t, "192.0.2.150", f"GET /{d}/", 404, "gobuster/3.6")))
        t += timedelta(milliseconds=300)

    lines.sort(key=lambda x: x[0])
    return [line for _, line in lines]


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    (OUT / "auth.log").write_text("\n".join(auth_log()) + "\n", encoding="utf-8")
    (OUT / "access.log").write_text("\n".join(access_log()) + "\n", encoding="utf-8")
    print(f"Échantillons écrits dans {OUT}")
