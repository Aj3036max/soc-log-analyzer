"""Point d'entrée en ligne de commande.

    python -m soc_analyzer --auth samples/auth.log --web samples/access.log --format markdown
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, detectors, report
from .models import Severity
from .parsers import parse_access_log, parse_auth_log


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="soc-analyzer", description="Détection d'attaques dans des logs SSH et web.")
    p.add_argument("--auth", type=Path, help="fichier auth.log (sshd)")
    p.add_argument("--web", type=Path, help="access log Apache/Nginx (format combined)")
    p.add_argument("--year", type=int, help="année des logs syslog (défaut : année courante)")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--min-severity", choices=[s.value for s in Severity], default="low")
    p.add_argument("-o", "--output", type=Path, help="écrire le rapport dans un fichier")
    p.add_argument("--fail-on", choices=[s.value for s in Severity],
                   help="code retour 2 si une alerte atteint ce niveau (utile en CI / cron)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # accents OK même dans la console Windows
    args = build_parser().parse_args(argv)
    if not args.auth and not args.web:
        build_parser().error("au moins --auth ou --web est requis")

    alerts = []
    if args.auth:
        with args.auth.open(encoding="utf-8", errors="replace") as f:
            auth = list(parse_auth_log(f, year=args.year))
        alerts += detectors.detect_ssh_bruteforce(auth)
        alerts += detectors.detect_password_spraying(auth)
        alerts += detectors.detect_success_after_failures(auth)
    if args.web:
        with args.web.open(encoding="utf-8", errors="replace") as f:
            web = list(parse_access_log(f))
        alerts += detectors.detect_web_attacks(web)
        alerts += detectors.detect_scanners(web)

    min_rank = Severity(args.min_severity).rank
    alerts = [a for a in alerts if a.severity.rank >= min_rank]

    render = {"text": report.to_text, "json": report.to_json, "markdown": report.to_markdown}[args.format]
    output = render(alerts)
    if args.output:
        args.output.write_text(output, encoding="utf-8")
        print(f"Rapport écrit dans {args.output} ({len(alerts)} alertes)")
    else:
        print(output)

    if args.fail_on and any(a.severity.rank >= Severity(args.fail_on).rank for a in alerts):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
