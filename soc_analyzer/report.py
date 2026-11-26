"""Mise en forme des alertes : tableau console, JSON (pour un SIEM) ou Markdown (pour un rapport)."""

from __future__ import annotations

import json
from collections import Counter

from .models import Alert


def sort_alerts(alerts: list[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda a: (-a.severity.rank, a.first_seen))


def to_json(alerts: list[Alert]) -> str:
    return json.dumps([a.to_dict() for a in sort_alerts(alerts)], indent=2, ensure_ascii=False)


def to_text(alerts: list[Alert]) -> str:
    if not alerts:
        return "Aucune alerte."
    lines = [f"{'SEV':<9} {'RULE':<8} {'SOURCE IP':<16} {'COUNT':>5}  TITLE / MITRE"]
    lines.append("-" * 80)
    for a in sort_alerts(alerts):
        lines.append(
            f"{a.severity.value.upper():<9} {a.rule_id:<8} {a.src_ip:<16} {a.count:>5}  {a.title} [{', '.join(a.mitre)}]"
        )
    return "\n".join(lines)


def to_markdown(alerts: list[Alert]) -> str:
    sev = Counter(a.severity.value for a in alerts)
    out = [
        "# Rapport d'incident - SOC Log Analyzer",
        "",
        f"**Total alertes :** {len(alerts)}  ",
        "**Par sévérité :** " + ", ".join(f"{k}: {v}" for k, v in sorted(sev.items())),
        "",
        "| Sévérité | Règle | IP source | Nb | Titre | MITRE ATT&CK | Période |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in sort_alerts(alerts):
        out.append(
            f"| {a.severity.value} | {a.rule_id} | `{a.src_ip}` | {a.count} | {a.title} | "
            f"{', '.join(a.mitre)} | {a.first_seen:%Y-%m-%d %H:%M} → {a.last_seen:%H:%M} |"
        )
    out += ["", "## Recommandations", ""]
    ips = sorted({a.src_ip for a in alerts if a.severity.rank >= 2})
    if ips:
        out.append("- Bloquer au pare-feu / fail2ban les IP sévérité high+ : " + ", ".join(f"`{i}`" for i in ips))
    if any(a.rule_id == "SOC-003" for a in alerts):
        out.append("- **Compte potentiellement compromis** : réinitialiser le mot de passe, révoquer les sessions, analyser l'activité post-connexion.")
    if any(a.rule_id.startswith("SOC-00") for a in alerts):
        out.append("- Désactiver l'authentification SSH par mot de passe (`PasswordAuthentication no`) et imposer les clés.")
    if any(a.rule_id == "SOC-010" for a in alerts):
        out.append("- Vérifier les requêtes web en 2xx contenant un payload ; mettre en place un WAF (ModSecurity / OWASP CRS).")
    return "\n".join(out) + "\n"
