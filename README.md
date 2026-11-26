# 🛡️ SOC Log Analyzer

![CI](https://github.com/Aj3036max/soc-log-analyzer/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

Moteur de détection **SecOps / Blue Team** écrit en Python (bibliothèque standard uniquement).
Il analyse des logs **SSH (`auth.log`)** et **web (Apache/Nginx)**, détecte les attaques courantes,
les mappe sur **MITRE ATT&CK** et génère un rapport (console, JSON pour un SIEM, ou Markdown pour un rapport d'incident).

## 🎯 Détections

| Règle | Détection | MITRE ATT&CK | Logique |
|---|---|---|---|
| SOC-001 | SSH brute force | T1110.001 | ≥ 5 échecs / IP dans une fenêtre glissante de 5 min |
| SOC-002 | Password spraying | T1110.003 | une IP qui essaie ≥ 4 comptes différents |
| SOC-003 | **Compromission** | T1110 + T1078 | connexion réussie après ≥ 3 échecs depuis la même IP |
| SOC-010 | Attaques web (SQLi, XSS, path traversal, command injection) | T1190 | signatures regex, sévérité ↑ si réponse 2xx |
| SOC-011 | Scanners / reconnaissance | T1595 | User-Agent d'outils (sqlmap, nikto, gobuster…) ou ≥ 20 erreurs 404 |

Les règles équivalentes au format **Sigma** sont dans [`sigma/`](sigma/) (convertibles vers Splunk, Elastic, Wazuh… avec `sigma-cli`).

## 🚀 Utilisation

```bash
git clone git@github.com:Aj3036max/soc-log-analyzer.git
cd soc-log-analyzer
python -m soc_analyzer --auth samples/auth.log --web samples/access.log --year 2026
```

Sortie :

```
SEV       RULE     SOURCE IP        COUNT  TITLE / MITRE
--------------------------------------------------------------------------------
CRITICAL  SOC-003  103.75.190.12        8  Successful login after repeated failures [T1110, T1078]
HIGH      SOC-001  45.155.205.233      60  SSH brute force [T1110.001]
HIGH      SOC-010  198.51.100.23        4  Web attack: SQL injection [T1190]
HIGH      SOC-002  185.220.101.4        8  Password spraying [T1110.003]
...
```

Autres options :

```bash
# Rapport d'incident Markdown avec recommandations
python -m soc_analyzer --auth /var/log/auth.log --format markdown -o rapport.md

# JSON pour ingestion SIEM, uniquement high et critical
python -m soc_analyzer --web access.log --format json --min-severity high

# En cron / CI : code retour 2 si une alerte critique est trouvée
python -m soc_analyzer --auth /var/log/auth.log --fail-on critical || notify-admin
```

## 🧱 Architecture

```
soc_analyzer/
├── parsers.py    # auth.log (syslog sshd) + access log (format combined) → évènements typés
├── detectors.py  # règles de détection (fenêtre glissante, corrélation, signatures)
├── models.py     # AuthEvent, WebEvent, Alert, Severity
├── report.py     # rendu text / json / markdown
└── cli.py        # interface en ligne de commande
sigma/            # règles Sigma équivalentes
samples/          # logs d'exemple avec attaques simulées (générés par tools/generate_samples.py)
tests/            # tests pytest (unitaires + bout en bout)
```

## 🧪 Tests

```bash
pip install -e ".[dev]"
pytest -v
ruff check .     # lint + règles de sécurité (flake8-bandit)
```

La CI GitHub Actions exécute lint + tests sur Python 3.10 → 3.13 et publie un rapport de démo dans le résumé du job.

## 📚 Ce que j'ai appris

- Lire et parser des logs système réels (syslog, format combined)
- Écrire des règles de détection en limitant les faux positifs (fenêtre glissante, corrélation échec → succès)
- Le framework **MITRE ATT&CK** et le format **Sigma**
- Rédiger un rapport d'incident avec des recommandations actionnables

## ⚠️ Avertissement

Projet pédagogique. Les adresses IP des échantillons sont fictives ou issues des plages de documentation (RFC 5737).
