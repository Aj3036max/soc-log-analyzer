import json
from pathlib import Path

from soc_analyzer.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_cli_on_samples_json(capsys):
    code = main(["--auth", str(SAMPLES / "auth.log"), "--web", str(SAMPLES / "access.log"),
                 "--year", "2026", "--format", "json"])
    assert code == 0
    alerts = json.loads(capsys.readouterr().out)
    rules = {a["rule_id"] for a in alerts}
    assert {"SOC-001", "SOC-002", "SOC-003", "SOC-010", "SOC-011"} <= rules
    # La compromission doit sortir en premier (tri par sévérité)
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["src_ip"] == "103.75.190.12"


def test_cli_fail_on_returns_2(capsys):
    code = main(["--auth", str(SAMPLES / "auth.log"), "--year", "2026", "--fail-on", "critical"])
    assert code == 2


def test_cli_markdown_report(tmp_path, capsys):
    out = tmp_path / "report.md"
    main(["--auth", str(SAMPLES / "auth.log"), "--year", "2026", "--format", "markdown", "-o", str(out)])
    content = out.read_text(encoding="utf-8")
    assert "Compte potentiellement compromis" in content
