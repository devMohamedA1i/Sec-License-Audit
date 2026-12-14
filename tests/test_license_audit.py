import json

from sec_license_audit import audit_paths, evaluate_expression
from sec_license_audit.cli import main


def test_expressions():
    assert evaluate_expression("MIT").status == "permissive"
    assert evaluate_expression("GPL-3.0-only").status == "copyleft"
    assert evaluate_expression("(MIT OR Apache-2.0)").status == "permissive"
    assert evaluate_expression("MIT AND GPL-3.0-only").status == "copyleft"
    assert evaluate_expression("UnknownThing").status == "unknown"


def test_audit(tmp_path):
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"react": "18", "mystery": "1"}}))
    report = audit_paths([pkg])
    assert not report["ok"]
    assert [p["name"] for p in report["flagged"]] == ["mystery"]


def test_cli_expression(capsys):
    assert main(["expression", "MIT OR Apache-2.0", "--json"]) == 0
    assert '"permissive"' in capsys.readouterr().out
