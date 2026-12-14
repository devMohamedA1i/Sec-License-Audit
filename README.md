# sec-license-audit

Audits `pyproject.toml` and `package.json` dependencies against permissive/copyleft license policies using SPDX expressions.
Built with Python for application security and software supply-chain safety, it is designed to run locally and be exercised entirely offline in tests.

## Problem

License risk hides in dependency trees. This auditor evaluates SPDX expressions (AND/OR/WITH), classifies permissive vs copyleft vs unknown, and fails CI on flagged packages.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Audit a project:

```bash
sec-license-audit audit pyproject.toml package.json --fail-on-flagged
```

3. Evaluate one expression:

```bash
sec-license-audit expression "MIT OR Apache-2.0" --json
```

## Architecture

A small SPDX parser handles parentheses, AND/OR precedence, and WITH exceptions. Classification treats permissive alternatives correctly: `(MIT OR GPL)` is mixed/permissive-capable, while `MIT AND GPL` is copyleft.

## Usage

```python
from sec_license_audit import evaluate_expression

print(evaluate_expression("MIT AND GPL-3.0-only").status)
```

CLI commands: `audit PATHS... [--allow-copyleft] [--format text|json] [--fail-on-flagged]` and `expression SPDX [--json]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
