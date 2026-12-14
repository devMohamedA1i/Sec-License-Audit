"""CLI for sec-license-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import audit_paths, evaluate_expression


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-license-audit", description="Audit dependency licences against permissive policy."
    )
    sub = p.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="audit pyproject/package.json files")
    audit.add_argument("paths", nargs="+", type=Path)
    audit.add_argument("--allow-copyleft", action="store_true")
    audit.add_argument("--format", choices=["text", "json"], default="text")
    audit.add_argument("--fail-on-flagged", action="store_true")
    expr = sub.add_parser("expression", help="evaluate one SPDX expression")
    expr.add_argument("spdx")
    expr.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "expression":
            verdict = evaluate_expression(args.spdx)
            print(
                json.dumps(verdict.to_dict(), indent=2)
                if args.json
                else f"{verdict.expression}: {verdict.status} {list(verdict.licenses)}"
            )
            return 0
        report = audit_paths(args.paths, allow_copyleft=args.allow_copyleft)
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            for pkg in report["packages"]:
                print(f"{pkg['name']} {pkg['version']} {pkg['expression']} [{pkg['status']}]")
            print(f"flagged: {len(report['flagged'])}")
        return 1 if args.fail_on_flagged and report["flagged"] else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
