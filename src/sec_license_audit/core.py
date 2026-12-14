"""SPDX expression evaluation against license policies."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

PERMISSIVE = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "0BSD",
    "CC0-1.0",
    "BSL-1.0",
}
COPYLEFT = {
    "GPL-2.0-only",
    "GPL-3.0-only",
    "AGPL-3.0-only",
    "LGPL-2.1-only",
    "LGPL-3.0-only",
    "MPL-2.0",
    "EPL-2.0",
    "EUPL-1.2",
    "CDDL-1.0",
}
KNOWN = {
    "requests": "MIT",
    "httpx": "BSD-3-Clause",
    "fastapi": "MIT",
    "pydantic": "MIT",
    "react": "MIT",
    "react-dom": "MIT",
    "express": "MIT",
    "typescript": "Apache-2.0",
}


@dataclass(frozen=True, slots=True)
class LicenseVerdict:
    expression: str
    status: str  # permissive, copyleft, mixed, unknown
    licenses: tuple[str, ...]

    def to_dict(self):
        return {
            "expression": self.expression,
            "status": self.status,
            "licenses": list(self.licenses),
        }


def _tokens(expr):
    return re.findall(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+/-]+", expr or "")


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self, expected=None):
        token = self.peek()
        if expected and token != expected:
            raise ValueError(f"expected {expected}, got {token}")
        self.pos += 1
        return token

    def parse(self):
        value = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError("trailing tokens in SPDX expression")
        return value

    def parse_or(self):
        value = self.parse_and()
        while self.peek() == "OR":
            self.take("OR")
            right = self.parse_and()
            value = value | right
        return value

    def parse_and(self):
        value = self.parse_atom()
        while self.peek() == "AND":
            self.take("AND")
            right = self.parse_atom()
            value = value & right
        return value

    def parse_atom(self):
        token = self.take()
        if token == "(":
            value = self.parse_or()
            self.take(")")
            return value
        if token is None:
            raise ValueError("unexpected end of expression")
        if self.peek() == "WITH":
            self.take("WITH")
            self.take()  # exception identifier
        return {token}


def evaluate_expression(expression):
    text = str(expression or "UNKNOWN")
    try:
        _Parser(_tokens(text)).parse()
    except Exception:
        return LicenseVerdict(text, "unknown", (text,))
    # Deterministic classification over all mentioned license ids:
    mentioned = tuple(
        sorted({tok for tok in _tokens(text) if tok not in {"AND", "OR", "WITH", "(", ")"}})
    )
    if not mentioned:
        return LicenseVerdict(text, "unknown", ())
    if any(lic in COPYLEFT or lic.startswith(("GPL", "AGPL", "LGPL")) for lic in mentioned):
        # OR with a permissive alternative is not automatically copyleft.
        upper = text.upper()
        if " OR " in upper and any(lic in PERMISSIVE for lic in mentioned):
            return LicenseVerdict(text, "mixed", mentioned)
        return LicenseVerdict(text, "copyleft", mentioned)
    if all(lic in PERMISSIVE for lic in mentioned):
        return LicenseVerdict(text, "permissive", mentioned)
    return LicenseVerdict(text, "unknown", mentioned)


@dataclass(frozen=True, slots=True)
class PackageLicense:
    name: str
    version: str
    expression: str
    source: str

    @property
    def verdict(self):
        return evaluate_expression(self.expression)

    def to_dict(self):
        return {
            "name": self.name,
            "version": self.version,
            "expression": self.expression,
            "source": self.source,
            "status": self.verdict.status,
        }


def audit_pyproject(path):
    text = Path(path).read_text(encoding="utf-8")
    names = set(re.findall(r'"([A-Za-z0-9_.-]+)[<>=!~]', text))
    return [
        PackageLicense(name, "", KNOWN.get(name.lower(), "UNKNOWN"), "pyproject")
        for name in sorted(names)
    ]


def audit_package_json(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            out.append(
                PackageLicense(
                    name, str(version), KNOWN.get(name.lower(), "UNKNOWN"), "package.json"
                )
            )
    return out


def audit_paths(paths, allow_copyleft=False):
    packages = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for candidate in ("pyproject.toml", "package.json"):
                child = path / candidate
                if child.exists():
                    packages.extend(audit_paths([child], allow_copyleft))
            continue
        if path.name == "pyproject.toml":
            packages.extend(audit_pyproject(path))
        elif path.name == "package.json":
            packages.extend(audit_package_json(path))
        else:
            raise ValueError(f"unsupported file: {path}")
    seen = {}
    for pkg in packages:
        seen.setdefault(pkg.name.lower(), pkg)
    flagged = [
        p
        for p in seen.values()
        if p.verdict.status
        not in ({"permissive", "copyleft"} if allow_copyleft else {"permissive"})
    ]
    return {
        "ok": not flagged,
        "packages": [p.to_dict() for p in sorted(seen.values(), key=lambda x: x.name.lower())],
        "flagged": [p.to_dict() for p in flagged],
    }
