"""SPDX license policy auditing."""

from .core import (
    LicenseVerdict,
    PackageLicense,
    audit_package_json,
    audit_paths,
    audit_pyproject,
    evaluate_expression,
)

__version__ = "0.1.0"
__all__ = [
    "LicenseVerdict",
    "PackageLicense",
    "audit_paths",
    "audit_package_json",
    "audit_pyproject",
    "evaluate_expression",
]
