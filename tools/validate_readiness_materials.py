#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "docs/wallet-test-runbook.md": ("recovery words", "failure tests", "uninstall"),
    "docs/backup-restore-runbook.md": ("sha-256", "integrity", "isolated"),
    "docs/readiness-dashboard.md": ("public-beta", "blocked", "partial"),
    "docs/third-party-notices-inventory.md": ("not a license selection", "canonical source commit"),
    "status/index.html": ("public-beta status", "does not prove", "recovery words"),
    ".github/ISSUE_TEMPLATE/wallet-test.yml": ("disposable", "recovery words", "required: true"),
}


def main() -> int:
    errors = []
    for relative, phrases in REQUIRED.items():
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"missing {relative}")
            continue
        text = path.read_text(encoding="utf-8").lower()
        for phrase in phrases:
            if phrase.lower() not in text:
                errors.append(f"{relative}: missing required wording {phrase!r}")
    status = (ROOT / "status/index.html").read_text(encoding="utf-8") if (ROOT / "status/index.html").is_file() else ""
    for forbidden in ("<input", "private key field", "seed phrase field"):
        if forbidden in status.lower():
            errors.append(f"status/index.html: forbidden interactive wallet content {forbidden!r}")
    if errors:
        print("FAIL:")
        print("\n".join(f"- {error}" for error in errors))
        return 1
    print("PASS: readiness documentation, report form, and static status page validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
