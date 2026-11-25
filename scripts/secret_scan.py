#!/usr/bin/env python3
"""Block commits that contain secrets.

Default mode scans lines added in the staged diff (used by the pre-commit hook).
`--all` scans every tracked file (used by `make lint` and CI).

Files under tests/ and PROJECT_SPEC.md are skipped: they intentionally hold the
documented example values from PROJECT_SPEC.md section 7.4.
"""

import re
import subprocess  # nosec B404 - fixed git commands only
import sys

PATTERNS = {
    "aws-access-key-id": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private-key-block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    # The header name itself is fine (docs, client code); a literal key value is not.
    "api-key-value": re.compile(r"x-api-key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9]{20,}", re.IGNORECASE),
}

# Public AWS documentation example values (PROJECT_SPEC.md 7.4): safe anywhere.
DOC_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE"}

ALLOWED_PREFIXES = ("tests/",)
ALLOWED_FILES = {"PROJECT_SPEC.md", "scripts/secret_scan.py"}


def _git(*args: str) -> str:
    return subprocess.run(  # nosec B603 B607
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def _allowed(path: str) -> bool:
    return path in ALLOWED_FILES or path.startswith(ALLOWED_PREFIXES)


def staged_lines():
    path = None
    for line in _git("diff", "--cached", "-U0", "--no-color").splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("+") and path:
            yield path, line[1:]


def tracked_lines():
    for path in _git("ls-files").splitlines():
        try:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    yield path, line
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue


def main() -> int:
    lines = tracked_lines() if "--all" in sys.argv else staged_lines()
    hits = []
    for path, line in lines:
        if _allowed(path):
            continue
        for name, pattern in PATTERNS.items():
            if any(m.group(0) not in DOC_EXAMPLES for m in pattern.finditer(line)):
                hits.append(f"  {path}: {name}")
    if hits:
        print("secret scan FAILED (values not shown):", file=sys.stderr)
        print("\n".join(sorted(set(hits))), file=sys.stderr)
        return 1
    print("secret scan: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
