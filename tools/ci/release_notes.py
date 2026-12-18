#!/usr/bin/env python3
"""Prints the next release version and its notes.

    python tools/ci/release_notes.py version [--bump patch|minor|major]
    python tools/ci/release_notes.py notes   [--since vX.Y.Z]

`version`: the next vMAJOR.MINOR.PATCH after the newest v* tag (v1.0.0 if
there is none). Signature-only releases are always patch bumps; a human
choosing "minor"/"major" does it with a manual workflow run.

`notes`: markdown listing exactly which signatures were added since the
previous release (compared label by label against signatures/*.json at the
previous tag), or "Code changes" when none were.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else ""


def latest_tag() -> str | None:
    tags = [(tuple(map(int, m.groups())), t) for t in git("tag", "--list", "v*").split()
            if (m := TAG_RE.match(t))]
    return max(tags)[1] if tags else None


def next_version(bump: str = "patch") -> str:
    tag = latest_tag()
    if tag is None:
        return "v1.0.0"
    major, minor, patch = map(int, TAG_RE.match(tag).groups())
    if bump == "major":
        return f"v{major + 1}.0.0"
    if bump == "minor":
        return f"v{major}.{minor + 1}.0"
    return f"v{major}.{minor}.{patch + 1}"


def labels(text: str) -> set[str]:
    try:
        return {e["label"] for e in json.loads(text) if isinstance(e, dict) and "label" in e}
    except (json.JSONDecodeError, TypeError):
        return set()


def added_signatures(since: str | None) -> list[tuple[str, str]]:
    added = []
    for path in sorted((REPO_ROOT / "signatures").glob("*.json")):
        now = labels(path.read_text(encoding="utf-8"))
        before = labels(git("show", f"{since}:signatures/{path.name}")) if since else set()
        added += [(path.stem, label) for label in sorted(now - before)]
    return added


def notes(since: str | None) -> str:
    added = added_signatures(since) if since else []
    if not since:
        return "First release."
    if not added:
        return f"Code changes since {since}."
    lines = [f"Adds {len(added)} signature{'s' if len(added) != 1 else ''} since {since}:", ""]
    lines += [f"- `{label}` ({name})" for name, label in added]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("version")
    v.add_argument("--bump", choices=["patch", "minor", "major"], default="patch")
    n = sub.add_parser("notes")
    n.add_argument("--since", default=None, help="previous tag (default: newest v* tag)")
    args = parser.parse_args()
    if args.cmd == "version":
        print(next_version(args.bump))
    else:
        print(notes(args.since or latest_tag()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
