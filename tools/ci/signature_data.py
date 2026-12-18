#!/usr/bin/env python3
"""Validation and append-only editing of `signatures/*.json`.

Used in two places, deliberately the same code both times:
  * the poller, right before it commits a freshly fetched signature, and
  * CI (`python tools/ci/signature_data.py --base <ref>`),
    which gates every release.

Nobody reviews an automated signature commit, so these checks are the
review. They are strict on purpose:
  * every entry must match its file's schema exactly -- no missing
    fields, no unknown fields (a typo like `ssl_wirte_rva` must fail,
    not be silently ignored by the DLL's loader);
  * numbers are `0x...` hex strings, patterns are two-hex-digit tokens or
    `??` with enough real bytes to be specific, directions are real ones;
  * labels are unique within a file;
  * APPEND ONLY: with `--base`, every entry that existed at that git ref
    must still exist, byte-for-byte unchanged. A bad fetch can therefore
    add an entry that never matches, but can never break one that works.

Standard library only, so it runs on the Ubuntu box and in CI unchanged.
"""
from __future__ import annotations

import os
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

# SIG_DATA_ROOT points at a separate checkout of the PUBLIC repo (used by the
# pipeline box, whose own tree holds the tools and fixtures but not the
# published signatures). Unset, the repo containing this file is used.
REPO_ROOT = Path(os.environ.get("SIG_DATA_ROOT") or Path(__file__).resolve().parent.parent.parent)
SIGNATURES_DIR = REPO_ROOT / "signatures"

HEX = "hex"            # "0x39f8f0", nonzero
HEX_OPT = "hex?"       # absent or null, otherwise HEX
PATTERN = "pattern"    # "48 83 EC ?? 38 ...", >= MIN_REAL_BYTES real bytes
BYTES = "bytes"        # "57 56 53", at least one byte, no wildcards
DIRECTION = "direction"
TEXT = "text"

MIN_REAL_BYTES = 8
DIRECTIONS = {"ClientToServer", "ServerToClient"}

_RVAS = {"label": TEXT}
SCHEMAS: dict[str, dict[str, str]] = {
    "cef": {"label": TEXT, "ssl_write_rva": HEX, "ssl_read_rva": HEX_OPT, "ssl_free_rva": HEX_OPT},
    "electron_aead": {"label": TEXT, "ssl_write_rva": HEX, "ssl_read_rva": HEX_OPT, "ssl_free_rva": HEX_OPT},
    "lsquic": {
        "label": TEXT, "seal_rva": HEX, "open_rva": HEX,
        "seal_direction": DIRECTION, "open_direction": DIRECTION,
    },
    "protobuf": {
        "label": TEXT, "serialize_rva": HEX, "parse_rva": HEX,
        "serialize_direction": DIRECTION, "parse_direction": DIRECTION,
        "serialize_prefix": BYTES, "parse_prefix": BYTES,
    },
    "quic_aead": {
        "label": TEXT, "decrypt_packet_rva": HEX, "encrypt_packet_rva": HEX,
        "install_decrypter_rva": HEX, "set_encrypter_rva": HEX, "quic_framer_dtor_rva": HEX,
    },
    "mbedtls": {"label": TEXT, "ssl_write": PATTERN, "ssl_read": PATTERN},
    "wolfssl": {"label": TEXT, "ssl_write": PATTERN, "ssl_read": PATTERN},
    "quic_go": {"label": TEXT, "open": PATTERN, "seal": PATTERN},
    "rustls_quic": {
        "label": TEXT, "decrypt_ring": PATTERN, "decrypt_aws_lc_rs": PATTERN,
        "encrypt_ring": PATTERN, "encrypt_aws_lc_rs": PATTERN,
    },
    "rustls": {"label": TEXT, "decrypt_incoming": PATTERN},
    "staticssl": {"label": TEXT, "ssl_write": PATTERN, "ssl_read": PATTERN},
    "uwebsockets": {"label": TEXT, "module_name_prefix": TEXT, "ssl_write": PATTERN, "ssl_read": PATTERN},
}
OPTIONAL_KEYS = {"notes"}  # free text for humans; the DLL ignores it


def _check_value(kind: str, value) -> str | None:
    """Returns a problem description, or None if `value` is valid."""
    if kind == TEXT:
        return None if isinstance(value, str) and value.strip() else "must be a non-empty string"
    if kind in (HEX, HEX_OPT):
        if value is None and kind == HEX_OPT:
            return None
        if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", value):
            return f"must be a hex string like \"0x1f6b610\", got {value!r}"
        return "must not be zero" if int(value, 16) == 0 else None
    if kind == PATTERN:
        if not isinstance(value, str):
            return "must be a string"
        tokens = value.split()
        bad = [t for t in tokens if t != "??" and not re.fullmatch(r"[0-9a-fA-F]{2}", t)]
        if bad:
            return f"invalid byte token(s) {bad[:3]}"
        real = sum(1 for t in tokens if t != "??")
        return None if real >= MIN_REAL_BYTES else f"only {real} real bytes; need at least {MIN_REAL_BYTES} to be specific"
    if kind == BYTES:
        if not isinstance(value, str) or not value.split():
            return "must be a non-empty hex byte string"
        bad = [t for t in value.split() if not re.fullmatch(r"[0-9a-fA-F]{2}", t)]
        return f"invalid byte token(s) {bad[:3]}" if bad else None
    if kind == DIRECTION:
        return None if value in DIRECTIONS else f"must be one of {sorted(DIRECTIONS)}, got {value!r}"
    raise AssertionError(kind)


def validate_entry(name: str, entry) -> list[str]:
    schema = SCHEMAS[name]
    if not isinstance(entry, dict):
        return ["entry is not an object"]
    problems = []
    for key, kind in schema.items():
        if key not in entry:
            if kind != HEX_OPT:
                problems.append(f"missing field {key!r}")
            continue
        issue = _check_value(kind, entry[key])
        if issue:
            problems.append(f"{key}: {issue}")
    for key in entry:
        if key not in schema and key not in OPTIONAL_KEYS:
            problems.append(f"unknown field {key!r}")
    if "notes" in entry and not isinstance(entry["notes"], str):
        problems.append("notes: must be a string")
    return problems


def validate_file(name: str, path: Path | None = None) -> list[str]:
    """All problems in `signatures/<name>.json` (empty list = valid)."""
    path = path or SIGNATURES_DIR / f"{name}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [f"{path.name}: file is missing"]
    except json.JSONDecodeError as e:
        return [f"{path.name}: not valid JSON ({e})"]
    if not isinstance(data, list):
        return [f"{path.name}: top level must be a list"]
    problems, seen = [], set()
    for i, entry in enumerate(data):
        label = entry.get("label", f"#{i}") if isinstance(entry, dict) else f"#{i}"
        problems += [f"{path.name} [{label}]: {p}" for p in validate_entry(name, entry)]
        if isinstance(entry, dict) and isinstance(entry.get("label"), str):
            if entry["label"] in seen:
                problems.append(f"{path.name}: duplicate label {entry['label']!r}")
            seen.add(entry["label"])
    return problems


def validate_all() -> list[str]:
    problems = []
    for name in SCHEMAS:
        problems += validate_file(name)
    on_disk = {p.stem for p in SIGNATURES_DIR.glob("*.json")}
    for extra in sorted(on_disk - set(SCHEMAS)):
        problems.append(f"{extra}.json: no schema registered for this file")
    return problems


def _git_show(ref: str, rel: str) -> str | None:
    result = subprocess.run(
        ["git", "show", f"{ref}:{rel}"], cwd=REPO_ROOT, capture_output=True, text=True,
    )
    return result.stdout if result.returncode == 0 else None


def check_append_only(base_ref: str) -> list[str]:
    """Every entry present at `base_ref` must still be present, unchanged."""
    problems = []
    for name in SCHEMAS:
        old_text = _git_show(base_ref, f"signatures/{name}.json")
        if old_text is None:
            continue  # file is new since base: nothing could have been removed
        try:
            old = json.loads(old_text)
            new = json.loads((SIGNATURES_DIR / f"{name}.json").read_text(encoding="utf-8"))
        except (json.JSONDecodeError, FileNotFoundError):
            continue  # reported by validate_file
        new_by_label = {e.get("label"): e for e in new if isinstance(e, dict)}
        for entry in old:
            label = entry.get("label")
            if label not in new_by_label:
                problems.append(f"{name}.json: entry {label!r} was removed (signatures are append-only)")
            elif new_by_label[label] != entry:
                problems.append(f"{name}.json: entry {label!r} was modified (signatures are append-only)")
    return problems


def known_entries(name: str) -> list[dict]:
    """The entries currently in `signatures/<name>.json` ([] if missing or bad)."""
    try:
        return json.loads((SIGNATURES_DIR / f"{name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def pattern_covers(stored: str, derived: str) -> bool:
    """True if `stored` (a possibly shorter prefix, with `??` wildcards) would
    match the start of `derived`: every position is equal or a wildcard on
    either side. This is how a fresh derivation is compared against what the
    DLL already carries."""
    a, b = stored.split(), derived.split()
    return len(a) <= len(b) and all(x == "??" or y == "??" or x == y for x, y in zip(a, b))


def append_entry(name: str, entry: dict) -> Path:
    """Appends `entry` to `signatures/<name>.json` and returns its path.
    Raises ValueError, writing nothing, if the entry is invalid or its
    label already exists."""
    problems = validate_entry(name, entry)
    if problems:
        raise ValueError(f"invalid {name} entry: {'; '.join(problems)}")
    path = SIGNATURES_DIR / f"{name}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if any(e.get("label") == entry["label"] for e in data):
        raise ValueError(f"{name}.json already has an entry labelled {entry['label']!r}")
    data.append(entry)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate signatures/*.json")
    parser.add_argument("--base", help="git ref to check append-only against (e.g. HEAD~1, origin/main)")
    args = parser.parse_args()
    problems = validate_all()
    if args.base:
        problems += check_append_only(args.base)
    if problems:
        print("signature validation FAILED:")
        for p in problems:
            print(f"  - {p}")
        return 1
    count = sum(len(json.loads((SIGNATURES_DIR / f"{n}.json").read_text(encoding="utf-8"))) for n in SCHEMAS)
    print(f"signature validation ok: {len(SCHEMAS)} files, {count} entries"
          + (f", append-only vs {args.base}" if args.base else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
