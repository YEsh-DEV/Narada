"""Offline sanitized JSON incident capsule validator (integrity & schema only, no execution)."""

import hashlib
import json
import re
import sys
from pathlib import Path

MAX_BYTES = 262_144
MAX_DEPTH = 16
PROHIBITED = {"script", "command", "shell", "eval", "exec", "hook", "code"}


def _check_keys(node: object, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError(f"Capsule exceeds maximum nesting depth of {MAX_DEPTH}")
    if isinstance(node, dict):
        for k, v in node.items():
            if str(k).lower() in PROHIBITED:
                raise ValueError(f"Prohibited executable key: {k}")
            _check_keys(v, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _check_keys(item, depth + 1)


def validate_capsule_file(path: Path) -> str:
    raw = path.read_bytes()
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Capsule size out of bounds (1..262144 bytes)")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("schemaVersion") != 1 or not isinstance(doc.get("payload"), dict):
        raise ValueError("Unsupported or invalid capsule schema")
    _check_keys(doc, 0)
    digest = doc.get("sha256Digest", "")
    if not re.fullmatch(r"[0-9a-f]{64}", str(digest)):
        raise ValueError("Invalid sha256Digest format")
    canonical = json.dumps(doc["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    computed = hashlib.sha256(canonical).hexdigest()
    if computed != digest:
        raise ValueError(f"Digest mismatch: expected {digest}, got {computed}")
    return computed


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python tools/capsule_validate.py <capsule.json>", file=sys.stderr)
        sys.exit(2)
    verified = validate_capsule_file(Path(sys.argv[1]))
    print(f"OK sha256={verified}")
