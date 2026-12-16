"""Check a UECP audit evidence export offline.

    uv run python scripts/verify_audit_export.py export.json [--public-key key.pem]

Pass the control plane's public key (GET /v1/policies/signing-key) that you
obtained separately; otherwise the key inside the bundle is used, which only
proves the bundle is internally consistent.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from uecp.audit.export import check_export


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle", type=Path)
    ap.add_argument("--public-key", type=Path)
    a = ap.parse_args()
    bundle = json.loads(a.bundle.read_text())
    key = a.public_key.read_text() if a.public_key else None
    problems = check_export(bundle, key)
    m = bundle.get("manifest", {})
    print(
        f"{m.get('entries')} entries, seq {m.get('first_seq')}..{m.get('last_seq')}, "
        f"{m.get('from')} to {m.get('to')}"
    )
    if not key:
        print("warning: no trusted public key given; used the key inside the bundle")
    if problems:
        for p in problems:
            print("FAIL:", p)
        return 1
    print("OK: hashes, chain, Merkle root and signature all check out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
