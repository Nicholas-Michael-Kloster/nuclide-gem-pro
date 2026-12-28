#!/usr/bin/env python3
"""Founder offline Ed25519 customer `.lic` issuer for GEM Pro / Team / Enterprise.

Reads the founder private key exclusively from `~/.config/nuclide-founder/` (0600)
and refuses to write signed `.lic` files inside any git repository.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

GEM_SRC = Path(__file__).resolve().parent.parent.parent / "LLM-Research-Dashboard" / "src"
if GEM_SRC.is_dir() and str(GEM_SRC) not in sys.path:
    sys.path.insert(0, str(GEM_SRC))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from caustic.licensing import (  # noqa: E402
    DEFAULT_KEY_ID,
    LICENSE_SCHEMA,
    TIER_FEATURES,
    canonical_payload_bytes,
    verify_license_file,
)


def main() -> int:
    ap = argparse.ArgumentParser(description="Issue a Founder-signed offline Ed25519 GEM commercial .lic key.")
    ap.add_argument("--customer", required=True, help="Customer / organization name")
    ap.add_argument("--tier", required=True, choices=["pro", "team", "enterprise"])
    ap.add_argument("--seats", type=int, default=1)
    ap.add_argument("--days", type=int, default=365, help="Validity duration in days (ignored with --perpetual)")
    ap.add_argument("--perpetual", action="store_true")
    ap.add_argument("--license-id", default="", help="Optional custom license ID")
    ap.add_argument(
        "--key",
        default=str(Path.home() / ".config" / "nuclide-founder" / "nuclide_ed25519_signing.key"),
        help="Path to Founder Ed25519 private key (outside git)",
    )
    ap.add_argument("--out", required=True, help="Destination path for signed .lic file (must be outside git repo)")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    out_path = Path(args.out).expanduser().resolve()
    try:
        out_path.relative_to(repo_root)
        raise SystemExit(f"REFUSED: Do not write customer .lic files inside git repo {repo_root}")
    except ValueError:
        pass

    priv_path = Path(args.key).expanduser().resolve()
    raw_priv = base64.b64decode(priv_path.read_text(encoding="utf-8").strip())
    signer = Ed25519PrivateKey.from_private_bytes(raw_priv)

    now = datetime.now(timezone.utc)
    lic_id = args.license_id.strip() or f"GEM-{args.tier.upper()}-{now.strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    expires_at = None if args.perpetual else (now + timedelta(days=int(args.days))).strftime("%Y-%m-%dT%H:%M:%SZ")

    payload = {
        "customer": args.customer.strip(),
        "expires_at": expires_at,
        "features": list(TIER_FEATURES[args.tier]),
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "issuer": "Nuclide Research",
        "key_id": DEFAULT_KEY_ID,
        "license_id": lic_id,
        "perpetual": bool(args.perpetual),
        "product": "nuclide-gem",
        "seats": int(args.seats),
        "tier": args.tier,
    }
    sig_b64 = base64.b64encode(signer.sign(canonical_payload_bytes(payload))).decode("ascii")
    doc = {"schema": LICENSE_SCHEMA, "payload": payload, "signature": sig_b64}

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))
    finally:
        os.close(fd)

    ver = verify_license_file(out_path, force_pure_python=True)
    assert ver["valid"], f"Self-verification failed: {ver}"
    print(json.dumps({
        "issued": True,
        "path": str(out_path),
        "license_id": lic_id,
        "tier": args.tier,
        "seats": int(args.seats),
        "expires_at": expires_at,
        "verified_pure_python": ver["valid"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
