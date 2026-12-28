#!/usr/bin/env python3
"""Founder offline `.gempack` builder & Ed25519 signer for GEM Pro Special-Edition Model Packs."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

GEM_SRC = Path(__file__).resolve().parent.parent.parent / "LLM-Research-Dashboard" / "src"
if GEM_SRC.is_dir() and str(GEM_SRC) not in sys.path:
    sys.path.insert(0, str(GEM_SRC))

from caustic.pro_model_pack import build_signed_pro_pack, verify_pro_pack  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Build and Ed25519-sign a private .gempack Pro Model Pack.")
    ap.add_argument("--pack-id", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--description", default="Private GEM Pro Special-Edition Apache-2.0 F16 LoRA Pack.")
    ap.add_argument("--base-model", default="Qwen/Qwen2.5-0.5B-Instruct")
    ap.add_argument("--base-license", default="Apache-2.0")
    ap.add_argument("--model", action="append", required=True, help="Private .gguf/.npz model file (repeatable)")
    ap.add_argument(
        "--key",
        default=str(Path.home() / ".config" / "nuclide-founder" / "nuclide_ed25519_signing.key"),
    )
    ap.add_argument("--out", required=True, help="Output .gempack archive path (outside git repo)")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    out_path = Path(args.out).expanduser().resolve()
    try:
        out_path.relative_to(repo_root)
        raise SystemExit(f"REFUSED: Do not write binary .gempack bundles inside git repo {repo_root}")
    except ValueError:
        pass

    built = build_signed_pro_pack(
        out_pack=out_path,
        pack_id=args.pack_id,
        version=args.version,
        title=args.title,
        description=args.description,
        model_files=args.model,
        private_key_path=args.key,
        target_base_model=args.base_model,
        base_license=args.base_license,
    )
    ver = verify_pro_pack(out_path)
    assert ver["valid"], f"Pack verification failed: {ver}"
    print(json.dumps({
        "built": True,
        "pack_path": built["pack_path"],
        "pack_bytes": built["pack_bytes"],
        "pack_sha384": built["pack_sha384"],
        "verified": ver["valid"],
        "models": [m["filename"] for m in ver["models"]],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
