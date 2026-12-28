#!/usr/bin/env python3
"""Private Founder Model Vault Manager (Local 0700 Vault + Private Google Cloud Drive).

Policy (CEO Directive):
  - NEVER upload proprietary Nuclide Research models or F16 LoRA weights to Hugging Face.
  - Store all proprietary weights and signed `.gempack` bundles strictly in:
      1. Local Founder Vault: `~/.config/nuclide-founder/model_vault/` (chmod 0700, outside git)
      2. Private Google Cloud Drive: `gdrive:05 - Code, Repos & Backups/Nuclide-Private-Model-Vault`
  - Enforce SHA-384 sealing before push and `rclone check` after push.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

DEFAULT_VAULT_DIR = Path.home() / ".config" / "nuclide-founder" / "model_vault"
DEFAULT_GDRIVE_REMOTE = "gdrive:05 - Code, Repos & Backups/Nuclide-Private-Model-Vault"
MANIFEST_NAME = "SHA384SUMS.model_vault.txt"


def _assert_outside_git(target: Path) -> None:
    resolved = target.expanduser().resolve()
    repo_root = Path(__file__).resolve().parent.parent
    forbidden_roots = (
        repo_root,
        Path("/home/cowboy/research"),
        Path("/media/cowboy/research"),
    )
    for bad in forbidden_roots:
        try:
            resolved.relative_to(bad.resolve())
            raise SystemExit(f"REFUSED: Model vault path {resolved} must NEVER sit inside git/research tree {bad}.")
        except ValueError:
            pass


def seal_vault(vault_dir: Path) -> dict[str, object]:
    _assert_outside_git(vault_dir)
    vault_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(vault_dir, 0o700)
    lines: list[str] = []
    total_bytes = 0
    for p in sorted(vault_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(vault_dir).as_posix()
        if rel.startswith(".cache/") or "/.cache/" in rel or p.name == MANIFEST_NAME:
            continue
        h = hashlib.sha384()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        total_bytes += p.stat().st_size
        lines.append(f"{h.hexdigest()}  {rel}")
    manifest = vault_dir / MANIFEST_NAME
    manifest.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    os.chmod(manifest, 0o600)
    return {
        "vault_dir": str(vault_dir),
        "files_sealed": len(lines),
        "total_bytes": total_bytes,
        "manifest": str(manifest),
        "manifest_sha384": hashlib.sha384(manifest.read_bytes()).hexdigest(),
    }


def verify_vault(vault_dir: Path) -> dict[str, object]:
    manifest = vault_dir / MANIFEST_NAME
    if not manifest.is_file():
        raise SystemExit(f"Missing manifest: {manifest}. Run `seal` first.")
    res = subprocess.run(
        ["sha384sum", "-c", MANIFEST_NAME],
        cwd=vault_dir,
        capture_output=True,
        text=True,
    )
    ok = res.returncode == 0
    return {
        "ok": ok,
        "vault_dir": str(vault_dir),
        "checked_lines": len([ln for ln in res.stdout.splitlines() if ln.strip()]),
        "stderr": res.stderr.strip(),
    }


def push_to_gdrive(vault_dir: Path, remote: str) -> dict[str, object]:
    seal_info = seal_vault(vault_dir)
    ver = verify_vault(vault_dir)
    if not ver["ok"]:
        raise SystemExit(f"Local SHA-384 verification failed: {ver}")
    subprocess.run(
        [
            "rclone",
            "copy",
            str(vault_dir),
            remote,
            "--exclude",
            ".cache/**",
            "--transfers",
            "4",
            "--checkers",
            "4",
        ],
        check=True,
    )
    chk = subprocess.run(
        ["rclone", "check", str(vault_dir), remote, "--exclude", ".cache/**"],
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        raise SystemExit(f"Remote rclone check failed:\n{chk.stderr}\n{chk.stdout}")
    return {
        "pushed": True,
        "verified_zero_diff": True,
        "remote": remote,
        "seal": seal_info,
    }


def audit_hf_zero(owners: list[str]) -> dict[str, object]:
    from huggingface_hub import HfApi

    api = HfApi()
    found: dict[str, list[str]] = {}
    total = 0
    for owner in owners:
        models = [m.id for m in api.list_models(author=owner)]
        found[owner] = models
        total += len(models)
    return {
        "zero_models_on_huggingface": total == 0,
        "total_models_found": total,
        "by_owner": found,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Nuclide Private Model Vault Manager (Local 0700 + Private Google Drive).")
    ap.add_argument("--vault-dir", type=Path, default=DEFAULT_VAULT_DIR)
    ap.add_argument("--remote", default=DEFAULT_GDRIVE_REMOTE)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seal", help="Re-seal local vault SHA384SUMS.model_vault.txt")
    sub.add_parser("verify", help="Verify local vault SHA-384 integrity")
    sub.add_parser("push", help="Seal, upload to private Google Drive, and run rclone check")
    p_hf = sub.add_parser("audit-hf-zero", help="Verify zero proprietary models exist on Hugging Face")
    p_hf.add_argument("--owners", default="Frontal-Lobe,Nuclide-Research")
    args = ap.parse_args(argv)

    if args.cmd == "seal":
        out = seal_vault(args.vault_dir)
    elif args.cmd == "verify":
        out = verify_vault(args.vault_dir)
    elif args.cmd == "push":
        out = push_to_gdrive(args.vault_dir, args.remote)
    elif args.cmd == "audit-hf-zero":
        owners = [o.strip() for o in args.owners.split(",") if o.strip()]
        out = audit_hf_zero(owners)
        print(json.dumps(out, indent=2))
        return 0 if out["zero_models_on_huggingface"] else 1
    else:
        raise SystemExit(2)

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
