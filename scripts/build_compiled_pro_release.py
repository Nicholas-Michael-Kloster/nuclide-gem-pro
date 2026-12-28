#!/usr/bin/env python3
"""Compiled Native GEM Pro Commercial Release Packager (Zero Plaintext Pro Source).

Packages a tamper-evident offline commercial GEM Pro distribution strictly outside git:
  - Compiles Pro crown-jewel modules (`licensing.py`, `pro_model_pack.py`,
    `client_audit_pack.py`, `ptq_audit.py`) into either:
      * Native stripped x86_64 `.so` binaries via Cython + GCC (`--mode cython`), OR
      * Optimized docstring-stripped `.pyc` bytecode (`--mode bytecode`, `-OO`)
    with plaintext `.py` source files deleted from the packaged Pro modules.
  - Bundles optional customer Ed25519 `.lic` and Founder-signed `.gempack` model packs.
  - Seals the complete delivery tarball with `SHA384SUMS.bundle.txt`.
"""
from __future__ import annotations

import argparse
import compileall
import hashlib
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PRO_PROTECTED_MODULES = (
    "licensing.py",
    "pro_model_pack.py",
    "client_audit_pack.py",
    "ptq_audit.py",
)

DEFAULT_GEM_REPO = Path(__file__).resolve().parent.parent.parent / "LLM-Research-Dashboard"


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
            raise SystemExit(f"REFUSED: Release output {resolved} must NEVER sit inside git/research tree {bad}.")
        except ValueError:
            pass


def _compile_with_cython(pkg_dir: Path, modules: tuple[str, ...]) -> list[str]:
    from Cython.Build import cythonize  # type: ignore
    from setuptools import Distribution, Extension  # type: ignore
    from setuptools.command.build_ext import build_ext  # type: ignore

    exts = []
    for mod in modules:
        src = pkg_dir / mod
        if not src.is_file():
            raise FileNotFoundError(f"Missing protected module: {src}")
        exts.append(
            Extension(
                f"caustic.{src.stem}",
                sources=[str(src)],
                extra_compile_args=["-O3"],
            )
        )
    dist = Distribution({"name": "caustic_pro_native", "ext_modules": cythonize(exts, language_level="3", quiet=True)})
    cmd = build_ext(dist)
    cmd.inplace = False
    cmd.build_lib = str(pkg_dir.parent)
    cmd.ensure_finalized()
    cmd.run()

    compiled: list[str] = []
    for mod in modules:
        stem = Path(mod).stem
        so_files = list(pkg_dir.glob(f"{stem}*.so"))
        if not so_files:
            raise RuntimeError(f"Cython build did not produce .so for {mod}")
        for so in so_files:
            subprocess.run(["strip", "--strip-unneeded", str(so)], check=False)
            compiled.append(so.name)
        # Remove plaintext .py and intermediate .c
        (pkg_dir / mod).unlink(missing_ok=True)
        (pkg_dir / f"{stem}.c").unlink(missing_ok=True)
    return compiled


def _compile_with_bytecode(pkg_dir: Path, modules: tuple[str, ...]) -> list[str]:
    compiled: list[str] = []
    for mod in modules:
        src = pkg_dir / mod
        if not src.is_file():
            raise FileNotFoundError(f"Missing protected module: {src}")
        # Compile as sourceless top-level .pyc (Python directly imports `mod.pyc` when `mod.py` is absent!)
        dst_pyc = pkg_dir / f"{src.stem}.pyc"
        py_compile.compile(str(src), cfile=str(dst_pyc), dfile=f"caustic/{mod}", optimize=2, doraise=True)
        src.unlink()
        compiled.append(dst_pyc.name)
    return compiled


def build_release(
    *,
    gem_repo: Path,
    out_dir: Path,
    customer: str,
    version: str,
    mode: str,
    license_file: Path | None,
    pro_packs: list[Path],
) -> dict[str, object]:
    _assert_outside_git(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)

    slug = "".join(ch.lower() if ch.isalnum() else "-" for ch in customer).strip("-") or "customer"
    bundle_name = f"nuclide-gem-pro-{version}-{slug}"

    with tempfile.TemporaryDirectory(prefix="gem_pro_build_") as tmp:
        stage = Path(tmp) / bundle_name
        pkg_root = stage / "lib"
        caustic_dst = pkg_root / "caustic"
        shutil.copytree(
            gem_repo / "src" / "caustic",
            caustic_dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", "claire_*", "lauren_*", "gem_engineer*"),
        )

        # Compile protected commercial modules and remove their plaintext .py source
        if mode == "cython":
            compiled_artifacts = _compile_with_cython(caustic_dst, PRO_PROTECTED_MODULES)
        elif mode == "bytecode":
            compiled_artifacts = _compile_with_bytecode(caustic_dst, PRO_PROTECTED_MODULES)
        else:
            raise ValueError(f"Unsupported mode: {mode}")

        # Verify zero protected .py files remain
        for mod in PRO_PROTECTED_MODULES:
            assert not (caustic_dst / mod).exists(), f"Plaintext Pro module leaked: {mod}"

        # Smoke test importing compiled protected modules strictly from stage lib (ahead of any editable venv .pth)
        smoke_code = (
            f"import sys; sys.path.insert(0, {str(pkg_root)!r}); "
            "import caustic.licensing as L, caustic.pro_model_pack as P, caustic.ptq_audit as Q, caustic.client_audit_pack as C; "
            "assert not L.__file__.endswith('.py'), L.__file__; "
            "assert not P.__file__.endswith('.py'), P.__file__; "
            "assert not Q.__file__.endswith('.py'), Q.__file__; "
            "assert not C.__file__.endswith('.py'), C.__file__; "
            "print('COMPILED_IMPORT_OK', L.__file__, P.__file__)"
        )
        smoke = subprocess.run(
            [sys.executable, "-c", smoke_code],
            capture_output=True,
            text=True,
        )
        if smoke.returncode != 0:
            raise RuntimeError(f"Compiled smoke test failed (rc={smoke.returncode}):\n{smoke.stderr}\n{smoke.stdout}")

        # Include customer .lic and Founder-signed .gempack files if supplied
        if license_file is not None:
            lic_dst = stage / "license" / license_file.name
            lic_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(license_file, lic_dst)
            os.chmod(lic_dst, 0o600)

        copied_packs: list[str] = []
        if pro_packs:
            packs_dir = stage / "pro_packs"
            packs_dir.mkdir(parents=True, exist_ok=True)
            for pk in pro_packs:
                shutil.copy2(pk, packs_dir / pk.name)
                copied_packs.append(pk.name)

        # Write crisp offline INSTALL.txt
        install_txt = (
            f"Nuclide Research ||| - GEM Pro {version} Offline Commercial Distribution\n"
            f"Customer: {customer}\n"
            f"Protection Mode: {mode} (protected modules: {', '.join(compiled_artifacts)})\n\n"
            "Quick Install (100% Offline, Zero Phone-Home):\n"
            "  1. Verify SHA-384 receipts: sha384sum -c SHA384SUMS.bundle.txt\n"
            "  2. Register license: PYTHONPATH=./lib python3 -m caustic.cli license install ./license/<file>.lic\n"
            "  3. Install Pro Packs: PYTHONPATH=./lib python3 -m caustic.cli pro-pack install ./pro_packs/<pack>.gempack\n"
            "  4. Verify status: PYTHONPATH=./lib python3 -m caustic.cli license status --json\n"
        )
        (stage / "INSTALL.txt").write_text(install_txt, encoding="utf-8")

        # Seal inner SHA384SUMS.bundle.txt
        sum_lines: list[str] = []
        for p in sorted(stage.rglob("*")):
            if p.is_file() and p.name != "SHA384SUMS.bundle.txt":
                rel = p.relative_to(stage).as_posix()
                sum_lines.append(f"{hashlib.sha384(p.read_bytes()).hexdigest()}  {rel}")
        (stage / "SHA384SUMS.bundle.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

        tar_path = out_dir / f"{bundle_name}.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(stage, arcname=bundle_name)
        os.chmod(tar_path, 0o600)

        tar_sha = hashlib.sha384(tar_path.read_bytes()).hexdigest()
        return {
            "built": True,
            "tarball": str(tar_path),
            "tarball_bytes": tar_path.stat().st_size,
            "tarball_sha384": tar_sha,
            "mode": mode,
            "compiled_protected_modules": compiled_artifacts,
            "pro_packs_included": copied_packs,
            "smoke_test": smoke.stdout.strip(),
            "sealed_inner_files": len(sum_lines),
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build a compiled GEM Pro offline customer bundle (zero plaintext Pro source).")
    ap.add_argument("--gem-repo", type=Path, default=DEFAULT_GEM_REPO)
    ap.add_argument("--out-dir", type=Path, default=Path.home() / ".config" / "nuclide-founder" / "releases")
    ap.add_argument("--customer", required=True)
    ap.add_argument("--version", default="v2.8.0")
    ap.add_argument("--mode", choices=["auto", "cython", "bytecode"], default="auto")
    ap.add_argument("--license", type=Path, default=None)
    ap.add_argument("--pro-pack", type=Path, action="append", default=[])
    args = ap.parse_args(argv)

    mode = args.mode
    if mode == "auto":
        try:
            import Cython  # type: ignore  # noqa: F401
            mode = "cython"
        except Exception:
            mode = "bytecode"

    res = build_release(
        gem_repo=args.gem_repo,
        out_dir=args.out_dir,
        customer=args.customer,
        version=args.version,
        mode=mode,
        license_file=args.license,
        pro_packs=args.pro_pack,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
