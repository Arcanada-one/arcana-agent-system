#!/usr/bin/env python3
"""check-msrv.py — no locked dependency declares a newer Rust than the workspace `rust-version`.

The workspace declared `rust-version = "1.88"` while the lock held `sysinfo` 0.39.6, which declares
1.95, and `rustyline` 18.0.1, which does not build on 1.88. Nothing compared the two, so the
README and the manifest promised a toolchain that could not build the project.

This check reads `cargo metadata --locked` WITHOUT `--filter-platform`, so dependencies that are
compiled only for another target (`sysinfo` is macOS-only) are compared too; a Linux build with
the MSRV toolchain cannot see them. CI pairs it with that build, which catches the other half: a
dependency that declares nothing (or too little) and still needs a newer compiler.

Usage: dev-tools/check-msrv.py [REPO_ROOT]
Exit:  0 every declared rust-version is at most the workspace's; 1 otherwise.
"""

import json
import re
import subprocess
import sys
from pathlib import Path


def version(text: str) -> tuple[int, ...]:
    parts = [int(p) for p in text.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    manifest = (root / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^rust-version = "([0-9.]+)"$', manifest, re.MULTILINE)
    if not match:
        print("check-msrv: no `rust-version = \"…\"` line in the workspace Cargo.toml", file=sys.stderr)
        return 1
    msrv = match.group(1)
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    newer = sorted(
        (p["rust_version"], p["name"], p["version"])
        for p in metadata["packages"]
        if p.get("rust_version") and version(p["rust_version"]) > version(msrv)
    )
    for declared, name, ver in newer:
        print(f"check-msrv: {name} {ver} declares rust-version {declared} > workspace {msrv}", file=sys.stderr)
    if newer:
        return 1
    print(f"check-msrv: every declared rust-version is at most {msrv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
