#!/usr/bin/env python3
"""Prove an O1C-0210 clean build changes only its isolated directory."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROTECTED = (
    ROOT / "scratch/o1c0156_explicit_mask_resident/explicit_mask_resident_v2.cpp",
    ROOT / "scratch/o1c0156_explicit_mask_resident/explicit-mask-resident-v2",
    ROOT / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp",
)
OWNED_OUTPUTS = (
    HERE / "explicit_mask_resident_crossover.cpp",
    HERE / "explicit-mask-resident-crossover",
    HERE / "test-assumption-feed-crossover",
)


class IsolationError(RuntimeError):
    pass


@dataclass(frozen=True)
class Fingerprint:
    sha256: str
    device: int
    inode: int
    mode: int
    size: int
    mtime_ns: int


def fingerprint(path: Path) -> Fingerprint:
    if not path.is_file() or path.is_symlink():
        raise IsolationError(f"protected artifact is not a regular file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    stat = path.stat()
    return Fingerprint(
        sha256=digest.hexdigest(),
        device=stat.st_dev,
        inode=stat.st_ino,
        mode=stat.st_mode,
        size=stat.st_size,
        mtime_ns=stat.st_mtime_ns,
    )


def run(command: list[str]) -> None:
    completed = subprocess.run(
        command,
        cwd=HERE,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if completed.returncode != 0:
        raise IsolationError(
            f"command failed: {command!r}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )


def main() -> int:
    before = {path: fingerprint(path) for path in PROTECTED}
    run(["make", "--no-print-directory", "clean"])
    run(["make", "--no-print-directory", "all"])
    run(["python3", "generate_native.py", "--check"])
    run(["./test-assumption-feed-crossover"])
    after = {path: fingerprint(path) for path in PROTECTED}
    if before != after:
        changed = [
            str(path.relative_to(ROOT))
            for path in PROTECTED
            if before[path] != after[path]
        ]
        raise IsolationError(f"protected source or binary was touched: {changed}")
    for output in OWNED_OUTPUTS:
        if not output.is_file() or output.is_symlink():
            raise IsolationError(f"owned output is absent or unsafe: {output}")
        try:
            output.resolve().relative_to(HERE)
        except ValueError as exc:
            raise IsolationError(f"owned output escapes O1C-0210: {output}") from exc
    print(
        "PASS: clean generation/build/test changed no protected source or binary; "
        "all outputs remained inside scratch/o1c0210_assumption_feed_crossover"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
