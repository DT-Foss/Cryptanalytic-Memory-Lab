#!/usr/bin/env python3
"""Validate Git-materialized artifacts before restoring sealed mode 0444."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


HERE = Path(__file__).resolve().parent
SEALED_MODE = 0o444
GIT_MODE = 0o644


class MaterializationError(RuntimeError):
    """A sealed artifact cannot be safely materialized."""


@dataclass(frozen=True)
class SealedArtifact:
    path: Path
    size: int
    sha256: str


ARTIFACTS: tuple[SealedArtifact, ...] = (
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_PREFLIGHT.json",
        20_968,
        "b8c17244a9efa4e5f701a44e1bd2d9be82b7c29fe09cf4ebf94df011f3303fa4",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_LIVE.jsonl",
        797_990,
        "e7c68cca0c00fe6a97340e34f82d0242babe5ee5160ac5f308f75b96812bb8cc",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_COMMANDS.jsonl",
        366_168,
        "c87a0fd617f18d17f0f22fc43a26c04e9f751853a56bc389b9b7b646f42f65b2",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_ACKS.jsonl",
        329_508,
        "e349b7e9ac20051614198e7c08a3ea2d1cfcb998cda62a185aeece8fc4b66d58",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_CHECKPOINT.json",
        928_080,
        "dfed98a360e21e2742f3cb36ba9fc6ca21e67dc0fe97a8ab974dfc586f5dbbc4",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_PID.json",
        1_327,
        "3f83a86d7b7e111f19a616cda98fc211a6d16a6bb020d5915ef7c8f56f7a5736",
    ),
    SealedArtifact(
        HERE
        / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_PRIVATE_SELECTOR_ORDER.txt",
        916,
        "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751",
    ),
    SealedArtifact(
        HERE
        / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_PRIVATE_SELECTOR_METADATA.json",
        150,
        "ed976e038f9c71b57677753c7702f506f0dec8ae94465b061a076715d6626838",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_STDERR.log",
        0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_RESULT.json",
        932_480,
        "4be132981fb5775f5c286006a050c14cc04475c609cbe5ba647393a124391718",
    ),
    SealedArtifact(
        HERE / "O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json",
        24_124,
        "2b7b6e0f341544779c88dd8f4d4c8a59b08bc2bfa73fe86ac416fc35cfb1fc85",
    ),
)


def open_regular(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise MaterializationError(
            f"cannot open regular artifact {path}: {exc}"
        ) from exc
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise MaterializationError(f"sealed artifact is not a regular file: {path}")
    return descriptor


def validate_descriptor(
    descriptor: int,
    artifact: SealedArtifact,
    allowed_modes: tuple[int, ...],
) -> os.stat_result:
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode):
        raise MaterializationError(f"sealed artifact is not regular: {artifact.path}")
    mode = stat.S_IMODE(metadata.st_mode)
    if mode not in allowed_modes:
        expected = " or ".join(f"{value:04o}" for value in allowed_modes)
        raise MaterializationError(
            f"{artifact.path}: mode {mode:04o}, expected {expected}"
        )
    if metadata.st_size != artifact.size:
        raise MaterializationError(
            f"{artifact.path}: {metadata.st_size} bytes, expected {artifact.size}"
        )
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while chunk := os.read(descriptor, 1 << 20):
        digest.update(chunk)
    if digest.hexdigest() != artifact.sha256:
        raise MaterializationError(f"{artifact.path}: SHA-256 differs")
    return metadata


def require_same_path_identity(
    artifact: SealedArtifact, descriptor_metadata: os.stat_result
) -> None:
    try:
        current = artifact.path.lstat()
    except OSError as exc:
        raise MaterializationError(
            f"sealed path disappeared after validation: {artifact.path}"
        ) from exc
    if not stat.S_ISREG(current.st_mode):
        raise MaterializationError(
            f"sealed path changed file type after validation: {artifact.path}"
        )
    if (current.st_dev, current.st_ino) != (
        descriptor_metadata.st_dev,
        descriptor_metadata.st_ino,
    ):
        raise MaterializationError(
            f"sealed path identity changed after validation: {artifact.path}"
        )
    if stat.S_IMODE(current.st_mode) != SEALED_MODE:
        raise MaterializationError(f"{artifact.path}: failed to set mode 0444")


def materialize(artifacts: Sequence[SealedArtifact] = ARTIFACTS) -> None:
    """Validate all retained FDs, seal those FDs, then revalidate identity/bytes."""

    opened: list[tuple[SealedArtifact, int, int, os.stat_result]] = []
    seen_paths: set[Path] = set()
    try:
        for artifact in artifacts:
            if artifact.path in seen_paths:
                raise MaterializationError(
                    f"duplicate sealed artifact path: {artifact.path}"
                )
            seen_paths.add(artifact.path)
            descriptor = open_regular(artifact.path)
            try:
                metadata = validate_descriptor(
                    descriptor, artifact, (SEALED_MODE, GIT_MODE)
                )
            except BaseException:
                os.close(descriptor)
                raise
            opened.append(
                (artifact, descriptor, stat.S_IMODE(metadata.st_mode), metadata)
            )

        for _, descriptor, _, _ in opened:
            os.fchmod(descriptor, SEALED_MODE)
            os.fsync(descriptor)

        for artifact, descriptor, _, initial_metadata in opened:
            final_metadata = validate_descriptor(descriptor, artifact, (SEALED_MODE,))
            if (final_metadata.st_dev, final_metadata.st_ino) != (
                initial_metadata.st_dev,
                initial_metadata.st_ino,
            ):
                raise MaterializationError(
                    f"descriptor identity changed while sealing: {artifact.path}"
                )
            require_same_path_identity(artifact, final_metadata)
    except BaseException:
        for _, descriptor, original_mode, _ in opened:
            try:
                os.fchmod(descriptor, original_mode)
            except OSError:
                pass
        raise
    finally:
        for _, descriptor, _, _ in opened:
            os.close(descriptor)


def main() -> int:
    try:
        materialize()
    except (MaterializationError, OSError) as exc:
        print(f"O1C0231-MATERIALIZATION-ERROR: {exc}", file=sys.stderr)
        return 1
    print("MATERIALIZED_O1C0231_SEALED_MODE_0444")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
