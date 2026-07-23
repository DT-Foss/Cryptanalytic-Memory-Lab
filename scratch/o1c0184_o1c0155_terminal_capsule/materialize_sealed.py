#!/usr/bin/env python3
"""Restore sealed read-only modes after Git materializes regular files as 0644."""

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


ARTIFACTS = (
    SealedArtifact(
        HERE / "frozen/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl",
        445_999,
        "ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json",
        1_566,
        "adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568",
    ),
    SealedArtifact(
        HERE / "O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json",
        3_885,
        "96bdb94db85de6ce7bfd00f0c38ec91bfc0e0df6eba13766109b83d189ec0408",
    ),
)


def open_regular(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise MaterializationError(
            f"cannot open sealed regular file {path}: {exc}"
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
    while chunk := os.read(descriptor, 65_536):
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
    try:
        for artifact in artifacts:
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
        print(f"MATERIALIZATION-ERROR: {exc}", file=sys.stderr)
        return 1
    print("MATERIALIZED_O1C0184_SEALED_MODE_0444")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
