#!/usr/bin/env python3
"""Validate Git materialization before restoring all O1C0232 files to 0444."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import generate_capsule as generator


sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SEALED_MODE = 0o444
GIT_MODE = 0o644


class MaterializationError(RuntimeError):
    """A sealed artifact cannot be safely materialized."""


@dataclass(frozen=True, slots=True)
class SealedArtifact:
    path: Path
    size: int
    sha256: str


CAPSULE_ARTIFACT = SealedArtifact(
    generator.CAPSULE,
    62_123,
    "5ea56ddf0b075d316f3738a144aff8417059484ca98061e9f87d40f81aa6e0cd",
)

ARTIFACTS: tuple[SealedArtifact, ...] = tuple(
    SealedArtifact(spec.frozen, spec.size, spec.sha256)
    for spec in generator.EVIDENCE_SPECS
) + (CAPSULE_ARTIFACT,)


def require_real_ancestry(path: Path) -> None:
    try:
        relative = path.relative_to(HERE)
    except ValueError as exc:
        raise MaterializationError(f"artifact escapes package: {path}") from exc
    current = HERE
    if current.is_symlink() or not stat.S_ISDIR(current.lstat().st_mode):
        raise MaterializationError("package root is not a real directory")
    for component in relative.parts[:-1]:
        current /= component
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise MaterializationError(
                f"artifact parent is unavailable: {current}"
            ) from exc
        if current.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
            raise MaterializationError(f"artifact parent is not real: {current}")


def open_regular(path: Path) -> int:
    require_real_ancestry(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise MaterializationError(
            f"cannot open regular artifact {path}: {exc}"
        ) from exc
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise MaterializationError(f"artifact is not a regular file: {path}")
    return descriptor


def descriptor_sha256(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while chunk := os.read(descriptor, 1 << 20):
        digest.update(chunk)
    return digest.hexdigest()


def validate_descriptor(
    descriptor: int,
    artifact: SealedArtifact,
    allowed_modes: tuple[int, ...],
) -> os.stat_result:
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode):
        raise MaterializationError(f"artifact is not regular: {artifact.path}")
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
    if descriptor_sha256(descriptor) != artifact.sha256:
        raise MaterializationError(f"{artifact.path}: SHA-256 differs")
    return metadata


def require_same_path_identity(
    artifact: SealedArtifact,
    descriptor_metadata: os.stat_result,
) -> None:
    require_real_ancestry(artifact.path)
    try:
        current = artifact.path.lstat()
    except OSError as exc:
        raise MaterializationError(
            f"artifact path disappeared after validation: {artifact.path}"
        ) from exc
    if not stat.S_ISREG(current.st_mode) or artifact.path.is_symlink():
        raise MaterializationError(
            f"artifact path changed file type after validation: {artifact.path}"
        )
    if (current.st_dev, current.st_ino) != (
        descriptor_metadata.st_dev,
        descriptor_metadata.st_ino,
    ):
        raise MaterializationError(
            f"artifact path identity changed after validation: {artifact.path}"
        )
    if stat.S_IMODE(current.st_mode) != SEALED_MODE:
        raise MaterializationError(f"{artifact.path}: failed to set mode 0444")


def materialize(artifacts: Sequence[SealedArtifact] = ARTIFACTS) -> None:
    """Validate all retained FDs, seal them, then revalidate paths and bytes."""
    opened: list[tuple[SealedArtifact, int, int, os.stat_result]] = []
    seen_paths: set[Path] = set()
    seen_identities: set[tuple[int, int]] = set()
    try:
        for artifact in artifacts:
            if artifact.path in seen_paths:
                raise MaterializationError(f"duplicate artifact path: {artifact.path}")
            seen_paths.add(artifact.path)
            descriptor = open_regular(artifact.path)
            try:
                metadata = validate_descriptor(
                    descriptor,
                    artifact,
                    (SEALED_MODE, GIT_MODE),
                )
                identity = (metadata.st_dev, metadata.st_ino)
                if identity in seen_identities:
                    raise MaterializationError(
                        f"hard-link alias between sealed artifacts: {artifact.path}"
                    )
                seen_identities.add(identity)
            except BaseException:
                os.close(descriptor)
                raise
            opened.append(
                (artifact, descriptor, stat.S_IMODE(metadata.st_mode), metadata)
            )

        for _artifact, descriptor, _original_mode, _metadata in opened:
            os.fchmod(descriptor, SEALED_MODE)
            os.fsync(descriptor)

        for artifact, descriptor, _original_mode, initial_metadata in opened:
            final_metadata = validate_descriptor(
                descriptor,
                artifact,
                (SEALED_MODE,),
            )
            if (final_metadata.st_dev, final_metadata.st_ino) != (
                initial_metadata.st_dev,
                initial_metadata.st_ino,
            ):
                raise MaterializationError(
                    f"descriptor identity changed while sealing: {artifact.path}"
                )
            require_same_path_identity(artifact, final_metadata)
    except BaseException:
        for _artifact, descriptor, original_mode, _metadata in opened:
            try:
                os.fchmod(descriptor, original_mode)
            except OSError:
                pass
        raise
    finally:
        for _artifact, descriptor, _original_mode, _metadata in opened:
            os.close(descriptor)


def main() -> int:
    try:
        materialize()
    except (MaterializationError, OSError) as exc:
        print(f"O1C0232-MATERIALIZATION-ERROR: {exc}", file=sys.stderr)
        return 1
    print("MATERIALIZED_O1C0232_SEALED_MODE_0444")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
