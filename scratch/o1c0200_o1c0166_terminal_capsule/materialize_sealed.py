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
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PREFLIGHT.json",
        20_016,
        "5e978393ece0017007f0275287530b605972b768cdb5a08a96c4cc29a8a32018",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl",
        804_164,
        "835f76d5d1b543d295f7ef57d27be920ea5ffcda0445d0a9d0cb532ae6accb7f",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_COMMANDS.jsonl",
        372_312,
        "a66a3d919967514cc4e83e62c95669eb075d30b8dc6982ccc01c8ec20fea5f25",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_ACKS.jsonl",
        328_484,
        "c3fb4be7e843a662e47fb5271cd624d52375a68217315136327bea604b87b9ca",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_CHECKPOINT.json",
        926_730,
        "d2c57020fc9c5f769555937725cce4d7112839db1051d395514af0055f483f41",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PID.json",
        1_173,
        "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa",
    ),
    SealedArtifact(
        HERE
        / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PRIVATE_SELECTOR_ORDER.txt",
        916,
        "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751",
    ),
    SealedArtifact(
        HERE
        / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PRIVATE_SELECTOR_METADATA.json",
        150,
        "ed976e038f9c71b57677753c7702f506f0dec8ae94465b061a076715d6626838",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_STDERR.log",
        0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    SealedArtifact(
        HERE / "frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_RESULT.json",
        930_929,
        "f53ad3eb28d8bf1bd4d0b62a108c1fb5ef7cb73375b4bfd7734c80bb399852b8",
    ),
    SealedArtifact(
        HERE / "O1C0200_O1C0166_TERMINAL_CAPSULE_20260723.json",
        21_474,
        "dc52c1d9db73b0f5ead750c2baad6f7d6b9b5b8cba82e4891d11116498d96c81",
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
        print(f"O1C0200-MATERIALIZATION-ERROR: {exc}", file=sys.stderr)
        return 1
    print("MATERIALIZED_O1C0200_SEALED_MODE_0444")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
