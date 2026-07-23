#!/usr/bin/env python3
"""Verify and materialize the immutable O1C-0188 capsule from a Git archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Callable, Sequence


HERE = Path(__file__).resolve().parent
CAPSULE = HERE / "O1C0188_O1C0166_SEQ247_KMAX_20260723.json"
GENERATOR = HERE / "generate_checkpoint.py"
CAPSULE_BYTES = 15_683
CAPSULE_SHA256 = "337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e"
GENERATOR_BYTES = 48_407
GENERATOR_SHA256 = "1b66793911e54de7ddddc608e112a11430f440b259fc35d042c1275f8f0e33b1"
ALLOWED_ARCHIVE_MODES = (0o444, 0o644, 0o664)


class ArchiveVerificationError(RuntimeError):
    """The archived capsule or generator differs from the sealed package."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def open_stable_regular(path: Path, label: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        before = os.lstat(path)
        descriptor = os.open(path, flags)
        info = os.fstat(descriptor)
        after = os.lstat(path)
        identity = (info.st_dev, info.st_ino)
        if (
            not stat.S_ISREG(before.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or not stat.S_ISREG(after.st_mode)
            or identity != (before.st_dev, before.st_ino)
            or identity != (after.st_dev, after.st_ino)
        ):
            raise ArchiveVerificationError(f"{label}: not one stable regular file")
    except OSError as error:
        if descriptor is not None:
            os.close(descriptor)
        raise ArchiveVerificationError(f"{label}: cannot open safely") from error
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        raise
    return descriptor, info


def read_fd(descriptor: int) -> bytes:
    chunks: list[bytes] = []
    while chunk := os.read(descriptor, 65_536):
        chunks.append(chunk)
    return b"".join(chunks)


def pinned_file(
    path: Path, label: str, expected_bytes: int, expected_sha256: str
) -> tuple[int, os.stat_result, bytes]:
    descriptor, info = open_stable_regular(path, label)
    try:
        payload = read_fd(descriptor)
        after_fd = os.fstat(descriptor)
        after_path = os.lstat(path)
        identity = (info.st_dev, info.st_ino)
        mode = stat.S_IMODE(info.st_mode)
        if (
            mode not in ALLOWED_ARCHIVE_MODES
            or len(payload) != expected_bytes
            or sha256_bytes(payload) != expected_sha256
            or not stat.S_ISREG(after_fd.st_mode)
            or not stat.S_ISREG(after_path.st_mode)
            or (after_fd.st_dev, after_fd.st_ino) != identity
            or (after_path.st_dev, after_path.st_ino) != identity
            or stat.S_IMODE(after_fd.st_mode) != mode
            or stat.S_IMODE(after_path.st_mode) != mode
        ):
            raise ArchiveVerificationError(
                f"{label}: mode, size, SHA-256, or identity differs"
            )
    except OSError as error:
        os.close(descriptor)
        raise ArchiveVerificationError(f"{label}: initial recheck failed") from error
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor, info, payload


def final_revalidate(
    descriptor: int,
    path: Path,
    label: str,
    initial_info: os.stat_result,
    expected_mode: int,
    expected_bytes: int,
    expected_sha256: str,
) -> None:
    try:
        before_path = os.lstat(path)
        before_fd = os.fstat(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        payload = read_fd(descriptor)
        after_fd = os.fstat(descriptor)
        after_path = os.lstat(path)
    except OSError as error:
        raise ArchiveVerificationError(f"{label}: final recheck failed") from error
    identity = (initial_info.st_dev, initial_info.st_ino)
    observed = (before_path, before_fd, after_fd, after_path)
    if (
        any(not stat.S_ISREG(info.st_mode) for info in observed)
        or any((info.st_dev, info.st_ino) != identity for info in observed)
        or any(stat.S_IMODE(info.st_mode) != expected_mode for info in observed)
        or len(payload) != expected_bytes
        or sha256_bytes(payload) != expected_sha256
    ):
        raise ArchiveVerificationError(
            f"{label}: final mode, size, SHA-256, or identity differs"
        )


def rollback_capsule_mode(
    descriptor: int,
    path: Path,
    initial_info: os.stat_result,
    original_mode: int,
) -> None:
    try:
        os.fchmod(descriptor, original_mode)
        os.fsync(descriptor)
        fd_info = os.fstat(descriptor)
        path_info = os.lstat(path)
    except OSError as error:
        raise ArchiveVerificationError("capsule: mode rollback failed") from error
    identity = (initial_info.st_dev, initial_info.st_ino)
    if (
        not stat.S_ISREG(fd_info.st_mode)
        or not stat.S_ISREG(path_info.st_mode)
        or (fd_info.st_dev, fd_info.st_ino) != identity
        or (path_info.st_dev, path_info.st_ino) != identity
        or stat.S_IMODE(fd_info.st_mode) != original_mode
        or stat.S_IMODE(path_info.st_mode) != original_mode
    ):
        raise ArchiveVerificationError("capsule: mode rollback identity differs")


def verify_archive(
    capsule_path: Path = CAPSULE,
    generator_path: Path = GENERATOR,
    *,
    _after_initial_pin: Callable[[], None] | None = None,
) -> str:
    generator_fd: int | None = None
    capsule_fd: int | None = None
    generator_info: os.stat_result | None = None
    capsule_info: os.stat_result | None = None
    capsule_mode_materialized = False
    try:
        generator_fd, generator_info, generator = pinned_file(
            generator_path,
            "generator",
            GENERATOR_BYTES,
            GENERATOR_SHA256,
        )
        capsule_fd, capsule_info, capsule = pinned_file(
            capsule_path,
            "capsule",
            CAPSULE_BYTES,
            CAPSULE_SHA256,
        )
        original_capsule_mode = stat.S_IMODE(capsule_info.st_mode)
        original_generator_mode = stat.S_IMODE(generator_info.st_mode)
        if _after_initial_pin is not None:
            _after_initial_pin()
        try:
            document = json.loads(capsule)
        except (UnicodeError, ValueError, json.JSONDecodeError) as error:
            raise ArchiveVerificationError("capsule: invalid JSON") from error
        if (
            not isinstance(document, dict)
            or document.get("schema") != "o1c0188-o1c0166-seq247-kmax-checkpoint-v1"
            or document.get("attempt_id") != "O1C-0188"
            or document.get("classification")
            != "IMMUTABLE_ZERO_SCIENCE_R247_PREDEFINED_NEW_K_MAXIMUM_EVENT"
            or not isinstance(document.get("generator"), dict)
            or document["generator"].get("sha256") != GENERATOR_SHA256
            or sha256_bytes(generator) != GENERATOR_SHA256
        ):
            raise ArchiveVerificationError("capsule: sealed contract differs")
        if original_capsule_mode != 0o444:
            capsule_mode_materialized = True
            try:
                os.fchmod(capsule_fd, 0o444)
                os.fsync(capsule_fd)
            except OSError as error:
                raise ArchiveVerificationError(
                    "capsule: immutable mode materialization failed"
                ) from error
        final_revalidate(
            generator_fd,
            generator_path,
            "generator",
            generator_info,
            original_generator_mode,
            GENERATOR_BYTES,
            GENERATOR_SHA256,
        )
        final_revalidate(
            capsule_fd,
            capsule_path,
            "capsule",
            capsule_info,
            0o444,
            CAPSULE_BYTES,
            CAPSULE_SHA256,
        )
    except BaseException:
        if (
            capsule_mode_materialized
            and capsule_fd is not None
            and capsule_info is not None
        ):
            try:
                rollback_capsule_mode(
                    capsule_fd,
                    capsule_path,
                    capsule_info,
                    stat.S_IMODE(capsule_info.st_mode),
                )
            except ArchiveVerificationError as rollback_error:
                raise ArchiveVerificationError(
                    "capsule: verification failed and rollback was not clean"
                ) from rollback_error
        raise
    finally:
        if capsule_fd is not None:
            os.close(capsule_fd)
        if generator_fd is not None:
            os.close(generator_fd)
    return CAPSULE_SHA256


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", type=Path, default=CAPSULE)
    parser.add_argument("--generator", type=Path, default=GENERATOR)
    arguments = parser.parse_args(argv)
    try:
        digest = verify_archive(arguments.capsule, arguments.generator)
    except ArchiveVerificationError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    print(f"ARCHIVE-VERIFIED O1C-0188 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
