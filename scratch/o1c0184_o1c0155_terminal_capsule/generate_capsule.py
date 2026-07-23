#!/usr/bin/env python3
"""Seal and verify the self-contained O1C-0155 terminal evidence capsule."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import NoReturn

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE.parents[1]
GENERATOR = Path(__file__).resolve()

LIVE_TRANSCRIPT = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
LIVE_RESULT = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json"

FROZEN_DIR = PACKAGE / "frozen"
FROZEN_TRANSCRIPT = FROZEN_DIR / "O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
FROZEN_RESULT = FROZEN_DIR / "O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json"
CAPSULE = PACKAGE / "O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json"

TRANSCRIPT_SHA256 = "ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f"
TRANSCRIPT_BYTES = 445_999
RESULT_SHA256 = "adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568"
RESULT_BYTES = 1_566
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
ZERO_MASK_HEX = "0" * 64
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"

Q062_MILESTONE_PATH = (
    "research/O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q062_20260722.json"
)
Q062_MILESTONE_SHA256 = (
    "5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111"
)
Q062_PREFIX_BYTES = 58_066
Q062_PREFIX_SHA256 = "c1325190312a9244116117bf80c7386cbae061fed9d37036dcc8b645821f0223"

CLAIM = "VERIFIED_O1C0155_TERMINAL_LOCAL_NO_GAIN_ENDPOINT_CAPSULE"
EXPECTED_MODE = 0o444


class VerificationError(RuntimeError):
    """Raised when an evidence or capsule invariant is not exact."""


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"non-finite JSON constant: {value}")


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def strict_json_object(raw: bytes, context: str) -> dict[str, object]:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise VerificationError(f"{context}: invalid strict JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise VerificationError(f"{context}: expected a JSON object")
    return value


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        + b"\n"
    )


def canonical_compact_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return sha256_bytes(raw)


def read_regular(path: Path) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerificationError(f"cannot open regular file {path}: {exc}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise VerificationError(f"not a regular file: {path}")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            return handle.read()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def require_exact_fields(
    value: dict[str, object], expected: dict[str, object], context: str
) -> None:
    for key, wanted in expected.items():
        if key not in value:
            raise VerificationError(f"{context}: missing {key}")
        actual = value[key]
        if type(actual) is not type(wanted) or actual != wanted:
            raise VerificationError(
                f"{context}: {key} is {actual!r}, expected {wanted!r}"
            )


def require_blob(
    raw: bytes, expected_size: int, expected_sha256: str, context: str
) -> None:
    if len(raw) != expected_size:
        raise VerificationError(
            f"{context}: {len(raw)} bytes, expected {expected_size}"
        )
    actual_sha256 = sha256_bytes(raw)
    if actual_sha256 != expected_sha256:
        raise VerificationError(
            f"{context}: SHA-256 {actual_sha256}, expected {expected_sha256}"
        )


def mask_width(mask_hex: str, context: str) -> int:
    if len(mask_hex) != 64:
        raise VerificationError(f"{context}: mask must contain 64 hex digits")
    try:
        return int(mask_hex, 16).bit_count()
    except ValueError as exc:
        raise VerificationError(f"{context}: mask is not hexadecimal") from exc


def validate_transcript(
    raw: bytes,
) -> tuple[dict[str, object], dict[str, object]]:
    require_blob(raw, TRANSCRIPT_BYTES, TRANSCRIPT_SHA256, "transcript")
    if not raw.endswith(b"\n"):
        raise VerificationError("transcript: missing terminal newline")
    if b"\r" in raw:
        raise VerificationError("transcript: CR bytes are not permitted")

    lines = raw.splitlines()
    if len(lines) != 491:
        raise VerificationError(f"transcript: {len(lines)} lines, expected exactly 491")

    records = [
        strict_json_object(line, f"transcript line {line_number}")
        for line_number, line in enumerate(lines, start=1)
    ]
    header = records[0]
    queries = records[1:-1]
    footer = records[-1]

    require_exact_fields(
        header,
        {
            "schema": "o1-256-cadical-live-adaptive-core-shrinker-header-v1",
            "cadical_version": "3.0.0",
            "variables": 259_616,
            "key_variables": 256,
            "candidate_hex": CANDIDATE_HEX,
            "initial_mask_hex": M244_MASK_HEX,
            "initial_width": 244,
            "state_lifecycle": "single-process-persistent-core-and-learned-clauses",
            "core_semantics": (
                "status-20-negated-failed-assumptions-exact-clause-no-projection"
            ),
            "target_or_reveal_consumed": False,
            "scientific_timeout": None,
        },
        "transcript header",
    )
    if mask_width(M244_MASK_HEX, "M244 mask") != 244:
        raise VerificationError("pinned M244 mask does not have width 244")

    if len(queries) != 489:
        raise VerificationError("transcript: expected q0 through q488")
    for ordinal, query in enumerate(queries):
        require_exact_fields(
            query,
            {
                "schema": "o1-256-cadical-core-shrinker-query-v1",
                "query_ordinal": ordinal,
                "scheduler_local_epoch": ordinal,
            },
            f"q{ordinal}",
        )

    q0 = queries[0]
    require_exact_fields(
        q0,
        {
            "phase": "core_feed",
            "block_size": None,
            "query_mask_hex": M244_MASK_HEX,
            "query_width": 244,
            "status": 20,
            "result_core_mask_hex": M244_MASK_HEX,
            "result_core_width": 244,
            "active_width_after": 244,
            "accepted": False,
            "key_model_hex": None,
        },
        "q0",
    )

    for ordinal, query in enumerate(queries[1:], start=1):
        require_exact_fields(
            query,
            {
                "phase": "chunk_deletion",
                "status": 0,
                "result_core_mask_hex": ZERO_MASK_HEX,
                "result_core_width": 0,
                "active_width_after": 244,
                "accepted": False,
                "key_model_hex": None,
            },
            f"q{ordinal}",
        )

    q488 = queries[-1]
    require_exact_fields(
        q488,
        {
            "query_ordinal": 488,
            "block_size": 1,
            "query_width": 243,
            "cumulative_conflicts": 1_999_165,
            "cumulative_decisions": 3_994_677,
            "cumulative_propagations": 191_460_476_799,
            "peak_rss_bytes": 816_660_480,
        },
        "q488",
    )

    require_exact_fields(
        footer,
        {
            "schema": "o1-256-cadical-core-shrinker-footer-v1",
            "initial_width": 244,
            "final_width": 244,
            "query_count": 489,
            "sat_count": 0,
            "unsat_count": 1,
            "unknown_count": 488,
            "accepted_shrink_count": 0,
            "terminal_reason": "hierarchical_deletion_complete",
            "total_conflicts": 1_999_165,
            "total_decisions": 3_994_677,
            "total_propagations": 191_460_476_799,
            "peak_rss_bytes": 816_660_480,
        },
        "transcript footer",
    )

    status_counts = Counter(query["status"] for query in queries)
    if status_counts != Counter({0: 488, 20: 1}):
        raise VerificationError(
            f"transcript: unexpected status counts {dict(status_counts)}"
        )

    prefix = b"".join(raw.splitlines(keepends=True)[:64])
    require_blob(
        prefix,
        Q062_PREFIX_BYTES,
        Q062_PREFIX_SHA256,
        "q062 committed-milestone prefix",
    )

    summary: dict[str, object] = {
        "path": f"frozen/{FROZEN_TRANSCRIPT.name}",
        "bytes": TRANSCRIPT_BYTES,
        "sha256": TRANSCRIPT_SHA256,
        "mode_octal": "0444",
        "line_count": 491,
        "layout": "header + contiguous q0..q488 + footer",
        "query_count": 489,
        "status_counts": {"0": 488, "10": 0, "20": 1},
        "q0_exact_m244": {
            "accepted": False,
            "mask_hex": M244_MASK_HEX,
            "status": 20,
            "width": 244,
        },
        "q1_through_q488": {
            "accepted_count": 0,
            "status": 0,
        },
        "footer": {
            "accepted_shrink_count": 0,
            "final_width": 244,
            "peak_rss_bytes": 816_660_480,
            "query_count": 489,
            "sat_count": 0,
            "terminal_reason": "hierarchical_deletion_complete",
            "total_conflicts": 1_999_165,
            "total_decisions": 3_994_677,
            "total_propagations": 191_460_476_799,
            "unknown_count": 488,
            "unsat_count": 1,
        },
        "q488_canonical_sha256": canonical_compact_sha256(q488),
    }
    return summary, q488


def validate_result(raw: bytes, q488: dict[str, object]) -> dict[str, object]:
    require_blob(raw, RESULT_BYTES, RESULT_SHA256, "result")
    result = strict_json_object(raw, "result")
    require_exact_fields(
        result,
        {
            "schema": "o1c0155-resident-proof-loop-result-v1",
            "attempt_id": "O1C-0155",
            "boundary_commands_written": 489,
            "queries_completed": 489,
            "native_pid": 74006,
            "terminal_reason": "native_footer",
            "scientific_wall_timeout_seconds": None,
            "target_or_reveal_consumed": False,
            "transcript_sha256": TRANSCRIPT_SHA256,
            "stderr_sha256": EMPTY_SHA256,
        },
        "result",
    )
    last_query = result.get("last_query")
    if not isinstance(last_query, dict) or last_query != q488:
        raise VerificationError("result: last_query is not exactly transcript q488")

    return {
        "path": f"frozen/{FROZEN_RESULT.name}",
        "bytes": RESULT_BYTES,
        "sha256": RESULT_SHA256,
        "mode_octal": "0444",
        "last_query_equals_transcript_q488": True,
        "native_pid_historical": 74006,
        "native_return_code": result.get("native_return_code"),
        "scientific_wall_timeout_seconds": None,
        "stderr_empty_sha256": EMPTY_SHA256,
        "target_or_reveal_consumed": False,
        "terminal_reason": "native_footer",
        "transcript_sha256": TRANSCRIPT_SHA256,
    }


def build_capsule(transcript_raw: bytes, result_raw: bytes) -> dict[str, object]:
    transcript_summary, q488 = validate_transcript(transcript_raw)
    result_summary = validate_result(result_raw, q488)
    generator_sha256 = sha256_bytes(read_regular(GENERATOR))
    return {
        "schema": "o1c0184-o1c0155-terminal-capsule-v1",
        "attempt_id": "O1C-0184",
        "preserved_attempt_id": "O1C-0155",
        "snapshot_date": "2026-07-23",
        "result": CLAIM,
        "classification": ("ZERO_SCIENCE_TERMINAL_LOCAL_NO_GAIN_ENDPOINT_EVIDENCE"),
        "claim_boundary": {
            "living_mechanism_status_before_this_capsule": "PROVEN",
            "endpoint": "terminal_local_no_gain",
            "new_causal_claim": False,
            "new_core_claim": False,
            "new_exact_keys": 0,
            "new_recovery_claim": False,
            "new_scientific_calls": 0,
            "new_solver_calls": 0,
            "processes_started_stopped_or_signaled": [],
            "recovered_bits": 0,
            "recovered_keys": 0,
            "target_or_reveal_consumed": False,
            "o1c0168_freed_core_use": "separate_prior evidence; not replayed here",
        },
        "source_boundary": {
            "one_time_sealing_inputs": [
                "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl",
                "research/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json",
            ],
            "one_time_inputs_modified": False,
            "post_seal_live_research_files_required": False,
            "verification_inputs": [
                f"frozen/{FROZEN_TRANSCRIPT.name}",
                f"frozen/{FROZEN_RESULT.name}",
            ],
            "verification_is_self_contained": True,
        },
        "generator": {
            "path": ("scratch/o1c0184_o1c0155_terminal_capsule/generate_capsule.py"),
            "sha256": generator_sha256,
            "standard_library_only": True,
        },
        "frozen_transcript": transcript_summary,
        "frozen_result": result_summary,
        "committed_q062_milestone_pin": {
            "path": Q062_MILESTONE_PATH,
            "sha256": Q062_MILESTONE_SHA256,
            "live_prefix_bytes": Q062_PREFIX_BYTES,
            "live_prefix_sha256": Q062_PREFIX_SHA256,
            "read_during_self_contained_verification": False,
        },
        "output_contract": {
            "atomic_no_replace": True,
            "capsule_mode_octal": "0444",
            "frozen_copy_mode_octal": "0444",
            "frozen_copies_are_byte_exact": True,
        },
    }


def require_mode(path: Path, expected: int = EXPECTED_MODE) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise VerificationError(f"cannot stat {path}: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise VerificationError(f"not a regular file: {path}")
    actual = stat.S_IMODE(metadata.st_mode)
    if actual != expected:
        raise VerificationError(f"{path}: mode {actual:04o}, expected {expected:04o}")


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_no_replace(path: Path, raw: bytes, mode: int = EXPECTED_MODE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.tmp.", dir=path.parent
    )
    temporary = Path(temporary_name)
    linked = False
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.link(temporary, path, follow_symlinks=False)
        linked = True
        temporary.unlink()
        fsync_directory(path.parent)
    except BaseException:
        if linked:
            path.unlink(missing_ok=True)
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def write_bundle_no_replace(outputs: list[tuple[Path, bytes]]) -> None:
    collisions = [path for path, _ in outputs if path.exists() or path.is_symlink()]
    if collisions:
        names = ", ".join(str(path) for path in collisions)
        raise FileExistsError(f"refusing to replace existing output(s): {names}")

    created: list[Path] = []
    try:
        for path, raw in outputs:
            atomic_write_no_replace(path, raw)
            created.append(path)
    except BaseException:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise


def verify_capsule() -> str:
    transcript_raw = read_regular(FROZEN_TRANSCRIPT)
    result_raw = read_regular(FROZEN_RESULT)
    capsule_raw = read_regular(CAPSULE)
    for path in (FROZEN_TRANSCRIPT, FROZEN_RESULT, CAPSULE):
        require_mode(path)

    expected = canonical_json(build_capsule(transcript_raw, result_raw))
    if capsule_raw != expected:
        raise VerificationError(
            "immutable capsule differs from exact self-contained regeneration"
        )
    strict_json_object(capsule_raw, "capsule")
    return sha256_bytes(capsule_raw)


def write_capsule() -> str:
    targets = (FROZEN_TRANSCRIPT, FROZEN_RESULT, CAPSULE)
    collisions = [path for path in targets if path.exists() or path.is_symlink()]
    if collisions:
        names = ", ".join(str(path) for path in collisions)
        raise FileExistsError(f"refusing to replace existing output(s): {names}")

    transcript_raw = read_regular(LIVE_TRANSCRIPT)
    result_raw = read_regular(LIVE_RESULT)
    capsule_raw = canonical_json(build_capsule(transcript_raw, result_raw))
    write_bundle_no_replace(
        [
            (FROZEN_TRANSCRIPT, transcript_raw),
            (FROZEN_RESULT, result_raw),
            (CAPSULE, capsule_raw),
        ]
    )
    try:
        return verify_capsule()
    except BaseException:
        for path in targets:
            path.unlink(missing_ok=True)
        raise


def print_capsule() -> None:
    transcript_raw = read_regular(FROZEN_TRANSCRIPT)
    result_raw = read_regular(FROZEN_RESULT)
    sys.stdout.buffer.write(canonical_json(build_capsule(transcript_raw, result_raw)))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Seal or verify the O1C-0155 terminal evidence capsule."
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--write",
        action="store_true",
        help="one-time atomic no-replace seal from the pinned live inputs",
    )
    action.add_argument(
        "--verify",
        action="store_true",
        help="verify only the committed frozen copies and capsule",
    )
    action.add_argument(
        "--print",
        action="store_true",
        dest="print_capsule",
        help="render the expected capsule from the frozen copies",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        if arguments.write:
            digest = write_capsule()
            print(f"{CLAIM} {digest}")
        elif arguments.verify:
            digest = verify_capsule()
            print(f"{CLAIM} {digest}")
        else:
            print_capsule()
    except (FileExistsError, VerificationError, OSError) as exc:
        print(f"VERIFICATION-ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
