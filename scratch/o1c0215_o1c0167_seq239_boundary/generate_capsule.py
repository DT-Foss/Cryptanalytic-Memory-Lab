#!/usr/bin/env python3
"""Build or verify the bounded O1C-0167 sequence-239 capsule.

This program is deliberately read-only.  It emits the deterministic capsule to
stdout and never writes into the live run or the repository.  The final capsule
is added with apply_patch after the fixed boundary is durable.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
from fractions import Fraction
from pathlib import Path
from types import ModuleType
from typing import Any, Mapping, Sequence


sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

ATTEMPT_ID = "O1C-0215"
PRESERVED_ATTEMPT_ID = "O1C-0167"
LAST_SEQUENCE = 239
ATTEMPT_COUNT = LAST_SEQUENCE + 1
SCHEMA = "o1c0215-o1c0167-seq239-boundary-capsule-v1"

LIVE = (
    ROOT
    / "scratch/o1c0167_resident_m238_third_pair"
    / "O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_LIVE.jsonl"
)
ACKS = (
    ROOT
    / "scratch/o1c0167_resident_m238_third_pair"
    / "O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_ACKS.jsonl"
)
CHECKPOINT = (
    ROOT
    / "scratch/o1c0167_resident_m238_third_pair"
    / "O1C0167_RESIDENT_M238_THIRD_PAIR_20260722_CHECKPOINT.json"
)
SCORE_HELPER = (
    ROOT / "scratch/o1c0169_productive_compounding_score" / "analyze_o1c0169.py"
)
CAPSULE = HERE / "O1C0215_O1C0167_SEQ239_BOUNDARY_20260723.json"

O1C0214_COMMIT = "7ea440b9db7f1251e1bebab3b19537cb2806b7c5"
O1C0214_CAPSULE_BYTES = 7642
O1C0214_CAPSULE_SHA256 = (
    "34a6d2b0bc83b74d79ce34a17547ca2fb3a192bf522092a1acaa9464f7c0dabb"
)
LEDGER_COMMIT = "ea7f0b5ca34200f39644a1ccc3628cda450271a4"
O1C0213_COMMIT = "dc1485b201796e948ec412b8bc1155865fa787d8"
O1C0167_SOURCE_COMMIT = "995e354e4412b384f4257ecb3e4434de7ce2e30e"

CHECKPOINT_SCHEMA = "o1c0167-resident-m238-third-pair-checkpoint-v1"
ZERO_MASK_HEX = "00" * 32
R239_CHECKPOINT_PHYSICAL_PREFIX_BYTES = 432_177
R239_CHECKPOINT_PHYSICAL_PREFIX_SHA256 = (
    "88736de7458339684beb2105ad36059056f5ea591ac215d9654ef0e1127007d8"
)


class CapsuleError(RuntimeError):
    """A fixed-boundary invariant differs."""


class BoundaryNotReady(CapsuleError):
    """The requested durable public boundary is not complete yet."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def compact_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def pretty_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CapsuleError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise CapsuleError(f"{label} is not an integer >= {minimum}")
    return value


def exact_lines(path: Path, count: int, label: str) -> tuple[bytes, ...]:
    """Read exactly count complete lines without consuming a later byte."""
    if not path.is_file() or path.is_symlink():
        raise CapsuleError(f"{label} is absent, a symlink, or not a file")
    lines: list[bytes] = []
    with path.open("rb", buffering=0) as handle:
        for index in range(count):
            line = handle.readline()
            if not line:
                raise BoundaryNotReady(f"{label} row {index} is not durable yet")
            if not line.endswith(b"\n"):
                raise BoundaryNotReady(f"{label} row {index} is incomplete")
            lines.append(line)
    return tuple(lines)


def decode_json_lines(
    lines: Sequence[bytes], label: str
) -> tuple[Mapping[str, Any], ...]:
    result: list[Mapping[str, Any]] = []
    for index, line in enumerate(lines):
        try:
            result.append(mapping(json.loads(line), f"{label} row {index}"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise CapsuleError(f"{label} row {index} is not JSON") from exc
    return tuple(result)


def checkpoint_attempt_prefix(
    path: Path, count: int
) -> tuple[tuple[Mapping[str, Any], ...], bytes]:
    """Decode count attempt objects and stop at the final closing brace."""
    if not path.is_file() or path.is_symlink():
        raise CapsuleError("checkpoint is absent, a symlink, or not a file")
    marker = b'"attempts":['
    physical_prefix = bytearray()
    attempts: list[Mapping[str, Any]] = []
    descriptor = os.open(path, os.O_RDONLY)
    try:
        while not physical_prefix.endswith(marker):
            byte = os.read(descriptor, 1)
            if not byte:
                raise BoundaryNotReady("checkpoint attempts array is absent")
            physical_prefix += byte

        for index in range(count):
            if index:
                separator = os.read(descriptor, 1)
                if not separator:
                    raise BoundaryNotReady(
                        f"checkpoint attempt {index} is not durable yet"
                    )
                physical_prefix += separator
                if separator != b",":
                    raise CapsuleError(
                        f"checkpoint separator before attempt {index} differs"
                    )

            first = os.read(descriptor, 1)
            if not first:
                raise BoundaryNotReady(f"checkpoint attempt {index} is not durable yet")
            physical_prefix += first
            if first != b"{":
                raise CapsuleError(f"checkpoint attempt {index} is not an object")

            payload = bytearray(first)
            depth = 1
            in_string = False
            escaped = False
            while depth:
                byte = os.read(descriptor, 1)
                if not byte:
                    raise BoundaryNotReady(f"checkpoint attempt {index} is incomplete")
                physical_prefix += byte
                payload += byte
                character = byte[0]
                if in_string:
                    if escaped:
                        escaped = False
                    elif character == 92:
                        escaped = True
                    elif character == 34:
                        in_string = False
                else:
                    if character == 34:
                        in_string = True
                    elif character == 123:
                        depth += 1
                    elif character == 125:
                        depth -= 1
            try:
                attempts.append(
                    mapping(
                        json.loads(bytes(payload)),
                        f"checkpoint attempt {index}",
                    )
                )
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise CapsuleError(f"checkpoint attempt {index} is not JSON") from exc
    finally:
        os.close(descriptor)
    return tuple(attempts), bytes(physical_prefix)


def load_score_helper() -> ModuleType:
    if not SCORE_HELPER.is_file() or SCORE_HELPER.is_symlink():
        raise CapsuleError("public O1C0169 score helper is unavailable")
    module_name = "_o1c0215_public_o1c0169_score"
    existing = sys.modules.get(module_name)
    if isinstance(existing, ModuleType):
        return existing
    specification = importlib.util.spec_from_file_location(module_name, SCORE_HELPER)
    if specification is None or specification.loader is None:
        raise CapsuleError("public O1C0169 score helper cannot be loaded")
    module = importlib.util.module_from_spec(specification)
    sys.modules[module_name] = module
    specification.loader.exec_module(module)
    return module


def protocol_identity(score: ModuleType) -> Any:
    return score.ProtocolIdentity(
        label="O1C-0167",
        command_prefix="O1C0167_M238_",
        policy_label="third_pair_cold_successor",
        context_label="m238_p200_p18",
        initial_mask_hex=(
            "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
        ),
        initial_width=240,
        injected_clause_sha256=(
            "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
        ),
        attempted_drop_mask_hex=(
            "0000020000000000000000000000000000000000000000008000000000000000"
        ),
        query_mask_hex=(
            "00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f"
        ),
        query_width=238,
    )


def validate_parity(
    *,
    trace: Any,
    ack_objects: Sequence[Mapping[str, Any]],
    checkpoint_attempts: Sequence[Mapping[str, Any]],
) -> None:
    receipts = trace.receipts
    receipt_lines = trace.receipt_lines
    native_pid = trace.header.get("native_pid")
    if not (
        len(receipts)
        == len(receipt_lines)
        == len(ack_objects)
        == len(checkpoint_attempts)
        == ATTEMPT_COUNT
    ):
        raise CapsuleError("LIVE/ACK/checkpoint bounded counts differ")

    receipt_to_attempt = (
        ("status", "status"),
        ("query_mask_hex", "query_mask_hex"),
        ("query_width", "query_width"),
        ("attempted_drop_mask_hex", "attempted_drop_mask_hex"),
        ("mask_attempt_ordinal", "mask_attempt_ordinal"),
        ("retry_of_sequence", "retry_of_sequence"),
        ("delta_conflicts", "delta_conflicts"),
        ("delta_decisions", "delta_decisions"),
        ("delta_propagations", "delta_propagations"),
        ("cumulative_conflicts", "cumulative_conflicts"),
        ("cumulative_decisions", "cumulative_decisions"),
        ("cumulative_propagations", "cumulative_propagations"),
        ("wall_microseconds", "native_query_wall_microseconds"),
    )
    for index, (receipt, raw_receipt, ack, attempt) in enumerate(
        zip(
            receipts,
            receipt_lines,
            ack_objects,
            checkpoint_attempts,
            strict=True,
        )
    ):
        if (
            attempt.get("attempt_index") != index
            or attempt.get("native_pid") != native_pid
            or receipt.get("native_pid") != native_pid
            or attempt.get("same_native_pid") is not True
            or attempt.get("receipt_sha256") != sha256_bytes(raw_receipt)
            or attempt.get("selector_ACK") != ack
            or ack.get("receipt_sequence") != index
            or ack.get("selector_generation") != 1699 + index
        ):
            raise CapsuleError(f"LIVE/ACK/checkpoint parity differs at r{index}")
        for receipt_key, attempt_key in receipt_to_attempt:
            if receipt.get(receipt_key) != attempt.get(attempt_key):
                raise CapsuleError(
                    f"LIVE/checkpoint {receipt_key} parity differs at r{index}"
                )


def fraction_text(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def percent_change(current: float, baseline: float) -> float:
    return (current / baseline - 1.0) * 100.0


def block_range(window: Any) -> str:
    return f"r{window.sequence_start}..{window.sequence_end}"


def block_document(score: ModuleType, window: Any) -> dict[str, object]:
    canonical = score.canonical(window.document()) + b"\n"
    return {
        "receipts": block_range(window),
        "classification": window.routing_state,
        "K": window.k,
        "K_float_hex": window.k.hex(),
        "K_squared": fraction_text(window.score_squared),
        "RP": fraction_text(window.rp),
        "RD": fraction_text(window.rd),
        "RW": fraction_text(window.rw),
        "guard_state": {
            "K_at_least_1_75": score.score_at_least(window, Fraction(7, 4)),
            "RP_at_least_1_5": window.rp >= Fraction(3, 2),
            "RD_at_least_2": window.rd >= Fraction(2, 1),
            "RW_at_most_1_25": window.rw <= Fraction(5, 4),
        },
        "canonical_score_document": {
            "bytes": len(canonical),
            "sha256": sha256_bytes(canonical),
        },
    }


def build_capsule() -> dict[str, Any]:
    score = load_score_helper()
    live_lines = exact_lines(LIVE, ATTEMPT_COUNT + 1, "LIVE")
    ack_lines = exact_lines(ACKS, ATTEMPT_COUNT, "ACK")
    live_raw = b"".join(live_lines)
    ack_raw = b"".join(ack_lines)
    live_objects = decode_json_lines(live_lines, "LIVE")
    ack_objects = decode_json_lines(ack_lines, "ACK")

    snapshot = score.JsonlSnapshot(
        LIVE,
        live_raw,
        live_lines,
        live_objects,
        sha256_bytes(live_raw),
    )
    try:
        trace = score.validate_trace(
            snapshot,
            protocol_identity(score),
            require_footer=False,
            expected_statuses=[0] * ATTEMPT_COUNT,
        )
    except Exception as exc:
        raise CapsuleError(
            "O1C0167 r239 is not the expected all-status0 boundary"
        ) from exc

    checkpoint_attempts, _current_checkpoint_physical_prefix = (
        checkpoint_attempt_prefix(CHECKPOINT, ATTEMPT_COUNT)
    )
    validate_parity(
        trace=trace,
        ack_objects=ack_objects,
        checkpoint_attempts=checkpoint_attempts,
    )

    native_pids = {receipt.get("native_pid") for receipt in trace.receipts}
    statuses = [receipt.get("status") for receipt in trace.receipts]
    nonempty_core_count = sum(
        integer(receipt.get("result_core_width"), "result core width") > 0
        for receipt in trace.receipts
    )
    nonnull_model_count = sum(
        receipt.get("key_model_hex") is not None for receipt in trace.receipts
    )
    if (
        len(native_pids) != 1
        or statuses != [0] * ATTEMPT_COUNT
        or nonempty_core_count
        or nonnull_model_count
    ):
        raise CapsuleError("r239 status/core/model/PID boundary differs")

    last_receipt = trace.receipts[-1]
    last_ack = ack_objects[-1]
    if (
        last_receipt.get("command_sequence") != LAST_SEQUENCE
        or last_receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
        or last_receipt.get("active_generation_after") != 0
        or last_ack.get("receipt_sequence") != LAST_SEQUENCE
    ):
        raise CapsuleError("r239 final receipt or ACK differs")

    checkpoint_projection = {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": PRESERVED_ATTEMPT_ID,
        "native_pid": next(iter(native_pids)),
        "single_native_pid": True,
        "same_solver_instance": True,
        "active_generation": 0,
        "attempts": list(checkpoint_attempts),
    }
    checkpoint_projection_raw = compact_json(checkpoint_projection)

    baseline = score.raw_window_medians(trace.receipts, 0)
    aligned_blocks = [
        score.window_score(trace.receipts, start, baseline)
        for start in range(0, ATTEMPT_COUNT, score.WINDOW_SIZE)
    ]
    by_start = {window.sequence_start: window for window in aligned_blocks}
    new_windows = [by_start[224], by_start[232]]
    prior_windows = [window for window in aligned_blocks if window.sequence_end <= 223]
    prior_best = max(prior_windows, key=lambda window: window.score_squared)
    overall_best = max(aligned_blocks, key=lambda window: window.score_squared)
    green_windows = [window for window in aligned_blocks if window.qualifies]
    new_green_windows = [window for window in new_windows if window.qualifies]
    new_overall_maximum = overall_best.sequence_start >= 224

    new_blocks = [block_document(score, window) for window in new_windows]
    for document, window in zip(new_blocks, new_windows, strict=True):
        document["relative_to_o1c0214_best_K_percent"] = percent_change(
            window.k, prior_best.k
        )
        document["RP_float"] = float(window.rp)
        if window.rp >= Fraction(3, 2):
            document["RP_distance_above_threshold"] = float(window.rp - Fraction(3, 2))
        else:
            document["RP_distance_below_threshold"] = float(Fraction(3, 2) - window.rp)
            document["RP_relative_increase_needed_percent"] = float(
                (Fraction(3, 2) / window.rp - 1) * 100
            )
        if window is overall_best and new_overall_maximum:
            document["strict_new_overall_K_maximum"] = True
            document["relative_to_prior_overall_K_max_percent"] = percent_change(
                window.k, prior_best.k
            )

    if new_overall_maximum and new_green_windows:
        classification = "IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_GREEN_NEW_K_MAX_STATUS0"
        local_boundary = "DESCRIPTIVE_GREEN_NEW_K_MAX_AT_R239_STATUS0"
        score_effect = "NEW_GREEN_AND_NEW_OVERALL_K_MAXIMUM_DESCRIPTIVE_ONLY"
    elif new_overall_maximum:
        classification = (
            "IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_NEW_K_MAX_NOT_GREEN_STATUS0"
        )
        local_boundary = "DESCRIPTIVE_NEW_K_MAX_NOT_GREEN_AT_R239_STATUS0"
        score_effect = "NEW_OVERALL_K_MAXIMUM_WITHOUT_NEW_GREEN_DESCRIPTIVE_ONLY"
    elif new_green_windows:
        classification = (
            "IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_GREEN_NO_NEW_K_MAX_STATUS0"
        )
        local_boundary = "DESCRIPTIVE_GREEN_NO_NEW_K_MAX_AT_R239_STATUS0"
        score_effect = "NEW_GREEN_WITHOUT_NEW_OVERALL_K_MAXIMUM_DESCRIPTIVE_ONLY"
    else:
        classification = (
            "IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0"
        )
        local_boundary = "NO_NEW_GREEN_OR_K_MAX_AT_R239_STATUS0"
        score_effect = "FIXED_BOUNDARY_TWO_BLOCK_FALLBACK_DESCRIPTIVE_ONLY"

    recent_windows = [by_start[start] for start in range(192, 240, 8)]
    recent_blocks: list[dict[str, object]] = []
    for window in recent_windows:
        entry: dict[str, object] = {
            "block": block_range(window),
            "K": window.k,
            "classification": window.routing_state,
        }
        if window is overall_best:
            entry["overall_K_maximum"] = True
        if window.qualifies:
            entry["green"] = True
        recent_blocks.append(entry)

    new_green_labels = [block_range(window) for window in new_green_windows]
    if new_green_labels:
        positive_scope = (
            f"The fixed r239 boundary adds GREEN block(s) "
            f"{', '.join(new_green_labels)} under the unchanged public O1C0169 "
            f"score. The overall best remains {block_range(overall_best)} at "
            f"K={overall_best.k!r}."
        )
    else:
        positive_scope = (
            "The fixed r239 boundary adds two exact descriptive score blocks "
            f"and preserves {block_range(overall_best)} as the overall K maximum "
            f"at K={overall_best.k!r}."
        )

    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "preserved_attempt_id": PRESERVED_ATTEMPT_ID,
        "recorded_at": last_ack.get("recorded_at"),
        "classification": classification,
        "pinned_parent": {
            "o1c0214_commit": O1C0214_COMMIT,
            "ledger_commit_before_this_capsule": LEDGER_COMMIT,
            "o1c0214_capsule_bytes": O1C0214_CAPSULE_BYTES,
            "o1c0214_capsule_sha256": O1C0214_CAPSULE_SHA256,
            "o1c0213_commit": O1C0213_COMMIT,
            "o1c0167_source_commit": O1C0167_SOURCE_COMMIT,
        },
        "boundary": {
            "first_receipt_sequence": 0,
            "last_receipt_sequence": LAST_SEQUENCE,
            "receipt_count": len(trace.receipts),
            "ack_count": len(ack_objects),
            "checkpoint_attempt_count": len(checkpoint_attempts),
            "native_pid_recorded_in_evidence": next(iter(native_pids)),
            "same_solver_instance": True,
            "active_generation": 0,
            "status_counts": {
                "0": statuses.count(0),
                "10": statuses.count(10),
                "20": statuses.count(20),
            },
            "nonempty_core_count": nonempty_core_count,
            "nonnull_model_count": nonnull_model_count,
            "terminal_event": False,
        },
        "bounded_provenance": {
            "physical_stop_contract": (
                "The scanner stopped at LIVE receipt 239, ACK 239 and the "
                "closing brace of checkpoint attempt 239; no r240-or-later "
                "payload was read."
            ),
            "live_header_and_receipts_0_through_239": {
                "bytes": len(live_raw),
                "lines": len(live_lines),
                "sha256": sha256_bytes(live_raw),
            },
            "acks_0_through_239": {
                "bytes": len(ack_raw),
                "lines": len(ack_lines),
                "sha256": sha256_bytes(ack_raw),
            },
            "checkpoint_physical_prefix_through_attempt_239": {
                # Captured while the atomic checkpoint itself was exactly at
                # attempt_count=240/stage=receipt_ACKed.  Later checkpoint
                # replacements change mutable pre-attempt fields such as
                # attempt_count, so future verification instead proves the
                # stable 240-attempt projection immediately below.
                "bytes": R239_CHECKPOINT_PHYSICAL_PREFIX_BYTES,
                "sha256": R239_CHECKPOINT_PHYSICAL_PREFIX_SHA256,
            },
            "checkpoint_projection_attempts_0_through_239": {
                "bytes": len(checkpoint_projection_raw),
                "record_count": 1,
                "attempt_count": len(checkpoint_attempts),
                "sha256": sha256_bytes(checkpoint_projection_raw),
            },
            "receipt_239": {
                "bytes": len(live_lines[-1]),
                "sha256": sha256_bytes(live_lines[-1]),
                "selector_generation": last_receipt.get("observed_selector_generation"),
            },
            "ack_239": {
                "bytes": len(ack_lines[-1]),
                "sha256": sha256_bytes(ack_lines[-1]),
                "recorded_at": last_ack.get("recorded_at"),
                "selector_generation_after": last_ack.get("selector_generation"),
            },
            "live_ack_checkpoint_parity": "PASS",
        },
        "baseline_r0_through_r7": {
            "P": fraction_text(baseline[0]),
            "D": fraction_text(baseline[1]),
            "W": fraction_text(baseline[2]),
        },
        "new_blocks_since_o1c0214": new_blocks,
        "trajectory": {
            "recent_blocks": recent_blocks,
            "green_blocks_through_r239": [
                block_range(window) for window in green_windows
            ],
            "green_block_count": len(green_windows),
            "new_green_blocks": new_green_labels,
            "best_K_block_through_r239": block_range(overall_best),
            "best_K_through_r239": overall_best.k,
            "new_overall_K_maximum_after_o1c0214": new_overall_maximum,
            "tail_adjacent_both_green_flags": {
                "r216_r231": by_start[216].qualifies and by_start[224].qualifies,
                "r224_r239": by_start[224].qualifies and by_start[232].qualifies,
            },
        },
        "ledger_effect": {
            "o1c0167": "OPEN",
            "local_boundary": local_boundary,
            "living_exact_search": "PROVEN_UNCHANGED",
            "warm_state_compounding": "PROVEN_UNCHANGED",
            "new_exact_core_or_key_gain": 0,
            "productive_compounding_score": score_effect,
            "descriptive_compounding_signal": (
                "FIXED_R239_TWO_BLOCK_UPDATE_UNDER_UNCHANGED_SCORE"
            ),
        },
        "claim_boundary": {
            "new_green_score_event_claimed": bool(new_green_windows),
            "new_overall_K_maximum_claimed": new_overall_maximum,
            "green_routing_event_claimed": False,
            "new_exact_core_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "causal_advantage_claimed": False,
            "process_action_authorized": False,
            "current_arm_assumption_actuation": (
                "STATIC_NATURAL_FEED; O1C-0213 PREFLIGHT WAS NOT ACTUATED BY O1C-0167"
            ),
            "negative_scope": (
                "Receipt 239 remains status0 with no core or model. Score "
                "events remain descriptive and establish neither exact "
                "recovery, causal selector advantage nor a stop/switch gate."
            ),
            "positive_scope": positive_scope,
        },
        "next_action": {
            "live_run": PRESERVED_ATTEMPT_ID,
            "action": "Continue unchanged.",
            "next_fixed_boundary": 255,
            "blocks_to_score": [
                "r240..247",
                "r248..255",
            ],
            "earlier_event_only": [
                "status10",
                "status20",
                "nonzero core",
                "key model",
                "new overall K maximum",
            ],
            "parallel_mechanism": (
                "O1C-0213 remains a sealed arm-private preflight. No "
                "concurrent scientific launch is authorized by this capsule."
            ),
        },
    }


def summary(capsule: Mapping[str, Any], capsule_raw: bytes) -> dict[str, object]:
    provenance = mapping(capsule["bounded_provenance"], "provenance")
    trajectory = mapping(capsule["trajectory"], "trajectory")
    return {
        "schema": capsule["schema"],
        "classification": capsule["classification"],
        "capsule_bytes": len(capsule_raw),
        "capsule_sha256": sha256_bytes(capsule_raw),
        "boundary": capsule["boundary"],
        "live": provenance["live_header_and_receipts_0_through_239"],
        "acks": provenance["acks_0_through_239"],
        "checkpoint_physical_prefix": provenance[
            "checkpoint_physical_prefix_through_attempt_239"
        ],
        "checkpoint_projection": provenance[
            "checkpoint_projection_attempts_0_through_239"
        ],
        "new_blocks": capsule["new_blocks_since_o1c0214"],
        "best_K_block": trajectory["best_K_block_through_r239"],
        "best_K": trajectory["best_K_through_r239"],
        "green_blocks": trajectory["green_blocks_through_r239"],
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--emit",
        action="store_true",
        help="emit the deterministic pretty-JSON capsule to stdout",
    )
    mode.add_argument(
        "--verify",
        type=Path,
        metavar="CAPSULE",
        help="verify an existing capsule byte-for-byte against live r239",
    )
    mode.add_argument(
        "--summary",
        action="store_true",
        help="emit a compact verification summary (default)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        capsule = build_capsule()
        payload = pretty_json(capsule)
        if arguments.verify is not None:
            path = arguments.verify.resolve()
            if path != CAPSULE.resolve() or not path.is_file() or path.is_symlink():
                raise CapsuleError("verification capsule path differs")
            actual = path.read_bytes()
            if actual != payload:
                raise CapsuleError("capsule bytes differ from bounded rebuild")
            value: object = {
                "classification": capsule["classification"],
                "path": str(path.relative_to(ROOT)),
                "bytes": len(actual),
                "sha256": sha256_bytes(actual),
                "verification": "PASS",
            }
            print(json.dumps(value, sort_keys=True))
        elif arguments.emit:
            sys.stdout.buffer.write(payload)
        else:
            print(json.dumps(summary(capsule, payload), indent=2, sort_keys=True))
    except BoundaryNotReady as exc:
        print(
            json.dumps(
                {"classification": "BOUNDARY_NOT_READY", "error": str(exc)},
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 75
    except (CapsuleError, OSError) as exc:
        print(
            json.dumps(
                {"classification": "VERIFICATION_ERROR", "error": str(exc)},
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
