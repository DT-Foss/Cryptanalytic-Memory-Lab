#!/usr/bin/env python3
"""Emit or verify the deterministic O1C-0167 sequence-255 capsule.

The committed O1C-0215 generator supplies the bounded readers and public score
implementation.  This program performs no writes and never opens private
selector material.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from fractions import Fraction
from pathlib import Path
from types import ModuleType
from typing import Any, Mapping, Sequence


sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE_DIR = ROOT / "scratch/o1c0215_o1c0167_seq239_boundary"
BASE_GENERATOR = BASE_DIR / "generate_capsule.py"
BASE_CAPSULE = BASE_DIR / "O1C0215_O1C0167_SEQ239_BOUNDARY_20260723.json"

ATTEMPT_ID = "O1C-0216"
PRESERVED_ATTEMPT_ID = "O1C-0167"
LAST_SEQUENCE = 255
ATTEMPT_COUNT = 256
SCHEMA = "o1c0216-o1c0167-seq255-boundary-capsule-v1"
CAPSULE = HERE / "O1C0216_O1C0167_SEQ255_BOUNDARY_20260723.json"

O1C0215_COMMIT = "ca15a498779d827b842b108f21ce23ee7d9d0e02"
O1C0215_CAPSULE_BYTES = 7_693
O1C0215_CAPSULE_SHA256 = (
    "facf392454a3bdf619c076fa67a796a049f8bee13ec29ca6adf765ef00670168"
)
O1C0215_GENERATOR_SHA256 = (
    "1ad1d55635624649412188e7f5731689da3878f67d2726739d588e97e2de3ac2"
)
O1C0167_SOURCE_COMMIT = "995e354e4412b384f4257ecb3e4434de7ce2e30e"

# Replaced only after the canonical documentation commit exists.  Capsule
# emission and verification fail closed while this marker remains.
LEDGER_COMMIT_BEFORE_CAPSULE: str = "402486ed0d92bb66a40ad25e44483adf175d3e28"

# Replaced from `--capture-boundary` exactly while the public checkpoint is at
# attempt_count=256/stage=receipt_ACKed.  Later atomic checkpoint replacements
# mutate fields before the attempts array, so this physical prefix must be
# frozen separately from the stable attempt projection.
R255_CHECKPOINT_PHYSICAL_PREFIX_BYTES = 461_037
R255_CHECKPOINT_PHYSICAL_PREFIX_SHA256: str = (
    "587144a8bc7cc747b71477146d7335f780061fe0b649607ccc63de96a200f5c2"
)


class CapsuleError(RuntimeError):
    """A deterministic package or boundary invariant differs."""


class RequiredParentPin(CapsuleError):
    """The canonical parent documentation commit is not available yet."""


class RequiredCheckpointPin(CapsuleError):
    """The exact r255 mutable checkpoint prefix has not been frozen yet."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def load_base() -> Any:
    if not BASE_GENERATOR.is_file() or BASE_GENERATOR.is_symlink():
        raise CapsuleError("committed O1C0215 generator is unavailable")
    raw = BASE_GENERATOR.read_bytes()
    if sha256_bytes(raw) != O1C0215_GENERATOR_SHA256:
        raise CapsuleError("committed O1C0215 generator SHA-256 differs")
    if (
        not BASE_CAPSULE.is_file()
        or BASE_CAPSULE.is_symlink()
        or len(BASE_CAPSULE.read_bytes()) != O1C0215_CAPSULE_BYTES
        or sha256_bytes(BASE_CAPSULE.read_bytes()) != O1C0215_CAPSULE_SHA256
    ):
        raise CapsuleError("committed O1C0215 capsule pin differs")
    module_name = "_o1c0216_committed_o1c0215"
    existing = sys.modules.get(module_name)
    if isinstance(existing, ModuleType):
        return existing
    specification = importlib.util.spec_from_file_location(module_name, BASE_GENERATOR)
    if specification is None or specification.loader is None:
        raise CapsuleError("committed O1C0215 generator cannot be loaded")
    module = importlib.util.module_from_spec(specification)
    sys.modules[module_name] = module
    specification.loader.exec_module(module)
    return module


def require_parent_pin() -> str:
    pin = LEDGER_COMMIT_BEFORE_CAPSULE
    if (
        pin == "REQUIRED_PARENT_PIN"
        or len(pin) != 40
        or any(character not in "0123456789abcdef" for character in pin)
    ):
        raise RequiredParentPin("REQUIRED_PARENT_PIN")
    return pin


def require_checkpoint_pin() -> tuple[int, str]:
    digest = R255_CHECKPOINT_PHYSICAL_PREFIX_SHA256
    if (
        R255_CHECKPOINT_PHYSICAL_PREFIX_BYTES <= 0
        or digest == "REQUIRED_R255_CHECKPOINT_PREFIX"
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        raise RequiredCheckpointPin("REQUIRED_R255_CHECKPOINT_PREFIX")
    return R255_CHECKPOINT_PHYSICAL_PREFIX_BYTES, digest


def validate_parity(
    base: Any,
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
            or attempt.get("receipt_sha256") != base.sha256_bytes(raw_receipt)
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


def collect_boundary() -> dict[str, Any]:
    base = load_base()
    score = base.load_score_helper()
    live_lines = base.exact_lines(base.LIVE, ATTEMPT_COUNT + 1, "LIVE")
    ack_lines = base.exact_lines(base.ACKS, ATTEMPT_COUNT, "ACK")
    live_raw = b"".join(live_lines)
    ack_raw = b"".join(ack_lines)
    live_objects = base.decode_json_lines(live_lines, "LIVE")
    ack_objects = base.decode_json_lines(ack_lines, "ACK")
    snapshot = score.JsonlSnapshot(
        base.LIVE,
        live_raw,
        live_lines,
        live_objects,
        base.sha256_bytes(live_raw),
    )
    try:
        trace = score.validate_trace(
            snapshot,
            base.protocol_identity(score),
            require_footer=False,
            expected_statuses=[0] * ATTEMPT_COUNT,
        )
    except Exception as exc:
        raise CapsuleError(
            "O1C0167 r255 is not the expected all-status0 boundary"
        ) from exc

    checkpoint_attempts, physical_prefix = base.checkpoint_attempt_prefix(
        base.CHECKPOINT, ATTEMPT_COUNT
    )
    validate_parity(base, trace, ack_objects, checkpoint_attempts)
    native_pids = {receipt.get("native_pid") for receipt in trace.receipts}
    nonempty_core_count = sum(
        base.integer(receipt.get("result_core_width"), "result core width") > 0
        for receipt in trace.receipts
    )
    nonnull_model_count = sum(
        receipt.get("key_model_hex") is not None for receipt in trace.receipts
    )
    if (
        len(native_pids) != 1
        or nonempty_core_count
        or nonnull_model_count
        or [receipt.get("status") for receipt in trace.receipts] != [0] * ATTEMPT_COUNT
    ):
        raise CapsuleError("r255 status/core/model/PID boundary differs")

    last_receipt = trace.receipts[-1]
    last_ack = ack_objects[-1]
    if (
        last_receipt.get("command_sequence") != LAST_SEQUENCE
        or last_receipt.get("result_core_mask_hex") != base.ZERO_MASK_HEX
        or last_receipt.get("active_generation_after") != 0
        or last_ack.get("receipt_sequence") != LAST_SEQUENCE
    ):
        raise CapsuleError("r255 final receipt or ACK differs")

    checkpoint_projection = {
        "schema": base.CHECKPOINT_SCHEMA,
        "attempt_id": PRESERVED_ATTEMPT_ID,
        "native_pid": next(iter(native_pids)),
        "single_native_pid": True,
        "same_solver_instance": True,
        "active_generation": 0,
        "attempts": list(checkpoint_attempts),
    }
    projection_raw = base.compact_json(checkpoint_projection)
    baseline = score.raw_window_medians(trace.receipts, 0)
    blocks = [
        score.window_score(trace.receipts, start, baseline)
        for start in range(0, ATTEMPT_COUNT, score.WINDOW_SIZE)
    ]
    return {
        "base": base,
        "score": score,
        "live_lines": live_lines,
        "ack_lines": ack_lines,
        "live_raw": live_raw,
        "ack_raw": ack_raw,
        "ack_objects": ack_objects,
        "trace": trace,
        "checkpoint_attempts": checkpoint_attempts,
        "physical_prefix": physical_prefix,
        "projection_raw": projection_raw,
        "baseline": baseline,
        "blocks": blocks,
        "native_pid": next(iter(native_pids)),
    }


def validate_capture_outer_checkpoint(
    evidence: Mapping[str, Any],
    checkpoint: Mapping[str, Any],
) -> None:
    """Require the exact atomic r255 checkpoint lifecycle before capture."""
    base = evidence["base"]
    trace = evidence["trace"]
    ack_objects = evidence["ack_objects"]
    checkpoint_attempts = evidence["checkpoint_attempts"]
    last_ack = ack_objects[-1]
    expected_attempts = list(checkpoint_attempts)
    if (
        checkpoint.get("schema") != base.CHECKPOINT_SCHEMA
        or checkpoint.get("attempt_id") != PRESERVED_ATTEMPT_ID
        or checkpoint.get("native_pid") != evidence["native_pid"]
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or checkpoint.get("active_generation") != 0
        or checkpoint.get("attempt_count") != ATTEMPT_COUNT
        or checkpoint.get("attempts") != expected_attempts
        or checkpoint.get("stage") != "receipt_ACKed"
        or checkpoint.get("terminal") is not None
        or checkpoint.get("selector_generation") != last_ack.get("selector_generation")
        or checkpoint.get("selector_order_sha256")
        != last_ack.get("selector_order_sha256")
        or checkpoint.get("updated_at") != last_ack.get("recorded_at")
        or trace.receipts[-1].get("command_sequence") != LAST_SEQUENCE
    ):
        raise CapsuleError(
            "checkpoint outer lifecycle is not the exact atomic r255 boundary"
        )


def capture_summary(evidence: Mapping[str, Any]) -> dict[str, object]:
    base = evidence["base"]
    try:
        checkpoint_raw = base.CHECKPOINT.read_bytes()
        checkpoint = base.mapping(
            json.loads(checkpoint_raw),
            "checkpoint outer lifecycle",
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CapsuleError("checkpoint outer lifecycle is not JSON") from exc
    validate_capture_outer_checkpoint(evidence, checkpoint)
    trace = evidence["trace"]
    physical = evidence["physical_prefix"]
    projection = evidence["projection_raw"]
    if not checkpoint_raw.startswith(physical):
        raise CapsuleError(
            "checkpoint changed between bounded prefix and outer lifecycle reads"
        )
    return {
        "classification": "R255_BOUNDARY_CAPTURE_READY",
        "receipt_count": len(trace.receipts),
        "ack_count": len(evidence["ack_objects"]),
        "checkpoint_attempt_count": len(evidence["checkpoint_attempts"]),
        "checkpoint_physical_prefix": {
            "bytes": len(physical),
            "sha256": sha256_bytes(physical),
        },
        "checkpoint_projection": {
            "bytes": len(projection),
            "sha256": sha256_bytes(projection),
        },
    }


def build_capsule() -> dict[str, Any]:
    parent_pin = require_parent_pin()
    checkpoint_prefix_bytes, checkpoint_prefix_sha = require_checkpoint_pin()
    evidence = collect_boundary()
    base = evidence["base"]
    score = evidence["score"]
    trace = evidence["trace"]
    live_lines = evidence["live_lines"]
    ack_lines = evidence["ack_lines"]
    live_raw = evidence["live_raw"]
    ack_raw = evidence["ack_raw"]
    ack_objects = evidence["ack_objects"]
    checkpoint_attempts = evidence["checkpoint_attempts"]
    projection_raw = evidence["projection_raw"]
    baseline = evidence["baseline"]
    blocks = evidence["blocks"]
    by_start = {window.sequence_start: window for window in blocks}
    new_windows = [by_start[240], by_start[248]]
    prior_windows = [window for window in blocks if window.sequence_end <= 239]
    prior_best = max(prior_windows, key=lambda window: window.score_squared)
    overall_best = max(blocks, key=lambda window: window.score_squared)
    green_windows = [window for window in blocks if window.qualifies]
    new_green_windows = [window for window in new_windows if window.qualifies]
    new_overall_maximum = overall_best.sequence_start >= 240

    new_blocks = [base.block_document(score, window) for window in new_windows]
    for document, window in zip(new_blocks, new_windows, strict=True):
        document["relative_to_o1c0215_best_K_percent"] = base.percent_change(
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
            document["relative_to_prior_overall_K_max_percent"] = base.percent_change(
                window.k, prior_best.k
            )

    if new_overall_maximum and new_green_windows:
        classification = "IMMUTABLE_O1C0167_R255_FIXED_BOUNDARY_GREEN_NEW_K_MAX_STATUS0"
        local_boundary = "DESCRIPTIVE_GREEN_NEW_K_MAX_AT_R255_STATUS0"
        score_effect = "NEW_GREEN_AND_NEW_OVERALL_K_MAXIMUM_DESCRIPTIVE_ONLY"
    elif new_overall_maximum:
        classification = (
            "IMMUTABLE_O1C0167_R255_FIXED_BOUNDARY_NEW_K_MAX_NOT_GREEN_STATUS0"
        )
        local_boundary = "DESCRIPTIVE_NEW_K_MAX_NOT_GREEN_AT_R255_STATUS0"
        score_effect = "NEW_OVERALL_K_MAXIMUM_WITHOUT_NEW_GREEN_DESCRIPTIVE_ONLY"
    elif new_green_windows:
        classification = (
            "IMMUTABLE_O1C0167_R255_FIXED_BOUNDARY_GREEN_NO_NEW_K_MAX_STATUS0"
        )
        local_boundary = "DESCRIPTIVE_GREEN_NO_NEW_K_MAX_AT_R255_STATUS0"
        score_effect = "NEW_GREEN_WITHOUT_NEW_OVERALL_K_MAXIMUM_DESCRIPTIVE_ONLY"
    else:
        classification = (
            "IMMUTABLE_O1C0167_R255_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0"
        )
        local_boundary = "NO_NEW_GREEN_OR_K_MAX_AT_R255_STATUS0"
        score_effect = "FIXED_BOUNDARY_TWO_BLOCK_FALLBACK_DESCRIPTIVE_ONLY"

    recent_windows = [by_start[start] for start in range(192, 256, 8)]
    recent_blocks: list[dict[str, object]] = []
    for window in recent_windows:
        entry: dict[str, object] = {
            "block": base.block_range(window),
            "K": window.k,
            "classification": window.routing_state,
        }
        if window is overall_best:
            entry["overall_K_maximum"] = True
        if window.qualifies:
            entry["green"] = True
        recent_blocks.append(entry)

    new_green_labels = [base.block_range(window) for window in new_green_windows]
    if new_green_labels:
        positive_scope = (
            f"The fixed r255 boundary adds GREEN block(s) "
            f"{', '.join(new_green_labels)} under the unchanged public "
            f"O1C0169 score. The overall best is "
            f"{base.block_range(overall_best)} at K={overall_best.k!r}."
        )
    else:
        positive_scope = (
            "The fixed r255 boundary adds two exact descriptive score blocks "
            f"and preserves {base.block_range(overall_best)} as the overall "
            f"K maximum at K={overall_best.k!r}."
        )

    last_receipt = trace.receipts[-1]
    last_ack = ack_objects[-1]
    statuses = [receipt.get("status") for receipt in trace.receipts]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "preserved_attempt_id": PRESERVED_ATTEMPT_ID,
        "recorded_at": last_ack.get("recorded_at"),
        "classification": classification,
        "pinned_parent": {
            "o1c0215_commit": O1C0215_COMMIT,
            "ledger_commit_before_this_capsule": parent_pin,
            "o1c0215_capsule_bytes": O1C0215_CAPSULE_BYTES,
            "o1c0215_capsule_sha256": O1C0215_CAPSULE_SHA256,
            "o1c0215_generator_sha256": O1C0215_GENERATOR_SHA256,
            "o1c0167_source_commit": O1C0167_SOURCE_COMMIT,
        },
        "boundary": {
            "first_receipt_sequence": 0,
            "last_receipt_sequence": LAST_SEQUENCE,
            "receipt_count": len(trace.receipts),
            "ack_count": len(ack_objects),
            "checkpoint_attempt_count": len(checkpoint_attempts),
            "native_pid_recorded_in_evidence": evidence["native_pid"],
            "same_solver_instance": True,
            "active_generation": 0,
            "status_counts": {
                "0": statuses.count(0),
                "10": statuses.count(10),
                "20": statuses.count(20),
            },
            "nonempty_core_count": 0,
            "nonnull_model_count": 0,
            "terminal_event": False,
        },
        "bounded_provenance": {
            "physical_stop_contract": (
                "The scanner stopped at LIVE receipt 255, ACK 255 and the "
                "closing brace of checkpoint attempt 255; no r256-or-later "
                "payload was read."
            ),
            "live_header_and_receipts_0_through_255": {
                "bytes": len(live_raw),
                "lines": len(live_lines),
                "sha256": base.sha256_bytes(live_raw),
            },
            "acks_0_through_255": {
                "bytes": len(ack_raw),
                "lines": len(ack_lines),
                "sha256": base.sha256_bytes(ack_raw),
            },
            "checkpoint_physical_prefix_through_attempt_255": {
                "bytes": checkpoint_prefix_bytes,
                "sha256": checkpoint_prefix_sha,
            },
            "checkpoint_projection_attempts_0_through_255": {
                "bytes": len(projection_raw),
                "record_count": 1,
                "attempt_count": len(checkpoint_attempts),
                "sha256": base.sha256_bytes(projection_raw),
            },
            "receipt_255": {
                "bytes": len(live_lines[-1]),
                "sha256": base.sha256_bytes(live_lines[-1]),
                "selector_generation": last_receipt.get("observed_selector_generation"),
            },
            "ack_255": {
                "bytes": len(ack_lines[-1]),
                "sha256": base.sha256_bytes(ack_lines[-1]),
                "recorded_at": last_ack.get("recorded_at"),
                "selector_generation_after": last_ack.get("selector_generation"),
            },
            "live_ack_checkpoint_parity": "PASS",
        },
        "baseline_r0_through_r7": {
            "P": base.fraction_text(baseline[0]),
            "D": base.fraction_text(baseline[1]),
            "W": base.fraction_text(baseline[2]),
        },
        "new_blocks_since_o1c0215": new_blocks,
        "trajectory": {
            "recent_blocks": recent_blocks,
            "green_blocks_through_r255": [
                base.block_range(window) for window in green_windows
            ],
            "green_block_count": len(green_windows),
            "new_green_blocks": new_green_labels,
            "best_K_block_through_r255": base.block_range(overall_best),
            "best_K_through_r255": overall_best.k,
            "new_overall_K_maximum_after_o1c0215": new_overall_maximum,
            "tail_adjacent_both_green_flags": {
                "r232_r247": by_start[232].qualifies and by_start[240].qualifies,
                "r240_r255": by_start[240].qualifies and by_start[248].qualifies,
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
                "FIXED_R255_TWO_BLOCK_UPDATE_UNDER_UNCHANGED_SCORE"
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
                "Receipt 255 remains status0 with no core or model. Score "
                "events remain descriptive and establish neither exact "
                "recovery, causal selector advantage nor a stop/switch gate."
            ),
            "positive_scope": positive_scope,
        },
        "next_action": {
            "live_run": PRESERVED_ATTEMPT_ID,
            "action": "Continue unchanged.",
            "next_fixed_boundary": 271,
            "blocks_to_score": ["r256..263", "r264..271"],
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


def capsule_summary(capsule: Mapping[str, Any], payload: bytes) -> dict[str, object]:
    provenance = capsule["bounded_provenance"]
    trajectory = capsule["trajectory"]
    return {
        "schema": capsule["schema"],
        "classification": capsule["classification"],
        "capsule_bytes": len(payload),
        "capsule_sha256": sha256_bytes(payload),
        "boundary": capsule["boundary"],
        "live": provenance["live_header_and_receipts_0_through_255"],
        "acks": provenance["acks_0_through_255"],
        "checkpoint_physical_prefix": provenance[
            "checkpoint_physical_prefix_through_attempt_255"
        ],
        "checkpoint_projection": provenance[
            "checkpoint_projection_attempts_0_through_255"
        ],
        "new_blocks": capsule["new_blocks_since_o1c0215"],
        "best_K_block": trajectory["best_K_block_through_r255"],
        "best_K": trajectory["best_K_through_r255"],
        "green_blocks": trajectory["green_blocks_through_r255"],
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--emit", action="store_true")
    mode.add_argument("--verify", type=Path, metavar="CAPSULE")
    mode.add_argument("--summary", action="store_true")
    mode.add_argument("--capture-boundary", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        if arguments.capture_boundary:
            print(
                json.dumps(
                    capture_summary(collect_boundary()),
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        capsule = build_capsule()
        base = load_base()
        payload = base.pretty_json(capsule)
        if arguments.verify is not None:
            path = arguments.verify.resolve()
            if (
                path != CAPSULE.resolve()
                or not path.is_file()
                or path.is_symlink()
                or path.read_bytes() != payload
            ):
                raise CapsuleError("capsule differs from bounded rebuild")
            print(
                json.dumps(
                    {
                        "verification": "PASS",
                        "path": str(path.relative_to(ROOT)),
                        "bytes": len(payload),
                        "sha256": sha256_bytes(payload),
                        "classification": capsule["classification"],
                    },
                    sort_keys=True,
                )
            )
        elif arguments.emit:
            sys.stdout.buffer.write(payload)
        else:
            print(
                json.dumps(
                    capsule_summary(capsule, payload),
                    indent=2,
                    sort_keys=True,
                )
            )
    except RequiredParentPin as exc:
        print(
            json.dumps(
                {"classification": "REQUIRED_PARENT_PIN", "error": str(exc)},
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 78
    except RequiredCheckpointPin as exc:
        print(
            json.dumps(
                {
                    "classification": "REQUIRED_R255_CHECKPOINT_PREFIX",
                    "error": str(exc),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 79
    except base_boundary_not_ready() as exc:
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


def base_boundary_not_ready() -> type[Exception]:
    """Resolve the committed exception type without importing it at definition."""
    return load_base().BoundaryNotReady


if __name__ == "__main__":
    raise SystemExit(main())
