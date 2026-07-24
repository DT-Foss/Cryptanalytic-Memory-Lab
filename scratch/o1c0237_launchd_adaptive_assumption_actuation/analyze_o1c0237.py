#!/usr/bin/env python3
"""Read-only matched analysis adapter for the O1C-0237 launchd retry."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from typing import Any, Mapping, Sequence, cast


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "scratch/o1c0236_adaptive_assumption_actuation"
SEALED_ANALYZER = SOURCE / "analyze_o1c0236.py"
CANONICAL_ANALYZER = (
    ROOT / "scratch/o1c0169_productive_compounding_score/analyze_o1c0169.py"
)
SEALED_ANALYZER_SHA256 = (
    "1d6a3db7302dafcd8e05f501641d56a7dd9594df74db65eccb1aa0d42e6bb906"
)
CANONICAL_ANALYZER_SHA256 = (
    "55e7f80b2a5b009c0f0a10855e0d84029aea07b9b02f3bb06581780d0260f72b"
)


def _require_source(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise RuntimeError(f"{label} is absent, unsafe, or not a regular file")
    observed = hashlib.sha256(path.read_bytes()).hexdigest()
    if observed != expected:
        raise RuntimeError(f"{label} hash differs: {observed}")


_require_source(SEALED_ANALYZER, SEALED_ANALYZER_SHA256, "sealed matched analyzer")
_require_source(
    CANONICAL_ANALYZER,
    CANONICAL_ANALYZER_SHA256,
    "canonical Fraction analyzer",
)
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

import analyze_o1c0236 as _base  # noqa: E402  # pyright: ignore[reportMissingImports]


SEALED = cast(Any, _base)
SCORING = SEALED.SCORING
AnalysisError = cast(type[RuntimeError], SEALED.AnalysisError)

CANDIDATE_LIVE = HERE / "runtime/O1C0237_ADAPTIVE_ASSUMPTION_LIVE.jsonl"
CANDIDATE_CHECKPOINT = (
    HERE / "runtime/O1C0237_ADAPTIVE_ASSUMPTION_CHECKPOINT.json"
)
CANDIDATE_ACKS = HERE / "runtime/O1C0237_ADAPTIVE_ASSUMPTION_ACKS.jsonl"
CONTROL_LIVE = (
    ROOT
    / "scratch/o1c0213_assumption_crossover_arm_preflight"
    / "runtime/O1C0213_ASSUMPTION_CROSSOVER_LIVE.jsonl"
)

ATTEMPT_ID = "O1C-0237"
CONTROL_ATTEMPT_ID = "O1C-0213"
SCHEMA = "o1c0237-read-only-matched-analysis-v1"
CHECKPOINT_SCHEMA = "o1c0236-adaptive-assumption-checkpoint-v1"
ACK_SCHEMA = "o1c0236-adaptive-selector-ack-v1"
CONTROL_LIVE_SHA256 = (
    "20b6494e8ce611bde205151728bdadf24cd1f0bc8924cd9d2d73308572d1fe8f"
)
CONTROL_PREFIX_PROJECTION_SHA256 = (
    "4d453b311671c8ade4f68ff6f15cdcbf14993d06a27c94f42a84fc8dc6a0ec9b"
)
CONTROL_PARITY_FIELDS = (
    "schema",
    "command_sequence",
    "previous_receipt_sequence",
    "policy_label",
    "context_label",
    "phase",
    "attempted_count",
    "mask_attempt_ordinal",
    "retry_of_sequence",
    "parent_id",
    "child_index",
    "depth",
    "expected_selector_generation",
    "expected_selector_order_sha256",
    "observed_selector_generation",
    "observed_selector_order_sha256",
    "selector_reload_status",
    "assumption_order_source",
    "assumption_order_sha256",
    "assumption_count",
    "active_generation_before",
    "active_generation_after",
    "active_mask_before_hex",
    "attempted_drop_mask_hex",
    "query_mask_hex",
    "query_width",
    "status",
    "result_core_mask_hex",
    "result_core_width",
    "active_mask_after_hex",
    "active_width_after",
    "adopted_core",
    "delta_conflicts",
    "delta_decisions",
    "delta_propagations",
    "cumulative_conflicts",
    "cumulative_decisions",
    "cumulative_propagations",
    "key_model_hex",
    "public_verification_required",
)
COMPARISON_START = 192
MAX_BYTES = 16 * 1024 * 1024
MAX_LINES = 514
CAPTURE_ATTEMPTS = 4


@dataclass(frozen=True, slots=True)
class Snapshot:
    candidate_path: Path
    checkpoint_path: Path
    control_path: Path
    acks_path: Path
    candidate: bytes
    checkpoint: bytes
    control: bytes
    acks: bytes
    attempt_count: int
    source_checkpoint_attempt_count: int
    candidate_source_bytes: int
    candidate_source_sha256: str
    candidate_available: int
    candidate_tail_bytes: int
    ack_source_bytes: int
    ack_source_sha256: str
    ack_available: int
    ack_tail_bytes: int
    footer_copied: bool


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def object_(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AnalysisError(f"{label} is not a JSON object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AnalysisError(f"{label} is not a nonnegative integer")
    return value


def _read(path: Path, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError(f"{label} is absent, a symlink, or not a file: {path}")
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise AnalysisError(f"{label} exceeds the bounded read limit")
    return raw


def _complete_lines(
    raw: bytes,
    label: str,
    *,
    tolerate_tail: bool,
) -> tuple[tuple[bytes, ...], int]:
    end = raw.rfind(b"\n")
    complete = raw[: end + 1] if end >= 0 else b""
    tail = raw[end + 1 :]
    if tail and not tolerate_tail:
        raise AnalysisError(f"{label} has an incomplete final line")
    lines = tuple(complete.splitlines(keepends=True))
    if len(lines) > MAX_LINES or any(len(line) > 1 << 20 for line in lines):
        raise AnalysisError(f"{label} exceeds the bounded line limit")
    return lines, len(tail)


def _row(raw: bytes, label: str) -> Mapping[str, Any]:
    try:
        return object_(json.loads(raw), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AnalysisError(f"{label} is not JSON") from exc


def _checkpoint(raw: bytes) -> Mapping[str, Any]:
    if not raw or not raw.endswith(b"\n"):
        raise AnalysisError("candidate checkpoint is empty or incomplete")
    checkpoint = _row(raw, "candidate checkpoint")
    if checkpoint.get("schema") != CHECKPOINT_SCHEMA:
        raise AnalysisError("candidate checkpoint sealed schema differs")
    if checkpoint.get("attempt_id") != ATTEMPT_ID:
        raise AnalysisError("candidate checkpoint attempt ID is not O1C-0237")
    if (
        checkpoint.get("bounded_checkpoint") is not True
        or checkpoint.get("target_or_reveal_consumed") is not False
    ):
        raise AnalysisError("candidate checkpoint safety boundary differs")
    return checkpoint


def _build_snapshot(
    candidate_live: Path,
    candidate_checkpoint: Path,
    control_live: Path,
    candidate_acks: Path,
    checkpoint_raw: bytes,
    candidate_raw: bytes,
    control_raw: bytes,
    ack_raw: bytes,
) -> Snapshot:
    checkpoint = _checkpoint(checkpoint_raw)
    count = integer(checkpoint.get("attempt_count"), "checkpoint attempt_count")
    if count > 512:
        raise AnalysisError("candidate checkpoint exceeds the 512-query budget")

    candidate_lines, candidate_tail = _complete_lines(
        candidate_raw,
        "candidate live",
        tolerate_tail=True,
    )
    ack_lines, ack_tail = _complete_lines(
        ack_raw,
        "candidate ACKs",
        tolerate_tail=True,
    )
    if not candidate_lines:
        raise AnalysisError("candidate live has no complete header")
    header = _row(candidate_lines[0], "candidate header")
    if not str(header.get("schema", "")).endswith("-header-v1"):
        raise AnalysisError("candidate first row is not a supported header")
    body = list(candidate_lines[1:])
    footer: bytes | None = None
    if body and str(_row(body[-1], "candidate final row").get("schema", "")).endswith(
        "-footer-v1"
    ):
        footer = body.pop()
    if len(body) < count or len(ack_lines) < count:
        raise AnalysisError("fewer complete receipt/ACK rows than checkpoint attempts")
    if len(body) > 512 or len(ack_lines) > 512:
        raise AnalysisError("candidate receipt/ACK log exceeds the query budget")

    selected_acks = tuple(
        _row(line, f"candidate ACK row {index}")
        for index, line in enumerate(ack_lines[:count])
    )
    selected_receipts = tuple(
        _row(line, f"candidate receipt row {index}")
        for index, line in enumerate(body[:count])
    )
    native_pid = integer(header.get("native_pid"), "candidate header native PID")
    if checkpoint.get("native_pid") != native_pid or any(
        receipt.get("native_pid") != native_pid for receipt in selected_receipts
    ):
        raise AnalysisError("candidate header/receipt/checkpoint native PID differs")
    if footer is not None and _row(footer, "candidate footer").get(
        "native_pid"
    ) != native_pid:
        raise AnalysisError("candidate footer native PID differs")
    footer_copied = footer is not None and len(body) == count
    selected_candidate = (
        candidate_lines[0]
        + b"".join(body[:count])
        + (footer if footer_copied and footer is not None else b"")
    )
    selected_ack_bytes = b"".join(ack_lines[:count])

    if count:
        last_attempt = object_(
            checkpoint.get("last_attempt"),
            "checkpoint last_attempt",
        )
        last_receipt = selected_receipts[-1]
        receipt_fields = {
            "sequence": "command_sequence",
            "status": "status",
            "query_mask_hex": "query_mask_hex",
            "query_width": "query_width",
            "assumption_order_source": "assumption_order_source",
            "assumption_order_sha256": "assumption_order_sha256",
            "assumption_count": "assumption_count",
            "delta_conflicts": "delta_conflicts",
            "delta_decisions": "delta_decisions",
            "delta_propagations": "delta_propagations",
            "cumulative_conflicts": "cumulative_conflicts",
            "cumulative_decisions": "cumulative_decisions",
            "cumulative_propagations": "cumulative_propagations",
        }
        differing = [
            checkpoint_field
            for checkpoint_field, receipt_field in receipt_fields.items()
            if last_attempt.get(checkpoint_field)
            != last_receipt.get(receipt_field)
        ]
        if differing:
            raise AnalysisError(
                "checkpoint last attempt differs from its durable receipt: "
                + ", ".join(differing)
            )
        last_ack = selected_acks[-1]
        if (
            last_attempt.get("sequence") != count - 1
            or last_attempt.get("selector_ack") != last_ack
            or checkpoint.get("selector_generation")
            != last_ack.get("selector_generation")
            or checkpoint.get("selector_order_sha256")
            != last_ack.get("selector_order_sha256")
        ):
            raise AnalysisError("checkpoint boundary does not match its durable ACK")
    return Snapshot(
        candidate_path=candidate_live,
        checkpoint_path=candidate_checkpoint,
        control_path=control_live,
        acks_path=candidate_acks,
        candidate=selected_candidate,
        checkpoint=checkpoint_raw,
        control=control_raw,
        acks=selected_ack_bytes,
        attempt_count=count,
        source_checkpoint_attempt_count=count,
        candidate_source_bytes=len(candidate_raw),
        candidate_source_sha256=sha256_bytes(candidate_raw),
        candidate_available=len(body),
        candidate_tail_bytes=candidate_tail,
        ack_source_bytes=len(ack_raw),
        ack_source_sha256=sha256_bytes(ack_raw),
        ack_available=len(ack_lines),
        ack_tail_bytes=ack_tail,
        footer_copied=footer_copied,
    )


def capture_snapshot(
    candidate_live: Path = CANDIDATE_LIVE,
    candidate_checkpoint: Path = CANDIDATE_CHECKPOINT,
    control_live: Path = CONTROL_LIVE,
    candidate_acks: Path = CANDIDATE_ACKS,
) -> Snapshot:
    control = _read(control_live, "O1C0213 control live")
    _complete_lines(control, "O1C0213 control live", tolerate_tail=False)
    failure: RuntimeError | None = None
    for _attempt in range(CAPTURE_ATTEMPTS):
        before = _read(candidate_checkpoint, "candidate checkpoint")
        candidate = _read(candidate_live, "O1C0237 candidate live")
        acks = _read(candidate_acks, "O1C0237 candidate ACKs")
        after = _read(candidate_checkpoint, "candidate checkpoint")
        if before != after:
            failure = AnalysisError("checkpoint changed during snapshot capture")
            continue
        try:
            return _build_snapshot(
                candidate_live,
                candidate_checkpoint,
                control_live,
                candidate_acks,
                after,
                candidate,
                control,
                acks,
            )
        except AnalysisError as exc:
            failure = exc
            if "fewer complete" not in str(exc):
                raise
    if failure is None:
        failure = AnalysisError("bounded snapshot capture failed")
    raise failure


def retrospective_fixed_prefix(snapshot: Snapshot, receipt_count: int) -> Snapshot:
    receipt_count = integer(receipt_count, "retrospective receipt count")
    if (
        receipt_count < 200
        or receipt_count > 512
        or (receipt_count - COMPARISON_START) % 8 != 0
    ):
        raise AnalysisError(
            "retrospective receipt count is not an r199-or-later fixed block boundary"
        )
    if receipt_count > snapshot.source_checkpoint_attempt_count:
        raise AnalysisError(
            "retrospective boundary is later than the authenticated checkpoint"
        )
    if receipt_count == snapshot.source_checkpoint_attempt_count:
        return snapshot

    candidate_lines, candidate_tail = _complete_lines(
        snapshot.candidate,
        "authenticated candidate snapshot",
        tolerate_tail=False,
    )
    ack_lines, ack_tail = _complete_lines(
        snapshot.acks,
        "authenticated ACK snapshot",
        tolerate_tail=False,
    )
    if candidate_tail or ack_tail:
        raise AnalysisError("authenticated snapshot has an incomplete line")
    candidate_body = list(candidate_lines[1:])
    if candidate_body and str(
        _row(candidate_body[-1], "authenticated candidate final row").get(
            "schema",
            "",
        )
    ).endswith("-footer-v1"):
        candidate_body.pop()
    if (
        len(candidate_body) != snapshot.source_checkpoint_attempt_count
        or len(ack_lines) != snapshot.source_checkpoint_attempt_count
    ):
        raise AnalysisError("authenticated snapshot row count differs")
    return replace(
        snapshot,
        candidate=candidate_lines[0] + b"".join(candidate_body[:receipt_count]),
        acks=b"".join(ack_lines[:receipt_count]),
        attempt_count=receipt_count,
        footer_copied=False,
    )


def _provenance(path: Path, raw: bytes) -> dict[str, object]:
    return {"path": str(path), "bytes": len(raw), "sha256": sha256_bytes(raw)}


def _receipts(raw: bytes, label: str) -> tuple[Mapping[str, Any], ...]:
    lines, tail = _complete_lines(raw, label, tolerate_tail=False)
    if tail or len(lines) < 2:
        raise AnalysisError(f"{label} has no complete receipt")
    body = list(lines[1:])
    if str(_row(body[-1], f"{label} final row").get("schema", "")).endswith(
        "-footer-v1"
    ):
        body.pop()
    return tuple(
        _row(line, f"{label} receipt r{sequence}")
        for sequence, line in enumerate(body)
    )


def pre_adaptive_parity(snapshot: Snapshot) -> dict[str, object]:
    candidate = _receipts(snapshot.candidate, "candidate snapshot")
    control = _receipts(snapshot.control, "control snapshot")
    compared_count = min(snapshot.attempt_count, 200)
    if len(candidate) != snapshot.attempt_count or len(control) < 200:
        raise AnalysisError("pre-adaptive parity receipt horizon differs")
    checkpoint = _checkpoint(snapshot.checkpoint)
    checkpoint_parity = object_(
        checkpoint.get("pre_adaptive_control"),
        "checkpoint pre_adaptive_control",
    )
    if (
        checkpoint_parity.get("required_count") != 200
        or checkpoint_parity.get("matched_count") != compared_count
    ):
        raise AnalysisError("checkpoint pre-adaptive parity count differs")

    candidate_projection: list[dict[str, object]] = []
    control_projection: list[dict[str, object]] = []
    for sequence in range(compared_count):
        candidate_row = candidate[sequence]
        control_row = control[sequence]
        missing = [
            field
            for field in CONTROL_PARITY_FIELDS
            if field not in candidate_row or field not in control_row
        ]
        if missing:
            raise AnalysisError(
                f"pre-adaptive r{sequence} omits parity fields: "
                + ", ".join(missing)
            )
        candidate_document = {
            field: candidate_row[field] for field in CONTROL_PARITY_FIELDS
        }
        control_document = {
            field: control_row[field] for field in CONTROL_PARITY_FIELDS
        }
        differing = [
            field
            for field in CONTROL_PARITY_FIELDS
            if candidate_document[field] != control_document[field]
        ]
        if differing:
            raise AnalysisError(
                f"pre-adaptive parity differs at r{sequence}: "
                + ", ".join(differing)
            )
        candidate_projection.append(candidate_document)
        control_projection.append(control_document)

    full_control_projection = [
        {field: row[field] for field in CONTROL_PARITY_FIELDS}
        for row in control[:200]
    ]
    full_projection_sha = sha256_bytes(SCORING.canonical(full_control_projection))
    if checkpoint_parity.get("projection_sha256") != full_projection_sha:
        raise AnalysisError("checkpoint/control full-prefix projection SHA differs")
    if snapshot.control_path.resolve() == CONTROL_LIVE.resolve() and (
        sha256_bytes(snapshot.control) != CONTROL_LIVE_SHA256
        or full_projection_sha != CONTROL_PREFIX_PROJECTION_SHA256
    ):
        raise AnalysisError("committed O1C-0213 control identity differs")
    return {
        "required_receipts": 200,
        "compared_receipts": compared_count,
        "fields_per_receipt": len(CONTROL_PARITY_FIELDS),
        "exact_equalities": compared_count * len(CONTROL_PARITY_FIELDS),
        "mismatch_count": 0,
        "candidate_prefix_projection_sha256": sha256_bytes(
            SCORING.canonical(candidate_projection)
        ),
        "control_prefix_projection_sha256": sha256_bytes(
            SCORING.canonical(control_projection)
        ),
        "committed_full_prefix_projection_sha256": full_projection_sha,
        "checkpoint_matched_count": checkpoint_parity["matched_count"],
        "complete": compared_count == 200,
    }


def _adapt(sealed: Mapping[str, object], snapshot: Snapshot) -> dict[str, object]:
    analysis = dict(sealed)
    retrospective = (
        snapshot.attempt_count != snapshot.source_checkpoint_attempt_count
    )
    analysis.update(
        {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "control_attempt_id": CONTROL_ATTEMPT_ID,
            "analyzed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
    )
    provenance = dict(object_(analysis.get("provenance"), "provenance"))
    provenance.update(
        {
            "candidate_live": _provenance(
                snapshot.candidate_path,
                snapshot.candidate,
            ),
            "candidate_checkpoint": _provenance(
                snapshot.checkpoint_path,
                snapshot.checkpoint,
            ),
            "candidate_acks": _provenance(snapshot.acks_path, snapshot.acks),
            "control_live": _provenance(snapshot.control_path, snapshot.control),
            "sealed_matched_analyzer_source": _provenance(
                SEALED_ANALYZER,
                _read(SEALED_ANALYZER, "sealed analyzer"),
            ),
            "adapter_source": _provenance(
                Path(__file__).resolve(),
                _read(Path(__file__).resolve(), "O1C0237 analyzer adapter"),
            ),
        }
    )
    analysis["provenance"] = provenance
    if retrospective:
        analysis["candidate_policy_state"] = {
            "available_at_selected_boundary": False,
            "reason": (
                "the durable checkpoint is later than the selected retrospective "
                "prefix"
            ),
            "source_checkpoint_attempt_count": (
                snapshot.source_checkpoint_attempt_count
            ),
            "not_used_for_scoring_or_actuation_proof": True,
        }
    analysis["bounded_snapshot"] = {
        "mode": (
            "authenticated-retrospective-fixed-prefix"
            if retrospective
            else "copied-checkpoint-boundary-complete-lines"
        ),
        "checkpoint_attempt_count": snapshot.source_checkpoint_attempt_count,
        "selected_receipt_count": snapshot.attempt_count,
        "selected_last_sequence": snapshot.attempt_count - 1,
        "retrospective_prefix": retrospective,
        "candidate_source_bytes_read": snapshot.candidate_source_bytes,
        "candidate_source_sha256": snapshot.candidate_source_sha256,
        "candidate_complete_receipts_available": snapshot.candidate_available,
        "candidate_receipts_selected": snapshot.attempt_count,
        "candidate_receipts_excluded_after_selected_boundary": (
            snapshot.candidate_available - snapshot.attempt_count
        ),
        "candidate_receipts_excluded_after_checkpoint": (
            snapshot.candidate_available
            - snapshot.source_checkpoint_attempt_count
        ),
        "candidate_selected_prefix_bytes": len(snapshot.candidate),
        "candidate_selected_prefix_sha256": sha256_bytes(snapshot.candidate),
        "candidate_selected_bytes_are_exact_source_prefix": True,
        "candidate_bytes_excluded_after_selected_prefix": (
            snapshot.candidate_source_bytes - len(snapshot.candidate)
        ),
        "candidate_trailing_incomplete_bytes_excluded": (
            snapshot.candidate_tail_bytes
        ),
        "ack_source_bytes_read": snapshot.ack_source_bytes,
        "ack_source_sha256": snapshot.ack_source_sha256,
        "ack_complete_rows_available": snapshot.ack_available,
        "ack_rows_selected": snapshot.attempt_count,
        "ack_rows_excluded_after_selected_boundary": (
            snapshot.ack_available - snapshot.attempt_count
        ),
        "ack_rows_excluded_after_checkpoint": (
            snapshot.ack_available - snapshot.source_checkpoint_attempt_count
        ),
        "ack_selected_prefix_bytes": len(snapshot.acks),
        "ack_selected_prefix_sha256": sha256_bytes(snapshot.acks),
        "ack_selected_bytes_are_exact_source_prefix": True,
        "ack_bytes_excluded_after_selected_prefix": (
            snapshot.ack_source_bytes - len(snapshot.acks)
        ),
        "ack_trailing_incomplete_bytes_excluded": snapshot.ack_tail_bytes,
        "candidate_footer_copied": snapshot.footer_copied,
        "post_boundary_candidate_bytes_supplied_to_sealed_analyzer": 0,
        "post_boundary_ack_bytes_supplied_to_sealed_analyzer": 0,
        "sealed_checkpoint_projection_fields": (
            ["attempt_count"] if retrospective else []
        ),
        "sealed_checkpoint_projection_persisted": False,
        "later_checkpoint_policy_state_included_in_result": not retrospective,
        "runtime_files_written": False,
        "process_signals_sent": False,
        "target_or_reveal_read": False,
    }
    analysis["pre_adaptive_control_parity"] = pre_adaptive_parity(snapshot)

    actuation = dict(
        object_(analysis.get("assumption_actuation"), "assumption actuation")
    )
    links = cast(list[dict[str, object]], actuation["selector_native_links"])
    for link in links:
        link["publication_durability_chain_complete"] = True
        link["actuation_proof_complete"] = True
    actuation["completed_actuation_proof_count"] = len(links)
    raw_pending = actuation.get("pending_next_actuation")
    if raw_pending is None:
        pending = None
    else:
        pending = dict(object_(raw_pending, "pending publication"))
        if pending.pop("durability_chain_complete", None) is not True:
            raise AnalysisError("pending publication durability differs")
        selector_pending = integer(pending.get("sequence"), "pending sequence") >= 192
        pending.update(
            {
                "publication_durability_chain_complete": True,
                "native_receipt_observation_pending": not retrospective,
                "native_receipt_observation_pending_at_selected_boundary": True,
                "later_native_receipt_observation_out_of_scope": retrospective,
                "selector_assumption_actuation_pending": selector_pending,
                "actuation_proof_complete": False,
            }
        )
    actuation["pending_next_publication"] = pending
    actuation["pending_next_actuation"] = (
        dict(pending)
        if pending is not None
        and pending["selector_assumption_actuation_pending"] is True
        else None
    )
    analysis["assumption_actuation"] = actuation
    return analysis


def build_analysis(
    candidate_live: Path = CANDIDATE_LIVE,
    candidate_checkpoint: Path = CANDIDATE_CHECKPOINT,
    control_live: Path = CONTROL_LIVE,
    candidate_acks: Path = CANDIDATE_ACKS,
    *,
    retrospective_receipts: int | None = None,
) -> dict[str, object]:
    snapshot = capture_snapshot(
        candidate_live,
        candidate_checkpoint,
        control_live,
        candidate_acks,
    )
    if retrospective_receipts is not None:
        snapshot = retrospective_fixed_prefix(snapshot, retrospective_receipts)
    checkpoint_for_sealed = snapshot.checkpoint
    if snapshot.attempt_count != snapshot.source_checkpoint_attempt_count:
        projected_checkpoint = dict(_checkpoint(snapshot.checkpoint))
        projected_checkpoint["attempt_count"] = snapshot.attempt_count
        checkpoint_for_sealed = SCORING.canonical(projected_checkpoint) + b"\n"
    with tempfile.TemporaryDirectory(prefix="o1c0237-analysis-") as raw:
        directory = Path(raw)
        paths = tuple(
            directory / name
            for name in ("candidate.jsonl", "checkpoint.json", "control.jsonl", "acks.jsonl")
        )
        for path, payload in zip(
            paths,
            (
                snapshot.candidate,
                checkpoint_for_sealed,
                snapshot.control,
                snapshot.acks,
            ),
            strict=True,
        ):
            path.write_bytes(payload)
        sealed = cast(
            Mapping[str, object],
            SEALED.build_analysis(paths[0], paths[1], paths[2], paths[3]),
        )
    return _adapt(sealed, snapshot)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-live", type=Path, default=CANDIDATE_LIVE)
    parser.add_argument(
        "--candidate-checkpoint",
        type=Path,
        default=CANDIDATE_CHECKPOINT,
    )
    parser.add_argument("--candidate-acks", type=Path, default=CANDIDATE_ACKS)
    parser.add_argument("--control-live", type=Path, default=CONTROL_LIVE)
    boundary = parser.add_mutually_exclusive_group()
    boundary.add_argument("--require-receipts", type=int)
    boundary.add_argument("--retrospective-prefix-receipts", type=int)
    parser.add_argument("--output", type=Path)
    return parser.parse_args(argv)


def write_output(path: Path, encoded: bytes) -> None:
    resolved = path.resolve(strict=False)
    if resolved.is_relative_to((HERE / "runtime").resolve()) or path.suffix != ".json":
        raise AnalysisError("analysis output must be JSON outside the live runtime")
    SEALED.atomic_create(path, encoded)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        analysis = build_analysis(
            arguments.candidate_live,
            arguments.candidate_checkpoint,
            arguments.control_live,
            arguments.candidate_acks,
            retrospective_receipts=arguments.retrospective_prefix_receipts,
        )
        if (
            arguments.require_receipts is not None
            and object_(analysis.get("candidate_endpoint"), "candidate endpoint").get(
                "receipt_count"
            )
            != arguments.require_receipts
        ):
            raise AnalysisError("candidate receipt count differs from fixed boundary")
        encoded = SCORING.canonical(analysis) + b"\n"
        if arguments.output is not None:
            write_output(arguments.output, encoded)
    except (AnalysisError, OSError, ValueError, TypeError) as exc:
        error = {
            "error": "O1C0237_READ_ONLY_ANALYSIS_REFUSED",
            "detail": str(exc),
            "runtime_files_written": False,
            "target_or_reveal_read": False,
        }
        print(SCORING.canonical(error).decode("ascii"), file=sys.stderr)
        return 2
    print(encoded.decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
