#!/usr/bin/env python3
"""Read-only matched analysis for the O1C-0236 adaptive assumption arm."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import sys
import tempfile
from types import ModuleType
from typing import Any, Mapping, Protocol, Sequence, cast


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CANONICAL_ANALYZER = (
    ROOT / "scratch/o1c0169_productive_compounding_score/analyze_o1c0169.py"
)
CANDIDATE_LIVE = HERE / "runtime/O1C0236_ADAPTIVE_ASSUMPTION_LIVE.jsonl"
CANDIDATE_CHECKPOINT = (
    HERE / "runtime/O1C0236_ADAPTIVE_ASSUMPTION_CHECKPOINT.json"
)
CANDIDATE_ACKS = HERE / "runtime/O1C0236_ADAPTIVE_ASSUMPTION_ACKS.jsonl"
CONTROL_LIVE = (
    ROOT
    / "scratch/o1c0213_assumption_crossover_arm_preflight"
    / "runtime/O1C0213_ASSUMPTION_CROSSOVER_LIVE.jsonl"
)

SCHEMA = "o1c0236-read-only-matched-analysis-v1"
BLOCK_SIZE = 8
COMPARISON_START = 192
TERMINAL_SEQUENCE = 511
ROUTES = ("GREEN", "STRUCTURAL_GREEN_COST_CONTENDED", "NOT_GREEN")

CONTRACT_FIELDS = (
    "schema",
    "cadical_version",
    "variables",
    "key_variables",
    "conflict_limit_per_query",
    "query_limit",
    "seed",
    "assumption_feed_mode",
    "assumption_crossover_sequence",
    "candidate_hex",
    "initial_mask_hex",
    "initial_width",
    "active_generation",
    "feed_order_sha256",
    "initial_selector_generation",
    "initial_selector_order_sha256",
    "injected_clause_sha256",
    "command_schema",
    "receipt_schema",
    "target_or_reveal_consumed",
    "scientific_timeout",
)


class AnalysisError(RuntimeError):
    """The read-only input is incomplete, malformed, or contract-incompatible."""


class ScoreLike(Protocol):
    sequence_start: int
    sequence_end: int
    score_squared: Fraction
    routing_state: str

    def document(self) -> dict[str, object]: ...


class ScoringModule(Protocol):
    def raw_window_medians(
        self,
        receipts: Sequence[Mapping[str, Any]],
        start: int,
    ) -> tuple[Fraction, Fraction, Fraction]: ...

    def window_score(
        self,
        receipts: Sequence[Mapping[str, Any]],
        start: int,
        baseline: tuple[Fraction, Fraction, Fraction],
    ) -> ScoreLike: ...

    def canonical(self, value: object) -> bytes: ...


@dataclass(frozen=True, slots=True)
class Trace:
    path: Path
    raw: bytes
    sha256: str
    header: Mapping[str, Any]
    receipts: tuple[Mapping[str, Any], ...]
    footer: Mapping[str, Any] | None


@dataclass(frozen=True, slots=True)
class AckTrace:
    path: Path
    raw: bytes
    sha256: str
    rows: tuple[Mapping[str, Any], ...]


def _load_scoring_module(path: Path = CANONICAL_ANALYZER) -> ScoringModule:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError(f"canonical scoring module is absent or unsafe: {path}")
    name = "_o1c0236_canonical_o1c0169_scoring"
    specification = importlib.util.spec_from_file_location(name, path)
    if specification is None or specification.loader is None:
        raise AnalysisError(f"cannot load canonical scoring module: {path}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    try:
        specification.loader.exec_module(module)
    except Exception:
        sys.modules.pop(name, None)
        raise
    return cast(ScoringModule, cast(ModuleType, module))


SCORING = _load_scoring_module()


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def object_(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AnalysisError(f"{label} is not a JSON object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise AnalysisError(f"{label} is not an integer >= {minimum}")
    return value


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def _read_regular(path: Path, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError(f"{label} is absent, a symlink, or not a file: {path}")
    return path.read_bytes()


def load_trace(path: Path, label: str) -> Trace:
    raw = _read_regular(path, label)
    if not raw or not raw.endswith(b"\n"):
        raise AnalysisError(f"{label} is empty or has an incomplete final row")
    rows: list[Mapping[str, Any]] = []
    for index, line in enumerate(raw.splitlines()):
        try:
            rows.append(object_(json.loads(line), f"{label} row {index}"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise AnalysisError(f"{label} row {index} is not JSON") from exc
    if len(rows) < 2:
        raise AnalysisError(f"{label} has no receipt")
    header = rows[0]
    if not str(header.get("schema", "")).endswith("-header-v1"):
        raise AnalysisError(f"{label} first row is not a supported header")
    footer: Mapping[str, Any] | None = None
    body = rows[1:]
    if str(body[-1].get("schema", "")).endswith("-footer-v1"):
        footer = body.pop()
    receipts = tuple(body)
    validate_receipts(header, receipts, footer, label)
    return Trace(path, raw, sha256_bytes(raw), header, receipts, footer)


def sha256_text(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise AnalysisError(f"{label} is not a lowercase SHA-256")
    return value


def load_acks(
    path: Path,
    *,
    expected_count: int,
    initial_generation: int,
) -> AckTrace:
    raw = _read_regular(path, "candidate selector ACKs")
    if not raw or not raw.endswith(b"\n"):
        raise AnalysisError("candidate selector ACKs are empty or have a partial row")
    rows: list[Mapping[str, Any]] = []
    for index, line in enumerate(raw.splitlines()):
        try:
            rows.append(object_(json.loads(line), f"candidate ACK row {index}"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise AnalysisError(f"candidate ACK row {index} is not JSON") from exc
    if len(rows) != expected_count:
        raise AnalysisError(
            "candidate ACK and receipt counts differ at the analysis boundary"
        )
    previous_generation = initial_generation
    for sequence, row in enumerate(rows):
        if row.get("schema") != "o1c0236-adaptive-selector-ack-v1":
            raise AnalysisError(f"candidate ACK r{sequence} schema differs")
        if integer(row.get("receipt_sequence"), f"ACK r{sequence} receipt sequence") != sequence:
            raise AnalysisError(f"candidate ACK sequence is gapped at r{sequence}")
        generation = integer(
            row.get("selector_generation"),
            f"ACK r{sequence} selector generation",
            1,
        )
        if generation != previous_generation + 1:
            raise AnalysisError(f"candidate ACK generation is gapped at r{sequence}")
        previous_generation = generation
        full_hash = sha256_text(
            row.get("selector_order_sha256"),
            f"ACK r{sequence} selector order hash",
        )
        sha256_text(
            row.get("selector_query_order_sha256"),
            f"ACK r{sequence} query order hash",
        )
        if integer(
            row.get("selector_query_order_count"),
            f"ACK r{sequence} query order count",
        ) != 238:
            raise AnalysisError(f"candidate ACK r{sequence} query order count differs")
        for field in (
            "order_fsynced_before_metadata",
            "metadata_fsynced_before_controller_ack",
            "ack_fsynced_before_next_command",
        ):
            if row.get(field) is not True:
                raise AnalysisError(f"candidate ACK r{sequence} {field} is not true")
        terminal_status = row.get("terminal_status")
        publish_for = row.get("publish_for_sequence")
        if publish_for is not None:
            if (
                integer(publish_for, f"ACK r{sequence} publish sequence")
                != sequence + 1
                or sequence >= TERMINAL_SEQUENCE
                or terminal_status is not None
            ):
                raise AnalysisError(f"candidate ACK r{sequence} publication differs")
        elif sequence < TERMINAL_SEQUENCE and terminal_status not in (10, 20):
            raise AnalysisError(
                f"candidate ACK r{sequence} omitted a nonterminal publication"
            )
        ingest = object_(row.get("controller_ingest"), f"ACK r{sequence} ingest")
        if (
            ingest.get("receipt_ingested") is not True
            or ingest.get("receipt_sequence") != sequence
            or ingest.get("publish_for_sequence") != publish_for
            or ingest.get("terminal_status") != terminal_status
            or ingest.get("selector_generation") != generation
            or ingest.get("selector_order_sha256") != full_hash
            or ingest.get("previous_selector_generation") != generation - 1
            or not isinstance(ingest.get("order_changed"), bool)
        ):
            raise AnalysisError(f"candidate ACK r{sequence} ingest contract differs")
    return AckTrace(path, raw, sha256_bytes(raw), tuple(rows))


def validate_receipts(
    header: Mapping[str, Any],
    receipts: Sequence[Mapping[str, Any]],
    footer: Mapping[str, Any] | None,
    label: str,
) -> None:
    if not receipts:
        raise AnalysisError(f"{label} has no receipt")
    if len(receipts) > TERMINAL_SEQUENCE + 1:
        raise AnalysisError(f"{label} exceeds the frozen 512-query budget")
    if header.get("target_or_reveal_consumed") is not False:
        raise AnalysisError(f"{label} consumed target or reveal information")
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    terminal_seen = False
    for sequence, receipt in enumerate(receipts):
        if not str(receipt.get("schema", "")).endswith("-receipt-v1"):
            raise AnalysisError(f"{label} r{sequence} has an unsupported schema")
        if integer(receipt.get("command_sequence"), f"{label} r{sequence} sequence") != sequence:
            raise AnalysisError(f"{label} receipt sequence is gapped at r{sequence}")
        previous = receipt.get("previous_receipt_sequence")
        if previous != (None if sequence == 0 else sequence - 1):
            raise AnalysisError(f"{label} r{sequence} previous sequence differs")
        status = integer(receipt.get("status"), f"{label} r{sequence} status")
        if status not in (0, 10, 20):
            raise AnalysisError(f"{label} r{sequence} has unsupported status {status}")
        if terminal_seen:
            raise AnalysisError(f"{label} has a receipt after a terminal result")
        terminal_seen = status in (10, 20)
        for stem in cumulative:
            delta = integer(
                receipt.get(f"delta_{stem}"),
                f"{label} r{sequence} delta_{stem}",
                1,
            )
            cumulative[stem] += delta
            observed = integer(
                receipt.get(f"cumulative_{stem}"),
                f"{label} r{sequence} cumulative_{stem}",
                1,
            )
            if observed != cumulative[stem]:
                raise AnalysisError(
                    f"{label} r{sequence} cumulative_{stem} is inconsistent"
                )
        integer(
            receipt.get("wall_microseconds"),
            f"{label} r{sequence} wall_microseconds",
            1,
        )
        integer(
            receipt.get("observed_selector_generation"),
            f"{label} r{sequence} selector generation",
        )
    if terminal_seen and receipts[-1].get("status") not in (10, 20):
        raise AnalysisError(f"{label} terminal receipt is not last")
    if footer is not None:
        query_count = integer(footer.get("query_count"), f"{label} footer query_count")
        if query_count != len(receipts):
            raise AnalysisError(f"{label} footer query_count differs")
        for stem, total in cumulative.items():
            footer_key = f"total_{stem}"
            if integer(footer.get(footer_key), f"{label} footer {footer_key}") != total:
                raise AnalysisError(f"{label} footer {footer_key} differs")


def validate_matched_contract(candidate: Trace, control: Trace) -> None:
    differences = [
        field
        for field in CONTRACT_FIELDS
        if candidate.header.get(field) != control.header.get(field)
    ]
    if differences:
        raise AnalysisError(
            "candidate/control scientific contract differs: " + ", ".join(differences)
        )


def load_checkpoint(
    path: Path,
    candidate_receipt_count: int,
    *,
    snapshot: bytes | None = None,
) -> Mapping[str, Any]:
    raw = (
        _read_regular(path, "candidate checkpoint")
        if snapshot is None
        else snapshot
    )
    try:
        checkpoint = object_(json.loads(raw), "candidate checkpoint")
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AnalysisError("candidate checkpoint is not JSON") from exc
    attempt_count = integer(
        checkpoint.get("attempt_count"), "candidate checkpoint attempt_count"
    )
    if attempt_count != candidate_receipt_count:
        raise AnalysisError(
            "candidate checkpoint and live trace are not at one atomic boundary"
        )
    if checkpoint.get("target_or_reveal_consumed") is not False:
        raise AnalysisError("candidate checkpoint consumed target or reveal information")
    return checkpoint


def policy_state_document(checkpoint: Mapping[str, Any]) -> dict[str, object]:
    state = object_(checkpoint.get("policy_state"), "checkpoint policy_state")
    carriers_raw = state.get("carriers")
    if not isinstance(carriers_raw, list):
        raise AnalysisError("checkpoint policy carriers are not a list")
    carriers = [
        integer(abs(value), f"carrier {index}") * (-1 if value < 0 else 1)
        if isinstance(value, int) and not isinstance(value, bool)
        else (_ for _ in ()).throw(AnalysisError(f"carrier {index} is not an integer"))
        for index, value in enumerate(carriers_raw)
    ]
    failures = state.get("failure_hashes")
    if not isinstance(failures, list) or not all(
        isinstance(value, str) for value in failures
    ):
        raise AnalysisError("checkpoint failure_hashes is not a string list")
    last_attempt = object_(checkpoint.get("last_attempt"), "checkpoint last_attempt")
    controller_ingest = object_(
        last_attempt.get("controller_ingest"), "checkpoint controller_ingest"
    )
    last_event = object_(
        controller_ingest.get("adaptive_policy"), "checkpoint adaptive policy event"
    )
    return {
        "schema": state.get("schema"),
        "next_sequence": integer(state.get("next_sequence"), "policy next_sequence"),
        "completed_pairs": integer(
            state.get("completed_pairs"), "policy completed_pairs"
        ),
        "carrier_summary": {
            "count": len(carriers),
            "nonzero": sum(value != 0 for value in carriers),
            "minimum": min(carriers) if carriers else None,
            "maximum": max(carriers) if carriers else None,
            "l1": sum(abs(value) for value in carriers),
        },
        "current_block_start": state.get("current_block_start"),
        "current_block_row_count": integer(
            state.get("current_block_row_count"), "policy current block row count"
        ),
        "current_pair_index": state.get("current_pair_index"),
        "current_pair_plus_score": state.get("current_pair_plus_score"),
        "current_pair_minus_score": state.get("current_pair_minus_score"),
        "baseline_score": state.get("baseline_score"),
        "exploit_score": state.get("exploit_score"),
        "failure_hashes": list(failures),
        "terminal_status": state.get("terminal_status"),
        "last_policy_event": dict(last_event),
    }


def baseline_document(
    baseline: tuple[Fraction, Fraction, Fraction],
) -> dict[str, object]:
    p_value, d_value, w_value = baseline
    return {
        "sequence_start": 0,
        "sequence_end": 7,
        "P": fraction_document(p_value),
        "D": fraction_document(d_value),
        "W": fraction_document(w_value),
    }


def window_totals(
    receipts: Sequence[Mapping[str, Any]], start: int, end: int
) -> dict[str, int]:
    if start < 0 or end < start or end >= len(receipts):
        raise AnalysisError(f"invalid totals range r{start}..r{end}")
    rows = receipts[start : end + 1]
    return {
        "conflicts": sum(integer(row.get("delta_conflicts"), "delta_conflicts", 1) for row in rows),
        "decisions": sum(integer(row.get("delta_decisions"), "delta_decisions", 1) for row in rows),
        "propagations": sum(
            integer(row.get("delta_propagations"), "delta_propagations", 1)
            for row in rows
        ),
        "wall_microseconds": sum(
            integer(row.get("wall_microseconds"), "wall_microseconds", 1)
            for row in rows
        ),
    }


def score_record(score: ScoreLike) -> dict[str, object]:
    document = score.document()
    encoded = SCORING.canonical(document)
    return {
        "score": document,
        "canonical_document": {
            "bytes": len(encoded),
            "sha256": sha256_bytes(encoded),
            "lf_terminated": False,
        },
    }


def route_census(scores: Sequence[ScoreLike]) -> dict[str, int]:
    counts = Counter(score.routing_state for score in scores)
    return {route: counts.get(route, 0) for route in ROUTES}


def first_green(
    scores: Sequence[ScoreLike], receipts: Sequence[Mapping[str, Any]]
) -> dict[str, object] | None:
    first = next((score for score in scores if score.routing_state == "GREEN"), None)
    if first is None:
        return None
    totals = window_totals(receipts, COMPARISON_START, first.sequence_end)
    return {
        "sequence_start": first.sequence_start,
        "sequence_end": first.sequence_end,
        "attempts_from_r192": first.sequence_end - COMPARISON_START + 1,
        "wall_microseconds_from_r192": totals["wall_microseconds"],
    }


def green_regimes(scores: Sequence[ScoreLike]) -> list[dict[str, int]]:
    regimes: list[dict[str, int]] = []
    current: list[ScoreLike] = []
    for score in scores:
        if score.routing_state == "GREEN":
            current.append(score)
        elif current:
            regimes.append(
                {
                    "sequence_start": current[0].sequence_start,
                    "sequence_end": current[-1].sequence_end,
                    "block_count": len(current),
                }
            )
            current = []
    if current:
        regimes.append(
            {
                "sequence_start": current[0].sequence_start,
                "sequence_end": current[-1].sequence_end,
                "block_count": len(current),
            }
        )
    return regimes


def k_maximum(scores: Sequence[ScoreLike]) -> dict[str, object] | None:
    if not scores:
        return None
    winner = max(scores, key=lambda score: score.score_squared)
    value = math.sqrt(float(winner.score_squared))
    return {
        "sequence_start": winner.sequence_start,
        "sequence_end": winner.sequence_end,
        "K_squared": fraction_document(winner.score_squared),
        "K": value,
        "K_float_hex": value.hex(),
    }


def endpoint_document(trace: Trace) -> dict[str, object]:
    statuses = Counter(integer(row.get("status"), "status") for row in trace.receipts)
    last = trace.receipts[-1]
    last_status = integer(last.get("status"), "last status")
    terminal = (
        trace.footer is not None
        or last_status in (10, 20)
        or len(trace.receipts) == TERMINAL_SEQUENCE + 1
    )
    core_sequences = [
        index
        for index, row in enumerate(trace.receipts)
        if integer(row.get("result_core_width"), f"r{index} result_core_width") > 0
    ]
    model_sequences = [
        index
        for index, row in enumerate(trace.receipts)
        if row.get("key_model_hex") is not None
    ]
    return {
        "terminal": terminal,
        "receipt_count": len(trace.receipts),
        "last_sequence": len(trace.receipts) - 1,
        "last_status": last_status,
        "status_counts": {str(status): statuses.get(status, 0) for status in (0, 10, 20)},
        "core_count": len(core_sequences),
        "first_core_sequence": core_sequences[0] if core_sequences else None,
        "model_count": len(model_sequences),
        "first_model_sequence": model_sequences[0] if model_sequences else None,
        "public_verification_required_count": sum(
            row.get("public_verification_required") is True for row in trace.receipts
        ),
        "footer_present": trace.footer is not None,
    }


def actuation_document(candidate: Trace, acks: AckTrace) -> dict[str, object]:
    initial_generation = integer(
        candidate.header.get("initial_selector_generation"),
        "candidate initial selector generation",
        1,
    )
    static_selector_hash = sha256_text(
        candidate.header.get("initial_selector_order_sha256"),
        "candidate initial selector hash",
    )
    natural_hash = sha256_text(
        candidate.header.get("feed_order_sha256"),
        "candidate natural feed hash",
    )
    records: list[dict[str, object]] = []
    dynamic_sequences: list[int] = []
    selector_full_hashes: set[str] = set()
    selector_query_hashes: set[str] = set()
    for sequence, receipt in enumerate(candidate.receipts):
        expected_ack = acks.rows[sequence - 1] if sequence else None
        expected_generation = (
            initial_generation
            if expected_ack is None
            else integer(
                expected_ack.get("selector_generation"),
                f"ACK r{sequence - 1} selector generation",
                1,
            )
        )
        expected_selector_hash = (
            static_selector_hash
            if expected_ack is None
            else sha256_text(
                expected_ack.get("selector_order_sha256"),
                f"ACK r{sequence - 1} selector hash",
            )
        )
        if (
            receipt.get("expected_selector_generation") != expected_generation
            or receipt.get("observed_selector_generation") != expected_generation
            or receipt.get("expected_selector_order_sha256")
            != expected_selector_hash
            or receipt.get("observed_selector_order_sha256")
            != expected_selector_hash
        ):
            raise AnalysisError(
                f"candidate r{sequence} did not observe the acknowledged selector pair"
            )
        if integer(
            receipt.get("assumption_count"),
            f"candidate r{sequence} assumption count",
        ) != 238:
            raise AnalysisError(f"candidate r{sequence} assumption count differs")
        if sequence < COMPARISON_START:
            if (
                receipt.get("assumption_order_source") != "natural-feed"
                or receipt.get("assumption_order_sha256") != natural_hash
            ):
                raise AnalysisError(f"candidate r{sequence} natural actuation differs")
            continue
        if expected_ack is None:
            raise AnalysisError(f"candidate r{sequence} has no publishing ACK")
        full_hash = sha256_text(
            expected_ack.get("selector_order_sha256"),
            f"candidate r{sequence} published selector hash",
        )
        query_hash = sha256_text(
            expected_ack.get("selector_query_order_sha256"),
            f"candidate r{sequence} published query hash",
        )
        query_count = integer(
            expected_ack.get("selector_query_order_count"),
            f"candidate r{sequence} published query count",
        )
        if (
            receipt.get("assumption_order_source") != "selector"
            or receipt.get("assumption_order_sha256") != full_hash
            or query_count != 238
        ):
            raise AnalysisError(
                f"candidate r{sequence} native receipt does not link to its selector ACK"
            )
        changed_from_static = full_hash != static_selector_hash
        if changed_from_static:
            dynamic_sequences.append(sequence)
        selector_full_hashes.add(full_hash)
        selector_query_hashes.add(query_hash)
        records.append(
            {
                "sequence": sequence,
                "published_by_ack_sequence": sequence - 1,
                "selector_generation": expected_generation,
                "full_order_sha256": full_hash,
                "query_order_sha256": query_hash,
                "query_order_count": query_count,
                "changed_from_static_O1_order": changed_from_static,
                "native_receipt_linked": True,
            }
        )
    last_ack = acks.rows[-1]
    pending: dict[str, object] | None = None
    publish_for = last_ack.get("publish_for_sequence")
    if publish_for is not None:
        pending_sequence = integer(publish_for, "pending publication sequence")
        pending_full_hash = sha256_text(
            last_ack.get("selector_order_sha256"), "pending selector full hash"
        )
        pending = {
            "sequence": pending_sequence,
            "published_by_ack_sequence": len(acks.rows) - 1,
            "selector_generation": integer(
                last_ack.get("selector_generation"),
                "pending selector generation",
                1,
            ),
            "full_order_sha256": pending_full_hash,
            "query_order_sha256": sha256_text(
                last_ack.get("selector_query_order_sha256"),
                "pending selector query hash",
            ),
            "query_order_count": integer(
                last_ack.get("selector_query_order_count"),
                "pending selector query count",
            ),
            "changed_from_static_O1_order": (
                pending_full_hash != static_selector_hash
            ),
            "order_changed_from_previous": object_(
                last_ack.get("controller_ingest"), "pending ACK ingest"
            ).get("order_changed"),
            "durability_chain_complete": True,
            "native_receipt_linked": False,
        }
    return {
        "contract": {
            "natural_sequences": [0, 191],
            "selector_sequences": [192, 511],
            "adaptive_sequences": [200, 511],
            "query_variable_count": 238,
            "link": (
                "ACK r(n-1) durable full/query order -> native receipt rn "
                "assumption_order_sha256"
            ),
        },
        "receipt_count": len(candidate.receipts),
        "ack_count": len(acks.rows),
        "selector_native_link_count": len(records),
        "all_available_selector_receipts_linked": True,
        "first_selector_native_sequence": records[0]["sequence"] if records else None,
        "first_dynamic_native_sequence": (
            dynamic_sequences[0] if dynamic_sequences else None
        ),
        "dynamic_native_sequence_count": len(dynamic_sequences),
        "unique_selector_full_order_count": len(selector_full_hashes),
        "unique_selector_query_order_count": len(selector_query_hashes),
        "pending_next_actuation": pending,
        "selector_native_links": records,
    }


def _arm_summary(
    scores: Sequence[ScoreLike],
    receipts: Sequence[Mapping[str, Any]],
    baseline: tuple[Fraction, Fraction, Fraction],
    analysis_end: int | None,
) -> dict[str, object]:
    totals = (
        window_totals(receipts, COMPARISON_START, analysis_end)
        if analysis_end is not None
        else {"conflicts": 0, "decisions": 0, "propagations": 0, "wall_microseconds": 0}
    )
    return {
        "baseline_r0_through_r7": baseline_document(baseline),
        "route_census": route_census(scores),
        "first_GREEN": first_green(scores, receipts),
        "GREEN_regimes": green_regimes(scores),
        "K_maximum": k_maximum(scores),
        "cumulative_r192_through_analysis_end": totals,
    }


def build_analysis(
    candidate_live: Path = CANDIDATE_LIVE,
    candidate_checkpoint: Path = CANDIDATE_CHECKPOINT,
    control_live: Path = CONTROL_LIVE,
    candidate_acks: Path = CANDIDATE_ACKS,
) -> dict[str, object]:
    candidate = load_trace(candidate_live, "O1C0236 candidate live")
    control = load_trace(control_live, "O1C0213 control live")
    validate_matched_contract(candidate, control)
    checkpoint_raw = _read_regular(candidate_checkpoint, "candidate checkpoint")
    checkpoint_sha = sha256_bytes(checkpoint_raw)
    checkpoint = load_checkpoint(
        candidate_checkpoint,
        len(candidate.receipts),
        snapshot=checkpoint_raw,
    )
    acks = load_acks(
        candidate_acks,
        expected_count=len(candidate.receipts),
        initial_generation=integer(
            candidate.header.get("initial_selector_generation"),
            "candidate initial selector generation",
            1,
        ),
    )

    if len(candidate.receipts) < BLOCK_SIZE or len(control.receipts) < BLOCK_SIZE:
        raise AnalysisError("both arms require r0..r7 to establish separate baselines")
    candidate_baseline = SCORING.raw_window_medians(candidate.receipts, 0)
    control_baseline = SCORING.raw_window_medians(control.receipts, 0)

    common_count = min(
        len(candidate.receipts),
        len(control.receipts),
        TERMINAL_SEQUENCE + 1,
    )
    starts = tuple(
        range(
            COMPARISON_START,
            common_count - BLOCK_SIZE + 1,
            BLOCK_SIZE,
        )
    )
    candidate_scores = tuple(
        SCORING.window_score(candidate.receipts, start, candidate_baseline)
        for start in starts
    )
    control_scores = tuple(
        SCORING.window_score(control.receipts, start, control_baseline)
        for start in starts
    )
    matched_blocks: list[dict[str, object]] = []
    pair_counts: Counter[str] = Counter()
    for start, candidate_score, control_score in zip(
        starts, candidate_scores, control_scores, strict=True
    ):
        candidate_record = score_record(candidate_score)
        candidate_record["totals"] = window_totals(
            candidate.receipts, start, start + BLOCK_SIZE - 1
        )
        control_record = score_record(control_score)
        control_record["totals"] = window_totals(
            control.receipts, start, start + BLOCK_SIZE - 1
        )
        route_pair = f"{candidate_score.routing_state}|{control_score.routing_state}"
        pair_counts[route_pair] += 1
        matched_blocks.append(
            {
                "sequence_start": start,
                "sequence_end": start + BLOCK_SIZE - 1,
                "candidate": candidate_record,
                "control": control_record,
                "route_pair": route_pair,
            }
        )

    analysis_end = starts[-1] + BLOCK_SIZE - 1 if starts else None
    candidate_summary = _arm_summary(
        candidate_scores, candidate.receipts, candidate_baseline, analysis_end
    )
    control_summary = _arm_summary(
        control_scores, control.receipts, control_baseline, analysis_end
    )
    candidate_totals = cast(
        Mapping[str, int],
        candidate_summary["cumulative_r192_through_analysis_end"],
    )
    control_totals = cast(
        Mapping[str, int],
        control_summary["cumulative_r192_through_analysis_end"],
    )
    total_delta = {
        key: candidate_totals[key] - control_totals[key] for key in candidate_totals
    }

    next_end = (
        COMPARISON_START + len(starts) * BLOCK_SIZE + BLOCK_SIZE - 1
        if len(starts) < (TERMINAL_SEQUENCE - COMPARISON_START + 1) // BLOCK_SIZE
        else None
    )
    candidate_endpoint = endpoint_document(candidate)
    state = (
        "TERMINAL"
        if candidate_endpoint["terminal"]
        else "PRE_ADAPTIVE"
        if len(candidate.receipts) <= COMPARISON_START
        else "STATIC_BOUNDARY_PENDING"
        if len(candidate.receipts) < COMPARISON_START + BLOCK_SIZE
        else "MATCHED_ADAPTIVE_PREFIX"
    )
    return {
        "schema": SCHEMA,
        "attempt_id": "O1C-0236",
        "control_attempt_id": "O1C-0213",
        "classification": state,
        "canonical_scoring_contract": {
            "implementation": (
                "scratch/o1c0169_productive_compounding_score/"
                "analyze_o1c0169.py: raw_window_medians, window_score, "
                "WindowScore.document, canonical"
            ),
            "block_width": BLOCK_SIZE,
            "comparison_origin": COMPARISON_START,
            "arm_specific_baseline": "r0..r7",
            "metrics": ("P", "D", "W", "RP", "RD", "RW", "K"),
            "routing_states": ROUTES,
            "walltime_scope": (
                "descriptive/load-sensitive only; not a causal endpoint"
            ),
            "post_hoc_threshold_change": False,
        },
        "provenance": {
            "candidate_live": {
                "path": str(candidate.path),
                "bytes": len(candidate.raw),
                "sha256": candidate.sha256,
            },
            "candidate_checkpoint": {
                "path": str(candidate_checkpoint),
                "bytes": len(checkpoint_raw),
                "sha256": checkpoint_sha,
            },
            "candidate_acks": {
                "path": str(acks.path),
                "bytes": len(acks.raw),
                "sha256": acks.sha256,
            },
            "control_live": {
                "path": str(control.path),
                "bytes": len(control.raw),
                "sha256": control.sha256,
            },
            "canonical_scoring_source": {
                "path": str(CANONICAL_ANALYZER),
                "sha256": sha256_bytes(_read_regular(CANONICAL_ANALYZER, "scoring source")),
            },
        },
        "boundary": {
            "candidate_receipts": len(candidate.receipts),
            "control_receipts": len(control.receipts),
            "common_receipts": common_count,
            "matched_block_count": len(starts),
            "analysis_sequence_start": starts[0] if starts else None,
            "analysis_sequence_end": analysis_end,
            "next_fixed_boundary_sequence_end": next_end,
        },
        "candidate_endpoint": candidate_endpoint,
        "control_endpoint": endpoint_document(control),
        "candidate_policy_state": policy_state_document(checkpoint),
        "assumption_actuation": actuation_document(candidate, acks),
        "matched_blocks": matched_blocks,
        "aggregate": {
            "candidate": candidate_summary,
            "control": control_summary,
            "route_pair_census": dict(sorted(pair_counts.items())),
            "cumulative_delta_candidate_minus_control": total_delta,
        },
        "interpretive_scope": {
            "matched_complete_blocks_only": True,
            "incomplete_tail_excluded": True,
            "target_or_reveal_consumed": False,
            "scientific_interpretation_reserved_for_fixed_boundaries": True,
        },
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes) -> None:
    if not path.parent.is_dir() or path.parent.is_symlink():
        raise AnalysisError("output parent is absent or a symlink")
    if path.exists() or path.is_symlink():
        raise AnalysisError(f"refusing overwrite or duplicate output: {path}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o444)
            os.fsync(handle.fileno())
        try:
            os.link(temporary_path, path, follow_symlinks=False)
        except FileExistsError as exc:
            raise AnalysisError(f"refusing overwrite or duplicate output: {path}") from exc
        temporary_path.unlink()
        fsync_directory(path.parent)
    finally:
        temporary_path.unlink(missing_ok=True)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-live", type=Path, default=CANDIDATE_LIVE)
    parser.add_argument(
        "--candidate-checkpoint", type=Path, default=CANDIDATE_CHECKPOINT
    )
    parser.add_argument("--candidate-acks", type=Path, default=CANDIDATE_ACKS)
    parser.add_argument("--control-live", type=Path, default=CONTROL_LIVE)
    parser.add_argument("--output", type=Path)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        analysis = build_analysis(
            arguments.candidate_live,
            arguments.candidate_checkpoint,
            arguments.control_live,
            arguments.candidate_acks,
        )
        encoded = SCORING.canonical(analysis) + b"\n"
        if arguments.output is not None:
            atomic_create(arguments.output, encoded)
    except (AnalysisError, OSError, ValueError, TypeError) as exc:
        error = {
            "error": "O1C0236_READ_ONLY_ANALYSIS_REFUSED",
            "detail": str(exc),
            "output_written": False,
        }
        print(SCORING.canonical(error).decode("ascii"), file=sys.stderr)
        return 2
    print(encoded.decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
