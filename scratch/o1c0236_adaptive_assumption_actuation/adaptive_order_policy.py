#!/usr/bin/env python3
"""Bounded deterministic adaptive assumption-order policy for O1C-0236."""

from __future__ import annotations

from collections import deque
from fractions import Fraction
import hashlib
from typing import Mapping, Sequence


KEY_BITS = 256
BLOCK_SIZE = 8
STATIC_SELECTOR_START = 192
ADAPTIVE_START = 200
EXPLOIT_START = 504
EXPERIMENT_END = 511
PAIR_COUNT = 19
PAIR_BLOCK_COUNT = 2
PAIR_PROBE_COUNT = PAIR_COUNT * PAIR_BLOCK_COUNT
PHASE_SCALE = 1_000_000
SIGNED32_MIN = -(1 << 31)
SIGNED32_MAX = (1 << 31) - 1
SCHEMA = "o1c0236-adaptive-assumption-order-policy-v1"


class AdaptiveOrderPolicyError(ValueError):
    """The bounded adaptive actuation policy rejected malformed input."""


def _require_int(value: object, label: str, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AdaptiveOrderPolicyError(f"{label} must be an integer")
    if minimum is not None and value < minimum:
        raise AdaptiveOrderPolicyError(f"{label} must be >= {minimum}")
    return value


def _fraction_text(value: Fraction | None) -> str | None:
    if value is None:
        return None
    return f"{value.numerator}/{value.denominator}"


def _median(values: Sequence[Fraction]) -> Fraction:
    if not values:
        raise AdaptiveOrderPolicyError("cannot take a median of an empty block")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def _nearest_integer(value: Fraction) -> int:
    if value >= 0:
        return (2 * value.numerator + value.denominator) // (2 * value.denominator)
    absolute = -value
    return -(
        (2 * absolute.numerator + absolute.denominator)
        // (2 * absolute.denominator)
    )


def _clip_signed32(value: int) -> int:
    return max(SIGNED32_MIN, min(SIGNED32_MAX, value))


class AdaptiveOrderPolicy:
    """Bounded adaptive assumption-order policy with exact Fraction updates."""

    def __init__(
        self, base_order: Sequence[int], query_variables: Sequence[int]
    ) -> None:
        base = tuple(self._validate_base_order(base_order))
        query = tuple(self._validate_query_variables(query_variables, base))
        if len(query) % 2:
            raise AdaptiveOrderPolicyError(
                "query_variables must contain an even number of variables"
            )
        self._base_order = base
        self._query_variables = query
        self._query_set = frozenset(query)
        self._non_query_variables = tuple(
            variable for variable in self._base_order if variable not in self._query_set
        )
        self._base_rank = {
            variable: index for index, variable in enumerate(self._base_order)
        }
        self._query_index = {
            variable: index for index, variable in enumerate(self._query_variables)
        }
        self._carriers = [0] * len(self._query_variables)
        self._current_block_rows: list[tuple[Fraction, Fraction]] = []
        self._current_block_start: int | None = None
        self._baseline_score: Fraction | None = None
        self._exploit_score: Fraction | None = None
        self._current_pair_index: int | None = None
        self._current_pair_scores: dict[int, Fraction | None] = {1: None, -1: None}
        self._current_pair_order_hashes: dict[int, str | None] = {1: None, -1: None}
        self._failure_hashes: deque[str] = deque(maxlen=8)
        self._completed_pairs = 0
        self._next_sequence = 0
        self._terminal_status: int | None = None
        self._phase_vectors = tuple(
            self._build_phase_vector(pair_index) for pair_index in range(PAIR_COUNT)
        )
        self._base_order_bytes = self._encode_order(self._base_order)
        self._base_order_sha256 = hashlib.sha256(self._base_order_bytes).hexdigest()

    @staticmethod
    def _validate_base_order(order: Sequence[int]) -> tuple[int, ...]:
        values = tuple(order)
        if len(values) != KEY_BITS:
            raise AdaptiveOrderPolicyError("base_order must contain exactly 256 variables")
        if any(isinstance(variable, bool) or not isinstance(variable, int) for variable in values):
            raise AdaptiveOrderPolicyError("base_order must contain only integers")
        if set(values) != set(range(1, KEY_BITS + 1)):
            raise AdaptiveOrderPolicyError("base_order must be a permutation of 1..256")
        return values

    @staticmethod
    def _validate_query_variables(
        query_variables: Sequence[int], base_order: Sequence[int]
    ) -> tuple[int, ...]:
        values = tuple(query_variables)
        if not values:
            raise AdaptiveOrderPolicyError("query_variables must be non-empty")
        if any(isinstance(variable, bool) or not isinstance(variable, int) for variable in values):
            raise AdaptiveOrderPolicyError("query_variables must contain only integers")
        if len(set(values)) != len(values):
            raise AdaptiveOrderPolicyError("query_variables must be unique")
        if any(variable not in base_order for variable in values):
            raise AdaptiveOrderPolicyError(
                "query_variables must be a subset of base_order"
            )
        return values

    def _build_phase_vector(self, pair_index: int) -> tuple[int, ...]:
        digest_rows: list[tuple[bytes, int]] = []
        for variable in self._query_variables:
            payload = f"o1c0236-binary-phase-v1:{pair_index}:{variable}".encode("ascii")
            digest_rows.append((hashlib.sha256(payload).digest(), variable))
        digest_rows.sort()
        half = len(digest_rows) // 2
        phases_by_variable: dict[int, int] = {}
        for position, (_digest, variable) in enumerate(digest_rows):
            phases_by_variable[variable] = 1 if position < half else -1
        phase_vector = tuple(phases_by_variable[variable] for variable in self._query_variables)
        if phase_vector.count(1) != half or phase_vector.count(-1) != half:
            raise AdaptiveOrderPolicyError("binary phase construction lost exact balance")
        return phase_vector

    @property
    def failure_hashes(self) -> tuple[str, ...]:
        return tuple(self._failure_hashes)

    def _pair_index(self, sequence: int) -> int:
        return (sequence - ADAPTIVE_START) // (BLOCK_SIZE * PAIR_BLOCK_COUNT)

    def _polarity_for_sequence(self, sequence: int) -> int:
        pair_index = self._pair_index(sequence)
        block_offset = ((sequence - ADAPTIVE_START) // BLOCK_SIZE) % PAIR_BLOCK_COUNT
        if pair_index % 2 == 0:
            return 1 if block_offset == 0 else -1
        return -1 if block_offset == 0 else 1

    def _block_kind(self, sequence: int) -> str:
        if sequence < STATIC_SELECTOR_START:
            return "prestatic"
        if sequence < ADAPTIVE_START:
            return "baseline"
        if sequence < EXPLOIT_START:
            return "paired-probe"
        if sequence <= EXPERIMENT_END:
            return "exploit"
        raise AdaptiveOrderPolicyError("sequence exceeds the bounded O1C0236 horizon")

    def _encode_order(self, order: Sequence[int]) -> bytes:
        return ("".join(f"{variable}\n" for variable in order)).encode("ascii")

    def _candidate_query_order(self, sequence: int) -> tuple[int, ...]:
        kind = self._block_kind(sequence)
        if kind in {"prestatic", "baseline"}:
            return self._query_variables
        if kind == "paired-probe":
            pair_index = self._pair_index(sequence)
            polarity = self._polarity_for_sequence(sequence)
            phase_vector = self._phase_vectors[pair_index]

            def metric(variable: int) -> tuple[int, int]:
                query_index = self._query_index[variable]
                score = self._carriers[query_index] + polarity * PHASE_SCALE * phase_vector[query_index]
                return (-score, self._base_rank[variable])

            return tuple(sorted(self._query_variables, key=metric))
        return tuple(
            sorted(
                self._query_variables,
                key=lambda variable: (
                    -self._carriers[self._query_index[variable]],
                    self._base_rank[variable],
                ),
            )
        )

    def _novel_full_order(self, query_order: Sequence[int], *, sequence: int) -> tuple[int, ...]:
        full_order = tuple(query_order) + self._non_query_variables
        if sequence < ADAPTIVE_START:
            return full_order
        digest = hashlib.sha256(self._encode_order(full_order)).hexdigest()
        if digest not in self._failure_hashes:
            return full_order
        if len(query_order) < 2:
            raise AdaptiveOrderPolicyError("cannot rotate a singleton query order")
        rotated = tuple(query_order)
        for shift in range(1, min(8, len(rotated)) + 1):
            candidate = rotated[shift:] + rotated[:shift]
            full_candidate = candidate + self._non_query_variables
            digest = hashlib.sha256(self._encode_order(full_candidate)).hexdigest()
            if digest not in self._failure_hashes:
                return full_candidate
        raise AdaptiveOrderPolicyError("failed-order ring blocks every deterministic rotation")

    def order_for_sequence(self, sequence: int) -> tuple[int, ...]:
        sequence = _require_int(sequence, "sequence", 0)
        if sequence > EXPERIMENT_END:
            raise AdaptiveOrderPolicyError("sequence exceeds the bounded O1C0236 horizon")
        if sequence < ADAPTIVE_START:
            return self._base_order
        query_order = self._candidate_query_order(sequence)
        order = self._novel_full_order(query_order, sequence=sequence)
        if len(order) != KEY_BITS or set(order) != set(range(1, KEY_BITS + 1)):
            raise AdaptiveOrderPolicyError("generated order is not a full permutation")
        return order

    def order_bytes(self, sequence: int) -> bytes:
        return self._encode_order(self.order_for_sequence(sequence))

    def order_sha256(self, sequence: int) -> str:
        return hashlib.sha256(self.order_bytes(sequence)).hexdigest()

    def _validate_receipt_order(self, sequence: int, receipt: Mapping[str, object]) -> None:
        if "assumption_order_sha256" in receipt and sequence >= STATIC_SELECTOR_START:
            observed = receipt["assumption_order_sha256"]
            if not isinstance(observed, str) or observed != self.order_sha256(sequence):
                raise AdaptiveOrderPolicyError("receipt assumption_order_sha256 differs")
        if "assumption_count" in receipt:
            if _require_int(receipt["assumption_count"], "assumption_count", 0) != len(
                self._query_variables
            ):
                raise AdaptiveOrderPolicyError("receipt assumption_count differs")

    def _status0_ratios(self, receipt: Mapping[str, object]) -> tuple[Fraction, Fraction]:
        conflicts = _require_int(receipt.get("delta_conflicts"), "delta_conflicts", 1)
        decisions = _require_int(receipt.get("delta_decisions"), "delta_decisions", 1)
        propagations = _require_int(
            receipt.get("delta_propagations"), "delta_propagations", 1
        )
        return Fraction(propagations, conflicts), Fraction(decisions, conflicts)

    def _empty_event(self, sequence: int, status: int, order_sha256: str) -> dict[str, object]:
        return {
            "schema": SCHEMA,
            "sequence": sequence,
            "status": status,
            "order_sha256": order_sha256,
            "block_kind": self._block_kind(sequence),
            "block_complete": False,
            "pair_complete": False,
            "pair_index": self._pair_index(sequence)
            if ADAPTIVE_START <= sequence < EXPLOIT_START
            else None,
            "polarity": self._polarity_for_sequence(sequence)
            if ADAPTIVE_START <= sequence < EXPLOIT_START
            else None,
            "baseline_score": _fraction_text(self._baseline_score),
            "block_score": None,
            "current_pair_plus_score": _fraction_text(self._current_pair_scores[1]),
            "current_pair_minus_score": _fraction_text(self._current_pair_scores[-1]),
            "pair_plus_score": None,
            "pair_minus_score": None,
            "contrast": None,
            "contrast_ppm": None,
            "completed_pairs": self._completed_pairs,
            "failure_hashes": list(self._failure_hashes),
            "terminal": None,
            "current_block_row_count": len(self._current_block_rows),
        }

    def _remember_failed_order_hash(self, value: str) -> None:
        if not isinstance(value, str) or len(value) != 64 or value.lower() != value:
            raise AdaptiveOrderPolicyError("failed order hash must be canonical SHA-256")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise AdaptiveOrderPolicyError("failed order hash is malformed") from exc
        self._failure_hashes.append(value)

    def _pair_complete(self) -> bool:
        return self._current_pair_scores[1] is not None and self._current_pair_scores[-1] is not None

    def ingest(self, sequence: int, receipt: Mapping[str, object]) -> dict[str, object]:
        sequence = _require_int(sequence, "sequence", 0)
        if sequence != self._next_sequence:
            raise AdaptiveOrderPolicyError("sequence gap or replay detected")
        if sequence > EXPERIMENT_END:
            raise AdaptiveOrderPolicyError("sequence exceeds the bounded O1C0236 horizon")
        if self._terminal_status is not None:
            raise AdaptiveOrderPolicyError("terminal status already observed")
        if not isinstance(receipt, Mapping):
            raise AdaptiveOrderPolicyError("receipt must be a mapping")
        status = _require_int(receipt.get("status"), "status", 0)
        if status not in (0, 10, 20):
            raise AdaptiveOrderPolicyError("status must be one of 0, 10, 20")
        order_sha256 = self.order_sha256(sequence)
        self._validate_receipt_order(sequence, receipt)
        event = self._empty_event(sequence, status, order_sha256)

        if status in (10, 20):
            self._terminal_status = status
            self._next_sequence += 1
            event["terminal"] = (
                "public-key-recovery" if status == 10 else "exact-core-status20"
            )
            event["current_block_row_count"] = len(self._current_block_rows)
            return event

        if sequence < STATIC_SELECTOR_START:
            self._next_sequence += 1
            return event

        block_start = sequence - ((sequence - STATIC_SELECTOR_START) % BLOCK_SIZE)
        if self._current_block_start is None:
            self._current_block_start = block_start
        elif self._current_block_start != block_start:
            raise AdaptiveOrderPolicyError("block alignment drifted before completion")
        if len(self._current_block_rows) >= BLOCK_SIZE:
            raise AdaptiveOrderPolicyError("current block exceeded 8 telemetry rows")
        self._current_block_rows.append(self._status0_ratios(receipt))
        event["current_block_row_count"] = len(self._current_block_rows)

        if len(self._current_block_rows) == BLOCK_SIZE:
            propagations = [item[0] for item in self._current_block_rows]
            decisions = [item[1] for item in self._current_block_rows]
            p_median = _median(propagations)
            d_median = _median(decisions)
            if p_median <= 0 or d_median <= 0:
                raise AdaptiveOrderPolicyError("block medians must stay positive")
            score = p_median / d_median
            event["block_complete"] = True
            event["block_score"] = _fraction_text(score)
            kind = self._block_kind(sequence)

            if kind == "baseline":
                self._baseline_score = score
                event["baseline_score"] = _fraction_text(score)
            elif kind == "paired-probe":
                pair_index = self._pair_index(sequence)
                polarity = self._polarity_for_sequence(sequence)
                if self._current_pair_index not in (None, pair_index):
                    raise AdaptiveOrderPolicyError("pair state changed before completion")
                self._current_pair_index = pair_index
                self._current_pair_scores[polarity] = score
                self._current_pair_order_hashes[polarity] = order_sha256
                event["current_pair_plus_score"] = _fraction_text(
                    self._current_pair_scores[1]
                )
                event["current_pair_minus_score"] = _fraction_text(
                    self._current_pair_scores[-1]
                )
                if self._pair_complete():
                    plus_score = self._current_pair_scores[1]
                    minus_score = self._current_pair_scores[-1]
                    if plus_score is None or minus_score is None:
                        raise AdaptiveOrderPolicyError("pair completion lost a polarity score")
                    denominator = plus_score + minus_score
                    if denominator <= 0:
                        raise AdaptiveOrderPolicyError("pair contrast denominator must stay positive")
                    contrast = (plus_score - minus_score) / denominator
                    contrast_ppm = _nearest_integer(contrast * 1_000_000)
                    phase_vector = self._phase_vectors[pair_index]
                    decayed = [
                        _nearest_integer(Fraction(weight * 31, 32))
                        for weight in self._carriers
                    ]
                    self._carriers = [
                        _clip_signed32(weight + contrast_ppm * phase)
                        for weight, phase in zip(decayed, phase_vector, strict=True)
                    ]
                    if contrast_ppm > 0:
                        losing_hash = self._current_pair_order_hashes[-1]
                    elif contrast_ppm < 0:
                        losing_hash = self._current_pair_order_hashes[1]
                    else:
                        losing_hash = None
                    if losing_hash is not None:
                        self._remember_failed_order_hash(losing_hash)
                    self._completed_pairs += 1
                    self._current_pair_index = None
                    self._current_pair_scores = {1: None, -1: None}
                    self._current_pair_order_hashes = {1: None, -1: None}
                    event["pair_complete"] = True
                    event["pair_plus_score"] = _fraction_text(plus_score)
                    event["pair_minus_score"] = _fraction_text(minus_score)
                    event["contrast"] = _fraction_text(contrast)
                    event["contrast_ppm"] = contrast_ppm
                    event["completed_pairs"] = self._completed_pairs
                    event["failure_hashes"] = list(self._failure_hashes)
                    event["current_pair_plus_score"] = None
                    event["current_pair_minus_score"] = None
            elif kind == "exploit":
                self._exploit_score = score

            self._current_block_rows.clear()
            self._current_block_start = None
            event["current_block_row_count"] = 0

        self._next_sequence += 1
        return event

    def describe(self) -> dict[str, object]:
        return {
            "schema": SCHEMA,
            "next_sequence": self._next_sequence,
            "terminal_status": self._terminal_status,
            "base_order_sha256": self._base_order_sha256,
            "query_variable_count": len(self._query_variables),
            "completed_pairs": self._completed_pairs,
            "baseline_score": _fraction_text(self._baseline_score),
            "exploit_score": _fraction_text(self._exploit_score),
            "current_block_row_count": len(self._current_block_rows),
            "current_block_start": self._current_block_start,
            "current_pair_index": self._current_pair_index,
            "current_pair_plus_score": _fraction_text(self._current_pair_scores[1]),
            "current_pair_minus_score": _fraction_text(self._current_pair_scores[-1]),
            "failure_hashes": list(self._failure_hashes),
            "carriers": list(self._carriers),
            "bounded_state": {
                "carrier_count": len(self._carriers),
                "carrier_clip": [SIGNED32_MIN, SIGNED32_MAX],
                "current_block_rows_max": BLOCK_SIZE,
                "current_pair_rewards_max": 2,
                "failure_hash_ring_max": 8,
                "static_selector_start": STATIC_SELECTOR_START,
                "adaptive_start": ADAPTIVE_START,
                "exploit_start": EXPLOIT_START,
                "pair_count": PAIR_COUNT,
                "paired_probe_sequences": [ADAPTIVE_START, EXPLOIT_START - 1],
                "exploit_sequences": [EXPLOIT_START, EXPERIMENT_END],
            },
        }
