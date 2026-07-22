#!/usr/bin/env python3
"""V2 causal controller with exact active/query-bound status-0 retries."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from itertools import product
from typing import Mapping, Sequence


HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
COMMAND_SCHEMA = "o1c0156-explicit-mask-resident-command-v1"
RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
FOOTER_SCHEMA = "o1c0156-explicit-mask-resident-footer-v1"
ZERO_MASK_HEX = "00" * 32
KEY_BITS = 256
UNKNOWN_WARMUP = 3

PHASE_BUCKETS = ("motif", "bisect", "overlap", "other")
ATTEMPTED_COUNT_BUCKETS = ("0", "1-3", "4-15", "16+")
QUERY_WIDTH_BUCKETS = ("0-63", "64-127", "128-191", "192-256")
CONTEXT_SLOT_COUNT = (
    len(PHASE_BUCKETS) * len(ATTEMPTED_COUNT_BUCKETS) * len(QUERY_WIDTH_BUCKETS)
)


class ControllerError(RuntimeError):
    """A command, receipt, ACK pair, mask, or bounded-state invariant differs."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ControllerError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ControllerError(f"{label} is not an integer")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ControllerError(f"{label} is not a string")
    return value


def sha256_hex(value: object, label: str) -> str:
    result = string(value, label)
    if len(result) != 64 or result.lower() != result:
        raise ControllerError(f"{label} is not canonical SHA-256")
    try:
        bytes.fromhex(result)
    except ValueError as exc:
        raise ControllerError(f"{label} is malformed") from exc
    return result


def safe_label(value: str, label: str) -> str:
    safe = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/-")
    if (
        not value
        or len(value) > 128
        or any(character not in safe for character in value)
    ):
        raise ControllerError(f"{label} is not a safe protocol label")
    return value


def mask_bytes(value: object, label: str, *, nonempty: bool = False) -> bytes:
    if not isinstance(value, str) or len(value) != 64 or value.lower() != value:
        raise ControllerError(f"{label} is not a canonical mask")
    try:
        payload = bytes.fromhex(value)
    except ValueError as exc:
        raise ControllerError(f"{label} is malformed") from exc
    if len(payload) != 32 or (nonempty and not any(payload)):
        raise ControllerError(f"{label} length or width differs")
    return payload


def mask_width(value: object, label: str) -> int:
    return sum(byte.bit_count() for byte in mask_bytes(value, label))


def mask_subset(subset: bytes, superset: bytes) -> bool:
    return all(left & ~right == 0 for left, right in zip(subset, superset, strict=True))


def mask_difference(left: bytes, right: bytes) -> bytes:
    return bytes(a & ~b for a, b in zip(left, right, strict=True))


def mask_from_variables(variables: Sequence[int]) -> str:
    result = bytearray(32)
    seen: set[int] = set()
    for variable in variables:
        if isinstance(variable, bool) or variable < 1 or variable > KEY_BITS:
            raise ControllerError("mask variable is out of range")
        if variable in seen:
            raise ControllerError("mask variable is duplicated")
        seen.add(variable)
        bit = variable - 1
        result[bit // 8] |= 1 << (bit % 8)
    return bytes(result).hex()


def variables_from_mask(mask_hex: object) -> tuple[int, ...]:
    payload = mask_bytes(mask_hex, "mask")
    return tuple(
        bit + 1 for bit in range(KEY_BITS) if payload[bit // 8] & (1 << (bit % 8))
    )


def _phase_bucket(phase: str) -> str:
    return phase if phase in PHASE_BUCKETS[:-1] else "other"


def _attempted_count_bucket(value: int) -> str:
    if value == 0:
        return "0"
    if value <= 3:
        return "1-3"
    if value <= 15:
        return "4-15"
    return "16+"


def _query_width_bucket(value: int) -> str:
    if value <= 63:
        return "0-63"
    if value <= 127:
        return "64-127"
    if value <= 191:
        return "128-191"
    if value <= 256:
        return "192-256"
    raise ControllerError("query width exceeds 256")


@dataclass(slots=True)
class WelfordMoments:
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0

    def update(self, value: float) -> None:
        if not math.isfinite(value):
            raise ControllerError("UNKNOWN telemetry is not finite")
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)

    def prior_zscore(self, value: float) -> float:
        if self.count < UNKNOWN_WARMUP or self.count < 2 or self.m2 <= 0.0:
            return 0.0
        deviation = math.sqrt(self.m2 / (self.count - 1))
        return max(-4.0, min(4.0, (value - self.mean) / deviation))

    def describe(self) -> dict[str, int | float]:
        return {"count": self.count, "mean": self.mean, "m2": self.m2}


class ConditionalUnknownNormalizer:
    """Fixed 64-slot context state plus one audit-only global accumulator."""

    def __init__(self) -> None:
        self._contexts = {
            (phase, attempted, width): WelfordMoments()
            for phase, attempted, width in product(
                PHASE_BUCKETS,
                ATTEMPTED_COUNT_BUCKETS,
                QUERY_WIDTH_BUCKETS,
            )
        }
        self.global_moments = WelfordMoments()
        if len(self._contexts) != CONTEXT_SLOT_COUNT:
            raise ControllerError("conditional context cardinality differs")

    @staticmethod
    def telemetry_signal(receipt: Mapping[str, object]) -> float:
        conflicts = integer(receipt.get("delta_conflicts"), "delta conflicts")
        decisions = integer(receipt.get("delta_decisions"), "delta decisions")
        propagations = integer(receipt.get("delta_propagations"), "delta propagations")
        wall = integer(receipt.get("wall_microseconds"), "wall microseconds", 1)
        proof_work = conflicts + decisions + propagations
        return math.log1p(proof_work) - math.log1p(wall)

    def ingest(self, receipt: Mapping[str, object]) -> dict[str, object]:
        status = integer(receipt.get("status"), "receipt status")
        if status != 0:
            return {
                "eligible": False,
                "telemetry_reward": 0.0,
                "reason": "not_unknown",
            }
        attempted_count = integer(receipt.get("attempted_count"), "attempted count")
        query_width = integer(receipt.get("query_width"), "query width")
        phase = string(receipt.get("phase"), "phase")
        key = (
            _phase_bucket(phase),
            _attempted_count_bucket(attempted_count),
            _query_width_bucket(query_width),
        )
        moments = self._contexts[key]
        signal = self.telemetry_signal(receipt)
        count_before = moments.count
        reward = moments.prior_zscore(signal)
        moments.update(signal)
        self.global_moments.update(signal)
        return {
            "eligible": True,
            "context": {
                "phase": key[0],
                "attempted_count_bucket": key[1],
                "query_width_bucket": key[2],
            },
            "signal": signal,
            "context_count_before": count_before,
            "context_count_after": moments.count,
            "warmup": UNKNOWN_WARMUP,
            "telemetry_reward": reward,
            "reward_zero_during_warmup": count_before < UNKNOWN_WARMUP,
        }

    def describe(self) -> dict[str, object]:
        contexts = {
            "/".join(key): self._contexts[key].describe()
            for key in sorted(self._contexts)
        }
        return {
            "schema": "o1c0156-conditional-unknown-normalizer-v1",
            "slot_count": len(contexts),
            "history_entries": 0,
            "warmup_per_context": UNKNOWN_WARMUP,
            "reward_source": "prior-context-moments-only",
            "global_used_for_reward": False,
            "global_moments": self.global_moments.describe(),
            "contexts": contexts,
        }


class ExplicitMaskController:
    """State machine enforcing receipt -> selector ACK pair -> next command."""

    def __init__(self, header: Mapping[str, object]) -> None:
        if header.get("schema") != HEADER_SCHEMA:
            raise ControllerError("native header schema differs")
        self.native_pid = integer(header.get("native_pid"), "native PID", 1)
        self.active = mask_bytes(
            header.get("initial_mask_hex"), "initial mask", nonempty=True
        )
        self.active_generation = integer(
            header.get("active_generation"), "active generation"
        )
        self.selector_generation = integer(
            header.get("initial_selector_generation"), "selector generation"
        )
        self.selector_order_sha256 = sha256_hex(
            header.get("initial_selector_order_sha256"), "selector order SHA-256"
        )
        self.next_sequence = 0
        self.query_count = 0
        self._awaiting: Mapping[str, object] | None = None
        self._pending_ack_sequence: int | None = None
        self._last_acked_receipt: int | None = None
        self._mask_history: dict[bytes, tuple[int, int, int, int, bytes, bytes]] = {}
        self.normalizer = ConditionalUnknownNormalizer()

    def query_command(
        self,
        attempted_drop_mask_hex: str,
        *,
        command_id: str,
        policy_label: str,
        context_label: str,
        phase: str,
        parent_id: str | None = None,
        child_index: int | None = None,
        depth: int = 0,
        retry_prior_status0: bool = False,
    ) -> tuple[Mapping[str, object], bytes]:
        self._require_dispatch_boundary()
        drop = mask_bytes(attempted_drop_mask_hex, "attempted drop", nonempty=True)
        if not mask_subset(drop, self.active):
            raise ControllerError("attempted drop is not a subset of active")
        prior = self._mask_history.get(drop)
        if prior is None:
            if retry_prior_status0:
                raise ControllerError("cannot retry a mask without a prior receipt")
            mask_attempt_ordinal = 0
            retry_of_sequence: int | None = None
        else:
            (
                prior_sequence,
                prior_ordinal,
                prior_status,
                prior_active_generation,
                prior_active,
                prior_query,
            ) = prior
            if not retry_prior_status0 or prior_status != 0:
                raise ControllerError(
                    "mask reuse requires an explicit prior-status0 retry"
                )
            current_query = mask_difference(self.active, drop)
            if (
                prior_active_generation != self.active_generation
                or prior_active != self.active
                or prior_query != current_query
            ):
                raise ControllerError(
                    "status0 retry active/query identity changed since prior receipt"
                )
            mask_attempt_ordinal = prior_ordinal + 1
            retry_of_sequence = prior_sequence
        if (parent_id is None) != (child_index is None):
            raise ControllerError("parent and child index must be paired")
        if child_index not in (None, 0, 1) or depth < 0 or (parent_id and depth == 0):
            raise ControllerError("tree metadata differs")
        safe_label(command_id, "command ID")
        safe_label(policy_label, "policy label")
        safe_label(context_label, "context label")
        safe_label(phase, "phase")
        if parent_id is not None:
            safe_label(parent_id, "parent ID")
        command: dict[str, object] = {
            "schema": COMMAND_SCHEMA,
            "command": "query",
            "sequence": self.next_sequence,
            "previous_receipt_sequence": self._last_acked_receipt,
            "expected_active_generation": self.active_generation,
            "expected_active_mask_hex": self.active.hex(),
            "expected_selector_generation": self.selector_generation,
            "expected_selector_order_sha256": self.selector_order_sha256,
            "attempted_drop_mask_hex": drop.hex(),
            "command_id": command_id,
            "policy_label": policy_label,
            "context_label": context_label,
            "phase": phase,
            "attempted_count": self.query_count,
            "mask_attempt_ordinal": mask_attempt_ordinal,
            "retry_of_sequence": retry_of_sequence,
            "parent_id": parent_id,
            "child_index": child_index,
            "depth": depth,
        }
        payload = canonical(command) + b"\n"
        self._awaiting = command
        return command, payload

    def stop_command(self, reason: str = "controller_stop") -> bytes:
        self._require_dispatch_boundary()
        safe_label(reason, "stop reason")
        command = {
            "schema": COMMAND_SCHEMA,
            "command": "stop",
            "sequence": self.next_sequence,
            "reason": reason,
        }
        self._awaiting = command
        return canonical(command) + b"\n"

    def ingest_receipt(self, raw: bytes | Mapping[str, object]) -> dict[str, object]:
        if self._awaiting is None or self._awaiting.get("command") != "query":
            raise ControllerError("no query command awaits a receipt")
        if self._pending_ack_sequence is not None:
            raise ControllerError("a prior receipt still awaits ACK")
        if isinstance(raw, Mapping):
            receipt = raw
        else:
            try:
                receipt = object_(json.loads(raw), "native receipt")
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise ControllerError("native receipt is invalid JSON") from exc
        command = self._awaiting
        sequence = integer(receipt.get("command_sequence"), "receipt sequence")
        attempted = mask_bytes(
            receipt.get("attempted_drop_mask_hex"),
            "receipt attempted drop",
            nonempty=True,
        )
        active_before = mask_bytes(
            receipt.get("active_mask_before_hex"), "active before"
        )
        active_after = mask_bytes(receipt.get("active_mask_after_hex"), "active after")
        query = mask_bytes(receipt.get("query_mask_hex"), "query mask")
        result_core = mask_bytes(receipt.get("result_core_mask_hex"), "result core")
        status = integer(receipt.get("status"), "receipt status")
        query_width = integer(receipt.get("query_width"), "query width")
        result_core_width = integer(
            receipt.get("result_core_width"), "result core width"
        )
        generation_before = integer(
            receipt.get("active_generation_before"), "active generation before"
        )
        generation_after = integer(
            receipt.get("active_generation_after"), "active generation after"
        )
        if (
            receipt.get("schema") != RECEIPT_SCHEMA
            or receipt.get("native_pid") != self.native_pid
            or sequence != command.get("sequence")
            or receipt.get("command_id") != command.get("command_id")
            or receipt.get("previous_receipt_sequence")
            != command.get("previous_receipt_sequence")
            or attempted.hex() != command.get("attempted_drop_mask_hex")
            or active_before != self.active
            or query != mask_difference(self.active, attempted)
            or query_width != sum(byte.bit_count() for byte in query)
            or result_core_width != sum(byte.bit_count() for byte in result_core)
            or generation_before != self.active_generation
            or receipt.get("expected_selector_generation")
            != command.get("expected_selector_generation")
            or receipt.get("expected_selector_order_sha256")
            != command.get("expected_selector_order_sha256")
            or receipt.get("observed_selector_generation")
            != command.get("expected_selector_generation")
            or receipt.get("observed_selector_order_sha256")
            != command.get("expected_selector_order_sha256")
            or receipt.get("policy_label") != command.get("policy_label")
            or receipt.get("context_label") != command.get("context_label")
            or receipt.get("phase") != command.get("phase")
            or receipt.get("attempted_count") != command.get("attempted_count")
            or receipt.get("mask_attempt_ordinal")
            != command.get("mask_attempt_ordinal")
            or receipt.get("retry_of_sequence") != command.get("retry_of_sequence")
            or receipt.get("parent_id") != command.get("parent_id")
            or receipt.get("child_index") != command.get("child_index")
            or receipt.get("depth") != command.get("depth")
            or status not in (0, 10, 20)
        ):
            raise ControllerError("native receipt does not echo the dispatched command")
        if status == 20:
            if (
                not mask_subset(result_core, query)
                or active_after != result_core
                or generation_after != generation_before + 1
                or receipt.get("adopted_core") is not True
                or receipt.get("key_model_hex") is not None
            ):
                raise ControllerError("status20 exact-core adoption differs")
        elif (
            active_after != self.active
            or result_core != bytes(32)
            or generation_after != generation_before
            or receipt.get("adopted_core") is not False
        ):
            raise ControllerError("non-status20 receipt changed exact state")
        if (
            status == 0
            and integer(receipt.get("delta_conflicts"), "UNKNOWN conflicts") < 4096
        ):
            raise ControllerError("UNKNOWN receipt did not exhaust 4096 conflicts")
        if status == 10:
            model = mask_bytes(receipt.get("key_model_hex"), "SAT model")
            if (
                len(model) != 32
                or receipt.get("public_verification_required") is not True
            ):
                raise ControllerError(
                    "SAT receipt omitted its public-verification model"
                )
        elif receipt.get("public_verification_required") is not False:
            raise ControllerError("non-SAT receipt requested public verification")
        normalization = self.normalizer.ingest(receipt)
        self.active = active_after
        self.active_generation = generation_after
        self.query_count += 1
        self.next_sequence += 1
        self._mask_history[attempted] = (
            sequence,
            integer(command.get("mask_attempt_ordinal"), "mask attempt ordinal"),
            status,
            generation_before,
            active_before,
            query,
        )
        self._awaiting = None
        self._pending_ack_sequence = sequence
        return {
            "receipt_ingested": True,
            "order_changed": None,
            "receipt_sequence": sequence,
            "normalization": normalization,
        }

    def acknowledge_receipt(
        self,
        receipt_sequence: int,
        selector_generation: int,
        selector_order_sha256: str,
    ) -> dict[str, object]:
        if self._pending_ack_sequence != receipt_sequence:
            raise ControllerError("selector ACK does not match the pending receipt")
        if selector_generation <= self.selector_generation:
            raise ControllerError("selector ACK generation did not advance")
        sha256_hex(selector_order_sha256, "selector ACK order SHA-256")
        order_changed = selector_order_sha256 != self.selector_order_sha256
        previous_generation = self.selector_generation
        self.selector_generation = selector_generation
        self.selector_order_sha256 = selector_order_sha256
        self._pending_ack_sequence = None
        self._last_acked_receipt = receipt_sequence
        return {
            "receipt_ingested": True,
            "order_changed": order_changed,
            "receipt_sequence": receipt_sequence,
            "previous_selector_generation": previous_generation,
            "selector_generation": selector_generation,
            "selector_order_sha256": selector_order_sha256,
        }

    def _require_dispatch_boundary(self) -> None:
        if self._awaiting is not None:
            raise ControllerError("a command is already in flight")
        if self._pending_ack_sequence is not None:
            raise ControllerError("receipt must be ACKed before the next command")
        if self.next_sequence and self._last_acked_receipt != self.next_sequence - 1:
            raise ControllerError("receipt-to-ACK-to-command causality differs")


def bisect_status0_receipt(
    receipt: Mapping[str, object], selector_order: Sequence[int]
) -> tuple[dict[str, object], dict[str, object]]:
    """Split only the named parent mask; no global repartition is implied."""

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("status") != 0:
        raise ControllerError("only a status0 receipt can be locally bisected")
    parent_id = string(receipt.get("command_id"), "parent command id")
    parent_depth = integer(receipt.get("depth"), "parent depth")
    parent_variables = set(variables_from_mask(receipt.get("attempted_drop_mask_hex")))
    if len(parent_variables) < 2:
        raise ControllerError("parent mask is too narrow to bisect")
    order = tuple(selector_order)
    if len(order) != KEY_BITS or set(order) != set(range(1, KEY_BITS + 1)):
        raise ControllerError("selector order is not a 256-variable permutation")
    selected = [variable for variable in order if variable in parent_variables]
    midpoint = (len(selected) + 1) // 2
    halves = (selected[:midpoint], selected[midpoint:])
    if not halves[0] or not halves[1]:
        raise ControllerError("local bisection produced an empty child")
    children: list[dict[str, object]] = []
    for child_index, half in enumerate(halves):
        children.append(
            {
                "attempted_drop_mask_hex": mask_from_variables(half),
                "parent_id": parent_id,
                "child_index": child_index,
                "depth": parent_depth + 1,
                "phase": "bisect",
            }
        )
    return children[0], children[1]


def overlapping_mask(*variable_groups: Sequence[int]) -> str:
    """Build a future explicit mask without imposing disjoint ancestry."""

    return mask_from_variables(
        sorted({variable for group in variable_groups for variable in group})
    )
