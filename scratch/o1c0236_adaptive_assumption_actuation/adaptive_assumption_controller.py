#!/usr/bin/env python3
"""Causal controller adapter for the bounded O1C-0236 adaptive-order arm."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Callable, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
O1C0213_DIR = ROOT / "scratch/o1c0213_assumption_crossover_arm_preflight"
if str(O1C0213_DIR) not in sys.path:
    sys.path.insert(0, str(O1C0213_DIR))

import assumption_crossover_controller as crossover  # noqa: E402  # pyright: ignore[reportMissingImports]
from adaptive_order_policy import (  # noqa: E402
    ADAPTIVE_START,
    EXPERIMENT_END,
    STATIC_SELECTOR_START,
    AdaptiveOrderPolicy,
    AdaptiveOrderPolicyError,
)


HEADER_SCHEMA = crossover.HEADER_SCHEMA
COMMAND_SCHEMA = crossover.COMMAND_SCHEMA
RECEIPT_SCHEMA = crossover.RECEIPT_SCHEMA
REJECTION_SCHEMA = crossover.REJECTION_SCHEMA
FOOTER_SCHEMA = crossover.FOOTER_SCHEMA

ATTEMPT_ID = "O1C-0236"
CROSSOVER_SEQUENCE = crossover.CROSSOVER_SEQUENCE
MAX_ATTEMPTS = crossover.MAX_ATTEMPTS
CONFLICT_LIMIT = crossover.CONFLICT_LIMIT
SEED = crossover.SEED
KEY_BITS = crossover.KEY_BITS
QUERY_WIDTH = 238

CANDIDATE_HEX = crossover.CANDIDATE_HEX
PARENT_M240_MASK_HEX = crossover.PARENT_M240_MASK_HEX
PARENT_M240_CLAUSE_SHA256 = crossover.PARENT_M240_CLAUSE_SHA256
QUERY_M238_MASK_HEX = crossover.QUERY_M238_MASK_HEX
DROP_MASK_HEX = crossover.DROP_MASK_HEX
NATURAL_ORDER_SHA256 = crossover.NATURAL_ORDER_SHA256
O1_ORDER_SHA256 = crossover.O1_ORDER_SHA256
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"

ControllerError = crossover.ControllerError
CONTEXT_SLOT_COUNT = crossover.CONTEXT_SLOT_COUNT
canonical = crossover.canonical
integer = crossover.integer
mask_bytes = crossover.mask_bytes
mask_difference = crossover.mask_difference
mask_from_variables = crossover.mask_from_variables
mask_width = crossover.mask_width
sha256_bytes = crossover.sha256_bytes
sha256_hex = crossover.sha256_hex
variables_from_mask = crossover.variables_from_mask

EXPECTED_QUERY_VARIABLES = frozenset(variables_from_mask(QUERY_M238_MASK_HEX))


def _validated_order(order: Sequence[int], label: str) -> tuple[int, ...]:
    values = tuple(order)
    if (
        len(values) != KEY_BITS
        or any(isinstance(variable, bool) or not isinstance(variable, int) for variable in values)
        or set(values) != set(range(1, KEY_BITS + 1))
    ):
        raise ControllerError(f"{label} is not the unique permutation 1..256")
    return values


def encode_order(order: Sequence[int]) -> bytes:
    """Encode a full selector order exactly as the native live-order reader does."""
    values = _validated_order(order, "selector order")
    return "".join(f"{variable}\n" for variable in values).encode("ascii")


def order_sha256(order: Sequence[int]) -> str:
    return hashlib.sha256(encode_order(order)).hexdigest()


def expected_assumption_order(
    sequence: int, acked_selector_order_sha256: str
) -> tuple[str, str]:
    """Return the actuator source/hash frozen before dispatching `sequence`."""
    sequence = integer(sequence, "command sequence")
    acked = sha256_hex(
        acked_selector_order_sha256, "ACKed selector order SHA-256"
    )
    if sequence < STATIC_SELECTOR_START:
        return "natural-feed", NATURAL_ORDER_SHA256
    if sequence < ADAPTIVE_START:
        if acked != O1_ORDER_SHA256:
            raise ControllerError("pre-adaptive selector differs from frozen O1 order")
        return "selector", O1_ORDER_SHA256
    return "selector", acked


def validate_header_contract(header: Mapping[str, object]) -> None:
    """Retain the exact O1C-0213 native/CNF/query identity at the cold boundary."""
    crossover.validate_header_contract(header)
    if (
        CROSSOVER_SEQUENCE != STATIC_SELECTOR_START
        or ADAPTIVE_START != 200
        or MAX_ATTEMPTS != EXPERIMENT_END + 1
        or len(EXPECTED_QUERY_VARIABLES) != QUERY_WIDTH
        or mask_difference(
            mask_bytes(PARENT_M240_MASK_HEX, "parent M240 mask"),
            mask_bytes(DROP_MASK_HEX, "drop mask"),
        ).hex()
        != QUERY_M238_MASK_HEX
    ):
        raise ControllerError("O1C0236 frozen M238 horizon contract differs")


def validate_receipt_actuator(
    receipt: Mapping[str, object], acked_selector_order_sha256: str
) -> dict[str, object]:
    """Authenticate exact M238 source/hash/count evidence from solver.assume()."""
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise ControllerError("native adaptive receipt schema differs")
    sequence = integer(receipt.get("command_sequence"), "receipt sequence")
    query_width = integer(receipt.get("query_width"), "query width")
    assumption_count = integer(receipt.get("assumption_count"), "assumption count")
    expected_source, expected_hash = expected_assumption_order(
        sequence, acked_selector_order_sha256
    )
    observed_hash = sha256_hex(
        receipt.get("assumption_order_sha256"), "assumption order SHA-256"
    )
    observed_selector_hash = sha256_hex(
        receipt.get("observed_selector_order_sha256"),
        "observed selector order SHA-256",
    )
    attempted_drop = mask_bytes(
        receipt.get("attempted_drop_mask_hex"),
        "receipt attempted drop",
        nonempty=True,
    )
    query = mask_bytes(receipt.get("query_mask_hex"), "receipt query mask")
    if (
        receipt.get("assumption_order_source") != expected_source
        or observed_hash != expected_hash
        or observed_selector_hash != acked_selector_order_sha256
        or (sequence >= STATIC_SELECTOR_START and observed_hash != observed_selector_hash)
        or assumption_count != QUERY_WIDTH
        or query_width != QUERY_WIDTH
        or attempted_drop.hex() != DROP_MASK_HEX
        or query.hex() != QUERY_M238_MASK_HEX
        or assumption_count != query_width
    ):
        raise ControllerError("native adaptive assumption actuator receipt differs")
    return {
        "sequence": sequence,
        "assumption_order_source": expected_source,
        "assumption_order_sha256": expected_hash,
        "observed_selector_order_sha256": observed_selector_hash,
        "assumption_count": assumption_count,
        "query_width": query_width,
        "query_mask_hex": query.hex(),
    }


class AdaptiveAssumptionController:
    """Bind ACKed selector generations to one bounded adaptive O1 policy."""

    def __init__(
        self,
        header: Mapping[str, object],
        base_order: Sequence[int],
        query_variables: Sequence[int],
        *,
        policy_factory: Callable[
            [Sequence[int], Sequence[int]], AdaptiveOrderPolicy
        ] = AdaptiveOrderPolicy,
    ) -> None:
        validate_header_contract(header)
        frozen_base = _validated_order(base_order, "frozen O1 base order")
        if order_sha256(frozen_base) != O1_ORDER_SHA256:
            raise ControllerError("frozen O1 base order SHA-256 differs")
        supplied_query = tuple(query_variables)
        if (
            any(
                isinstance(variable, bool) or not isinstance(variable, int)
                for variable in supplied_query
            )
            or len(supplied_query) != QUERY_WIDTH
            or len(set(supplied_query)) != QUERY_WIDTH
            or set(supplied_query) != EXPECTED_QUERY_VARIABLES
        ):
            raise ControllerError("adaptive query variables differ from exact M238")
        # The policy's static full order is the frozen O1 order only when its query
        # subsequence follows that order. Accept any caller ordering, then normalize.
        ordered_query = tuple(
            variable for variable in frozen_base if variable in EXPECTED_QUERY_VARIABLES
        )
        try:
            policy = policy_factory(frozen_base, ordered_query)
        except (AdaptiveOrderPolicyError, ValueError) as exc:
            raise ControllerError("adaptive policy initialization failed") from exc
        adapted_header = dict(header)
        adapted_header["schema"] = crossover.base.HEADER_SCHEMA
        adapted_header["command_schema"] = crossover.base.COMMAND_SCHEMA
        adapted_header["receipt_schema"] = crossover.base.RECEIPT_SCHEMA
        self._base = crossover.base.ExplicitMaskController(adapted_header)
        self._policy = policy
        self._base_order = frozen_base
        self._query_variables = ordered_query
        self._current_selector_order = frozen_base
        self._pending_selector_update: dict[str, object] | None = None
        self._last_policy_event: Mapping[str, object] | None = None
        self._terminal_status: int | None = None
        if self.order_sha256_for_sequence(0) != O1_ORDER_SHA256:
            raise ControllerError("policy static selector order differs from frozen O1")

    @property
    def native_pid(self) -> int:
        return self._base.native_pid

    @property
    def active(self) -> bytes:
        return self._base.active

    @property
    def active_generation(self) -> int:
        return self._base.active_generation

    @property
    def selector_generation(self) -> int:
        return self._base.selector_generation

    @property
    def selector_order_sha256(self) -> str:
        return self._base.selector_order_sha256

    @property
    def next_sequence(self) -> int:
        return self._base.next_sequence

    @property
    def query_count(self) -> int:
        return self._base.query_count

    @property
    def normalizer(self) -> object:
        return self._base.normalizer

    @property
    def terminal_status(self) -> int | None:
        return self._terminal_status

    @property
    def last_policy_event(self) -> Mapping[str, object] | None:
        return self._last_policy_event

    def order_for_sequence(self, sequence: int) -> tuple[int, ...]:
        sequence = integer(sequence, "selector order sequence")
        if sequence >= MAX_ATTEMPTS:
            raise ControllerError("selector order sequence exceeds O1C0236 horizon")
        try:
            order = self._policy.order_for_sequence(sequence)
        except (AdaptiveOrderPolicyError, ValueError) as exc:
            raise ControllerError("adaptive policy order generation failed") from exc
        values = _validated_order(order, "adaptive selector order")
        if sequence < ADAPTIVE_START and order_sha256(values) != O1_ORDER_SHA256:
            raise ControllerError("pre-adaptive policy order differs from frozen O1")
        return values

    def order_bytes_for_sequence(self, sequence: int) -> bytes:
        order = self.order_for_sequence(sequence)
        expected = encode_order(order)
        try:
            observed = self._policy.order_bytes(sequence)
        except (AdaptiveOrderPolicyError, ValueError) as exc:
            raise ControllerError("adaptive policy order encoding failed") from exc
        if not isinstance(observed, bytes) or observed != expected:
            raise ControllerError("adaptive policy order bytes differ")
        return expected

    def order_sha256_for_sequence(self, sequence: int) -> str:
        payload = self.order_bytes_for_sequence(sequence)
        expected = hashlib.sha256(payload).hexdigest()
        try:
            observed = self._policy.order_sha256(sequence)
        except (AdaptiveOrderPolicyError, ValueError) as exc:
            raise ControllerError("adaptive policy order SHA-256 failed") from exc
        if observed != expected:
            raise ControllerError("adaptive policy order SHA-256 differs")
        return expected

    def pending_selector_update(self) -> Mapping[str, object]:
        if self._pending_selector_update is None:
            raise ControllerError("no ingested receipt awaits selector publication")
        return dict(self._pending_selector_update)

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
        if self._terminal_status is not None:
            raise ControllerError("terminal receipt forbids another query")
        if self.next_sequence >= MAX_ATTEMPTS:
            raise ControllerError("O1C0236 query horizon is exhausted")
        if attempted_drop_mask_hex != DROP_MASK_HEX:
            raise ControllerError("O1C0236 command differs from exact M238 query")
        expected_selector_hash = self.order_sha256_for_sequence(self.next_sequence)
        if self.selector_order_sha256 != expected_selector_hash:
            raise ControllerError("ACKed selector does not match current policy order")
        command, _payload = self._base.query_command(
            attempted_drop_mask_hex,
            command_id=command_id,
            policy_label=policy_label,
            context_label=context_label,
            phase=phase,
            parent_id=parent_id,
            child_index=child_index,
            depth=depth,
            retry_prior_status0=retry_prior_status0,
        )
        mutable = dict(command)
        mutable["schema"] = COMMAND_SCHEMA
        self._base._awaiting = mutable  # noqa: SLF001
        return mutable, canonical(mutable) + b"\n"

    def stop_command(self, reason: str = "controller_stop") -> bytes:
        raw = self._base.stop_command(reason)
        command = json.loads(raw)
        if not isinstance(command, dict):
            raise ControllerError("base stop command is not an object")
        command["schema"] = COMMAND_SCHEMA
        self._base._awaiting = command  # noqa: SLF001
        return canonical(command) + b"\n"

    def _policy_ingest(
        self, sequence: int, receipt: Mapping[str, object]
    ) -> Mapping[str, object]:
        try:
            event = self._policy.ingest(sequence, receipt)
        except (AdaptiveOrderPolicyError, ValueError) as exc:
            raise ControllerError("adaptive policy rejected authenticated receipt") from exc
        if not isinstance(event, Mapping):
            raise ControllerError("adaptive policy ingest event is not an object")
        return dict(event)

    def ingest_receipt(
        self, raw: bytes | Mapping[str, object]
    ) -> dict[str, object]:
        if self._terminal_status is not None:
            raise ControllerError("terminal receipt already ingested")
        if isinstance(raw, Mapping):
            receipt = dict(raw)
        else:
            try:
                parsed = json.loads(raw)
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise ControllerError("native receipt is invalid JSON") from exc
            if not isinstance(parsed, dict):
                raise ControllerError("native receipt is not an object")
            receipt = parsed
        actuator = validate_receipt_actuator(
            receipt, self.selector_order_sha256
        )
        status = integer(receipt.get("status"), "receipt status")
        if status == 0 and integer(
            receipt.get("delta_decisions"), "adaptive delta decisions"
        ) < 1:
            raise ControllerError("adaptive status0 receipt has no decisions")
        if status == 0 and integer(
            receipt.get("delta_propagations"), "adaptive delta propagations"
        ) < 1:
            raise ControllerError("adaptive status0 receipt has no propagations")
        adapted = dict(receipt)
        adapted["schema"] = crossover.base.RECEIPT_SCHEMA
        result = self._base.ingest_receipt(adapted)
        sequence = integer(receipt.get("command_sequence"), "receipt sequence")
        policy_event = self._policy_ingest(sequence, receipt)
        self._last_policy_event = policy_event
        if status in (10, 20):
            self._terminal_status = status

        next_sequence = sequence + 1
        if self._terminal_status is not None or next_sequence >= MAX_ATTEMPTS:
            next_order = self._current_selector_order
            next_order_bytes = encode_order(next_order)
            next_order_hash = order_sha256(next_order)
            publish_for_sequence: int | None = None
        else:
            next_order = self.order_for_sequence(next_sequence)
            next_order_bytes = self.order_bytes_for_sequence(next_sequence)
            next_order_hash = self.order_sha256_for_sequence(next_sequence)
            publish_for_sequence = next_sequence
        self._pending_selector_update = {
            "receipt_sequence": sequence,
            "publish_for_sequence": publish_for_sequence,
            "order": next_order,
            "order_bytes": next_order_bytes,
            "order_sha256": next_order_hash,
            "terminal_status": self._terminal_status,
        }
        result["assumption_actuator"] = actuator
        result["adaptive_policy"] = policy_event
        result["next_selector_order_sha256"] = next_order_hash
        result["publish_for_sequence"] = publish_for_sequence
        result["terminal_status"] = self._terminal_status
        return result

    def acknowledge_receipt(
        self,
        receipt_sequence: int,
        selector_generation: int,
        selector_order_sha256: str,
    ) -> dict[str, object]:
        pending = self._pending_selector_update
        if pending is None:
            raise ControllerError("selector ACK has no pending adaptive publication")
        if receipt_sequence != pending["receipt_sequence"]:
            raise ControllerError("selector ACK receipt sequence differs")
        expected_generation = self.selector_generation + 1
        if selector_generation != expected_generation:
            raise ControllerError("selector ACK generation is not exactly next")
        expected_hash = pending["order_sha256"]
        if selector_order_sha256 != expected_hash:
            raise ControllerError("selector ACK order differs from computed next order")
        ingest = self._base.acknowledge_receipt(
            receipt_sequence,
            selector_generation,
            selector_order_sha256,
        )
        pending_order = pending["order"]
        if not isinstance(pending_order, tuple):
            raise ControllerError("pending selector order representation differs")
        self._current_selector_order = _validated_order(
            pending_order, "ACKed adaptive selector order"
        )
        self._pending_selector_update = None
        ingest["publish_for_sequence"] = pending["publish_for_sequence"]
        ingest["terminal_status"] = self._terminal_status
        return ingest

    def policy_description(self) -> Mapping[str, object]:
        try:
            description = self._policy.describe()
        except (AdaptiveOrderPolicyError, ValueError) as exc:
            raise ControllerError("adaptive policy description failed") from exc
        if not isinstance(description, Mapping):
            raise ControllerError("adaptive policy description is not an object")
        return dict(description)

    def describe(self) -> dict[str, object]:
        pending = self._pending_selector_update
        return {
            "schema": "o1c0236-adaptive-assumption-controller-state-v1",
            "attempt_id": ATTEMPT_ID,
            "next_sequence": self.next_sequence,
            "query_count": self.query_count,
            "active_generation": self.active_generation,
            "active_mask_hex": self.active.hex(),
            "selector_generation": self.selector_generation,
            "selector_order_sha256": self.selector_order_sha256,
            "terminal_status": self._terminal_status,
            "pending_selector_update": None
            if pending is None
            else {
                "receipt_sequence": pending["receipt_sequence"],
                "publish_for_sequence": pending["publish_for_sequence"],
                "order_sha256": pending["order_sha256"],
                "terminal_status": pending["terminal_status"],
            },
            "last_policy_event": self._last_policy_event,
            "policy": self.policy_description(),
            "bounded_state": {
                "query_variable_count": len(self._query_variables),
                "current_selector_order_count": len(self._current_selector_order),
                "pending_selector_updates_max": 1,
                "receipt_history_entries": 0,
                "target_or_reveal_labels_consumed": False,
            },
        }


def bisect_status0_receipt(
    receipt: Mapping[str, object], selector_order: Sequence[int]
) -> tuple[dict[str, object], dict[str, object]]:
    """Retain the inherited local-bisection helper under the adaptive schema."""
    adapted = dict(receipt)
    if adapted.get("schema") != RECEIPT_SCHEMA:
        raise ControllerError("native adaptive receipt schema differs")
    adapted["schema"] = crossover.base.RECEIPT_SCHEMA
    return crossover.base.bisect_status0_receipt(adapted, selector_order)
