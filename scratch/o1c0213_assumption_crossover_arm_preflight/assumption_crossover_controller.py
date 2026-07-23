#!/usr/bin/env python3
"""O1C-0213 controller adapter for the O1C-0210 crossover wire contract."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Mapping


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE_CONTROLLER_DIR = ROOT / "scratch/o1c0156_explicit_mask_resident"
if str(BASE_CONTROLLER_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_CONTROLLER_DIR))

import explicit_mask_controller_v2 as base  # noqa: E402  # pyright: ignore[reportMissingImports]


HEADER_SCHEMA = "o1c0210-assumption-feed-crossover-header-v1"
COMMAND_SCHEMA = "o1c0210-assumption-feed-crossover-command-v1"
RECEIPT_SCHEMA = "o1c0210-assumption-feed-crossover-receipt-v1"
REJECTION_SCHEMA = "o1c0210-assumption-feed-crossover-rejection-v1"
FOOTER_SCHEMA = "o1c0210-assumption-feed-crossover-footer-v1"

ATTEMPT_ID = "O1C-0213"
CROSSOVER_SEQUENCE = 192
MAX_ATTEMPTS = 512
CONFLICT_LIMIT = 4096
SEED = 0
KEY_BITS = 256

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
PARENT_M240_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
)
PARENT_M240_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
QUERY_M238_MASK_HEX = "00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f"
DROP_MASK_HEX = "0000020000000000000000000000000000000000000000008000000000000000"
NATURAL_ORDER_SHA256 = (
    "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
)
O1_ORDER_SHA256 = "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"

ControllerError = base.ControllerError
CONTEXT_SLOT_COUNT = base.CONTEXT_SLOT_COUNT
canonical = base.canonical
integer = base.integer
mask_bytes = base.mask_bytes
mask_difference = base.mask_difference
mask_from_variables = base.mask_from_variables
mask_width = base.mask_width
sha256_bytes = base.sha256_bytes
sha256_hex = base.sha256_hex
variables_from_mask = base.variables_from_mask


def expected_assumption_order(sequence: int) -> tuple[str, str]:
    """Return the only valid actuator source/hash pair for a command sequence."""
    sequence = integer(sequence, "command sequence")
    if sequence < CROSSOVER_SEQUENCE:
        return "natural-feed", NATURAL_ORDER_SHA256
    return "selector", O1_ORDER_SHA256


def validate_header_contract(header: Mapping[str, object]) -> None:
    """Fail closed unless the native advertises the exact frozen O1C-0213 arm."""
    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("cadical_version") != "3.0.0"
        or integer(header.get("variables"), "formula variables", KEY_BITS) < KEY_BITS
        or header.get("key_variables") != KEY_BITS
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != PARENT_M240_MASK_HEX
        or header.get("initial_width") != 240
        or header.get("active_generation") != 0
        or header.get("feed_order_sha256") != NATURAL_ORDER_SHA256
        or header.get("initial_selector_order_sha256") != O1_ORDER_SHA256
        or header.get("injected_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or header.get("conflict_limit_per_query") != CONFLICT_LIMIT
        or header.get("query_limit") != MAX_ATTEMPTS
        or header.get("seed") != SEED
        or header.get("assumption_feed_mode") != "selector-crossover"
        or header.get("assumption_crossover_sequence") != CROSSOVER_SEQUENCE
        or header.get("command_schema") != COMMAND_SCHEMA
        or header.get("receipt_schema") != RECEIPT_SCHEMA
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise ControllerError("native crossover header contract differs")
    integer(header.get("native_pid"), "native PID", 1)
    integer(header.get("initial_selector_generation"), "selector generation")


def validate_receipt_actuator(receipt: Mapping[str, object]) -> dict[str, object]:
    """Authenticate the source/hash/count evidence emitted by the actuator."""
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise ControllerError("native crossover receipt schema differs")
    sequence = integer(receipt.get("command_sequence"), "receipt sequence")
    query_width = integer(receipt.get("query_width"), "query width")
    assumption_count = integer(receipt.get("assumption_count"), "assumption count")
    expected_source, expected_hash = expected_assumption_order(sequence)
    observed_hash = sha256_hex(
        receipt.get("assumption_order_sha256"), "assumption order SHA-256"
    )
    if (
        receipt.get("assumption_order_source") != expected_source
        or observed_hash != expected_hash
        or assumption_count != query_width
    ):
        raise ControllerError("native assumption crossover receipt differs")
    return {
        "sequence": sequence,
        "assumption_order_source": expected_source,
        "assumption_order_sha256": expected_hash,
        "assumption_count": assumption_count,
        "query_width": query_width,
    }


class AssumptionCrossoverController:
    """Preserve O1C-0156 causality while enforcing O1C-0210 actuator evidence."""

    def __init__(self, header: Mapping[str, object]) -> None:
        validate_header_contract(header)
        adapted_header = dict(header)
        adapted_header["schema"] = base.HEADER_SCHEMA
        adapted_header["command_schema"] = base.COMMAND_SCHEMA
        adapted_header["receipt_schema"] = base.RECEIPT_SCHEMA
        self._base = base.ExplicitMaskController(adapted_header)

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

    def ingest_receipt(self, raw: bytes | Mapping[str, object]) -> dict[str, object]:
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
        actuator = validate_receipt_actuator(receipt)
        adapted = dict(receipt)
        adapted["schema"] = base.RECEIPT_SCHEMA
        result = self._base.ingest_receipt(adapted)
        result["assumption_actuator"] = actuator
        return result

    def acknowledge_receipt(
        self,
        receipt_sequence: int,
        selector_generation: int,
        selector_order_sha256: str,
    ) -> dict[str, object]:
        if selector_order_sha256 != O1_ORDER_SHA256:
            raise ControllerError("selector ACK order differs from frozen O1 order")
        return self._base.acknowledge_receipt(
            receipt_sequence,
            selector_generation,
            selector_order_sha256,
        )


def bisect_status0_receipt(
    receipt: Mapping[str, object], selector_order: list[int] | tuple[int, ...]
) -> tuple[dict[str, object], dict[str, object]]:
    """Retain the inherited local-bisection helper under the new receipt schema."""
    adapted = dict(receipt)
    if adapted.get("schema") != RECEIPT_SCHEMA:
        raise ControllerError("native crossover receipt schema differs")
    adapted["schema"] = base.RECEIPT_SCHEMA
    return base.bisect_status0_receipt(adapted, selector_order)
