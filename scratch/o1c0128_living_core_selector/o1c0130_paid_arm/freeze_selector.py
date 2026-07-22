#!/usr/bin/env python3
"""Commit one coherent O1C-0128 live selector generation for O1C-0130."""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[3]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
RUN_DATE = "20260722"

LIVE_CHECKPOINT = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_CHECKPOINT_{RUN_DATE}.json"
LIVE_CURRENT = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_CURRENT_{RUN_DATE}.json"
LIVE_ORDER = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_ORDER_{RUN_DATE}.txt"

FROZEN_CHECKPOINT = WORK / "selector_checkpoint_frozen.json"
FROZEN_CURRENT = WORK / "selector_current_frozen.json"
FROZEN_ORDER = WORK / "selector_order_frozen.txt"
FEED_ORDER = WORK / "feed_order_natural.txt"
FREEZE = RESEARCH / f"O1C0130_LIVING_ORDER_SELECTION_FREEZE_{RUN_DATE}.json"

KEY_BITS = 256
STATE_SCHEMA = "o1-256-living-core-selector-state-v1"
ORDER_SCHEMA = "o1-256-living-core-selector-order-v1"
FREEZE_SCHEMA = "o1-256-living-order-selection-freeze-v1"


class FreezeError(RuntimeError):
    """A selector generation is incoherent or an immutable freeze differs."""


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _strict_json(payload: bytes, label: str) -> Mapping[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise FreezeError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(payload.decode("ascii"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise FreezeError(f"invalid JSON in {label}") from exc
    if not isinstance(value, dict):
        raise FreezeError(f"non-object JSON in {label}")
    return value


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _atomic_create_or_verify(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_symlink() or path.read_bytes() != payload:
            raise FreezeError(f"existing immutable freeze differs: {path}")
        return
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if path.is_symlink() or path.read_bytes() != payload:
                raise FreezeError(f"concurrent immutable freeze differs: {path}")
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _coherent_live_generation() -> tuple[bytes, bytes, bytes, Mapping[str, Any]]:
    # Seqlock read: no timeout.  It waits only if the live selector happens to
    # be replacing these tiny files at that exact instant.
    while True:
        checkpoint_before = LIVE_CHECKPOINT.read_bytes()
        current = LIVE_CURRENT.read_bytes()
        order = LIVE_ORDER.read_bytes()
        checkpoint_after = LIVE_CHECKPOINT.read_bytes()
        if checkpoint_before != checkpoint_after:
            time.sleep(0.005)
            continue
        checkpoint_json = _strict_json(checkpoint_before, "live checkpoint")
        current_json = _strict_json(current, "live current order")
        if (
            checkpoint_json.get("schema") != STATE_SCHEMA
            or current_json.get("schema") != ORDER_SCHEMA
            or checkpoint_json.get("generation") != current_json.get("generation")
            or checkpoint_json.get("sources") != current_json.get("source_cursors")
            or current_json.get("order_sha256") != _sha256(order)
        ):
            time.sleep(0.005)
            continue
        values = [int(line) for line in order.decode("ascii").splitlines()]
        if len(values) != KEY_BITS or set(values) != set(range(1, KEY_BITS + 1)):
            raise FreezeError("live selector order is not a 256-variable permutation")
        if current_json.get("order") != values:
            raise FreezeError("live order file and current report differ")
        selection = current_json.get("selection")
        consumer = current_json.get("consumer_contract")
        config = checkpoint_json.get("config")
        if (
            not isinstance(selection, dict)
            or selection.get("all_coordinates_nonzero") is not True
            or not isinstance(consumer, dict)
            or consumer.get("target_or_reveal_consumed") is not False
            or not isinstance(config, dict)
            or config.get("input_policy")
            != "masks+status+attacker-visible-solver-telemetry-only"
        ):
            raise FreezeError("live selector attacker-side contract differs")
        return checkpoint_before, current, order, current_json


def main() -> int:
    if FREEZE.exists():
        freeze = _strict_json(FREEZE.read_bytes(), "existing selection freeze")
        if freeze.get("schema") != FREEZE_SCHEMA:
            raise FreezeError("existing selection freeze schema differs")
        for path, key in (
            (FROZEN_CHECKPOINT, "selector_checkpoint_sha256"),
            (FROZEN_CURRENT, "selector_current_sha256"),
            (FROZEN_ORDER, "deletion_order_sha256"),
            (FEED_ORDER, "feed_order_sha256"),
        ):
            if not path.is_file() or path.is_symlink() or _sha256(path.read_bytes()) != freeze.get(key):
                raise FreezeError(f"existing frozen source differs: {path.name}")
        print(_canonical(freeze).decode("ascii"))
        return 0

    checkpoint, current, order, current_json = _coherent_live_generation()
    feed_order = "".join(f"{variable}\n" for variable in range(1, KEY_BITS + 1)).encode(
        "ascii"
    )
    _atomic_create_or_verify(FROZEN_CHECKPOINT, checkpoint)
    _atomic_create_or_verify(FROZEN_CURRENT, current)
    _atomic_create_or_verify(FROZEN_ORDER, order)
    _atomic_create_or_verify(FEED_ORDER, feed_order)

    freeze = {
        "schema": FREEZE_SCHEMA,
        "attempt_id": "O1C-0130",
        "frozen_at": _now(),
        "selector_attempt_id": "O1C-0128",
        "selector_generation": current_json["generation"],
        "selector_stream_rows_seen": current_json["stream_rows_seen"],
        "selector_query_rows_seen": current_json["query_rows_seen"],
        "selector_checkpoint_path": str(FROZEN_CHECKPOINT.relative_to(ROOT)),
        "selector_checkpoint_sha256": _sha256(checkpoint),
        "selector_current_path": str(FROZEN_CURRENT.relative_to(ROOT)),
        "selector_current_sha256": _sha256(current),
        "deletion_order_path": str(FROZEN_ORDER.relative_to(ROOT)),
        "deletion_order_sha256": _sha256(order),
        "deletion_order_head32": current_json["order_head32"],
        "feed_order_path": str(FEED_ORDER.relative_to(ROOT)),
        "feed_order_sha256": _sha256(feed_order),
        "selection": current_json["selection"],
        "comparisons": current_json["comparisons"],
        "best_exact_core_width": current_json["best_exact_core_width"],
        "best_exact_core_mask_hex": current_json["best_exact_core_mask_hex"],
        "source_cursors": current_json["source_cursors"],
        "snapshot_commit": "freeze manifest written after all immutable payloads",
        "target_or_reveal_consumed": False,
    }
    _atomic_create_or_verify(FREEZE, _canonical(freeze) + b"\n")
    print(_canonical(freeze).decode("ascii"))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FreezeError, OSError, ValueError) as error:
        print(f"o1c0130-freeze-selector: {error}", file=__import__("sys").stderr)
        raise SystemExit(2) from error
