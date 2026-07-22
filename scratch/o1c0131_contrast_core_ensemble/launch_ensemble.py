#!/usr/bin/env python3
"""Distill exact contrast cores and compound them against center width 246.

Four immutable O1C-0119 one-bit contrast candidates retain their complementary
pivot in an exact direct width-255 core. Each core is distilled in natural
order. Every exact shrink that still retains the pivot is soundly resolved
against the sealed O1C-0120 center width-246 clause on the same A518B formula.
Native and derived rows are live-fsynced. SAT models are publicly verified;
the historical reveal is never read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Mapping


ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / "scratch"
if str(SCRATCH) not in sys.path:
    sys.path.insert(0, str(SCRATCH))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import full256_k44_assumption_core_screen as predecessor  # noqa: E402
from o1_crypto_lab.chacha_trace import chacha20_blocks  # noqa: E402


ATTEMPT_ID = "O1C-0131"
RUN_DATE = "20260722"
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
PREDECESSOR_PARTIAL = RESEARCH / "O1C0120_FULL256_RECURSIVE_CORE_DISTILLATION_RESULT_20260722_TIMEOUT_PARTIAL.jsonl"
O1C0119_RESULT = RESEARCH / "SCRATCH_FULL256_K44_ASSUMPTION_CORE_RESULT_20260722.json"
CNF = WORK / "full256-eight-block-a518b-k44.cnf"
EXECUTABLE = WORK / "cadical-full256-core-shrinker"

PREDECESSOR_PARTIAL_SHA256 = "1cacd7fbde275b19b5b685e2f7898b1841977fa81bcaab2ca28b83451a87eac2"
O1C0119_RESULT_SHA256 = "98242739dc5e817087f08363154809a228bf7f87fc0ad1cb4e5ee6296d76a902"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
EXECUTABLE_SHA256 = "cc6a172d1254ec3d59b56fc53e2035bf28a6d0418619bcca4a1b1ab288a04ba4"
NATIVE_SOURCE_SHA256 = "3cbe8e519bd7d6386e38255fd993e14391be421e53cc25866ce3ef6e4a7eb858"
ANCHOR_KEY_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
CENTER_MASK_HEX = "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f"
CENTER_WIDTH = 246
CENTER_FREE_VARIABLES = (*range(1, 9), 143, 256)
INITIAL_WIDTH = 255
CONFLICT_LIMIT = 4_096
QUERY_LIMIT = 512
SEED = 0
KEY_BITS = 256

HEADER_SCHEMA = "o1-256-cadical-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"


@dataclass(frozen=True)
class ArmPlan:
    name: str
    pivot: int
    contrast_ordinal: int


# All pivots are outside the center's freed variables, so complementary
# one-pivot resolution is possible whenever a live contrast core retains it.
ARM_PLANS = (
    ArmPlan("P034", 34, 34),
    ArmPlan("P110", 110, 25),
    ArmPlan("P159", 159, 7),
    ArmPlan("P244", 244, 4),
)


class EnsembleError(RuntimeError):
    """An input seal, exact core, native row, or public model differs."""


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _atomic_json(path: Path, value: object) -> None:
    payload = _canonical(value) + b"\n"
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with temporary.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _assert_seal(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha256_file(path) != expected:
        raise EnsembleError(f"{label} seal differs")


def _strict_object(raw: bytes, label: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise EnsembleError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    try:
        decoded = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise EnsembleError(f"invalid JSON in {label}") from exc
    if not isinstance(decoded, dict):
        raise EnsembleError(f"non-object JSON in {label}")
    return decoded


def _integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise EnsembleError(f"invalid integer {label}")
    return value


def _key_bit(key: bytes, variable: int) -> bool:
    bit = variable - 1
    return bool((key[bit // 8] >> (bit % 8)) & 1)


def _mask_width(mask: bytes) -> int:
    return sum(byte.bit_count() for byte in mask)


def _mask_has(mask: bytes, variable: int) -> bool:
    bit = variable - 1
    return bool((mask[bit // 8] >> (bit % 8)) & 1)


def _clause_from_mask(key: bytes, mask: bytes) -> tuple[int, ...]:
    return tuple(
        -variable if _key_bit(key, variable) else variable
        for variable in range(1, KEY_BITS + 1)
        if _mask_has(mask, variable)
    )


def _clause_sha256(clause: tuple[int, ...]) -> str:
    return hashlib.sha256(_canonical(list(clause))).hexdigest()


def _mask_from_clause(clause: tuple[int, ...]) -> bytes:
    mask = bytearray(32)
    seen: set[int] = set()
    for literal in clause:
        variable = abs(literal)
        if not 1 <= variable <= KEY_BITS or variable in seen:
            raise EnsembleError("clause variable inventory differs")
        seen.add(variable)
        bit = variable - 1
        mask[bit // 8] |= 1 << (bit % 8)
    return bytes(mask)


def _integer_clause(value: object, label: str) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise EnsembleError(f"{label} is not a clause")
    result: list[int] = []
    for raw in value:
        if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= abs(raw) <= 256:
            raise EnsembleError(f"{label} literal differs")
        result.append(raw)
    clause = tuple(result)
    if len({abs(literal) for literal in clause}) != len(clause):
        raise EnsembleError(f"{label} variables differ")
    return clause


def _resolve_clauses(
    left: tuple[int, ...], right: tuple[int, ...], pivot: int
) -> tuple[int, ...]:
    if (pivot in left and -pivot in right) or (-pivot in left and pivot in right):
        merged = (set(left) | set(right)) - {pivot, -pivot}
    else:
        raise EnsembleError("resolution pivot is not complementary")
    if any(-literal in merged for literal in merged):
        raise EnsembleError("one-pivot resolvent is tautological")
    return tuple(sorted(merged, key=lambda literal: abs(literal)))


def _load_exact_sources() -> tuple[bytes, bytes, dict[int, dict[str, object]]]:
    _assert_seal(
        PREDECESSOR_PARTIAL,
        PREDECESSOR_PARTIAL_SHA256,
        "O1C-0120 partial transcript",
    )
    _assert_seal(O1C0119_RESULT, O1C0119_RESULT_SHA256, "O1C-0119 result")
    rows = [
        _strict_object(line, f"O1C-0120 row {ordinal}")
        for ordinal, line in enumerate(PREDECESSOR_PARTIAL.read_bytes().splitlines())
    ]
    if not rows or rows[0].get("schema") != HEADER_SCHEMA:
        raise EnsembleError("O1C-0120 partial header differs")
    if rows[0].get("candidate_hex") != ANCHOR_KEY_HEX:
        raise EnsembleError("O1C-0120 anchor differs")
    queries = {
        row.get("query_ordinal"): row
        for row in rows[1:]
        if row.get("schema") == QUERY_SCHEMA
    }
    accepted = queries.get(31)
    refed = queries.get(32)
    if (
        not isinstance(accepted, dict)
        or accepted.get("phase") != "chunk_deletion"
        or accepted.get("block_size") != 8
        or accepted.get("status") != 20
        or accepted.get("accepted") is not True
        or accepted.get("result_core_width") != CENTER_WIDTH
        or accepted.get("active_width_after") != CENTER_WIDTH
        or accepted.get("result_core_mask_hex") != CENTER_MASK_HEX
        or not isinstance(refed, dict)
        or refed.get("phase") != "core_feed"
        or refed.get("status") != 20
        or refed.get("accepted") is not False
        or refed.get("result_core_width") != CENTER_WIDTH
        or refed.get("active_width_after") != CENTER_WIDTH
        or refed.get("result_core_mask_hex") != CENTER_MASK_HEX
    ):
        raise EnsembleError("accepted/re-fed O1C-0120 width-246 core differs")
    center_key = bytes.fromhex(ANCHOR_KEY_HEX)
    center_mask = bytes.fromhex(CENTER_MASK_HEX)
    free = tuple(
        variable
        for variable in range(1, KEY_BITS + 1)
        if not _mask_has(center_mask, variable)
    )
    if free != CENTER_FREE_VARIABLES:
        raise EnsembleError("width-246 free-variable inventory differs")
    o1c0119 = _strict_object(O1C0119_RESULT.read_bytes(), "O1C-0119 result")
    sources = o1c0119.get("sources")
    arms = o1c0119.get("arms")
    resolution = o1c0119.get("one_hop_resolution")
    if not isinstance(sources, dict) or not isinstance(arms, dict) or not isinstance(resolution, dict):
        raise EnsembleError("O1C-0119 structure differs")
    candidate_stream = sources.get("candidate_stream")
    a518b = arms.get("a518b_k44")
    resolvents = resolution.get("resolvents")
    if not isinstance(candidate_stream, list) or not isinstance(a518b, dict) or not isinstance(resolvents, list):
        raise EnsembleError("O1C-0119 source inventories differ")
    direct_rows = a518b.get("rows")
    if not isinstance(direct_rows, list):
        raise EnsembleError("O1C-0119 direct rows differ")
    candidate_by_ordinal = {
        row.get("ordinal"): row for row in candidate_stream if isinstance(row, dict)
    }
    direct_by_ordinal = {
        row.get("ordinal"): row for row in direct_rows if isinstance(row, dict)
    }
    center_direct = direct_by_ordinal.get(0)
    if not isinstance(center_direct, dict):
        raise EnsembleError("O1C-0119 center direct core differs")
    center_direct_clause = _integer_clause(center_direct.get("core_clause"), "center direct clause")
    if (
        center_direct.get("key_hex") != ANCHOR_KEY_HEX
        or center_direct.get("status") != 20
        or center_direct.get("core_width") != 255
        or center_direct_clause != _clause_from_mask(center_key, bytes.fromhex(str(center_direct.get("core_mask_hex"))))
    ):
        raise EnsembleError("O1C-0119 center direct core contract differs")

    loaded: dict[int, dict[str, object]] = {}
    for plan in ARM_PLANS:
        candidate_row = candidate_by_ordinal.get(plan.contrast_ordinal)
        direct_row = direct_by_ordinal.get(plan.contrast_ordinal)
        matches = [
            item
            for item in resolvents
            if isinstance(item, dict)
            and item.get("arm") == "a518b_k44"
            and item.get("pivot_variable") == plan.pivot
        ]
        if not isinstance(candidate_row, dict) or not isinstance(direct_row, dict) or len(matches) != 1:
            raise EnsembleError(f"sealed contrast inventory differs for pivot {plan.pivot}")
        key_hex = candidate_row.get("key_hex")
        if not isinstance(key_hex, str) or len(key_hex) != 64:
            raise EnsembleError("contrast key encoding differs")
        contrast_key = bytes.fromhex(key_hex)
        differences = [
            variable
            for variable in range(1, KEY_BITS + 1)
            if _key_bit(center_key, variable) != _key_bit(contrast_key, variable)
        ]
        direct_mask_hex = direct_row.get("core_mask_hex")
        if not isinstance(direct_mask_hex, str) or len(direct_mask_hex) != 64:
            raise EnsembleError("contrast direct mask differs")
        direct_mask = bytes.fromhex(direct_mask_hex)
        direct_clause = _integer_clause(direct_row.get("core_clause"), "contrast direct clause")
        sealed_resolvent = _integer_clause(matches[0].get("clause"), "sealed width-254 resolvent")
        computed_resolvent = _resolve_clauses(center_direct_clause, direct_clause, plan.pivot)
        resolvent_mask = _mask_from_clause(sealed_resolvent)
        if (
            candidate_row.get("family") != "top1_bitflip"
            or candidate_row.get("contrast_bit") != plan.pivot - 1
            or differences != [plan.pivot]
            or direct_row.get("family") != "top1_bitflip"
            or direct_row.get("key_hex") != key_hex
            or direct_row.get("status") != 20
            or direct_row.get("core_width") != INITIAL_WIDTH
            or _mask_width(direct_mask) != INITIAL_WIDTH
            or tuple(variable for variable in range(1, 257) if not _mask_has(direct_mask, variable)) != (256,)
            or direct_clause != _clause_from_mask(contrast_key, direct_mask)
            or matches[0].get("width") != 254
            or computed_resolvent != sealed_resolvent
            or _mask_width(resolvent_mask) != 254
            or tuple(variable for variable in range(1, 257) if not _mask_has(resolvent_mask, variable)) != (plan.pivot, 256)
        ):
            raise EnsembleError(f"exact contrast provenance differs for pivot {plan.pivot}")
        loaded[plan.pivot] = {
            "candidate_key_hex": key_hex,
            "direct_core_mask_hex": direct_mask.hex(),
            "direct_core_clause": list(direct_clause),
            "direct_core_clause_sha256": _clause_sha256(direct_clause),
            "direct_core_ordinal": plan.contrast_ordinal,
            "source_resolvent_clause": list(sealed_resolvent),
            "source_resolvent_clause_sha256": _clause_sha256(sealed_resolvent),
            "source_resolvent_mask_hex": resolvent_mask.hex(),
            "source_resolvent_width": 254,
        }
    return center_key, center_mask, loaded


def _order(plan: ArmPlan) -> list[int]:
    result = list(range(1, KEY_BITS + 1))
    if len(result) != KEY_BITS or set(result) != set(range(1, KEY_BITS + 1)):
        raise EnsembleError(f"invalid variable order for {plan.name}")
    return result


def _write_or_verify_order(plan: ArmPlan) -> tuple[Path, str]:
    path = WORK / f"order_{plan.name.lower()}.txt"
    payload = "".join(f"{variable}\n" for variable in _order(plan)).encode("ascii")
    if path.exists():
        if path.is_symlink() or path.read_bytes() != payload:
            raise EnsembleError(f"existing order differs for {plan.name}")
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    return path, hashlib.sha256(payload).hexdigest()


def _paths(plan: ArmPlan) -> dict[str, Path]:
    prefix = f"O1C0131_{plan.name}_{RUN_DATE}"
    return {
        "raw": RESEARCH / f"{prefix}_LIVE.jsonl",
        "derived": RESEARCH / f"{prefix}_DERIVED.jsonl",
        "stderr": RESEARCH / f"{prefix}_STDERR.log",
        "checkpoint": RESEARCH / f"{prefix}_CHECKPOINT.json",
        "result": RESEARCH / f"{prefix}_RESULT.json",
    }


def _verify_public_model(model_hex: object, public: object) -> bool:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise EnsembleError("native SAT model encoding differs")
    model = bytes.fromhex(model_hex)
    # PublicTargetView is intentionally kept as an opaque runtime object here;
    # this path never loads the historical reveal.
    return chacha20_blocks(
        model,
        public.counter_schedule[0],  # type: ignore[attr-defined]
        public.nonce,  # type: ignore[attr-defined]
        public.block_count,  # type: ignore[attr-defined]
    ) == public.output_blocks  # type: ignore[attr-defined]


def _append_sound_resolution(
    plan: ArmPlan,
    active_mask_hex: str,
    trigger: Mapping[str, object],
    sources: Mapping[str, object],
    derived_handle: BinaryIO,
    state: dict[str, object],
) -> None:
    active_mask = bytes.fromhex(active_mask_hex)
    center_mask = bytes.fromhex(str(sources["center_mask_hex"]))
    if not _mask_has(active_mask, plan.pivot) or not _mask_has(center_mask, plan.pivot):
        return
    center_key = bytes.fromhex(str(sources["center_key_hex"]))
    contrast_key = bytes.fromhex(str(sources["candidate_key_hex"]))
    if _key_bit(center_key, plan.pivot) == _key_bit(contrast_key, plan.pivot):
        raise EnsembleError("contrast pivot values are not complementary")
    center_clause = _integer_clause(sources["center_clause"], "live center clause")
    contrast_clause = _clause_from_mask(contrast_key, active_mask)
    derived_clause = _resolve_clauses(center_clause, contrast_clause, plan.pivot)
    derived_sha = _clause_sha256(derived_clause)
    seen = state["derived_clause_sha256s"]
    if not isinstance(seen, list):
        raise EnsembleError("derived-clause checkpoint inventory differs")
    if derived_sha in seen:
        return
    derived_mask = _mask_from_clause(derived_clause)
    center_set = set(center_clause)
    derived_set = set(derived_clause)
    record = {
        "schema": "o1-256-same-formula-one-pivot-resolvent-v1",
        "attempt_id": ATTEMPT_ID,
        "emitted_at": _now(),
        "arm": plan.name,
        "pivot_variable": plan.pivot,
        "trigger": dict(trigger),
        "rule": "sound propositional resolution on exactly one complementary pivot",
        "formula": {
            "arm": "a518b_k44",
            "cnf_sha256": CNF_SHA256,
            "both_parent_clauses_exact_status20_same_formula": True,
        },
        "center_parent": {
            "attempt_id": "O1C-0120",
            "partial_sha256": PREDECESSOR_PARTIAL_SHA256,
            "query_ordinal": 31,
            "width": CENTER_WIDTH,
            "mask_hex": center_mask.hex(),
            "clause_sha256": _clause_sha256(center_clause),
        },
        "contrast_parent": {
            "candidate_key_hex": contrast_key.hex(),
            "width": _mask_width(active_mask),
            "mask_hex": active_mask.hex(),
            "clause_sha256": _clause_sha256(contrast_clause),
        },
        "derived": {
            "clause": list(derived_clause),
            "clause_sha256": derived_sha,
            "mask_hex": derived_mask.hex(),
            "width": len(derived_clause),
            "free_bits": KEY_BITS - len(derived_clause),
            "strictly_subsumes_center": derived_set < center_set,
            "center_width_delta": CENTER_WIDTH - len(derived_clause),
        },
        "historical_reveal_read": False,
    }
    derived_handle.write(_canonical(record) + b"\n")
    os.fsync(derived_handle.fileno())
    seen.append(derived_sha)
    state["derived_clause_count"] = len(seen)
    current_best = state.get("best_derived_width")
    width = len(derived_clause)
    if current_best is None or width < _integer(current_best, "best derived width", 1):
        state["best_derived_width"] = width
        state["best_derived_clause_sha256"] = derived_sha


def _checkpoint_document(
    plan: ArmPlan,
    state: Mapping[str, object],
    sources: Mapping[str, object],
) -> dict[str, object]:
    return {
        "schema": "o1-256-parallel-core-ensemble-arm-checkpoint-v1",
        "attempt_id": ATTEMPT_ID,
        "updated_at": _now(),
        "arm": {
            "name": plan.name,
            "pivot": plan.pivot,
            "contrast_ordinal": plan.contrast_ordinal,
            "order_kind": "natural",
        },
        "sources": dict(sources),
        "state": dict(state),
        "wall_clock_timeout_seconds": None,
        "historical_reveal_read": False,
        "page_burns": 0,
    }


def _run_arm(
    plan: ArmPlan,
    process: subprocess.Popen[bytes],
    paths: Mapping[str, Path],
    sources: Mapping[str, object],
    public: object,
    shared: dict[str, dict[str, object]],
    lock: threading.Lock,
) -> None:
    state = shared[plan.name]
    raw_path = paths["raw"]
    derived_path = paths["derived"]
    checkpoint_path = paths["checkpoint"]
    result_path = paths["result"]
    try:
        if process.stdout is None:
            raise EnsembleError("native stdout pipe is absent")
        with (
            raw_path.open("xb", buffering=0) as raw_handle,
            derived_path.open("xb", buffering=0) as derived_handle,
        ):
            header_seen = False
            footer: dict[str, object] | None = None
            expected_ordinal = 0
            _append_sound_resolution(
                plan,
                str(sources["initial_mask_hex"]),
                {
                    "kind": "sealed_o1c0119_direct_core",
                    "direct_core_ordinal": plan.contrast_ordinal,
                },
                sources,
                derived_handle,
                state,
            )
            for line in iter(process.stdout.readline, b""):
                if not line.endswith(b"\n") or len(line) > 32_768:
                    raise EnsembleError(f"noncanonical native line for {plan.name}")
                row = _strict_object(line, f"{plan.name} native row")
                raw_handle.write(line)
                os.fsync(raw_handle.fileno())
                schema = row.get("schema")
                if schema == HEADER_SCHEMA:
                    if header_seen or expected_ordinal or footer is not None:
                        raise EnsembleError(f"duplicate/late header for {plan.name}")
                    if (
                        row.get("candidate_hex") != sources["candidate_key_hex"]
                        or row.get("initial_mask_hex") != sources["initial_mask_hex"]
                        or row.get("initial_width") != INITIAL_WIDTH
                        or row.get("order_sha256") != sources["order_sha256"]
                        or row.get("conflict_limit_per_query") != CONFLICT_LIMIT
                        or row.get("query_limit") != QUERY_LIMIT
                        or row.get("seed") != SEED
                    ):
                        raise EnsembleError(f"native header contract differs for {plan.name}")
                    header_seen = True
                    state["header_seen"] = True
                elif schema == QUERY_SCHEMA:
                    if not header_seen or footer is not None:
                        raise EnsembleError(f"query position differs for {plan.name}")
                    ordinal = _integer(row.get("query_ordinal"), "query ordinal")
                    if ordinal != expected_ordinal:
                        raise EnsembleError(f"query ordinal differs for {plan.name}")
                    expected_ordinal += 1
                    status = _integer(row.get("status"), "query status")
                    if status not in (0, 10, 20):
                        raise EnsembleError(f"query status differs for {plan.name}")
                    active_width = _integer(row.get("active_width_after"), "active width", 1)
                    if active_width > INITIAL_WIDTH:
                        raise EnsembleError(f"active width increased for {plan.name}")
                    state["query_count"] = expected_ordinal
                    state["last_status"] = status
                    state["last_active_width"] = active_width
                    state["last_query_at"] = _now()
                    state["peak_rss_bytes"] = _integer(row.get("peak_rss_bytes"), "peak RSS")
                    if row.get("accepted") is True:
                        trajectory = state["accepted_width_trajectory"]
                        if not isinstance(trajectory, list):
                            raise EnsembleError("checkpoint trajectory differs")
                        if active_width >= trajectory[-1]:
                            raise EnsembleError(f"accepted width did not shrink for {plan.name}")
                        trajectory.append(active_width)
                        result_mask_hex = row.get("result_core_mask_hex")
                        if (
                            not isinstance(result_mask_hex, str)
                            or len(result_mask_hex) != 64
                            or _mask_width(bytes.fromhex(result_mask_hex)) != active_width
                        ):
                            raise EnsembleError(f"accepted core mask differs for {plan.name}")
                        state["current_active_mask_hex"] = result_mask_hex
                        _append_sound_resolution(
                            plan,
                            result_mask_hex,
                            {
                                "kind": "native_status20_shrink",
                                "query_ordinal": ordinal,
                                "phase": row.get("phase"),
                                "block_size": row.get("block_size"),
                                "native_row_sha256": hashlib.sha256(line).hexdigest(),
                            },
                            sources,
                            derived_handle,
                            state,
                        )
                    if status == 10:
                        model_hex = row.get("key_model_hex")
                        if not _verify_public_model(model_hex, public):
                            process.terminate()
                            raise EnsembleError(f"SAT model failed public verification for {plan.name}")
                        verified = state["public_verified_sat_models"]
                        if not isinstance(verified, list):
                            raise EnsembleError("SAT checkpoint inventory differs")
                        verified.append({"query_ordinal": ordinal, "key_hex": model_hex})
                elif schema == FOOTER_SCHEMA:
                    if not header_seen or footer is not None:
                        raise EnsembleError(f"footer position differs for {plan.name}")
                    if row.get("query_count") != expected_ordinal:
                        raise EnsembleError(f"footer query count differs for {plan.name}")
                    footer = row
                    state["footer_seen"] = True
                    state["terminal_reason"] = row.get("terminal_reason")
                    state["final_width"] = row.get("final_width")
                else:
                    raise EnsembleError(f"native schema differs for {plan.name}")
                _atomic_json(checkpoint_path, _checkpoint_document(plan, state, sources))

        returncode = process.wait()
        state["returncode"] = returncode
        state["completed_at"] = _now()
        if returncode != 0:
            raise EnsembleError(f"native process exited {returncode} for {plan.name}")
        if footer is None:
            raise EnsembleError(f"native footer missing for {plan.name}")
        final_width = _integer(footer.get("final_width"), "final width", 1)
        result = {
            "schema": "o1-256-parallel-core-ensemble-arm-result-v1",
            "attempt_id": ATTEMPT_ID,
            "completed_at": state["completed_at"],
            "arm": {
                "name": plan.name,
                "pivot": plan.pivot,
                "contrast_ordinal": plan.contrast_ordinal,
                "order_kind": "natural",
            },
            "classification": (
                "EXACT_FULL256_PUBLIC_PREIMAGE_RECOVERY"
                if state["public_verified_sat_models"]
                else "EXACT_PARALLEL_CORE_DISTILLATION"
                if final_width < INITIAL_WIDTH
                else "EXACT_WIDTH255_CONTRAST_NO_FURTHER_DISTILLATION"
            ),
            "sources": dict(sources),
            "science": {
                "initial_core_width": INITIAL_WIDTH,
                "final_core_width": final_width,
                "width_reduction": INITIAL_WIDTH - final_width,
                "free_bits": KEY_BITS - final_width,
                "accepted_width_trajectory": state["accepted_width_trajectory"],
                "query_count": footer.get("query_count"),
                "total_conflicts": footer.get("total_conflicts"),
                "terminal_reason": footer.get("terminal_reason"),
                "public_verified_sat_models": state["public_verified_sat_models"],
                "derived_clause_count": state["derived_clause_count"],
                "best_derived_width": state["best_derived_width"],
                "best_derived_clause_sha256": state["best_derived_clause_sha256"],
            },
            "native_footer": footer,
            "raw_jsonl": {
                "path": str(raw_path.relative_to(ROOT)),
                "sha256": _sha256_file(raw_path),
                "bytes": raw_path.stat().st_size,
            },
            "derived_jsonl": {
                "path": str(derived_path.relative_to(ROOT)),
                "sha256": _sha256_file(derived_path),
                "bytes": derived_path.stat().st_size,
            },
            "wall_clock_timeout_seconds": None,
            "historical_reveal_read": False,
            "page_burns": 0,
        }
        _atomic_json(result_path, result)
        state["result_sha256"] = _sha256_file(result_path)
    except Exception as exc:  # noqa: BLE001 - persist every worker failure
        state["error"] = f"{type(exc).__name__}: {exc}"
        state["completed_at"] = _now()
        if process.poll() is None:
            process.terminate()
        process.wait()
    finally:
        _atomic_json(checkpoint_path, _checkpoint_document(plan, state, sources))
        with lock:
            # The supervisor checkpoint is rewritten only after an arm state is
            # internally consistent; per-arm JSONL remains the primary live log.
            _atomic_json(
                RESEARCH / f"O1C0131_CONTRAST_CORE_ENSEMBLE_CHECKPOINT_{RUN_DATE}.json",
                {
                    "schema": "o1-256-parallel-core-ensemble-checkpoint-v1",
                    "attempt_id": ATTEMPT_ID,
                    "updated_at": _now(),
                    "supervisor_pid": os.getpid(),
                    "wall_clock_timeout_seconds": None,
                    "arms": shared,
                },
            )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-only", action="store_true")
    return parser


def main() -> int:
    args = _parser().parse_args()
    for path, expected, label in (
        (CNF, CNF_SHA256, "A518B-K4,4 CNF"),
        (EXECUTABLE, EXECUTABLE_SHA256, "native executable"),
        (ROOT / "scratch/cadical_full256_core_shrinker.cpp", NATIVE_SOURCE_SHA256, "native source"),
    ):
        _assert_seal(path, expected, label)
    center_key, center_mask, contrast_sources = _load_exact_sources()
    if center_key.hex() != ANCHOR_KEY_HEX or center_mask.hex() != CENTER_MASK_HEX:
        raise EnsembleError("anchor key encoding differs")
    _publication, public = predecessor._load_public()  # noqa: SLF001

    arm_sources: dict[str, dict[str, object]] = {}
    for plan in ARM_PLANS:
        order_path, order_sha = _write_or_verify_order(plan)
        contrast = contrast_sources[plan.pivot]
        arm_sources[plan.name] = {
            "predecessor_partial_sha256": PREDECESSOR_PARTIAL_SHA256,
            "predecessor_accepted_query_ordinal": 31,
            "predecessor_refeed_query_ordinal": 32,
            "o1c0119_result_sha256": O1C0119_RESULT_SHA256,
            "cnf_sha256": CNF_SHA256,
            "native_source_sha256": NATIVE_SOURCE_SHA256,
            "native_executable_sha256": EXECUTABLE_SHA256,
            "public_view_sha256": public.digest(),
            "center_key_hex": ANCHOR_KEY_HEX,
            "center_mask_hex": center_mask.hex(),
            "center_clause": list(_clause_from_mask(center_key, center_mask)),
            "center_clause_sha256": _clause_sha256(
                _clause_from_mask(center_key, center_mask)
            ),
            "candidate_key_hex": contrast["candidate_key_hex"],
            "initial_mask_hex": contrast["direct_core_mask_hex"],
            "initial_width": INITIAL_WIDTH,
            "initial_free_variables": [256],
            "pivot_variable": plan.pivot,
            "contrast_ordinal": plan.contrast_ordinal,
            "sealed_contrast_provenance": contrast,
            "order_path": str(order_path.relative_to(ROOT)),
            "order_sha256": order_sha,
            "runner_sha256": _sha256_file(Path(__file__)),
        }
    if args.validate_only:
        baseline_resolution_widths = {
            plan.name: len(
                _resolve_clauses(
                    _integer_clause(
                        arm_sources[plan.name]["center_clause"],
                        "validation center clause",
                    ),
                    _clause_from_mask(
                        bytes.fromhex(
                            str(arm_sources[plan.name]["candidate_key_hex"])
                        ),
                        bytes.fromhex(
                            str(arm_sources[plan.name]["initial_mask_hex"])
                        ),
                    ),
                    plan.pivot,
                )
            )
            for plan in ARM_PLANS
        }
        if set(baseline_resolution_widths.values()) != {254}:
            raise EnsembleError("baseline contrast resolution widths differ")
        print(
            _canonical(
                {
                    "validated": True,
                    "arm_count": len(ARM_PLANS),
                    "pivots": [plan.pivot for plan in ARM_PLANS],
                    "orders": ["natural" for _plan in ARM_PLANS],
                    "initial_width": INITIAL_WIDTH,
                    "center_width": CENTER_WIDTH,
                    "center_free_variables": list(CENTER_FREE_VARIABLES),
                    "baseline_resolution_widths": baseline_resolution_widths,
                    "runner_sha256": _sha256_file(Path(__file__)),
                }
            ).decode("ascii")
        )
        return 0

    all_paths = {plan.name: _paths(plan) for plan in ARM_PLANS}
    for paths in all_paths.values():
        for path in paths.values():
            if path.exists():
                raise EnsembleError(f"refusing to overwrite ensemble artifact: {path.name}")

    started_at = _now()
    shared: dict[str, dict[str, object]] = {}
    processes: dict[str, subprocess.Popen[bytes]] = {}
    lock = threading.Lock()
    for plan in ARM_PLANS:
        paths = all_paths[plan.name]
        stderr_handle: BinaryIO = paths["stderr"].open("xb", buffering=0)
        order_path = ROOT / str(arm_sources[plan.name]["order_path"])
        command = (
            str(EXECUTABLE),
            "--cnf",
            str(CNF),
            "--candidate-hex",
            str(arm_sources[plan.name]["candidate_key_hex"]),
            "--initial-mask-hex",
            str(arm_sources[plan.name]["initial_mask_hex"]),
            "--order",
            str(order_path),
            "--conflict-limit",
            str(CONFLICT_LIMIT),
            "--query-limit",
            str(QUERY_LIMIT),
            "--seed",
            str(SEED),
        )
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr_handle,
            bufsize=0,
        )
        stderr_handle.close()
        processes[plan.name] = process
        shared[plan.name] = {
            "pid": process.pid,
            "command": list(command),
            "started_at": started_at,
            "header_seen": False,
            "footer_seen": False,
            "query_count": 0,
            "last_status": None,
            "last_active_width": INITIAL_WIDTH,
            "current_active_mask_hex": arm_sources[plan.name]["initial_mask_hex"],
            "accepted_width_trajectory": [INITIAL_WIDTH],
            "public_verified_sat_models": [],
            "derived_clause_sha256s": [],
            "derived_clause_count": 0,
            "best_derived_width": None,
            "best_derived_clause_sha256": None,
            "peak_rss_bytes": None,
            "error": None,
        }

    manifest = {
        "schema": "o1-256-parallel-core-ensemble-manifest-v1",
        "attempt_id": ATTEMPT_ID,
        "started_at": started_at,
        "supervisor_pid": os.getpid(),
        "arm_count": len(ARM_PLANS),
        "expected_peak_native_rss_bytes": len(ARM_PLANS) * 600_000_000,
        "wall_clock_timeout_seconds": None,
        "historical_reveal_read": False,
        "page_burns": 0,
        "arms": {
            plan.name: {
                "plan": {
                    "pivot": plan.pivot,
                    "contrast_ordinal": plan.contrast_ordinal,
                    "order_kind": "natural",
                },
                "sources": arm_sources[plan.name],
                "paths": {key: str(value.relative_to(ROOT)) for key, value in all_paths[plan.name].items()},
                "pid": processes[plan.name].pid,
                "command": shared[plan.name]["command"],
            }
            for plan in ARM_PLANS
        },
    }
    _atomic_json(
        RESEARCH / f"O1C0131_CONTRAST_CORE_ENSEMBLE_MANIFEST_{RUN_DATE}.json",
        manifest,
    )
    _atomic_json(
        RESEARCH / f"O1C0131_CONTRAST_CORE_ENSEMBLE_CHECKPOINT_{RUN_DATE}.json",
        {
            "schema": "o1-256-parallel-core-ensemble-checkpoint-v1",
            "attempt_id": ATTEMPT_ID,
            "updated_at": _now(),
            "supervisor_pid": os.getpid(),
            "wall_clock_timeout_seconds": None,
            "arms": shared,
        },
    )
    print(_canonical(manifest).decode("ascii"), flush=True)

    threads = [
        threading.Thread(
            target=_run_arm,
            name=plan.name,
            args=(
                plan,
                processes[plan.name],
                all_paths[plan.name],
                arm_sources[plan.name],
                public,
                shared,
                lock,
            ),
        )
        for plan in ARM_PLANS
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    failures = [name for name, state in shared.items() if state.get("error")]
    completed = {
        "schema": "o1-256-parallel-core-ensemble-completion-v1",
        "attempt_id": ATTEMPT_ID,
        "started_at": started_at,
        "completed_at": _now(),
        "supervisor_pid": os.getpid(),
        "failures": failures,
        "arms": shared,
        "wall_clock_timeout_seconds": None,
    }
    completion_path = RESEARCH / f"O1C0131_CONTRAST_CORE_ENSEMBLE_COMPLETION_{RUN_DATE}.json"
    _atomic_json(completion_path, completed)
    print(_canonical(completed).decode("ascii"), flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EnsembleError, predecessor.K44AssumptionCoreError) as exc:
        print(f"o1c0131_contrast_core_ensemble: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
