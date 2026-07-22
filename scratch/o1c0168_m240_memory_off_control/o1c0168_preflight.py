#!/usr/bin/env python3
"""Seal O1C-0168 matched M240 memory-off control without running it."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
O1C0156 = ROOT / "scratch/o1c0156_explicit_mask_resident"
if str(O1C0156) not in sys.path:
    sys.path.insert(0, str(O1C0156))

import explicit_mask_controller_v2 as controller  # noqa: E402  # pyright: ignore[reportMissingImports]


ATTEMPT_ID = "O1C-0168"
RUN_DATE = "20260722"
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"
MATCH_EXCLUDED_FIELDS = ("native_pid", "wall_microseconds")

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
PARENT_M242_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
)
PARENT_M242_CLAUSE_SHA256 = (
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
)
DROP_VARIABLES = (225, 246)
DROP_MASK_HEX = "0000000000000000000000000000000000000000000000000000000001002000"
M240_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
M240_CLAUSE_SHA256 = "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
INITIAL_SELECTOR_GENERATION = 1698
NATIVE_QUERY_CAPACITY = 512
EXECUTOR_SCIENTIFIC_QUERY_CAP = 1
FROZEN_SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"

CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
FEED_ORDER = ROOT / "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"

NATIVE_SOURCE = O1C0156 / "explicit_mask_resident_v2.cpp"
NATIVE_BINARY = O1C0156 / "explicit-mask-resident-v2"
CONTROLLER_SOURCE = O1C0156 / "explicit_mask_controller_v2.py"
O1C0156_PREFLIGHT = O1C0156 / "O1C0156_EXPLICIT_MASK_PREFLIGHT_V2.json"

O1C0161 = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0161_PREFLIGHT = O1C0161 / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_PREFLIGHT.json"
O1C0161_RESULT = O1C0161 / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json"
O1C0161_LIVE = O1C0161 / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl"
O1C0161_FROZEN_ORDER = O1C0161 / "O1C0161_FROZEN_SELECTOR_ORDER_20260722.txt"
O1C0161_FROZEN_CAPTURE = O1C0161 / "O1C0161_FROZEN_SELECTOR_CAPTURE_20260722.json"

EXECUTOR = HERE / "execute_o1c0168.py"
TOY = HERE / "toy_o1c0168_memory_off.py"
TEST_SOURCE = HERE / "test_o1c0168_memory_off_control.py"
README = HERE / "README.md"
MAKEFILE = HERE / "Makefile"

PREFIX = f"O1C0168_M240_MEMORY_OFF_CONTROL_{RUN_DATE}"
PREFLIGHT_RESULT = HERE / f"{PREFIX}_PREFLIGHT.json"
LIVE_RESULT = HERE / f"{PREFIX}_LIVE.jsonl"
COMMAND_LOG = HERE / f"{PREFIX}_COMMANDS.jsonl"
ACK_LOG = HERE / f"{PREFIX}_ACKS.jsonl"
STDERR_RESULT = HERE / f"{PREFIX}_STDERR.log"
FINAL_RESULT = HERE / f"{PREFIX}_RESULT.json"
PID_MANIFEST = HERE / f"{PREFIX}_PID.json"
PRIVATE_ORDER = HERE / f"{PREFIX}_PRIVATE_SELECTOR_ORDER.txt"
PRIVATE_METADATA = HERE / f"{PREFIX}_PRIVATE_SELECTOR_METADATA.json"
RUN_LOCK = HERE / f".{PREFIX}_RUNNING"

ARCHIVED_HEADER_KEYS = frozenset(
    {
        "schema",
        "cadical_version",
        "native_pid",
        "variables",
        "key_variables",
        "conflict_limit_per_query",
        "query_limit",
        "seed",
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
        "command_contract",
        "mask_policy",
        "state_lifecycle",
        "status0_contract",
        "status20_contract",
        "sat_contract",
        "target_or_reveal_consumed",
        "scientific_timeout",
    }
)
ARCHIVED_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "native_pid",
        "command_sequence",
        "command_id",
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
        "wall_microseconds",
        "key_model_hex",
        "public_verification_required",
    }
)
ARCHIVED_FOOTER_KEYS = frozenset(
    {
        "schema",
        "native_pid",
        "append_only",
        "explicit_terminal",
        "terminal_reason",
        "terminal_detail",
        "initial_width",
        "final_active_mask_hex",
        "final_width",
        "query_count",
        "next_sequence",
        "active_generation",
        "sat_count",
        "unsat_count",
        "unknown_count",
        "adopted_core_count",
        "total_conflicts",
        "total_decisions",
        "total_propagations",
        "injected_clause_sha256",
    }
)


class PreflightError(RuntimeError):
    """A sealed dependency, archived receipt, or launch contract differs."""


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


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def object_(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PreflightError(f"{label} is not an object")
    return value


def artifact(path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"artifact differs: {path}")
    return {
        "path": str(path.relative_to(ROOT)),
        "bytes": path.stat().st_size,
        "sha256": sha256_path(path),
    }


def strict_json(path: Path, label: str) -> Mapping[str, Any]:
    try:
        return object_(json.loads(path.read_bytes()), label)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PreflightError(f"{label} is unavailable or invalid") from exc


def require_contained(path: Path) -> None:
    try:
        path.resolve().relative_to(HERE.resolve())
    except ValueError as exc:
        raise PreflightError(f"path escapes O1C0168 workspace: {path}") from exc


def private_metadata_object() -> dict[str, object]:
    return {
        "schema": SELECTOR_SCHEMA,
        "generation": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
    }


def scientific_receipt_view(receipt: Mapping[str, object]) -> dict[str, object]:
    return {
        key: value
        for key, value in receipt.items()
        if key not in MATCH_EXCLUDED_FIELDS
    }


def _load_jsonl(path: Path, label: str) -> list[Mapping[str, Any]]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"{label} is absent or not regular")
    rows: list[Mapping[str, Any]] = []
    with path.open("rb") as handle:
        for line_number, raw in enumerate(handle, start=1):
            if not raw.endswith(b"\n"):
                raise PreflightError(f"{label} line {line_number} is incomplete")
            try:
                rows.append(object_(json.loads(raw), f"{label} line {line_number}"))
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise PreflightError(f"{label} line {line_number} differs") from exc
    return rows


def exact_integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise PreflightError(f"{label} is not an integer >= {minimum}")
    return value


def _require_canonical_value(actual: object, expected: object, label: str) -> None:
    if canonical(actual) != canonical(expected):
        raise PreflightError(f"{label} differs")


def audit_archived_trajectory(
    header: Mapping[str, object],
    receipts: Sequence[Mapping[str, object]],
    footer: Mapping[str, object],
) -> dict[str, object]:
    if frozenset(header) != ARCHIVED_HEADER_KEYS:
        raise PreflightError("archived O1C-0161 header key set differs")
    native_pid = exact_integer(header.get("native_pid"), "archived native PID", 1)
    expected_header = {
        "schema": controller.HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "variables": 259616,
        "key_variables": 256,
        "conflict_limit_per_query": 4096,
        "query_limit": NATIVE_QUERY_CAPACITY,
        "seed": 0,
        "candidate_hex": CANDIDATE_HEX,
        "initial_mask_hex": PARENT_M242_MASK_HEX,
        "initial_width": 242,
        "active_generation": 0,
        "feed_order_sha256": FEED_ORDER_SHA256,
        "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
        "initial_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
        "injected_clause_sha256": PARENT_M242_CLAUSE_SHA256,
        "command_schema": controller.COMMAND_SCHEMA,
        "receipt_schema": controller.RECEIPT_SCHEMA,
        "command_contract": "newline-delimited-canonical-json-at-safe-boundaries",
        "mask_policy": "controller-explicit-overlap-allowed-exact-duplicate-rejected",
        "state_lifecycle": "single-process-persistent-core-and-learned-clauses",
        "status0_contract": "active-unchanged-and-command-loop-continues",
        "status20_contract": "adopt-exact-failed-assumption-core",
        "sat_contract": "emit-model-for-later-public-verification",
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }
    for key, expected in expected_header.items():
        _require_canonical_value(header.get(key), expected, f"archived header {key}")
    if len(receipts) != 107:
        raise PreflightError("archived O1C-0161 receipt count differs")

    previous_totals = {"conflicts": 0, "decisions": 0, "propagations": 0}
    for index, receipt in enumerate(receipts):
        if frozenset(receipt) != ARCHIVED_RECEIPT_KEYS:
            raise PreflightError(f"archived receipt {index} key set differs")
        terminal = index == 106
        expected_previous = None if index == 0 else index - 1
        expected_receipt = {
            "schema": controller.RECEIPT_SCHEMA,
            "native_pid": native_pid,
            "command_sequence": index,
            "command_id": f"O1C0161_M240_{index:03d}",
            "previous_receipt_sequence": expected_previous,
            "policy_label": "resident_same_query_compounding",
            "context_label": "m240_p225_p246",
            "phase": "motif",
            "attempted_count": index,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": expected_previous,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
            "expected_selector_generation": INITIAL_SELECTOR_GENERATION + index,
            "expected_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "observed_selector_generation": INITIAL_SELECTOR_GENERATION + index,
            "observed_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "selector_reload_status": "unchanged" if index == 0 else "metadata_advanced",
            "active_generation_before": 0,
            "active_generation_after": 1 if terminal else 0,
            "active_mask_before_hex": PARENT_M242_MASK_HEX,
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M240_MASK_HEX,
            "query_width": 240,
            "status": 20 if terminal else 0,
            "result_core_mask_hex": M240_MASK_HEX if terminal else controller.ZERO_MASK_HEX,
            "result_core_width": 240 if terminal else 0,
            "active_mask_after_hex": M240_MASK_HEX if terminal else PARENT_M242_MASK_HEX,
            "active_width_after": 240 if terminal else 242,
            "adopted_core": terminal,
            "key_model_hex": None,
            "public_verification_required": False,
        }
        for key, expected in expected_receipt.items():
            _require_canonical_value(
                receipt.get(key), expected, f"archived receipt {index} {key}"
            )
        exact_integer(
            receipt.get("wall_microseconds"),
            f"archived receipt {index} wall microseconds",
        )
        for counter in previous_totals:
            delta = exact_integer(
                receipt.get(f"delta_{counter}"),
                f"archived receipt {index} delta {counter}",
            )
            cumulative = exact_integer(
                receipt.get(f"cumulative_{counter}"),
                f"archived receipt {index} cumulative {counter}",
            )
            if cumulative != previous_totals[counter] + delta:
                raise PreflightError(
                    f"archived receipt {index} cumulative {counter} differs"
                )
            previous_totals[counter] = cumulative
        if not terminal and exact_integer(
            receipt.get("delta_conflicts"),
            f"archived receipt {index} UNKNOWN conflicts",
        ) < 4096:
            raise PreflightError(
                f"archived receipt {index} did not exhaust the conflict limit"
            )

    if frozenset(footer) != ARCHIVED_FOOTER_KEYS:
        raise PreflightError("archived O1C-0161 footer key set differs")
    expected_footer = {
        "schema": controller.FOOTER_SCHEMA,
        "native_pid": native_pid,
        "append_only": True,
        "explicit_terminal": True,
        "terminal_reason": "controller_stop",
        "terminal_detail": "status20_exact_M240_core",
        "initial_width": 242,
        "final_active_mask_hex": M240_MASK_HEX,
        "final_width": 240,
        "query_count": 107,
        "next_sequence": 108,
        "active_generation": 1,
        "sat_count": 0,
        "unsat_count": 1,
        "unknown_count": 106,
        "adopted_core_count": 1,
        "total_conflicts": previous_totals["conflicts"],
        "total_decisions": previous_totals["decisions"],
        "total_propagations": previous_totals["propagations"],
        "injected_clause_sha256": PARENT_M242_CLAUSE_SHA256,
    }
    for key, expected in expected_footer.items():
        _require_canonical_value(footer.get(key), expected, f"archived footer {key}")
    trajectory = {
        "header": dict(header),
        "receipts": [dict(receipt) for receipt in receipts],
        "footer": dict(footer),
    }
    return {
        "validated": True,
        "receipt_count": 107,
        "single_native_pid": native_pid,
        "status0_prefix_count": 106,
        "status20_terminal_index": 106,
        "trajectory_sha256": sha256_bytes(canonical(trajectory)),
    }


def archived_trajectory() -> tuple[
    Mapping[str, Any], list[Mapping[str, Any]], Mapping[str, Any]
]:
    rows = _load_jsonl(O1C0161_LIVE, "O1C-0161 live log")
    if len(rows) != 109:
        raise PreflightError("O1C-0161 live log row count differs")
    header, receipts, footer = rows[0], rows[1:108], rows[108]
    audit_archived_trajectory(header, receipts, footer)
    return header, receipts, footer


def archived_rows() -> tuple[
    Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]
]:
    header, receipts, footer = archived_trajectory()
    return header, receipts[0], receipts[-1], footer


def semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        PARENT_M242_MASK_HEX,
        "--inject-proven-clause-sha256",
        PARENT_M242_CLAUSE_SHA256,
        "--feed-order",
        str(FEED_ORDER.relative_to(ROOT)),
        "--live-order",
        str(PRIVATE_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(PRIVATE_METADATA.relative_to(ROOT)),
        "--conflict-limit",
        "4096",
        "--query-limit",
        str(NATIVE_QUERY_CAPACITY),
        "--seed",
        "0",
    ]


def sealed_dependencies() -> dict[str, object]:
    return {
        "full_round_cnf": artifact(CNF),
        "natural_feed_order": artifact(FEED_ORDER),
        "o1c0156_native_binary": artifact(NATIVE_BINARY),
        "o1c0156_native_source": artifact(NATIVE_SOURCE),
        "o1c0156_controller": artifact(CONTROLLER_SOURCE),
        "o1c0156_preflight": artifact(O1C0156_PREFLIGHT),
        "o1c0161_preflight": artifact(O1C0161_PREFLIGHT),
        "o1c0161_result": artifact(O1C0161_RESULT),
        "o1c0161_live": artifact(O1C0161_LIVE),
        "o1c0161_frozen_order": artifact(O1C0161_FROZEN_ORDER),
        "o1c0161_frozen_capture": artifact(O1C0161_FROZEN_CAPTURE),
    }


def implementation_seals() -> dict[str, object]:
    return {
        "preflight_source": artifact(Path(__file__)),
        "executor_source": artifact(EXECUTOR),
        "toy_source": artifact(TOY),
        "test_source": artifact(TEST_SOURCE),
        "readme": artifact(README),
        "makefile": artifact(MAKEFILE),
    }


def validate_exact_identity() -> dict[str, object]:
    if sha256_path(CNF) != CNF_SHA256:
        raise PreflightError("sealed CNF hash differs")
    if sha256_path(FEED_ORDER) != FEED_ORDER_SHA256:
        raise PreflightError("sealed natural feed order hash differs")
    if sha256_path(O1C0161_FROZEN_ORDER) != FROZEN_SELECTOR_ORDER_SHA256:
        raise PreflightError("sealed frozen selector order hash differs")
    if controller.mask_difference(
        bytes.fromhex(PARENT_M242_MASK_HEX), bytes.fromhex(DROP_MASK_HEX)
    ).hex() != M240_MASK_HEX:
        raise PreflightError("M240 mask derivation differs")
    if controller.mask_width(M240_MASK_HEX, "M240") != 240:
        raise PreflightError("M240 width differs")
    header, receipts, footer = archived_trajectory()
    attempt0, hot = receipts[0], receipts[-1]
    trajectory = {
        "header": dict(header),
        "receipts": [dict(receipt) for receipt in receipts],
        "footer": dict(footer),
    }
    trajectory_audit = audit_archived_trajectory(header, receipts, footer)
    selector_metadata = private_metadata_object()
    return {
        "archived_header_scientific_sha256": sha256_bytes(
            canonical(
                {
                    key: value
                    for key, value in header.items()
                    if key != "native_pid"
                }
            )
        ),
        "archived_attempt0_receipt_scientific_sha256": sha256_bytes(
            canonical(scientific_receipt_view(attempt0))
        ),
        "archived_hot_receipt_scientific_sha256": sha256_bytes(
            canonical(scientific_receipt_view(hot))
        ),
        "archived_attempt0_receipt": dict(attempt0),
        "archived_hot_receipt": dict(hot),
        "archived_footer": dict(footer),
        "archived_trajectory": trajectory,
        "archived_trajectory_audit": trajectory_audit,
        "private_selector_metadata": selector_metadata,
        "private_selector_metadata_sha256": sha256_bytes(canonical(selector_metadata)),
    }


def build_payload() -> dict[str, object]:
    identity = validate_exact_identity()
    for path in (
        PREFLIGHT_RESULT,
        LIVE_RESULT,
        COMMAND_LOG,
        ACK_LOG,
        STDERR_RESULT,
        FINAL_RESULT,
        PID_MANIFEST,
        PRIVATE_ORDER,
        PRIVATE_METADATA,
        RUN_LOCK,
    ):
        require_contained(path)
    return {
        "schema": "o1c0168-m240-memory-off-control-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "PREPARE_MATCHED_M240_MEMORY_OFF_CONTROL",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
        },
        "query": {
            "injected_exact_clause_mask_hex": PARENT_M242_MASK_HEX,
            "injected_exact_clause_width": 242,
            "injected_exact_clause_sha256": PARENT_M242_CLAUSE_SHA256,
            "attempted_drop_variables": list(DROP_VARIABLES),
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M240_MASK_HEX,
            "query_width": 240,
            "query_clause_sha256": M240_CLAUSE_SHA256,
            "conflict_limit_per_attempt": 4096,
            "maximum_queries": EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "native_capacity": NATIVE_QUERY_CAPACITY,
            "executor_scientific_query_cap": EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "seed": 0,
        },
        "selector": {
            "frozen_source": str(O1C0161_FROZEN_ORDER.relative_to(ROOT)),
            "frozen_source_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "initial_metadata": identity["private_selector_metadata"],
            "initial_metadata_sha256": identity["private_selector_metadata_sha256"],
            "mutable_live_selector_read_at_execution": False,
            "initial_generation": INITIAL_SELECTOR_GENERATION,
        },
        "archived_match_target": {
            "o1c0161_attempt0_live_path": str(O1C0161_LIVE.relative_to(ROOT)),
            "o1c0161_trajectory": identity["archived_trajectory"],
            "o1c0161_trajectory_audit": identity["archived_trajectory_audit"],
            "o1c0161_attempt0_receipt": identity["archived_attempt0_receipt"],
            "o1c0161_attempt0_receipt_scientific_sha256": identity[
                "archived_attempt0_receipt_scientific_sha256"
            ],
            "excluded_fields": list(MATCH_EXCLUDED_FIELDS),
            "o1c0161_hot_receipt": identity["archived_hot_receipt"],
            "o1c0161_hot_receipt_scientific_sha256": identity[
                "archived_hot_receipt_scientific_sha256"
            ],
            "o1c0161_footer": identity["archived_footer"],
            "o1c0161_result_path": str(O1C0161_RESULT.relative_to(ROOT)),
            "cold_replay_representativity": (
                "one fresh replay stands in for any cold restart of this exact "
                "M240 identity only if every scientific attempt0 receipt field "
                "matches the archived O1C-0161 r0 receipt except native_pid and "
                "wall_microseconds under the same frozen executable, seed, formula, "
                "parent clause, drop mask, and selector-order contract"
            ),
        },
        "launch": {
            "working_directory": str(ROOT),
            "semantic_argv": semantic_argv(),
            "executor_path": str(EXECUTOR.relative_to(ROOT)),
            "runtime_outputs": {
                "live": str(LIVE_RESULT.relative_to(ROOT)),
                "commands": str(COMMAND_LOG.relative_to(ROOT)),
                "acks": str(ACK_LOG.relative_to(ROOT)),
                "stderr": str(STDERR_RESULT.relative_to(ROOT)),
                "result": str(FINAL_RESULT.relative_to(ROOT)),
                "pid_manifest": str(PID_MANIFEST.relative_to(ROOT)),
                "private_order": str(PRIVATE_ORDER.relative_to(ROOT)),
                "private_metadata": str(PRIVATE_METADATA.relative_to(ROOT)),
                "run_lock": str(RUN_LOCK.relative_to(ROOT)),
            },
            "overwrite_policy": "O_EXCL refusal for every first-owned output",
            "scientific_wall_timeout_seconds": None,
            "native_capacity": NATIVE_QUERY_CAPACITY,
            "executor_scientific_query_cap": EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "single_fresh_query_budget": EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "terminal_protocol": {
                "query_command_sequence": 0,
                "receipt_sequence": 0,
                "final_ack_receipt_sequence": 0,
                "stop_command_sequence": 1,
                "footer_query_count": 1,
                "footer_next_sequence": 2,
            },
        },
        "comparison_contract": {
            "scientific_receipt_fields_must_match_archive_except": list(
                MATCH_EXCLUDED_FIELDS
            ),
            "native_capacity": NATIVE_QUERY_CAPACITY,
            "executor_scientific_query_cap": EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "native_capacity_authorizes_extra_executor_queries": False,
            "native_header_query_limit_matches_o1c0161": True,
            "archive_snapshot_validated_before_native_start": True,
            "archive_live_path_read_after_native_start": False,
            "fresh_restart_template_represented_requires_full_trajectory_audit": {
                "receipt_count": 107,
                "single_native_pid": True,
                "contiguous_receipt_and_retry_chain": True,
                "same_M240_query_drop_and_selector_order": True,
                "status0_prefix_count": 106,
                "status20_terminal_index": 106,
                "cumulative_counters_and_footer_totals_validated": True,
            },
            "generalize_beyond_this_exact_M240_identity": False,
            "cold_restart_representativity_requires_frozen_contract": {
                "native_binary_sha256": artifact(NATIVE_BINARY)["sha256"],
                "formula_sha256": CNF_SHA256,
                "feed_order_sha256": FEED_ORDER_SHA256,
                "frozen_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
                "private_selector_initial_generation": INITIAL_SELECTOR_GENERATION,
                "seed": 0,
                "injected_exact_clause_sha256": PARENT_M242_CLAUSE_SHA256,
                "query_clause_sha256": M240_CLAUSE_SHA256,
                "attempted_drop_mask_hex": DROP_MASK_HEX,
            },
        },
        "implementation": implementation_seals(),
        "sealed_dependencies": sealed_dependencies(),
        "claim_boundary": {
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "target_or_reveal_reads": 0,
            "o1c0161_process_reused": False,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0168-m240-memory-off-control-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": sha256_bytes(canonical(payload)),
        "scientific_payload": payload,
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes, mode: int = 0o444) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    result = build_preflight()
    if arguments.write_preflight:
        atomic_create(PREFLIGHT_RESULT, canonical(result) + b"\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
