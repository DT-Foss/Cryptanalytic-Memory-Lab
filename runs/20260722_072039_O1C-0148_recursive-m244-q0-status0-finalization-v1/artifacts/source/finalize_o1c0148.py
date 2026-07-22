#!/usr/bin/env python3
"""Independently verify and immutably package the completed O1C-0148 q0."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
PREFLIGHT = RESEARCH / "O1C0147_RECURSIVE_M244_ROUTER_PREFLIGHT_20260722.json"
EXECUTOR = ROOT / "scratch/o1c0147_recursive_m244_router/execute_o1c0148_q0.py"
NATIVE_SOURCE = (
    ROOT
    / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
NATIVE = (
    ROOT / "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker"
)
CNF = (
    ROOT
    / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
)
TRANSCRIPT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_20260722_LIVE.jsonl"
RESULT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_RESULT_20260722.json"
STDERR = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_STDERR_20260722.log"

SEALS = {
    "preflight": "18be532d96203f9939507503a2a67ebd72117233df373aca11ce5dffdecbcb0e",
    "executor": "2819220836c55c0ef3a82dc6f4313f3ecdc036a362b721ef81cfea586254cf83",
    "native_source": "c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c",
    "native": "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade",
    "cnf": "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd",
    "transcript": "b7a32800a991b092e47e626243c9ce9c7acfb69aa9b3dc449d4dcfab4a437c41",
    "result": "3209caae59f78a385793e5bcef4de3ed3700d28de6ba8533b79e544040ea7932",
    "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_CLAUSE_SHA256 = (
    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
)
LAUNCH_SPEC_SHA256 = (
    "11534765eb021386d2f1adcb75cd3fc3c894ff876fb8a164e5790c735ae88672"
)
SCHEDULER_ORDER_SHA256 = (
    "d8bae789c06c910aacb3332bf7ad3930d267857c419c154cd91572a678cda7bd"
)
ZERO_MASK_HEX = "00" * 32


class FinalizationError(RuntimeError):
    """A source seal, semantic assertion, or capsule boundary differs."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def pretty(value: object) -> bytes:
    return (
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        + b"\n"
    )


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            value.update(chunk)
    return value.hexdigest()


def sealed(path: Path, expected: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise FinalizationError(f"{label} is not a regular file")
    payload = path.read_bytes()
    if digest(payload) != expected:
        raise FinalizationError(f"{label} seal differs")
    return payload


def strict_object(payload: bytes, label: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise FinalizationError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(payload, object_pairs_hook=no_duplicates)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise FinalizationError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict):
        raise FinalizationError(f"{label} is not an object")
    return value


def obj(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise FinalizationError(f"{label} is not an object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FinalizationError(f"{label} is not an integer")
    return value


def mask_width(mask_hex: str) -> int:
    try:
        mask = bytes.fromhex(mask_hex)
    except ValueError as error:
        raise FinalizationError("mask is not hexadecimal") from error
    if len(mask) != 32:
        raise FinalizationError("mask is not 256 bits")
    return sum(byte.bit_count() for byte in mask)


def clause_sha256(mask_hex: str, candidate_hex: str) -> str:
    mask = bytes.fromhex(mask_hex)
    candidate = bytes.fromhex(candidate_hex)
    if len(mask) != 32 or len(candidate) != 32:
        raise FinalizationError("clause operands are not 256 bits")
    literals: list[int] = []
    for bit in range(256):
        if (mask[bit // 8] >> (bit % 8)) & 1:
            value = (candidate[bit // 8] >> (bit % 8)) & 1
            literals.append(-(bit + 1) if value else bit + 1)
    return digest(canonical(sorted(literals, key=abs)))


def load_sources() -> dict[str, Any]:
    paths = {
        "preflight": PREFLIGHT,
        "executor": EXECUTOR,
        "native_source": NATIVE_SOURCE,
        "native": NATIVE,
        "cnf": CNF,
        "transcript": TRANSCRIPT,
        "result": RESULT,
        "stderr": STDERR,
    }
    raw = {name: sealed(path, SEALS[name], name) for name, path in paths.items()}
    lines = raw["transcript"].splitlines(keepends=True)
    if len(lines) != 2 or any(not line.endswith(b"\n") for line in lines):
        raise FinalizationError("transcript is not exactly header plus q0")
    return {
        "raw": raw,
        "preflight": strict_object(raw["preflight"], "preflight"),
        "result": strict_object(raw["result"], "result"),
        "header": strict_object(lines[0], "native header"),
        "q0": strict_object(lines[1], "native q0"),
        "header_raw_sha256": digest(lines[0]),
        "q0_raw_sha256": digest(lines[1]),
    }


def verify_preflight(sources: Mapping[str, Any]) -> dict[str, object]:
    outer = obj(sources.get("preflight"), "preflight")
    scientific = obj(outer.get("scientific_payload"), "scientific payload")
    action = obj(scientific.get("next_action"), "next action")
    launch = obj(action.get("launch_spec"), "launch spec")
    transaction = obj(launch.get("q0_transaction"), "q0 transaction")
    outcomes = obj(transaction.get("expected_outcomes"), "expected outcomes")
    status0 = obj(outcomes.get("status0"), "status0 outcome")
    resources = obj(launch.get("resource_contract"), "resource contract")
    executor_contract = obj(launch.get("executor_contract"), "executor contract")
    if (
        outer.get("schema")
        != "o1-256-recursive-m244-router-preflight-envelope-v1"
        or outer.get("attempt_id") != "O1C-0147"
        or outer.get("decision") != "GO"
        or outer.get("classification")
        != "GO_RECURSIVE_EXACT_M244_DISTILLATION"
        or outer.get("scientific_payload_sha256") != digest(canonical(scientific))
        or scientific.get("schema") != "o1-256-recursive-m244-router-preflight-v1"
        or action.get("action_id") != "RECURSIVE_DISTILL_M244"
        or action.get("candidate_key_hex") != CANDIDATE_HEX
        or action.get("initial_mask_hex") != M244_MASK_HEX
        or action.get("initial_width") != 244
        or action.get("proven_clause_sha256") != M244_CLAUSE_SHA256
        or launch.get("launch_spec_sha256") != LAUNCH_SPEC_SHA256
        or launch.get("successor_attempt_id") != "O1C-0148"
        or transaction.get("query_mask_hex") != M244_MASK_HEX
        or transaction.get("query_width") != 244
        or transaction.get("query_clause_sha256") != M244_CLAUSE_SHA256
        or status0.get("classification") != "telemetry only"
        or status0.get("next")
        != "pivot to clause injection or persistent proof reuse"
        or resources.get("native_conflict_limit") != 4096
        or resources.get("cpu_threads") != 1
        or resources.get("gpu_or_mps") is not False
        or resources.get("scientific_wall_timeout_seconds") is not None
        or executor_contract.get("scientific_query_count") != 1
        or executor_contract.get("query_one_started") is not False
    ):
        raise FinalizationError("O1C-0147 predeclared contract differs")
    if mask_width(M244_MASK_HEX) != 244:
        raise FinalizationError("predeclared M244 width differs")
    if clause_sha256(M244_MASK_HEX, CANDIDATE_HEX) != M244_CLAUSE_SHA256:
        raise FinalizationError("predeclared M244 clause reconstruction differs")
    return {
        "attempt_id": "O1C-0147",
        "decision": "GO",
        "action_id": "RECURSIVE_DISTILL_M244",
        "launch_spec_sha256": LAUNCH_SPEC_SHA256,
        "query_clause_sha256": M244_CLAUSE_SHA256,
        "query_width": 244,
        "status0_was_predeclared_as": "telemetry only",
        "predeclared_status0_pivot": "clause injection or persistent proof reuse",
    }


def verify_execution(sources: Mapping[str, Any]) -> dict[str, object]:
    header = obj(sources.get("header"), "header")
    q0 = obj(sources.get("q0"), "q0")
    result = obj(sources.get("result"), "result")
    artifacts = obj(result.get("artifacts"), "result artifacts")
    execution = obj(result.get("execution"), "result execution")
    selection = obj(result.get("selection"), "result selection")
    boundary = obj(result.get("claim_boundary"), "result claim boundary")
    semantic_argv = execution.get("semantic_argv")
    if not isinstance(semantic_argv, list) or not all(
        isinstance(value, str) for value in semantic_argv
    ):
        raise FinalizationError("semantic argv differs")
    if (
        header.get("schema")
        != "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != 259_616
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != M244_MASK_HEX
        or header.get("initial_width") != 244
        or header.get("initial_scheduler_order_sha256")
        != SCHEDULER_ORDER_SHA256
        or header.get("initial_scheduler_generation") != 802
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or header.get("core_semantics")
        != "status-20-negated-failed-assumptions-exact-clause-no-projection"
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise FinalizationError("native persistent-M244 header differs")
    if (
        q0.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or q0.get("query_ordinal") != 0
        or q0.get("phase") != "core_feed"
        or q0.get("block_size") is not None
        or q0.get("attempted_drop_mask_hex") != ZERO_MASK_HEX
        or q0.get("query_mask_hex") != M244_MASK_HEX
        or q0.get("query_width") != 244
        or q0.get("status") != 0
        or q0.get("result_core_mask_hex") != ZERO_MASK_HEX
        or q0.get("result_core_width") != 0
        or q0.get("active_width_after") != 244
        or q0.get("accepted") is not False
        or q0.get("scheduler_generation") != 802
        or q0.get("scheduler_order_sha256") != SCHEDULER_ORDER_SHA256
        or q0.get("scheduler_reload_status") != "unchanged"
        or q0.get("delta_conflicts") != 4099
        or q0.get("delta_decisions") != 12470
        or q0.get("delta_propagations") != 311_137_379
        or q0.get("cumulative_conflicts") != 4099
        or q0.get("cumulative_decisions") != 12470
        or q0.get("cumulative_propagations") != 311_137_379
        or q0.get("wall_microseconds") != 115_967_392
        or q0.get("peak_rss_bytes") != 411_779_072
        or q0.get("key_model_hex") is not None
    ):
        raise FinalizationError("native q0 status0 receipt differs")
    if (
        result.get("schema")
        != "o1c0148-recursive-m244-q0-boundary-execution-result-v1"
        or result.get("attempt_id") != "O1C-0148"
        or result.get("status") != 0
        or result.get("query") != q0
        or result.get("exact_status20_core") is not False
        or result.get("same_m244_confirmed") is not False
        or result.get("strict_subset_promotable") is not False
        or execution.get("native_return_code") != -15
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or execution.get("termination_point")
        != "native emit safe-boundary after query zero"
        or execution.get("semantic_argv_sha256") != digest(canonical(semantic_argv))
        or not math.isclose(
            float(execution.get("wall_seconds_including_native_load", math.nan)),
            116.38415833300678,
            rel_tol=0.0,
            abs_tol=0.0,
        )
        or selection.get("source_attempt_id") != "O1C-0147"
        or selection.get("action_id") != "RECURSIVE_DISTILL_M244"
        or selection.get("launch_spec_sha256") != LAUNCH_SPEC_SHA256
        or artifacts.get("native_sha256") != SEALS["native"]
        or artifacts.get("cnf_sha256") != SEALS["cnf"]
        or artifacts.get("preflight_sha256") != SEALS["preflight"]
        or artifacts.get("executor_sha256") != SEALS["executor"]
        or artifacts.get("transcript_sha256") != SEALS["transcript"]
        or artifacts.get("transcript_bytes") != 1937
        or artifacts.get("stderr_sha256") != SEALS["stderr"]
        or artifacts.get("direct_clause_sha256") is not None
        or boundary.get("target_or_reveal_consumed") is not False
        or boundary.get("key_recovery_claimed") is not False
        or boundary.get("new_exact_gain_claimed") is not False
        or boundary.get("same_m244_confirmed") is not False
        or boundary.get("strict_subset_promotable") is not False
    ):
        raise FinalizationError("O1C-0148 execution result differs")
    raw = obj(sources.get("raw"), "raw sources")
    if raw.get("stderr") != b"":
        raise FinalizationError("scientific stderr is not empty")
    return {
        "status": 0,
        "interpretation": "UNKNOWN_AT_FIXED_Q0_HORIZON",
        "query_ordinal": 0,
        "query_one_started": False,
        "persistent_state_lifecycle": header.get("state_lifecycle"),
        "query_width": 244,
        "query_clause_sha256": M244_CLAUSE_SHA256,
        "delta_conflicts": 4099,
        "delta_decisions": 12470,
        "delta_propagations": 311_137_379,
        "query_wall_microseconds": 115_967_392,
        "wall_seconds_including_native_load": 116.38415833300678,
        "peak_rss_bytes": 411_779_072,
        "key_model": None,
        "exact_status20_core": False,
        "new_exact_gain": False,
        "recovered_bits": 0,
        "recovered_keys": 0,
    }


def verify() -> tuple[dict[str, Any], dict[str, object], dict[str, object]]:
    sources = load_sources()
    preflight = verify_preflight(sources)
    execution = verify_execution(sources)
    assertions: dict[str, object] = {
        "schema": "o1c0148-recursive-m244-independent-semantic-assertions-v1",
        "attempt_id": "O1C-0148",
        "classification": "PERSISTENT_M244_REUSE_STATUS0_NO_NEW_EXACT_GAIN",
        "scientific_gate": "NO_NEW_EXACT_GAIN_AT_FIXED_Q0_HORIZON",
        "preflight": preflight,
        "execution": execution,
        "independent_assertions": {
            "all_source_seals_match": True,
            "preflight_scientific_payload_hash_recomputed": True,
            "m244_mask_width_recomputed": 244,
            "m244_clause_sha256_recomputed": M244_CLAUSE_SHA256,
            "persistent_solver_lifecycle_observed": True,
            "transcript_is_exactly_header_plus_q0": True,
            "transcript_q0_equals_result_q0": True,
            "status0_is_not_unsat": True,
            "status0_is_not_sat": True,
            "no_direct_clause_emitted": True,
            "no_exact_core_promotable": True,
            "no_exact_domain_gain_claimed": True,
            "no_key_or_bit_recovery_claimed": True,
            "target_or_reveal_consumed": False,
            "q1_not_started": True,
            "additional_solver_calls_during_finalization": 0,
        },
        "claim_boundary": {
            "positive_mechanism_claim": (
                "the proven M244 clause was reused as q0 in the native persistent "
                "single-process state"
            ),
            "scientific_outcome": (
                "status0 after the fixed 4096-conflict horizon; telemetry only"
            ),
            "excluded_claims": [
                "UNSAT",
                "SAT preimage",
                "new exact clause",
                "exact domain gain",
                "recovered key",
                "recovered bit",
            ],
            "predeclared_next_pivot": "clause injection or persistent proof reuse",
            "same_tuple_retry_authorized": False,
        },
        "raw_line_sha256s": {
            "header": sources["header_raw_sha256"],
            "q0": sources["q0_raw_sha256"],
        },
        "source_sha256s": dict(SEALS),
    }
    environment_receipt: dict[str, object] = {
        "schema": "o1c0148-recursive-m244-environment-resource-receipt-v1",
        "attempt_id": "O1C-0148",
        "scientific_environment": {
            "cadical_version": "3.0.0",
            "cpu_threads": 1,
            "gpu_or_mps": False,
            "scientific_wall_timeout_seconds": None,
            "target_or_reveal_consumed": False,
        },
        "scientific_resources": {
            "conflict_limit": 4096,
            "actual_conflicts": 4099,
            "query_wall_microseconds": 115_967_392,
            "wall_seconds_including_native_load": 116.38415833300678,
            "native_load_and_boundary_overhead_seconds": (
                116.38415833300678 - 115.967392
            ),
            "peak_rss_bytes": 411_779_072,
        },
        "finalization_environment": {
            "cwd": str(ROOT),
            "python_executable": sys.executable,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "finalization_boundary": {
            "scientific_solver_calls": 0,
            "scientific_query_replays": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
            "existing_research_artifacts_modified": 0,
            "shared_documents_modified": 0,
        },
    }
    return sources, assertions, environment_receipt


def capsule(
    sources: Mapping[str, Any],
    assertions: Mapping[str, object],
    environment_receipt: Mapping[str, object],
) -> dict[str, object]:
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    raw = obj(sources.get("raw"), "raw sources")
    assertion_bytes = pretty(assertions)
    environment_bytes = pretty(environment_receipt)
    finalizer = Path(__file__).resolve()
    finalizer_sha = file_digest(finalizer)
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    manager = RunCapsuleManager(ROOT)
    run = manager.start(
        attempt_id="O1C-0148",
        slug="recursive-m244-q0-status0-finalization-v1",
        commit=commit,
        hypothesis=(
            "A proven exact M244 clause reused in the persistent core can produce "
            "an exact same-or-stricter core within the frozen one-query horizon."
        ),
        prediction=(
            "The predeclared q0 outcome table is binding: status0 is telemetry "
            "only and pivots to clause injection or persistent proof reuse."
        ),
        controls=(
            "zero additional scientific solver calls and zero q0 replay",
            "verify the sealed transcript as exactly header plus q0",
            "recompute the 244-bit clause identity independently",
            "status0 cannot support UNSAT, SAT, exact-gain, key, or bit claims",
            "zero target or reveal reads during scientific execution and finalization",
        ),
        budgets={
            "maximum_additional_solver_calls": 0,
            "maximum_scientific_query_replays": 0,
            "maximum_process_signals": 0,
            "maximum_target_or_reveal_reads": 0,
            "expected_capsule_manifest_entries": 17,
        },
        source_hashes={
            **{name: value for name, value in SEALS.items()},
            "finalizer": finalizer_sha,
            "semantic_assertions": digest(assertion_bytes),
            "environment_resource_receipt": digest(environment_bytes),
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action=(
            "Reuse or inject the already-proven M244 clause persistently; do not "
            "repeat this exact q0 tuple or promote status0 as exact gain."
        ),
        config={
            "schema": "o1c0148-recursive-m244-finalization-capsule-v1",
            "classification": "PERSISTENT_M244_REUSE_STATUS0_NO_NEW_EXACT_GAIN",
            "preflight_action": "RECURSIVE_DISTILL_M244",
            "q0_status": 0,
            "query_width": 244,
            "query_clause_sha256": M244_CLAUSE_SHA256,
            "result": str(RESULT.relative_to(ROOT)),
            "expected_manifest_entries": 17,
        },
        command=[sys.executable, str(finalizer.relative_to(ROOT)), "--write-capsule"],
        environment={
            "scientific_solver_calls": 0,
            "scientific_query_replays": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
            "scientific_status": 0,
        },
    )
    run.append_stdout(
        "O1C-0148 independently verified: persistent M244 q0 status=0; "
        "new_exact_gain=0; recovered_bits=0; recovered_keys=0; q1_started=false.\n"
    )
    artifacts: tuple[tuple[str, bytes], ...] = (
        ("source/finalize_o1c0148.py", finalizer.read_bytes()),
        ("source/execute_o1c0148_q0.py", raw["executor"]),
        ("source/cadical_live_adaptive_core_shrinker.cpp", raw["native_source"]),
        ("evidence/O1C0147_recursive_m244_preflight.json", raw["preflight"]),
        ("evidence/O1C0148_q0_live.jsonl", raw["transcript"]),
        ("evidence/O1C0148_q0_result.json", raw["result"]),
        ("evidence/O1C0148_q0_stderr.log", raw["stderr"]),
        ("verification/semantic_assertions.json", assertion_bytes),
        ("verification/environment_resource_receipt.json", environment_bytes),
    )
    for relative, payload in artifacts:
        if not isinstance(payload, bytes):
            raise FinalizationError(f"capsule artifact {relative} is not bytes")
        run.write_artifact(relative, payload)
    finalized = run.finalize(
        metrics={
            "q0_status": 0,
            "query_width": 244,
            "q0_conflicts": 4099,
            "q0_decisions": 12470,
            "q0_propagations": 311_137_379,
            "q0_wall_microseconds": 115_967_392,
            "wall_seconds_including_native_load": 116.38415833300678,
            "q0_peak_rss_bytes": 411_779_072,
            "new_exact_gain": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "query_one_started": False,
            "additional_solver_calls": 0,
            "scientific_query_replays": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
        }
    )
    checked = manager.verify(finalized.path)
    if not checked.ok or checked.checked != 17:
        raise FinalizationError(
            f"capsule is not exact 17/17: {checked.describe()}"
        )
    return {
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": checked.describe(),
        "manifest_entry_count": 17,
        "finalizer_sha256": finalizer_sha,
        "semantic_assertions_sha256": digest(assertion_bytes),
        "environment_resource_receipt_sha256": digest(environment_bytes),
        "scientific_solver_calls_during_finalization": 0,
        "scientific_query_replays": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify-only", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    arguments = parser.parse_args()
    sources, assertions, environment_receipt = verify()
    if arguments.verify_only:
        print(
            json.dumps(
                {
                    "semantic_assertions": assertions,
                    "environment_resource_receipt": environment_receipt,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(
            json.dumps(
                capsule(sources, assertions, environment_receipt),
                indent=2,
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FinalizationError, OSError, ValueError) as error:
        print(f"finalize_o1c0148: {error}", file=sys.stderr)
        raise SystemExit(1) from error
