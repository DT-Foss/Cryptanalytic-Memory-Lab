#!/usr/bin/env python3
"""Verify O1C-0150 proof reuse and seal a self-contained 17/17 capsule."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
PREFLIGHT = RESEARCH / "O1C0149_PERSISTENT_M244_REUSE_PREFLIGHT_20260722.json"
EXECUTOR = ROOT / "scratch/o1c0149_persistent_m244_reuse/execute_o1c0150_q0.py"
SOURCE = (
    ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent_m244_clause_reuse.cpp"
)
BASE_SOURCE = (
    ROOT
    / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
BINARY = ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent-m244-clause-reuse"
CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
TRANSCRIPT = RESEARCH / "O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl"
RESULT = RESEARCH / "O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json"
STDERR = RESEARCH / "O1C0150_PERSISTENT_M244_REUSE_Q0_STDERR_20260722.log"
BASELINE_RESULT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_RESULT_20260722.json"

SEALS = {
    "preflight": "33eec814624b0123320ab36deea5ea5656137e634c11523919b2f427cf157134",
    "executor": "36081a24c72742c0bd011f353eb738bec7ada5a6e35aa77bb3cb3ff23dc52775",
    "source": "aa914033411420a2433ab8ed41936bfa74809e58bc566a2c20dbeb0575ea933b",
    "base_source": "c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c",
    "binary": "47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c",
    "cnf": "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd",
    "transcript": "f09d49df88380d0a8dc02fdf5793ce9cfbd9316b9e963d208f42ec3923b40cd5",
    "result": "73529437e2a77ae9a1f15638e8e6589f923dece2e5ca3295463d6b24590892c6",
    "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "o1c0148_result": "3209caae59f78a385793e5bcef4de3ed3700d28de6ba8533b79e544040ea7932",
}

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_CLAUSE_SHA256 = (
    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
)
LAUNCH_SPEC_SHA256 = (
    "82d4bf7d926441ee7f87dd333122a9a2ac9a76e40b039d2ddbbd8bd615bef508"
)
SCHEDULER_ORDER_SHA256 = (
    "9d1165805d5704946129ade2c25f1c7580970d0c49a1282f2fb78620b14b6371"
)
ZERO_MASK_HEX = "00" * 32

BASELINE = {
    "conflicts": 4099,
    "decisions": 12470,
    "propagations": 311_137_379,
    "wall_microseconds": 115_967_392,
    "peak_rss_bytes": 411_779_072,
    "wall_seconds_including_load": 116.38415833300678,
}
INJECTED = {
    "conflicts": 0,
    "decisions": 0,
    "propagations": 19_651,
    "wall_microseconds": 14_360,
    "peak_rss_bytes": 204_210_176,
    "wall_seconds_including_load": 0.4476515410351567,
}


class FinalizationError(RuntimeError):
    """A seal, exact proof assertion, or capsule invariant differs."""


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
                raise FinalizationError(f"duplicate JSON key in {label}: {key}")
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
    return digest(canonical(literals))


def reduction(baseline: int | float, injected: int | float) -> dict[str, object]:
    if baseline <= 0 or injected < 0:
        raise FinalizationError("proof-work comparison operands differ")
    ratio = injected / baseline
    absolute = baseline - injected
    return {
        "baseline": baseline,
        "injected": injected,
        "absolute_reduction": absolute,
        "ratio_injected_over_baseline": ratio,
        "fractional_reduction": 1.0 - ratio,
        "percent_reduction": 100.0 * (1.0 - ratio),
        "baseline_over_injected": baseline / injected if injected else None,
        "complete_elimination": injected == 0,
    }


def load_sources() -> dict[str, Any]:
    paths = {
        "preflight": PREFLIGHT,
        "executor": EXECUTOR,
        "source": SOURCE,
        "base_source": BASE_SOURCE,
        "binary": BINARY,
        "cnf": CNF,
        "transcript": TRANSCRIPT,
        "result": RESULT,
        "stderr": STDERR,
        "o1c0148_result": BASELINE_RESULT,
    }
    raw = {name: sealed(path, SEALS[name], name) for name, path in paths.items()}
    lines = raw["transcript"].splitlines(keepends=True)
    if len(lines) != 2 or any(not line.endswith(b"\n") for line in lines):
        raise FinalizationError("O1C-0150 transcript is not exactly header plus q0")
    return {
        "raw": raw,
        "preflight": strict_object(raw["preflight"], "O1C-0149 preflight"),
        "result": strict_object(raw["result"], "O1C-0150 result"),
        "baseline": strict_object(raw["o1c0148_result"], "O1C-0148 result"),
        "header": strict_object(lines[0], "O1C-0150 native header"),
        "q0": strict_object(lines[1], "O1C-0150 native q0"),
        "header_raw_sha256": digest(lines[0]),
        "q0_raw_sha256": digest(lines[1]),
    }


def verify_preflight(sources: Mapping[str, Any]) -> Mapping[str, Any]:
    outer = obj(sources.get("preflight"), "preflight")
    scientific = obj(outer.get("scientific_payload"), "scientific payload")
    action = obj(scientific.get("next_action"), "next action")
    launch = obj(action.get("launch_spec"), "launch spec")
    transaction = obj(launch.get("q0_transaction"), "q0 transaction")
    baseline = obj(transaction.get("baseline_o1c0148"), "preflight baseline")
    seals = obj(launch.get("prelaunch_seals_to_verify"), "prelaunch seals")
    resources = obj(launch.get("resource_contract"), "resource contract")
    executor_contract = obj(launch.get("executor_contract"), "executor contract")
    if (
        outer.get("schema") != "o1-256-persistent-m244-reuse-preflight-envelope-v1"
        or outer.get("attempt_id") != "O1C-0149"
        or outer.get("decision") != "GO"
        or outer.get("classification")
        != "GO_STATE_CONDITIONED_PERSISTENT_M244_REUSE"
        or outer.get("scientific_payload_sha256") != digest(canonical(scientific))
        or scientific.get("schema")
        != "o1-256-persistent-m244-proof-reuse-preflight-v1"
        or action.get("action_id") != "PERSISTENT_REUSE_INJECT_M244"
        or action.get("candidate_key_hex") != CANDIDATE_HEX
        or action.get("initial_mask_hex") != M244_MASK_HEX
        or action.get("initial_width") != 244
        or action.get("injected_clause_sha256") != M244_CLAUSE_SHA256
        or launch.get("launch_spec_sha256") != LAUNCH_SPEC_SHA256
        or launch.get("successor_attempt_id") != "O1C-0150"
        or transaction.get("query_mask_hex") != M244_MASK_HEX
        or transaction.get("query_width") != 244
        or transaction.get("injected_clause_sha256") != M244_CLAUSE_SHA256
        or transaction.get("on_status20_same_M244")
        != "zero union gain; report exact proof-work reduction and continue persistent deletion in a successor"
        or baseline
        != {
            "conflicts": BASELINE["conflicts"],
            "decisions": BASELINE["decisions"],
            "propagations": BASELINE["propagations"],
            "status": 0,
            "wall_microseconds": BASELINE["wall_microseconds"],
        }
        or seals.get("base_native_source_sha256") != SEALS["base_source"]
        or seals.get("extension_source_sha256") != SEALS["source"]
        or seals.get("extension_binary_sha256") != SEALS["binary"]
        or seals.get("cnf_sha256") != SEALS["cnf"]
        or seals.get("injected_clause_sha256") != M244_CLAUSE_SHA256
        or resources.get("cpu_threads") != 1
        or resources.get("gpu_or_mps") is not False
        or resources.get("native_conflict_limit") != 4096
        or resources.get("scientific_wall_timeout_seconds") is not None
        or executor_contract.get("scientific_query_count") != 1
        or executor_contract.get("query_one_started") is not False
    ):
        raise FinalizationError("O1C-0149 predeclared reuse contract differs")
    raw_argv = launch.get("semantic_argv")
    if not isinstance(raw_argv, list) or not all(isinstance(item, str) for item in raw_argv):
        raise FinalizationError("preflight semantic argv differs")
    return launch


def verify_baseline(sources: Mapping[str, Any]) -> None:
    baseline = obj(sources.get("baseline"), "O1C-0148 baseline")
    query = obj(baseline.get("query"), "O1C-0148 query")
    execution = obj(baseline.get("execution"), "O1C-0148 execution")
    boundary = obj(baseline.get("claim_boundary"), "O1C-0148 boundary")
    if (
        baseline.get("schema")
        != "o1c0148-recursive-m244-q0-boundary-execution-result-v1"
        or baseline.get("attempt_id") != "O1C-0148"
        or baseline.get("status") != 0
        or query.get("query_mask_hex") != M244_MASK_HEX
        or query.get("query_width") != 244
        or query.get("delta_conflicts") != BASELINE["conflicts"]
        or query.get("delta_decisions") != BASELINE["decisions"]
        or query.get("delta_propagations") != BASELINE["propagations"]
        or query.get("wall_microseconds") != BASELINE["wall_microseconds"]
        or query.get("peak_rss_bytes") != BASELINE["peak_rss_bytes"]
        or execution.get("wall_seconds_including_native_load")
        != BASELINE["wall_seconds_including_load"]
        or boundary.get("new_exact_gain_claimed") is not False
        or boundary.get("key_recovery_claimed") is not False
    ):
        raise FinalizationError("O1C-0148 baseline receipt differs")


def verify_execution(
    sources: Mapping[str, Any], launch: Mapping[str, Any]
) -> Mapping[str, Any]:
    header = obj(sources.get("header"), "native header")
    q0 = obj(sources.get("q0"), "native q0")
    result = obj(sources.get("result"), "O1C-0150 result")
    artifacts = obj(result.get("artifacts"), "result artifacts")
    execution = obj(result.get("execution"), "result execution")
    boundary = obj(result.get("claim_boundary"), "result boundary")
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
        or header.get("initial_scheduler_generation") != 871
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise FinalizationError("O1C-0150 native header differs")
    if (
        q0.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or q0.get("query_ordinal") != 0
        or q0.get("phase") != "core_feed"
        or q0.get("block_size") is not None
        or q0.get("attempted_drop_mask_hex") != ZERO_MASK_HEX
        or q0.get("query_mask_hex") != M244_MASK_HEX
        or q0.get("query_width") != 244
        or q0.get("status") != 20
        or q0.get("result_core_mask_hex") != M244_MASK_HEX
        or q0.get("result_core_width") != 244
        or q0.get("active_width_after") != 244
        or q0.get("accepted") is not False
        or q0.get("scheduler_generation") != 871
        or q0.get("scheduler_order_sha256") != SCHEDULER_ORDER_SHA256
        or q0.get("scheduler_reload_status") != "unchanged"
        or q0.get("delta_conflicts") != INJECTED["conflicts"]
        or q0.get("delta_decisions") != INJECTED["decisions"]
        or q0.get("delta_propagations") != INJECTED["propagations"]
        or q0.get("wall_microseconds") != INJECTED["wall_microseconds"]
        or q0.get("peak_rss_bytes") != INJECTED["peak_rss_bytes"]
        or q0.get("key_model_hex") is not None
    ):
        raise FinalizationError("O1C-0150 exact same-M244 q0 differs")
    if (
        result.get("schema") != "o1c0150-persistent-m244-reuse-q0-result-v1"
        or result.get("attempt_id") != "O1C-0150"
        or result.get("status") != 20
        or result.get("same_m244_confirmed") is not True
        or result.get("strict_subset_promotable") is not False
        or result.get("query") != q0
        or execution.get("native_return_code") != -15
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or execution.get("termination_point")
        != "native emit safe-boundary after injected query zero"
        or execution.get("wall_seconds_including_load")
        != INJECTED["wall_seconds_including_load"]
        or execution.get("semantic_argv") != launch.get("semantic_argv")
        or artifacts.get("binary_sha256") != SEALS["binary"]
        or artifacts.get("cnf_sha256") != SEALS["cnf"]
        or artifacts.get("preflight_sha256") != SEALS["preflight"]
        or artifacts.get("executor_sha256") != SEALS["executor"]
        or artifacts.get("transcript_sha256") != SEALS["transcript"]
        or artifacts.get("stderr_sha256") != SEALS["stderr"]
        or artifacts.get("injected_clause_sha256") != M244_CLAUSE_SHA256
        or artifacts.get("result_direct_clause_sha256") != M244_CLAUSE_SHA256
        or boundary.get("target_or_reveal_consumed") is not False
        or boundary.get("new_exact_gain_claimed") is not False
        or boundary.get("proof_work_reduction_measured") is not True
        or boundary.get("strict_subset_requires_exact_union_enumeration") is not False
        or boundary.get("sat_requires_public_verification") is not False
    ):
        raise FinalizationError("O1C-0150 execution receipt differs")
    raw = obj(sources.get("raw"), "raw sources")
    if raw.get("stderr") != b"":
        raise FinalizationError("O1C-0150 scientific stderr is not empty")
    if mask_width(M244_MASK_HEX) != 244:
        raise FinalizationError("M244 width reconstruction differs")
    if clause_sha256(M244_MASK_HEX, CANDIDATE_HEX) != M244_CLAUSE_SHA256:
        raise FinalizationError("M244 clause reconstruction differs")
    return result


def compare(result: Mapping[str, Any]) -> dict[str, object]:
    recorded = obj(
        result.get("proof_work_comparison_vs_o1c0148"), "recorded comparison"
    )
    metrics = (
        "conflicts",
        "decisions",
        "propagations",
        "wall_microseconds",
        "peak_rss_bytes",
        "wall_seconds_including_load",
    )
    recomputed = {
        metric: reduction(BASELINE[metric], INJECTED[metric]) for metric in metrics
    }
    for metric in metrics[:4]:
        row = obj(recorded.get(metric), f"recorded {metric}")
        expected = recomputed[metric]
        for key in (
            "baseline",
            "injected",
            "absolute_reduction",
            "ratio_injected_over_baseline",
        ):
            if row.get(key) != expected[key]:
                raise FinalizationError(f"recorded {metric}.{key} differs")
    return {
        "schema": "o1c0150-independent-exact-proof-work-comparison-v1",
        "baseline_attempt_id": "O1C-0148",
        "injected_attempt_id": "O1C-0150",
        "classification": "EXACT_SAME_M244_PERSISTENT_REUSE_WORK_COLLAPSE",
        "exact_proof_identity": {
            "mask_width": 244,
            "injected_clause_sha256": M244_CLAUSE_SHA256,
            "result_clause_sha256": M244_CLAUSE_SHA256,
            "same_exact_clause": True,
            "status": 20,
            "strict_subset": False,
            "new_exact_domain_gain": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
        },
        "recomputed_reductions": recomputed,
        "independent_assertions": {
            "baseline_receipt_seal_verified": True,
            "injected_receipt_seal_verified": True,
            "preflight_payload_hash_recomputed": True,
            "all_source_and_binary_seals_verified": True,
            "transcript_is_exactly_header_plus_q0": True,
            "transcript_q0_equals_result_q0": True,
            "m244_width_and_clause_sha256_recomputed": True,
            "recorded_four_metric_comparison_recomputed": True,
            "rss_and_end_to_end_reductions_added_independently": True,
            "q1_not_started": True,
            "target_or_reveal_consumed": False,
            "additional_solver_calls_during_finalization": 0,
            "scientific_query_replays": 0,
        },
        "claim_boundary": {
            "supported": (
                "injecting the already-proven M244 clause into the same persistent "
                "solver makes q0 return the same exact status20 M244 with sharply "
                "reduced proof work"
            ),
            "not_supported": [
                "new exact clause",
                "new exact domain gain",
                "strict-subset core",
                "recovered bit",
                "recovered key",
            ],
        },
    }


def verify() -> tuple[dict[str, Any], dict[str, object]]:
    sources = load_sources()
    launch = verify_preflight(sources)
    verify_baseline(sources)
    result = verify_execution(sources, launch)
    comparison = compare(result)
    comparison["raw_line_sha256s"] = {
        "header": sources["header_raw_sha256"],
        "q0": sources["q0_raw_sha256"],
    }
    comparison["source_sha256s"] = dict(SEALS)
    comparison["finalization_environment"] = {
        "cwd": str(ROOT),
        "python_executable": sys.executable,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "scientific_solver_calls": 0,
        "scientific_query_replays": 0,
        "process_signals": 0,
        "target_or_reveal_reads": 0,
    }
    return sources, comparison


def capsule(
    sources: Mapping[str, Any], comparison: Mapping[str, object]
) -> dict[str, object]:
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    raw = obj(sources.get("raw"), "raw sources")
    comparison_bytes = pretty(comparison)
    finalizer = Path(__file__).resolve()
    finalizer_sha = file_digest(finalizer)
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    manager = RunCapsuleManager(ROOT)
    run = manager.start(
        attempt_id="O1C-0150",
        slug="persistent-m244-reuse-proof-work-v1",
        commit=commit,
        hypothesis=(
            "Injecting the already-proven M244 clause into the persistent solver "
            "collapses the work needed to recover the same exact status20 core."
        ),
        prediction=(
            "A same-M244 status20 result has zero new union gain but directly "
            "measures proof-work reduction against sealed O1C-0148."
        ),
        controls=(
            "zero additional scientific solver calls and zero q0 replay",
            "seal extension source, inherited source, binary, CNF, and executor",
            "recompute M244 width and clause SHA-256 independently",
            "recompute all proof-work, end-to-end wall, and RSS reductions",
            "claim zero new exact gain, recovered bits, and recovered keys",
        ),
        budgets={
            "maximum_additional_solver_calls": 0,
            "maximum_scientific_query_replays": 0,
            "maximum_process_signals": 0,
            "maximum_target_or_reveal_reads": 0,
            "expected_capsule_manifest_entries": 17,
        },
        source_hashes={
            **dict(SEALS),
            "finalizer": finalizer_sha,
            "independent_comparison": digest(comparison_bytes),
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action=(
            "Continue persistent deletion from the confirmed M244 while retaining "
            "the injected proof clause; do not count same-M244 reuse as new gain."
        ),
        config={
            "schema": "o1c0150-persistent-m244-reuse-finalization-capsule-v1",
            "classification": "EXACT_SAME_M244_PERSISTENT_REUSE_WORK_COLLAPSE",
            "q0_status": 20,
            "query_width": 244,
            "exact_clause_sha256": M244_CLAUSE_SHA256,
            "new_exact_domain_gain": 0,
            "expected_manifest_entries": 17,
        },
        command=[sys.executable, str(finalizer.relative_to(ROOT)), "--write-capsule"],
        environment={
            "scientific_solver_calls": 0,
            "scientific_query_replays": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
            "scientific_status": 20,
        },
    )
    run.append_stdout(
        "O1C-0150 verified: exact same M244 status20; conflicts=0; decisions=0; "
        "propagations=19651; q0_us=14360; new_gain=0; bits=0; keys=0.\n"
    )
    artifacts: tuple[tuple[str, bytes], ...] = (
        ("source/finalize_o1c0150.py", finalizer.read_bytes()),
        ("source/execute_o1c0150_q0.py", raw["executor"]),
        ("source/persistent_m244_clause_reuse.cpp", raw["source"]),
        ("evidence/O1C0149_persistent_m244_preflight.json", raw["preflight"]),
        ("evidence/O1C0150_q0_live.jsonl", raw["transcript"]),
        ("evidence/O1C0150_q0_result.json", raw["result"]),
        ("evidence/O1C0150_q0_stderr.log", raw["stderr"]),
        ("evidence/O1C0148_baseline_result.json", raw["o1c0148_result"]),
        ("verification/exact_proof_work_comparison.json", comparison_bytes),
    )
    for relative, payload in artifacts:
        if not isinstance(payload, bytes):
            raise FinalizationError(f"capsule artifact {relative} is not bytes")
        run.write_artifact(relative, payload)
    finalized = run.finalize(
        metrics={
            "q0_status": 20,
            "same_exact_m244": True,
            "query_width": 244,
            "q0_conflicts": 0,
            "q0_decisions": 0,
            "q0_propagations": 19_651,
            "q0_wall_microseconds": 14_360,
            "wall_seconds_including_load": 0.4476515410351567,
            "q0_peak_rss_bytes": 204_210_176,
            "baseline_q0_conflicts": 4099,
            "baseline_q0_decisions": 12470,
            "baseline_q0_propagations": 311_137_379,
            "baseline_q0_wall_microseconds": 115_967_392,
            "baseline_wall_seconds_including_load": 116.38415833300678,
            "baseline_q0_peak_rss_bytes": 411_779_072,
            "new_exact_domain_gain": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "additional_solver_calls": 0,
            "scientific_query_replays": 0,
        }
    )
    checked = manager.verify(finalized.path)
    if not checked.ok or checked.checked != 17:
        raise FinalizationError(f"capsule is not exact 17/17: {checked.describe()}")
    return {
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": checked.describe(),
        "manifest_entry_count": 17,
        "finalizer_sha256": finalizer_sha,
        "independent_comparison_sha256": digest(comparison_bytes),
        "scientific_solver_calls_during_finalization": 0,
        "scientific_query_replays": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify-only", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    arguments = parser.parse_args()
    sources, comparison = verify()
    if arguments.verify_only:
        print(json.dumps(comparison, indent=2, sort_keys=True))
    else:
        print(json.dumps(capsule(sources, comparison), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FinalizationError, OSError, ValueError) as error:
        print(f"finalize_o1c0150: {error}", file=sys.stderr)
        raise SystemExit(1) from error
