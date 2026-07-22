#!/usr/bin/env python3
"""Independently audit and capsule the sealed O1C-0141 prospective result."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Mapping


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESULT = ROOT / "research/O1C0141_PROSPECTIVE_256_FLIPS_STEP1784_20260722.json"
EVALUATOR = ROOT / "scratch/o1c0141_mps_anchor_transfer_fix/evaluate_prospective_256_flips.py"
TARGET_CHECKPOINT = ROOT / "scratch/o1c0141_mps_anchor_transfer_fix/run/checkpoints/step_000001784.pt"
BASELINE_CHECKPOINT = ROOT / "scratch/o1c0134_reverse_teacher/run/checkpoints/step_000000660.pt"
FIX_RESULT = ROOT / "research/O1C0141_MPS_ANCHOR_TRANSFER_FIX_RESULT_20260722.json"
TRAINER = ROOT / "scratch/o1c0137_contrast_reverse_teacher/train_contrast_reverse_teacher.py"
CURRICULUM_READER = ROOT / "scratch/o1c0135_contrast_curriculum/contrast_curriculum_reader.py"
CURRICULUM_SOURCE = ROOT / "scratch/o1c0135_contrast_curriculum/chacha20_contrast_curriculum.cpp"

SEALS = {
    "result": "9b3f2018d37d0089ccc7889507c81f4a7d5e6710723082d0d6f9a8daef73e413",
    "evaluator": "1d02a0e31423ecf629243b062987b90530872db602c9c5cc69ec9dfe277ab81b",
    "target_checkpoint": "c4f3215fdac51412f433dcb24e1b158387fe54c1f42551f91b3e798ce544038c",
    "baseline_checkpoint": "8d150f32996b7149336992c0ca137970739b8500c4a26985e63f5fdbda212cba",
    "fix_result": "39c6d2dacdd3727e80ce9131a4a731c07f0e8edfbc98b06ac094fbebf60989ae",
    "trainer": "13f9691b6b2879a19feee501febb33f5c455cc8110232a4775635fd977443097",
    "curriculum_reader": "60cf601be1e3a23531b24edece14d969a58a2dd8115a75b1a44786d4375e20bc",
    "curriculum_source": "8c68ca6be7759d66fb342ab0c2a73d1bab8fde9e26e4acc9aeb8089104bfcb39",
}


class VerificationError(RuntimeError):
    """A seal, scientific contract, or independently recomputed metric differs."""


def canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as error:
        raise VerificationError("noncanonical JSON value") from error


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            value.update(block)
    return value.hexdigest()


def sealed(path: Path, expected: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label} is not a regular file")
    payload = path.read_bytes()
    if digest(payload) != expected:
        raise VerificationError(f"{label} seal differs")
    return payload


def strict_object(payload: bytes, label: str) -> dict[str, object]:
    def pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate {label} key: {key}")
            result[key] = value
        return result

    def constant(value: str) -> object:
        raise VerificationError(f"nonfinite {label} value: {value}")

    try:
        value = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=pairs_hook,
            parse_constant=constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"invalid {label} JSON") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label} is not an object")
    return value


def obj(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label} is not an object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VerificationError(f"invalid {label}")
    return value


def close(value: object, expected: float, label: str, tolerance: float = 1e-12) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise VerificationError(f"invalid {label}")
    result = float(value)
    if not math.isfinite(result) or not math.isclose(
        result, expected, rel_tol=0.0, abs_tol=tolerance
    ):
        raise VerificationError(f"{label} differs: {result} != {expected}")
    return result


def log_binomial_pmf(trials: int, successes: int, probability: float) -> float:
    if probability == 0.0:
        return 0.0 if successes == 0 else -math.inf
    if probability == 1.0:
        return 0.0 if successes == trials else -math.inf
    return (
        math.lgamma(trials + 1)
        - math.lgamma(successes + 1)
        - math.lgamma(trials - successes + 1)
        + successes * math.log(probability)
        + (trials - successes) * math.log1p(-probability)
    )


def binomial_probability(trials: int, lower: int, upper: int, probability: float) -> float:
    logs = [log_binomial_pmf(trials, value, probability) for value in range(lower, upper + 1)]
    maximum = max(logs)
    return math.exp(maximum) * sum(math.exp(value - maximum) for value in logs)


def clopper_pearson(successes: int, trials: int, alpha: float = 0.05) -> list[float]:
    if successes == 0:
        lower = 0.0
    else:
        low, high = 0.0, successes / trials
        for _ in range(80):
            middle = (low + high) / 2.0
            upper_tail = binomial_probability(trials, successes, trials, middle)
            if upper_tail > alpha / 2.0:
                high = middle
            else:
                low = middle
        lower = (low + high) / 2.0
    if successes == trials:
        upper = 1.0
    else:
        low, high = successes / trials, 1.0
        for _ in range(80):
            middle = (low + high) / 2.0
            lower_tail = binomial_probability(trials, 0, successes, middle)
            if lower_tail > alpha / 2.0:
                low = middle
            else:
                high = middle
        upper = (low + high) / 2.0
    return [lower, upper]


def exact_p_greater(successes: int, trials: int) -> float:
    return binomial_probability(trials, successes, trials, 0.5)


def scientific_payload(report: Mapping[str, object]) -> dict[str, object]:
    names = (
        "scientific_gate",
        "boundary",
        "provenance",
        "attacker_contract",
        "dataset",
        "target",
        "sealed_parent_baseline",
        "paired_target_minus_baseline",
        "controls",
        "claim_boundary",
    )
    return {name: report.get(name) for name in names}


def verify_sign_population(
    population: Mapping[str, object], *, expected_successes: int, label: str
) -> dict[str, object]:
    sign = obj(population.get("sign"), f"{label} sign")
    coordinate_successes = population.get("coordinate_successes")
    coordinate_trials = population.get("coordinate_trials")
    per_anchor = population.get("per_anchor")
    if (
        not isinstance(coordinate_successes, list)
        or len(coordinate_successes) != 256
        or any(isinstance(value, bool) or not isinstance(value, int) for value in coordinate_successes)
        or not isinstance(coordinate_trials, list)
        or coordinate_trials != [4] * 256
        or not isinstance(per_anchor, list)
        or len(per_anchor) != 4
    ):
        raise VerificationError(f"{label} 4x256 population differs")
    coordinate_total = sum(coordinate_successes)
    anchor_successes = sum(
        integer(obj(value, f"{label} anchor").get("sign_successes"), "anchor successes")
        for value in per_anchor
    )
    anchor_trials = sum(
        integer(obj(value, f"{label} anchor").get("sign_trials"), "anchor trials")
        for value in per_anchor
    )
    if (
        coordinate_total != expected_successes
        or anchor_successes != expected_successes
        or anchor_trials != 1024
        or sign.get("successes") != expected_successes
        or sign.get("trials") != 1024
    ):
        raise VerificationError(f"{label} sign accounting differs")
    expected_accuracy = expected_successes / 1024
    close(sign.get("accuracy"), expected_accuracy, f"{label} sign accuracy")
    expected_p = exact_p_greater(expected_successes, 1024)
    close(sign.get("one_sided_p_greater"), expected_p, f"{label} p-greater", 2e-12)
    expected_ci = clopper_pearson(expected_successes, 1024)
    recorded_ci = sign.get("clopper_pearson_95")
    if not isinstance(recorded_ci, list) or len(recorded_ci) != 2:
        raise VerificationError(f"{label} confidence interval differs")
    for index, expected in enumerate(expected_ci):
        close(recorded_ci[index], expected, f"{label} CI {index}", 2e-12)
    coordinate_means = population.get("coordinate_mean_pivot_rank")
    pivot = obj(population.get("pivot_rank"), f"{label} pivot")
    if (
        not isinstance(coordinate_means, list)
        or len(coordinate_means) != 256
        or pivot.get("count") != 1024
    ):
        raise VerificationError(f"{label} pivot population differs")
    recomputed_mean = sum(float(value) for value in coordinate_means) / 256
    close(pivot.get("mean"), recomputed_mean, f"{label} pivot mean")
    return {
        "successes": expected_successes,
        "trials": 1024,
        "accuracy": expected_accuracy,
        "clopper_pearson_95": expected_ci,
        "one_sided_p_greater": expected_p,
        "pivot_rank_mean": recomputed_mean,
    }


def verify() -> dict[str, object]:
    result_raw = sealed(RESULT, SEALS["result"], "prospective result")
    for name, path in (
        ("evaluator", EVALUATOR),
        ("target_checkpoint", TARGET_CHECKPOINT),
        ("baseline_checkpoint", BASELINE_CHECKPOINT),
        ("fix_result", FIX_RESULT),
        ("trainer", TRAINER),
        ("curriculum_reader", CURRICULUM_READER),
        ("curriculum_source", CURRICULUM_SOURCE),
    ):
        sealed(path, SEALS[name], name)
    report = strict_object(result_raw, "prospective result")
    if (
        report.get("schema") != "o1c0141-prospective-256-flip-evaluation-v1"
        or report.get("status") != "PROSPECTIVE_COMPLETE"
        or report.get("scientific_payload_sha256")
        != digest(canonical(scientific_payload(report)))
    ):
        raise VerificationError("prospective envelope differs")
    gate = obj(report.get("scientific_gate"), "scientific gate")
    expected_gates = {
        "enabled",
        "boundary_exact",
        "complete_256_flip_panel_per_anchor",
        "fresh_anchors_disjoint_from_fixed_41_key_dev",
        "minimum_fresh_anchors_met",
        "sealed_parent_baseline_present",
        "public_only_inference",
    }
    if set(gate) != expected_gates or any(gate.get(name) is not True for name in expected_gates):
        raise VerificationError("scientific gate is not all true")
    boundary = obj(report.get("boundary"), "boundary")
    if (
        boundary.get("checkpoint_step") != 1784
        or boundary.get("processed_examples") != 17_968
        or boundary.get("next_sample_index") != 17_968
        or boundary.get("encoded_target_step") != 1784
        or boundary.get("encoded_target_examples") != 17_968
        or boundary.get("encoded_target_teacher_ratio") != 0.05
        or boundary.get("teacher_forcing_ratio") != 0.05
    ):
        raise VerificationError("pre-encoded boundary differs")
    provenance = obj(report.get("provenance"), "provenance")
    if (
        provenance.get("evaluator_sha256") != SEALS["evaluator"]
        or provenance.get("target_checkpoint_sha256") != SEALS["target_checkpoint"]
        or provenance.get("baseline_checkpoint_sha256") != SEALS["baseline_checkpoint"]
        or provenance.get("fix_result_sha256") != SEALS["fix_result"]
        or provenance.get("trainer_source_sha256") != SEALS["trainer"]
        or provenance.get("curriculum_reader_sha256") != SEALS["curriculum_reader"]
        or provenance.get("curriculum_source_sha256") != SEALS["curriculum_source"]
        or provenance.get("baseline_checkpoint_step") != 660
    ):
        raise VerificationError("sealed provenance differs")
    attacker = obj(report.get("attacker_contract"), "attacker contract")
    if (
        attacker.get("inference_inputs") != ["public_counter_nonce", "feedforward_final"]
        or attacker.get("visible_bits") != 768
        or attacker.get("internal_target_state_input_bits") != 0
        or attacker.get("key_input_bits") != 0
        or attacker.get("synthetic_key_used_only_as_scoring_label") is not True
        or attacker.get("internal_trajectory_generated_by_native_schema_then_discarded_before_inference")
        is not True
        or attacker.get("solver_or_cnf_used") is not False
        or attacker.get("target_or_reveal_opened") is not False
    ):
        raise VerificationError("output-only attacker contract differs")
    dataset = obj(report.get("dataset"), "dataset")
    receipts = dataset.get("anchor_receipts")
    if (
        dataset.get("anchors") != 4
        or dataset.get("flips_per_anchor") != 256
        or dataset.get("rows_per_anchor_including_anchor") != 257
        or dataset.get("total_scored_rows") != 1028
        or not isinstance(receipts, list)
        or len(receipts) != 4
        or any(
            obj(value, "anchor receipt").get(field) is not False
            for value in receipts
            for field in (
                "fixed_dev_key_overlap",
                "fixed_dev_public_overlap",
                "fixed_dev_identity_overlap",
            )
        )
    ):
        raise VerificationError("prospective 4x256 dataset contract differs")
    target = obj(report.get("target"), "target")
    baseline = obj(report.get("sealed_parent_baseline"), "baseline")
    target_recomputed = verify_sign_population(target, expected_successes=502, label="target")
    baseline_recomputed = verify_sign_population(
        baseline, expected_successes=493, label="baseline"
    )
    close(target_recomputed["accuracy"], 0.490234375, "target accuracy")
    close(target_recomputed["pivot_rank_mean"], 130.5400390625, "target pivot")
    close(baseline_recomputed["accuracy"], 0.4814453125, "baseline accuracy")
    close(baseline_recomputed["pivot_rank_mean"], 128.1728515625, "baseline pivot")
    target_key = obj(target.get("flip_rows_key_metrics"), "target key metrics")
    baseline_key = obj(baseline.get("flip_rows_key_metrics"), "baseline key metrics")
    if (
        target_key.get("rows") != 1024
        or baseline_key.get("rows") != 1024
        or target_key.get("exact_keys") != 0
        or baseline_key.get("exact_keys") != 0
    ):
        raise VerificationError("flip-row key population differs")
    target_bce = close(target_key.get("bce_256"), 0.7051131725311279, "target BCE")
    target_bits = close(
        target_key.get("bit_accuracy"), 0.5125694274902344, "target bit accuracy"
    )
    baseline_bce = close(
        baseline_key.get("bce_256"), 0.6930219531059265, "baseline BCE"
    )
    baseline_bits = close(
        baseline_key.get("bit_accuracy"), 0.5222511291503906, "baseline bit accuracy"
    )
    paired = obj(report.get("paired_target_minus_baseline"), "paired comparison")
    pairs = obj(paired.get("sign_pairs"), "sign pairs")
    if (
        pairs.get("both_correct") != 246
        or pairs.get("target_only_correct") != 256
        or pairs.get("baseline_only_correct") != 247
        or pairs.get("neither_correct") != 275
        or sum(integer(pairs.get(name), name) for name in (
            "both_correct", "target_only_correct", "baseline_only_correct", "neither_correct"
        ))
        != 1024
    ):
        raise VerificationError("paired sign contingency differs")
    mcnemar = obj(pairs.get("exact_mcnemar_target_greater"), "McNemar")
    mcnemar_p = exact_p_greater(256, 503)
    if mcnemar.get("successes") != 256 or mcnemar.get("trials") != 503:
        raise VerificationError("McNemar population differs")
    close(mcnemar.get("one_sided_p_greater"), mcnemar_p, "McNemar p", 2e-12)
    delta_bce = target_bce - baseline_bce
    delta_bits = target_bits - baseline_bits
    delta_pivot = float(target_recomputed["pivot_rank_mean"]) - float(
        baseline_recomputed["pivot_rank_mean"]
    )
    close(paired.get("flip_key_bce_target_minus_baseline"), delta_bce, "BCE delta")
    close(
        paired.get("flip_bit_accuracy_target_minus_baseline"), delta_bits, "bit delta"
    )
    close(paired.get("pivot_rank_mean_target_minus_baseline"), delta_pivot, "pivot delta")
    claim = obj(report.get("claim_boundary"), "claim")
    if (
        claim.get("recovery_claim") is not False
        or claim.get("inverse_claim") is not False
        or claim.get("recovered_keys") != 0
    ):
        raise VerificationError("claim boundary differs")
    classification = "CLEAN_PROSPECTIVE_NO_TRANSFERABLE_OUTPUT_ONLY_INVERSE_SIGNAL"
    if not (
        float(target_recomputed["one_sided_p_greater"]) > 0.05
        and float(target_recomputed["pivot_rank_mean"]) > 128.5
        and delta_bce > 0
        and delta_bits < 0
        and delta_pivot > 0
        and mcnemar_p > 0.05
        and target_key.get("exact_keys") == 0
    ):
        raise VerificationError("no-transfer classification predicates differ")
    return {
        "schema": "o1c0141-prospective-independent-verification-v1",
        "classification": classification,
        "scientific_gate_all_true": True,
        "result_sha256": SEALS["result"],
        "evaluator_sha256": SEALS["evaluator"],
        "target_checkpoint_sha256": SEALS["target_checkpoint"],
        "baseline_checkpoint_sha256": SEALS["baseline_checkpoint"],
        "population": {"anchors": 4, "flips_per_anchor": 256, "flip_rows": 1024},
        "attacker_contract": {
            "output_only": True,
            "target_or_reveal_opened": False,
            "key_input_bits": 0,
            "internal_target_state_input_bits": 0,
        },
        "target": {
            **target_recomputed,
            "flip_key_bce": target_bce,
            "flip_bit_accuracy": target_bits,
            "exact_keys": 0,
        },
        "baseline": {
            **baseline_recomputed,
            "flip_key_bce": baseline_bce,
            "flip_bit_accuracy": baseline_bits,
            "exact_keys": 0,
        },
        "target_minus_baseline": {
            "flip_key_bce": delta_bce,
            "flip_bit_accuracy": delta_bits,
            "pivot_rank_mean": delta_pivot,
        },
        "paired_sign": {
            "target_only": 256,
            "baseline_only": 247,
            "discordant": 503,
            "mcnemar_one_sided_p_greater": mcnemar_p,
        },
        "claim_boundary": {
            "recovered_keys": 0,
            "recovery_claim": False,
            "inverse_claim": False,
            "interpretation": "teacher/internal improvement does not transfer to a prospective output-only inverse signal at this boundary",
        },
        "verification_actions": {
            "model_inference_rerun": False,
            "solver_calls": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
        },
        "verifier": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": file_digest(Path(__file__)),
        },
    }


def source_bundle() -> bytes:
    value = {
        "schema": "o1c0141-prospective-support-source-bundle-v1",
        "files": {
            str(CURRICULUM_READER.relative_to(ROOT)): {
                "sha256": SEALS["curriculum_reader"],
                "utf8": CURRICULUM_READER.read_text(encoding="utf-8"),
            },
            str(CURRICULUM_SOURCE.relative_to(ROOT)): {
                "sha256": SEALS["curriculum_source"],
                "utf8": CURRICULUM_SOURCE.read_text(encoding="utf-8"),
            },
        },
    }
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def capsule(verification: Mapping[str, object]) -> dict[str, object]:
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    verifier_sha = file_digest(Path(__file__))
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    manager = RunCapsuleManager(ROOT)
    run = manager.start(
        attempt_id="O1C-0141-PROSPECTIVE",
        slug="prospective-256-flips-step1784-final-v1",
        commit=commit,
        hypothesis=(
            "The fixed prospective 4x256 output-only panel tests whether the "
            "step-1784 teacher-trained state transfers beyond internal supervision."
        ),
        prediction=(
            "A transferable inverse signal requires above-chance sign evidence, "
            "better-than-uniform pivot rank, and improvement over the sealed step-660 baseline."
        ),
        controls=(
            "seal the pre-encoded step-1784 and step-660 checkpoints byte-for-byte",
            "require all scientific gates and the public-output-only inference contract",
            "recompute sign, pivot, paired deltas, exact binomial evidence, and McNemar evidence",
            "perform no model inference, solver call, target/reveal read, or process signal",
        ),
        budgets={
            "maximum_model_inference_runs": 0,
            "maximum_solver_calls": 0,
            "maximum_process_signals": 0,
            "maximum_target_or_reveal_reads": 0,
        },
        source_hashes={
            **SEALS,
            "verifier": verifier_sha,
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action=(
            "Retain the clean prospective null as a routing breadcrumb; continue "
            "architectural iteration without claiming output-only inverse transfer or recovery."
        ),
        config={
            "schema": "o1c0141-prospective-finalization-v1",
            "classification": verification.get("classification"),
            "anchors": 4,
            "flips_per_anchor": 256,
            "flip_rows": 1024,
            "expected_manifest_entries": 17,
        },
        command=[sys.executable, str(Path(__file__).relative_to(ROOT)), "--write-capsule"],
        environment={
            "model_inference_runs": 0,
            "solver_calls": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
        },
    )
    run.append_stdout(
        "O1C-0141 prospective panel independently verified: 4x256 output-only flips; "
        "no transferable inverse signal; recovered_keys=0.\n"
    )
    artifacts: tuple[tuple[str, bytes], ...] = (
        ("results/O1C0141_PROSPECTIVE_256_FLIPS_STEP1784_20260722.json", RESULT.read_bytes()),
        ("verification/independent_verification.json", json.dumps(verification, indent=2, sort_keys=True).encode() + b"\n"),
        ("source/verify_and_capsule.py", Path(__file__).read_bytes()),
        ("source/evaluate_prospective_256_flips.py", EVALUATOR.read_bytes()),
        ("checkpoints/step_000001784.pt", TARGET_CHECKPOINT.read_bytes()),
        ("checkpoints/step_000000660.pt", BASELINE_CHECKPOINT.read_bytes()),
        ("evidence/O1C0141_MPS_ANCHOR_TRANSFER_FIX_RESULT_20260722.json", FIX_RESULT.read_bytes()),
        ("source/train_contrast_reverse_teacher.py", TRAINER.read_bytes()),
        ("source/support_sources.json", source_bundle()),
    )
    for relative, payload in artifacts:
        run.write_artifact(relative, payload)
    target = obj(verification.get("target"), "verified target")
    baseline = obj(verification.get("baseline"), "verified baseline")
    delta = obj(verification.get("target_minus_baseline"), "verified delta")
    paired = obj(verification.get("paired_sign"), "verified paired")
    finalized = run.finalize(
        metrics={
            "scientific_gate_all_true": True,
            "anchors": 4,
            "flips_per_anchor": 256,
            "flip_rows": 1024,
            "target_sign_successes": 502,
            "target_sign_accuracy": target.get("accuracy"),
            "target_sign_p_greater": target.get("one_sided_p_greater"),
            "target_pivot_rank_mean": target.get("pivot_rank_mean"),
            "target_flip_key_bce": target.get("flip_key_bce"),
            "target_flip_bit_accuracy": target.get("flip_bit_accuracy"),
            "baseline_sign_successes": 493,
            "baseline_pivot_rank_mean": baseline.get("pivot_rank_mean"),
            "baseline_flip_key_bce": baseline.get("flip_key_bce"),
            "baseline_flip_bit_accuracy": baseline.get("flip_bit_accuracy"),
            "target_minus_baseline_bce": delta.get("flip_key_bce"),
            "target_minus_baseline_bit_accuracy": delta.get("flip_bit_accuracy"),
            "target_minus_baseline_pivot_rank": delta.get("pivot_rank_mean"),
            "mcnemar_p_greater": paired.get("mcnemar_one_sided_p_greater"),
            "recovered_keys": 0,
            "model_inference_runs_during_finalization": 0,
            "solver_calls": 0,
            "process_signals": 0,
        }
    )
    checked = manager.verify(finalized.path)
    if not checked.ok or checked.checked != 17:
        raise VerificationError(f"capsule is not exact 17/17: {checked.describe()}")
    return {
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": checked.describe(),
        "result_sha256": SEALS["result"],
        "verifier_sha256": verifier_sha,
        "manifest_entry_count": 17,
        "model_inference_runs": 0,
        "solver_calls": 0,
        "process_signals": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify-only", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    args = parser.parse_args()
    verification = verify()
    if args.verify_only:
        print(json.dumps(verification, indent=2, sort_keys=True))
    else:
        print(json.dumps(capsule(verification), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as error:
        print(f"verify_and_capsule: {error}", file=sys.stderr)
        raise SystemExit(1) from error
