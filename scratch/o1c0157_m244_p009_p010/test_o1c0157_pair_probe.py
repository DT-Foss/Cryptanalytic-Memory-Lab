#!/usr/bin/env python3
"""Focused native toy tests and zero-Full-Round preflight checks."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Mapping
from unittest import mock

import execute_o1c0157 as executor
import o1c0157_preflight as target


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise AssertionError(f"{label} is not an object")
    return value


def candidate_value(variable: int) -> bool:
    candidate = bytes.fromhex(target.CANDIDATE_HEX)
    bit = variable - 1
    return bool(candidate[bit // 8] & (1 << (bit % 8)))


def unit_literal(variable: int, value: bool) -> int:
    return variable if value else -variable


def write_toy(path: Path, *, conflict_variable: int | None) -> None:
    query_variables = set(target.mask_variables(target.M242_MASK_HEX))
    clauses: list[int] = []
    for variable in range(1, 257):
        if variable in query_variables:
            continue
        # Flip removed variable 9 so the injected M244 clause is root-satisfied;
        # assign every other non-query variable to make SAT models complete.
        value = (
            not candidate_value(variable)
            if variable == 9
            else candidate_value(variable)
        )
        clauses.append(unit_literal(variable, value))
    if conflict_variable is not None:
        if conflict_variable not in query_variables:
            raise AssertionError("toy conflict variable must be queried")
        clauses.append(
            unit_literal(conflict_variable, not candidate_value(conflict_variable))
        )
    rows = [f"p cnf 256 {len(clauses)}", *(f"{literal} 0" for literal in clauses)]
    path.write_text("\n".join(rows) + "\n", encoding="ascii")


def native_command(cnf: Path) -> list[str]:
    command = target.semantic_argv()
    command[0] = str(target.NATIVE_BINARY)
    command[command.index("--cnf") + 1] = str(cnf)
    return command


def run_toy(cnf: Path) -> Mapping[str, object]:
    completed = subprocess.run(
        native_command(cnf),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode or completed.stderr:
        raise AssertionError(
            f"toy native failure rc={completed.returncode}: "
            f"{completed.stderr.decode('utf-8', 'replace')}"
        )
    lines = completed.stdout.splitlines()
    if len(lines) != 1:
        raise AssertionError("toy native output is not one JSONL row")
    return object_(json.loads(lines[0]), "toy native row")


def test_paid_receipt_persistence(root: Path) -> None:
    live = root / "paid-live.jsonl"
    stderr = root / "paid-stderr.log"
    result = root / "paid-result.json"
    lock = root / ".paid-running"
    fake_process = subprocess.CompletedProcess(
        args=["sealed-native"],
        returncode=0,
        stdout=b"not-json\n",
        stderr=b"post-run-diagnostic\n",
    )
    fake_envelope = {"scientific_payload_sha256": "00" * 32}
    fake_payload = {"query": {}}
    fake_argv = target.semantic_argv()
    with (
        mock.patch.object(target, "LIVE_RESULT", live),
        mock.patch.object(target, "STDERR_RESULT", stderr),
        mock.patch.object(target, "FINAL_RESULT", result),
        mock.patch.object(executor, "RUN_LOCK", lock),
        mock.patch.object(
            executor,
            "load_preflight",
            return_value=(fake_envelope, fake_payload, fake_argv),
        ),
        mock.patch.object(subprocess, "run", return_value=fake_process),
    ):
        try:
            executor.execute()
        except executor.ExecutionError:
            pass
        else:
            raise AssertionError("invalid paid receipt unexpectedly validated")
        if (
            live.read_bytes() != fake_process.stdout
            or stderr.read_bytes() != fake_process.stderr
            or result.exists()
            or lock.exists()
        ):
            raise AssertionError("paid raw receipt persistence differs")
        try:
            executor.reserve_execution()
        except executor.ExecutionError:
            pass
        else:
            raise AssertionError("duplicate execution was not refused")


def main() -> int:
    if not target.NATIVE_BINARY.is_file():
        raise AssertionError("native binary is absent; run make first")
    prospective = target.validate_exact_inputs()
    antecedents = target.validate_antecedents()
    if (
        prospective.get("direct_clause_sha256") != target.M242_CLAUSE_SHA256
        or prospective.get("projected_clause_keys") != 16_384
        or prospective.get("intersection_keys") != 4_096
        or prospective.get("marginal_new_keys") != 12_288
        or prospective.get("projected_union_keys") != 17_408
        or set(antecedents) != {"P034", "P110", "P159", "P244"}
    ):
        raise AssertionError("preflight projection or antecedent seals differ")

    with tempfile.TemporaryDirectory(prefix="o1c0157-toy-") as temporary:
        root = Path(temporary)
        unsat_cnf = root / "unsat.cnf"
        sat_cnf = root / "sat.cnf"
        write_toy(unsat_cnf, conflict_variable=11)
        write_toy(sat_cnf, conflict_variable=None)

        unsat_record = run_toy(unsat_cnf)
        unsat = executor.validate_record(unsat_record)
        unsat_width = executor.integer(
            unsat.get("failed_core_width"), "toy failed-core width", 1
        )
        if (
            unsat.get("status") != 20
            or unsat_width > 242
            or unsat.get("direct_clause_sha256")
            != target.clause_sha256(
                target.CANDIDATE_HEX, str(unsat["failed_core_mask_hex"])
            )
            or object_(unsat.get("exact_projection"), "toy exact projection").get(
                "marginal_new_keys"
            )
            is None
        ):
            raise AssertionError("toy status-20 failed-core path differs")

        sat_record = run_toy(sat_cnf)
        sat = executor.validate_record(sat_record)
        if (
            sat.get("status") != 10
            or sat.get("independent_eight_block_verification") != "PENDING"
            or not isinstance(sat.get("key_model_hex"), str)
            or len(str(sat["key_model_hex"])) != 64
        ):
            raise AssertionError("toy SAT full-model path differs")

        status0_record = dict(sat_record)
        status0_record.update(
            {
                "status": 0,
                "failed_core_mask_hex": "00" * 32,
                "failed_core_width": 0,
                "delta_conflicts": 4096,
                "key_model_hex": None,
            }
        )
        status0 = executor.validate_record(status0_record)
        if status0.get("classification") != "UNKNOWN_TELEMETRY_ONLY":
            raise AssertionError("synthetic status-0 telemetry path differs")

        atomic_path = root / "atomic.json"
        target.atomic_create(atomic_path, b"{}\n")
        try:
            target.atomic_create(atomic_path, b"{}\n")
        except FileExistsError:
            pass
        else:
            raise AssertionError("atomic create did not refuse overwrite")
        test_paid_receipt_persistence(root)

    payload = target.build_payload()
    claim = object_(payload.get("claim_boundary"), "claim boundary")
    evidence = object_(payload.get("prospective_selection_evidence"), "evidence")
    if (
        claim.get("scientific_native_solver_calls") != 0
        or claim.get("full_round_calls") != 0
        or claim.get("target_or_reveal_reads") != 0
        or claim.get("live_pid_74006_touched_or_signaled") is not False
        or evidence.get("derived_m242_proven_before_run") is not False
        or evidence.get("logical_resolution_antecedents_for_m242") is not False
    ):
        raise AssertionError("no-science-call or evidence claim boundary differs")

    print(
        json.dumps(
            {
                "schema": "o1c0157-m244-p009-p010-test-v1",
                "passed": True,
                "checks": 36,
                "toy_solver_calls": 2,
                "scientific_solver_calls": 0,
                "full_round_calls": 0,
                "toy_status20_core_width": unsat["failed_core_width"],
                "toy_status20_clause_sha256": unsat["direct_clause_sha256"],
                "toy_sat_full_model_hex": sat["key_model_hex"],
                "prospective_m242_marginal_keys": prospective["marginal_new_keys"],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
