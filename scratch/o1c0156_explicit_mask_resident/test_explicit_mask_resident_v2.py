#!/usr/bin/env python3
"""V2 retry-identity regression while preserving the immutable V1 package."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Mapping

import explicit_mask_controller_v2 as controller
import test_explicit_mask_resident as v1_test


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
V1_PREFLIGHT = HERE / "O1C0156_EXPLICIT_MASK_PREFLIGHT.json"
V1_PREFLIGHT_SHA256 = "3981e850f014f916fd83493b4328a6bbe0c380faeb3c6db279a2640b66c40710"
V2_BINARY = HERE / "explicit-mask-resident-v2"
TARGET_DROP = controller.mask_from_variables((9, 10))
INTERVENING_DROP = controller.mask_from_variables((11,))


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def verify_v1_seals() -> dict[str, object]:
    if sha256_path(V1_PREFLIGHT) != V1_PREFLIGHT_SHA256:
        raise AssertionError("immutable V1 preflight seal differs")
    envelope = controller.object_(json.loads(V1_PREFLIGHT.read_bytes()), "V1 preflight")
    payload = controller.object_(envelope.get("scientific_payload"), "V1 payload")
    implementation = controller.object_(payload.get("implementation"), "V1 artifacts")
    verified: dict[str, str] = {}
    for name, raw in implementation.items():
        artifact = controller.object_(raw, f"V1 artifact {name}")
        relative = artifact.get("path")
        expected = artifact.get("sha256")
        if not isinstance(relative, str) or not isinstance(expected, str):
            raise AssertionError("V1 artifact record differs")
        path = ROOT / relative
        actual = sha256_path(path)
        if actual != expected:
            raise AssertionError(f"immutable V1 artifact changed: {name}")
        verified[str(name)] = actual
    return {
        "preflight_sha256": V1_PREFLIGHT_SHA256,
        "artifact_count": len(verified),
        "all_match": True,
    }


def pigeonhole_clauses(pigeons: int, holes: int) -> tuple[list[tuple[int, ...]], int]:
    def variable(pigeon: int, hole: int) -> int:
        return 257 + pigeon * holes + hole

    clauses: list[tuple[int, ...]] = []
    for pigeon in range(pigeons):
        clauses.append(tuple(variable(pigeon, hole) for hole in range(holes)))
        for left in range(holes):
            for right in range(left + 1, holes):
                clauses.append((-variable(pigeon, left), -variable(pigeon, right)))
    for hole in range(holes):
        for upper in range(pigeons):
            for lower in range(upper + 1, pigeons):
                clauses.append((-variable(upper, hole), -variable(lower, hole)))
    return clauses, 256 + pigeons * holes


def write_gated_unknown_then_core_cnf(toy: v1_test.ToyResident) -> None:
    hard, variables = pigeonhole_clauses(10, 9)
    # -11 activates the hard PHP for the {9,10} query. Dropping 11 lets the
    # solver disable PHP, while the simple clause then requires exact core
    # assumptions 9, 10, and 12.
    clauses: list[tuple[int, ...]] = [(9, 10, 12)]
    clauses.extend((11, *clause) for clause in hard)
    rows = [f"p cnf {variables} {len(clauses)}\n"]
    rows.extend(" ".join(map(str, clause)) + " 0\n" for clause in clauses)
    toy.cnf.write_text("".join(rows), encoding="ascii")


def start_v2(toy: v1_test.ToyResident) -> subprocess.Popen[bytes]:
    process = subprocess.Popen(
        [
            str(V2_BINARY),
            "--cnf",
            str(toy.cnf),
            "--candidate-hex",
            toy.candidate,
            "--initial-mask-hex",
            toy.initial_mask,
            "--inject-proven-clause-sha256",
            toy.injection_sha,
            "--feed-order",
            str(toy.feed),
            "--live-order",
            str(toy.live),
            "--order-metadata",
            str(toy.metadata),
            "--conflict-limit",
            "4096",
            "--query-limit",
            "512",
            "--seed",
            "0",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if process.stdin is None or process.stdout is None or process.stderr is None:
        raise AssertionError("V2 toy pipes are unavailable")
    return process


def status20_core_contains_target(receipt: Mapping[str, object]) -> bool:
    core = controller.mask_bytes(receipt.get("result_core_mask_hex"), "V2 core")
    target = bytes.fromhex(TARGET_DROP)
    return controller.mask_subset(target, core)


def retry_identity_regression() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1c0156-v2-identity-") as temporary:
        toy = v1_test.ToyResident(Path(temporary), active_variables=(9, 10, 11, 12))
        write_gated_unknown_then_core_cnf(toy)
        process = start_v2(toy)
        assert process.stdout is not None
        header = v1_test.read_row(process.stdout, "V2 header")
        machine = controller.ExplicitMaskController(header)

        first, first_payload = machine.query_command(
            TARGET_DROP,
            command_id="m242-initial-status0",
            policy_label="identity-sealed-retry",
            context_label="v2-active-query-identity",
            phase="motif",
        )
        v1_test.send(process, first_payload)
        first_receipt = v1_test.read_row(process.stdout, "V2 first status0")
        first_event = machine.ingest_receipt(first_receipt)
        toy.write_metadata(2, toy.order_sha)
        machine.acknowledge_receipt(0, 2, toy.order_sha)

        immediate, immediate_payload = machine.query_command(
            TARGET_DROP,
            command_id="m242-immediate-retry",
            policy_label="identity-sealed-retry",
            context_label="v2-active-query-identity",
            phase="motif",
            retry_prior_status0=True,
        )
        v1_test.send(process, immediate_payload)
        immediate_receipt = v1_test.read_row(process.stdout, "V2 immediate retry")
        immediate_event = machine.ingest_receipt(immediate_receipt)
        toy.write_metadata(3, toy.order_sha)
        machine.acknowledge_receipt(1, 3, toy.order_sha)

        intervening, intervening_payload = machine.query_command(
            INTERVENING_DROP,
            command_id="intervening-strict-core",
            policy_label="identity-sealed-retry",
            context_label="v2-active-query-identity",
            phase="motif",
        )
        v1_test.send(process, intervening_payload)
        core_receipt = v1_test.read_row(process.stdout, "V2 intervening status20")
        machine.ingest_receipt(core_receipt)
        toy.write_metadata(4, toy.order_sha)
        machine.acknowledge_receipt(2, 4, toy.order_sha)

        try:
            machine.query_command(
                TARGET_DROP,
                command_id="changed-identity-controller-retry",
                policy_label="identity-sealed-retry",
                context_label="v2-active-query-identity",
                phase="motif",
                retry_prior_status0=True,
            )
        except controller.ControllerError as error:
            controller_rejection = str(error)
        else:
            raise AssertionError("V2 controller accepted changed retry identity")

        native_retry = dict(immediate)
        native_retry.update(
            {
                "sequence": 3,
                "previous_receipt_sequence": 2,
                "expected_active_generation": machine.active_generation,
                "expected_active_mask_hex": machine.active.hex(),
                "expected_selector_generation": machine.selector_generation,
                "expected_selector_order_sha256": machine.selector_order_sha256,
                "attempted_count": 3,
                "mask_attempt_ordinal": 2,
                "retry_of_sequence": 1,
                "command_id": "changed-identity-native-retry",
            }
        )
        v1_test.send(process, controller.canonical(native_retry) + b"\n")
        rejection = v1_test.read_row(process.stdout, "V2 native rejection")
        footer = v1_test.read_row(process.stdout, "V2 native footer")
        v1_test.finish(process)

        if (
            first_receipt.get("status") != 0
            or first_receipt.get("delta_conflicts") != 4096
            or immediate_receipt.get("status") != 0
            or immediate_receipt.get("delta_conflicts") != 4096
            or immediate.get("mask_attempt_ordinal") != 1
            or immediate.get("retry_of_sequence") != 0
            or first_event.get("receipt_ingested") is not True
            or immediate_event.get("receipt_ingested") is not True
            or core_receipt.get("status") != 20
            or not status20_core_contains_target(core_receipt)
            or core_receipt.get("active_generation_after") != 1
            or "active/query identity changed" not in controller_rejection
            or rejection.get("schema") != "o1c0156-explicit-mask-resident-rejection-v1"
            or "active/query identity" not in str(rejection.get("reason"))
            or footer.get("terminal_reason") != "protocol_rejection"
            or rejection.get("native_pid") != header.get("native_pid")
        ):
            raise AssertionError("V2 active/query retry regression differs")
        return {
            "native_pid": header["native_pid"],
            "initial_status": first_receipt["status"],
            "immediate_retry_status": immediate_receipt["status"],
            "intervening_status": core_receipt["status"],
            "strict_core_mask_hex": core_receipt["result_core_mask_hex"],
            "controller_rejection": controller_rejection,
            "native_rejection": rejection["reason"],
        }


def main() -> int:
    v1 = verify_v1_seals()
    regression = retry_identity_regression()
    print(
        json.dumps(
            {
                "schema": "o1c0156-explicit-mask-resident-v2-test-v1",
                "passed": True,
                "checks": 25,
                "toy_solver_processes": 1,
                "scientific_solver_calls": 0,
                "full_round_calls": 0,
                "v1_seals": v1,
                "retry_identity": regression,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
