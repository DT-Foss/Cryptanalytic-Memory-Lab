#!/usr/bin/env python3
"""Focused zero-science tests for the conditional O1C-0164 Q171 runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from typing import Callable, Mapping
from unittest import mock

import execute_o1c0164 as executor
import o1c0164_preflight as target


HERE = Path(__file__).resolve().parent
TOY = HERE / "toy_explicit_mask_resident.py"
EXPECTED_Q171 = "00fffffffdffffffffffffffffdfffffffffffdffffffffbfffffffffffff77f"
EXPECTED_Q171_CLAUSE_SHA256 = (
    "1632b21e046756fd99b17b5b8f2f469c683c60959f294700b0471ced43ee02b0"
)


def runtime_paths(root: Path) -> executor.RuntimePaths:
    return executor.RuntimePaths(
        live=root / "LIVE.jsonl",
        commands=root / "COMMANDS.jsonl",
        acks=root / "ACKS.jsonl",
        stderr=root / "STDERR.log",
        checkpoint=root / "CHECKPOINT.json",
        result=root / "RESULT.json",
        pid_manifest=root / "PID.json",
        private_order=root / "PRIVATE_ORDER.txt",
        private_metadata=root / "PRIVATE_METADATA.json",
        run_lock=root / ".RUNNING",
    )


def jsonl(path: Path) -> list[Mapping[str, object]]:
    result: list[Mapping[str, object]] = []
    for raw in path.read_bytes().splitlines(keepends=True):
        if not raw.endswith(b"\n"):
            raise AssertionError(f"incomplete JSONL row: {path}")
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            raise AssertionError(f"non-object JSONL row: {path}")
        result.append(parsed)
    return result


def toy_projection(core_mask_hex: str) -> dict[str, object]:
    if core_mask_hex != target.Q171_MASK_HEX:
        raise AssertionError(f"unexpected projected core: {core_mask_hex}")
    return {
        "core_mask_hex": core_mask_hex,
        "core_width": 242,
        "direct_clause_sha256": target.Q171_CLAUSE_SHA256,
        "current_attic_keys": 18_944,
        "projected_clause_keys": 16_384,
        "intersection_keys": 4_096,
        "marginal_new_keys": 12_288,
        "projected_union_keys": 31_232,
        "target_assignments_enumerated": 16_384,
        "method": "zero-science injected projection fixture",
    }


def jsonl_bytes(rows: list[Mapping[str, object]]) -> bytes:
    return b"".join(target.canonical(row) + b"\n" for row in rows)


def native_row_bytes(row: Mapping[str, object]) -> bytes:
    return (
        json.dumps(
            row,
            sort_keys=False,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        + b"\n"
    )


def native_jsonl_bytes(rows: list[Mapping[str, object]]) -> bytes:
    return b"".join(native_row_bytes(row) for row in rows)


def write_synthetic_status0_gate(root: Path) -> dict[str, Path]:
    preflight = json.loads(target.O1C0161_PREFLIGHT.read_bytes())
    payload = preflight["scientific_payload"]
    assert isinstance(payload, Mapping)
    launch = payload["launch"]
    assert isinstance(launch, Mapping)
    semantic_argv = launch["semantic_argv"]
    assert isinstance(semantic_argv, list)
    controller_pid = 12344
    native_pid = 12345
    header: dict[str, object] = {
        "schema": target.controller.HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "native_pid": native_pid,
        "variables": 259_616,
        "key_variables": 256,
        "conflict_limit_per_query": 4096,
        "query_limit": 512,
        "seed": 0,
        "candidate_hex": target.CANDIDATE_HEX,
        "initial_mask_hex": target.EXACT_M242_MASK_HEX,
        "initial_width": 242,
        "active_generation": 0,
        "feed_order_sha256": target.FEED_ORDER_SHA256,
        "initial_selector_generation": target.INITIAL_SELECTOR_GENERATION,
        "initial_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
        "injected_clause_sha256": target.EXACT_M242_CLAUSE_SHA256,
        "command_schema": target.controller.COMMAND_SCHEMA,
        "receipt_schema": target.controller.RECEIPT_SCHEMA,
        "command_contract": "newline-delimited-canonical-json-at-safe-boundaries",
        "mask_policy": "controller-explicit-overlap-allowed-exact-duplicate-rejected",
        "state_lifecycle": "single-process-persistent-core-and-learned-clauses",
        "status0_contract": "active-unchanged-and-command-loop-continues",
        "status20_contract": "adopt-exact-failed-assumption-core",
        "sat_contract": "emit-model-for-later-public-verification",
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }
    commands: list[Mapping[str, object]] = []
    receipts: list[Mapping[str, object]] = []
    acks: list[Mapping[str, object]] = []
    attempts: list[Mapping[str, object]] = []
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    query_wall = 0
    for index in range(128):
        prior = None if index == 0 else index - 1
        command: dict[str, object] = {
            "schema": target.controller.COMMAND_SCHEMA,
            "sequence": index,
            "command": "query",
            "command_id": f"O1C0161_M240_{index:03d}",
            "previous_receipt_sequence": prior,
            "policy_label": "resident_same_query_compounding",
            "context_label": "m240_p225_p246",
            "phase": "motif",
            "attempted_count": index,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": prior,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
            "expected_selector_generation": target.INITIAL_SELECTOR_GENERATION + index,
            "expected_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "expected_active_generation": 0,
            "expected_active_mask_hex": target.EXACT_M242_MASK_HEX,
            "attempted_drop_mask_hex": target.O1C0161_DROP_MASK_HEX,
        }
        commands.append(command)
        deltas = {
            "conflicts": 4097,
            "decisions": 10 + index,
            "propagations": 100 + index,
        }
        for stem, delta in deltas.items():
            cumulative[stem] += delta
        wall = 1000 + index
        query_wall += wall
        receipt: dict[str, object] = {
            "schema": target.controller.RECEIPT_SCHEMA,
            "native_pid": native_pid,
            "command_sequence": index,
            "command_id": f"O1C0161_M240_{index:03d}",
            "previous_receipt_sequence": prior,
            "policy_label": "resident_same_query_compounding",
            "context_label": "m240_p225_p246",
            "phase": "motif",
            "attempted_count": index,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": prior,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
            "expected_selector_generation": target.INITIAL_SELECTOR_GENERATION + index,
            "expected_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "observed_selector_generation": target.INITIAL_SELECTOR_GENERATION + index,
            "observed_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "selector_reload_status": "unchanged"
            if index == 0
            else "metadata_advanced",
            "active_generation_before": 0,
            "active_generation_after": 0,
            "active_mask_before_hex": target.EXACT_M242_MASK_HEX,
            "attempted_drop_mask_hex": target.O1C0161_DROP_MASK_HEX,
            "query_mask_hex": target.O1C0161_M240_MASK_HEX,
            "query_width": 240,
            "status": 0,
            "result_core_mask_hex": target.ZERO_MASK_HEX,
            "result_core_width": 0,
            "active_mask_after_hex": target.EXACT_M242_MASK_HEX,
            "active_width_after": 242,
            "adopted_core": False,
            "delta_conflicts": deltas["conflicts"],
            "delta_decisions": deltas["decisions"],
            "delta_propagations": deltas["propagations"],
            "cumulative_conflicts": cumulative["conflicts"],
            "cumulative_decisions": cumulative["decisions"],
            "cumulative_propagations": cumulative["propagations"],
            "wall_microseconds": wall,
            "key_model_hex": None,
            "public_verification_required": False,
        }
        receipts.append(receipt)
        ack: dict[str, object] = {
            "schema": "o1c0161-resident-m240-selector-ack-v1",
            "recorded_at": f"2026-07-22T00:{index:02d}:00+02:00",
            "receipt_sequence": index,
            "receipt_fsynced_before_ingest": True,
            "receipt_ingested": True,
            "metadata_fsynced_before_ACK": True,
            "ACK_fsynced_before_next_command": True,
            "selector_generation": target.INITIAL_SELECTOR_GENERATION + index + 1,
            "selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "order_changed": False,
            "controller_ack": {
                "receipt_sequence": index,
                "receipt_ingested": True,
                "previous_selector_generation": target.INITIAL_SELECTOR_GENERATION
                + index,
                "selector_generation": target.INITIAL_SELECTOR_GENERATION + index + 1,
                "selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
                "order_changed": False,
            },
        }
        acks.append(ack)
        attempts.append(
            {
                "attempt_index": index,
                "native_pid": native_pid,
                "same_native_pid": True,
                "status": 0,
                "query_mask_hex": target.O1C0161_M240_MASK_HEX,
                "query_width": 240,
                "attempted_drop_mask_hex": target.O1C0161_DROP_MASK_HEX,
                "mask_attempt_ordinal": index,
                "retry_of_sequence": prior,
                "delta_conflicts": deltas["conflicts"],
                "delta_decisions": deltas["decisions"],
                "delta_propagations": deltas["propagations"],
                "cumulative_conflicts": cumulative["conflicts"],
                "cumulative_decisions": cumulative["decisions"],
                "cumulative_propagations": cumulative["propagations"],
                "native_query_wall_microseconds": wall,
                "receipt_sha256": target.sha256_bytes(native_row_bytes(receipt)),
                "selector_ACK": ack,
            }
        )
    commands.append(
        {
            "schema": target.controller.COMMAND_SCHEMA,
            "sequence": 128,
            "command": "stop",
            "reason": "attempt_limit_128_status0",
        }
    )
    footer: dict[str, object] = {
        "schema": target.controller.FOOTER_SCHEMA,
        "native_pid": native_pid,
        "append_only": True,
        "explicit_terminal": True,
        "terminal_reason": "controller_stop",
        "terminal_detail": "attempt_limit_128_status0",
        "initial_width": 242,
        "final_active_mask_hex": target.EXACT_M242_MASK_HEX,
        "final_width": 242,
        "query_count": 128,
        "next_sequence": 129,
        "active_generation": 0,
        "sat_count": 0,
        "unsat_count": 0,
        "unknown_count": 128,
        "adopted_core_count": 0,
        "total_conflicts": cumulative["conflicts"],
        "total_decisions": cumulative["decisions"],
        "total_propagations": cumulative["propagations"],
        "injected_clause_sha256": target.EXACT_M242_CLAUSE_SHA256,
    }
    live_bytes = native_jsonl_bytes([header, *receipts, footer])
    commands_bytes = jsonl_bytes(commands)
    acks_bytes = jsonl_bytes(acks)
    pid_manifest: dict[str, object] = {
        "schema": "o1c0161-resident-m240-pid-manifest-v1",
        "attempt_id": "O1C-0161",
        "recorded_at": "2026-07-22T00:00:00+02:00",
        "controller_pid": controller_pid,
        "native_pid": native_pid,
        "single_native_pid": True,
        "one_cadical_instance": True,
        "semantic_argv": semantic_argv,
        "scientific_wall_timeout_seconds": None,
    }
    pid_bytes = target.canonical(pid_manifest) + b"\n"
    result: dict[str, object] = {
        "schema": "o1c0161-resident-m240-compounding-result-v1",
        "attempt_id": "O1C-0161",
        "classification": "RESIDENT_128_ATTEMPTS_STATUS0",
        "status": 0,
        "terminal_outcome": {
            "classification": "RESIDENT_128_ATTEMPTS_STATUS0",
            "status": 0,
            "attempt_index": 127,
            "attempt_count": 128,
            "new_exact_gain": False,
            "graceful_stop_reason": "attempt_limit_128_status0",
        },
        "resident_contract": {
            "native_pid": native_pid,
            "native_pid_count": 1,
            "same_solver_instance": True,
            "one_cadical_instance": True,
            "same_M240_query_every_attempt": True,
            "attempted_drop_variables": [225, 246],
            "maximum_attempts": 128,
            "conflict_limit_per_attempt": 4096,
            "scientific_wall_timeout_seconds": None,
            "semantic_argv": semantic_argv,
        },
        "parent_exact_clause": {
            "source_attempt_id": "O1C-0158",
            "parent_mask_hex": target.EXACT_M242_MASK_HEX,
            "parent_clause_sha256": target.EXACT_M242_CLAUSE_SHA256,
        },
        "artifacts": {
            "preflight_scientific_payload_sha256": preflight[
                "scientific_payload_sha256"
            ],
            "live_sha256": target.sha256_bytes(live_bytes),
            "commands_sha256": target.sha256_bytes(commands_bytes),
            "acks_sha256": target.sha256_bytes(acks_bytes),
            "pid_manifest_sha256": target.sha256_bytes(pid_bytes),
        },
        "native_footer": footer,
        "cumulative": {
            "conflicts": cumulative["conflicts"],
            "decisions": cumulative["decisions"],
            "propagations": cumulative["propagations"],
            "native_query_wall_microseconds": query_wall,
        },
        "claim_boundary": {
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "same_query_resident_compounding_tested": True,
        },
        "attempts": attempts,
    }
    paths = {
        "result": root / "O1C0161_RESULT.json",
        "live": root / "O1C0161_LIVE.jsonl",
        "commands": root / "O1C0161_COMMANDS.jsonl",
        "acks": root / "O1C0161_ACKS.jsonl",
        "pid": root / "O1C0161_PID.json",
        "run_lock": root / ".ABSENT_O1C0161_RUNNING",
    }
    paths["live"].write_bytes(live_bytes)
    paths["commands"].write_bytes(commands_bytes)
    paths["acks"].write_bytes(acks_bytes)
    paths["pid"].write_bytes(pid_bytes)
    paths["result"].write_bytes(target.canonical(result) + b"\n")
    return paths


def gate_path_patches(paths: Mapping[str, Path]) -> dict[str, Path]:
    return {
        "O1C0161_RESULT": paths["result"],
        "O1C0161_LIVE": paths["live"],
        "O1C0161_COMMANDS": paths["commands"],
        "O1C0161_ACKS": paths["acks"],
        "O1C0161_PID_MANIFEST": paths["pid"],
        "O1C0161_RUN_LOCK": paths["run_lock"],
    }


def patched_gate_paths(paths: Mapping[str, Path]) -> ExitStack:
    stack = ExitStack()
    for name, path in gate_path_patches(paths).items():
        stack.enter_context(mock.patch.object(target, name, path))
    return stack


def run_toy(
    root: Path,
    statuses: str,
    *,
    max_attempts: int,
    sat_verifier: Callable[[object], Mapping[str, object]] | None = None,
) -> tuple[Mapping[str, object], executor.RuntimePaths, int]:
    paths = runtime_paths(root)
    executor.reserve_outputs(paths, executor.frozen_selector_payload())
    started = time.monotonic()
    with paths.stderr.open("ab", buffering=0) as stderr:
        process = subprocess.Popen(
            [sys.executable, str(TOY), statuses],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
        )
        verifier = sat_verifier or executor.verify_public_sat
        result = executor.drive_process(
            process,
            paths,
            semantic_argv=["toy_explicit_mask_resident.py", statuses],
            preflight_payload_sha256="0" * 64,
            started_monotonic=started,
            max_attempts=max_attempts,
            sat_verifier=verifier,
        )
        native_pid = process.pid
    if paths.stderr.read_bytes():
        raise AssertionError("toy emitted stderr")
    return result, paths, native_pid


class ResidentQ171Tests(unittest.TestCase):
    def test_M244_minus_158_187_identity_is_exactly_Q171(self) -> None:
        self.assertEqual(target.Q171_MASK_HEX, EXPECTED_Q171)
        self.assertEqual(len(target.Q171_MASK_HEX), 64)
        self.assertEqual(target.Q171_CLAUSE_SHA256, EXPECTED_Q171_CLAUSE_SHA256)
        self.assertEqual(
            target.controller.mask_difference(
                bytes.fromhex(target.PARENT_M244_MASK_HEX),
                bytes.fromhex(target.DROP_MASK_HEX),
            ).hex(),
            EXPECTED_Q171,
        )
        self.assertEqual(
            target.controller.mask_width(target.Q171_MASK_HEX, "Q171"), 242
        )
        self.assertEqual(target.DROP_VARIABLES, (158, 187))

    def test_native_header_separates_feed_and_private_selector_hashes(self) -> None:
        native_pid = 12345
        header: dict[str, object] = {
            "schema": target.controller.HEADER_SCHEMA,
            "cadical_version": "3.0.0",
            "native_pid": native_pid,
            "variables": 256,
            "key_variables": 256,
            "conflict_limit_per_query": 4096,
            "query_limit": 512,
            "seed": 0,
            "candidate_hex": target.CANDIDATE_HEX,
            "initial_mask_hex": target.PARENT_M244_MASK_HEX,
            "initial_width": 244,
            "active_generation": 0,
            "feed_order_sha256": target.FEED_ORDER_SHA256,
            "initial_selector_generation": target.INITIAL_SELECTOR_GENERATION,
            "initial_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "injected_clause_sha256": target.PARENT_M244_CLAUSE_SHA256,
            "command_schema": target.controller.COMMAND_SCHEMA,
            "receipt_schema": target.controller.RECEIPT_SCHEMA,
            "target_or_reveal_consumed": False,
            "scientific_timeout": None,
        }
        executor.validate_header(header, native_pid)
        for field, wrong_hash in (
            ("feed_order_sha256", target.FROZEN_SELECTOR_ORDER_SHA256),
            ("initial_selector_order_sha256", target.FEED_ORDER_SHA256),
        ):
            with self.subTest(field=field):
                mismatched = dict(header)
                mismatched[field] = wrong_hash
                with self.assertRaisesRegex(
                    executor.ExecutionError, "native resident header contract differs"
                ):
                    executor.validate_header(mismatched, native_pid)

    def test_status20_attempt0_is_direct_exact_Q171(self) -> None:
        calls: list[str] = []

        def projection(core_mask_hex: str) -> dict[str, object]:
            calls.append(core_mask_hex)
            return toy_projection(core_mask_hex)

        with tempfile.TemporaryDirectory(prefix="o1c0164-direct-") as temporary:
            with mock.patch.object(target, "exact_projection", projection):
                result, paths, _native_pid = run_toy(
                    Path(temporary), "20", max_attempts=4
                )
            self.assertEqual(calls, [target.Q171_MASK_HEX])
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "DIRECT_EXACT_Q171_OR_STRONGER_FIRST_ATTEMPT",
            )
            terminal = result["terminal_outcome"]
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(terminal, Mapping)
            self.assertEqual(
                terminal["exact_projection"], toy_projection(EXPECTED_Q171)
            )
            self.assertEqual(jsonl(paths.commands)[-1]["command"], "stop")

    def test_multiple_authorized_retries_one_pid_and_ACK_causality(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-retries-") as temporary:
            with mock.patch.object(target, "exact_projection", toy_projection):
                result, paths, native_pid = run_toy(
                    Path(temporary), "0,0,20", max_attempts=8
                )
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "RESIDENT_EXACT_Q171_OR_STRONGER_AFTER_STATUS0_RETRIES",
            )
            attempts = result["attempts"]
            self.assertIsInstance(attempts, list)
            assert isinstance(attempts, list)
            self.assertEqual([row["status"] for row in attempts], [0, 0, 20])
            self.assertEqual(
                [row["mask_attempt_ordinal"] for row in attempts], [0, 1, 2]
            )
            self.assertEqual(
                [row["retry_of_sequence"] for row in attempts], [None, 0, 1]
            )
            self.assertTrue(all(row["native_pid"] == native_pid for row in attempts))
            self.assertTrue(
                all(row["query_mask_hex"] == EXPECTED_Q171 for row in attempts)
            )

            commands = jsonl(paths.commands)
            acks = jsonl(paths.acks)
            self.assertEqual(len(commands), 4)
            self.assertEqual(len(acks), 3)
            self.assertEqual(
                [row["selector_generation"] for row in acks],
                [
                    target.INITIAL_SELECTOR_GENERATION + 1,
                    target.INITIAL_SELECTOR_GENERATION + 2,
                    target.INITIAL_SELECTOR_GENERATION + 3,
                ],
            )
            for sequence in range(1, 3):
                self.assertEqual(commands[sequence]["sequence"], sequence)
                self.assertEqual(
                    commands[sequence]["previous_receipt_sequence"], sequence - 1
                )
                self.assertEqual(
                    commands[sequence]["expected_selector_generation"],
                    target.INITIAL_SELECTOR_GENERATION + sequence,
                )
                self.assertEqual(acks[sequence - 1]["receipt_sequence"], sequence - 1)
                self.assertTrue(acks[sequence - 1]["receipt_fsynced_before_ingest"])
                self.assertTrue(acks[sequence - 1]["metadata_fsynced_before_ACK"])
                self.assertTrue(acks[sequence - 1]["ACK_fsynced_before_next_command"])

            live = jsonl(paths.live)
            header, first_receipt = live[0], live[1]
            state = target.controller.ExplicitMaskController(header)
            state.query_command(
                target.DROP_MASK_HEX,
                command_id="O1C0164_Q171_000",
                policy_label="resident_same_query_compounding",
                context_label="q171_p158_p187",
                phase="motif",
            )
            state.ingest_receipt(first_receipt)
            with self.assertRaises(target.controller.ControllerError):
                state.query_command(
                    target.DROP_MASK_HEX,
                    command_id="forbidden_before_ACK",
                    policy_label="resident_same_query_compounding",
                    context_label="q171_p158_p187",
                    phase="motif",
                    retry_prior_status0=True,
                )

    def test_SAT_terminal_requires_injected_public_PASS(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-sat-") as temporary:
            calls: list[object] = []

            def verifier(model: object) -> Mapping[str, object]:
                calls.append(model)
                self.assertEqual(model, target.CANDIDATE_HEX)
                return {
                    "verification": "PASS",
                    "method": "toy independent public verifier",
                    "verified_blocks": 8,
                    "historical_reveal_read": False,
                }

            result, paths, _native_pid = run_toy(
                Path(temporary), "10", max_attempts=4, sat_verifier=verifier
            )
            self.assertEqual(len(calls), 1)
            self.assertEqual(result["status"], 10)
            self.assertEqual(result["classification"], "PUBLIC_8_BLOCK_KEY_RECOVERY")
            terminal = result["terminal_outcome"]
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(terminal, Mapping)
            verification = terminal["independent_public_verification"]
            self.assertIsInstance(verification, Mapping)
            assert isinstance(verification, Mapping)
            self.assertEqual(verification["verification"], "PASS")
            self.assertEqual(jsonl(paths.commands)[-1]["command"], "stop")

    def test_SAT_without_public_PASS_cannot_create_recovery_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-sat-fail-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "10"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["toy_explicit_mask_resident.py", "10"],
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=1,
                        sat_verifier=lambda _model: {"verification": "FAIL"},
                    )
            self.assertFalse(paths.result.exists())
            receipts = [
                row
                for row in jsonl(paths.live)
                if row.get("schema") == target.controller.RECEIPT_SCHEMA
            ]
            self.assertEqual(len(receipts), 1)
            self.assertEqual(receipts[0]["status"], 10)
            self.assertEqual(len(jsonl(paths.acks)), 1)

    def test_128_status0_attempts_gracefully_stop_with_bounded_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-cap-") as temporary:
            statuses = ",".join("0" for _ in range(128))
            result, paths, native_pid = run_toy(
                Path(temporary), statuses, max_attempts=128
            )
            self.assertEqual(result["status"], 0)
            self.assertEqual(result["classification"], "RESIDENT_128_ATTEMPTS_STATUS0")
            self.assertEqual(len(jsonl(paths.acks)), 128)
            self.assertEqual(len(jsonl(paths.commands)), 129)
            footer = jsonl(paths.live)[-1]
            self.assertEqual(footer["query_count"], 128)
            self.assertEqual(footer["native_pid"], native_pid)
            normalizer = result["normalizer_state"]
            self.assertIsInstance(normalizer, Mapping)
            assert isinstance(normalizer, Mapping)
            self.assertEqual(normalizer["slot_count"], 64)
            self.assertEqual(normalizer["history_entries"], 0)

    def test_paid_malformed_receipt_is_fsynced_before_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-raw-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "bad"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["toy_explicit_mask_resident.py", "bad"],
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=1,
                        sat_verifier=lambda _model: {"verification": "PASS"},
                    )
            raw = paths.live.read_bytes()
            self.assertIn(b'{"schema":"paid-but-malformed"}\n', raw)
            self.assertEqual(process.returncode, 0)

    def test_valid_paid_receipt_survives_native_crash_before_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-crash-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "crash"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["toy_explicit_mask_resident.py", "crash"],
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=2,
                        sat_verifier=lambda _model: {"verification": "PASS"},
                    )
            live = jsonl(paths.live)
            self.assertEqual(live[1]["schema"], target.controller.RECEIPT_SCHEMA)
            self.assertEqual(live[1]["status"], 0)
            self.assertEqual(live[1]["delta_conflicts"], 4096)
            self.assertEqual(len(jsonl(paths.acks)), 1)
            self.assertEqual(process.returncode, 23)

    def test_duplicate_execution_is_refused_before_process_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-duplicate-") as temporary:
            paths = runtime_paths(Path(temporary))
            order = executor.frozen_selector_payload()
            executor.reserve_outputs(paths, order)
            with self.assertRaises(executor.ExecutionError):
                executor.reserve_outputs(paths, order)
            self.assertFalse(paths.pid_manifest.exists())

    def test_frozen_source_creates_runtime_order_and_generation_without_mutable_read(
        self,
    ) -> None:
        class PoisonMutableSelector:
            def read_bytes(self) -> bytes:
                raise AssertionError("mutable research selector was read")

        with tempfile.TemporaryDirectory(prefix="o1c0164-frozen-") as temporary:
            root = Path(temporary)
            frozen = root / "FROZEN_SOURCE.txt"
            frozen.write_bytes(b"251\n252\n")
            frozen_sha = target.sha256_path(frozen)
            paths = runtime_paths(root / "runtime")
            paths.live.parent.mkdir()
            with (
                mock.patch.object(target, "FROZEN_SELECTOR_ORDER", frozen),
                mock.patch.object(target, "FROZEN_SELECTOR_ORDER_SHA256", frozen_sha),
                mock.patch.object(target, "FEED_ORDER", PoisonMutableSelector()),
            ):
                payload = executor.frozen_selector_payload()
                executor.reserve_outputs(paths, payload)
                self.assertEqual(paths.private_order.read_bytes(), b"251\n252\n")
                metadata = json.loads(paths.private_metadata.read_bytes())
                self.assertEqual(
                    metadata,
                    {
                        "schema": target.SELECTOR_SCHEMA,
                        "generation": target.INITIAL_SELECTOR_GENERATION,
                        "order_sha256": frozen_sha,
                    },
                )

    def test_failure_result_makes_no_scientific_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0164-failure-") as temporary:
            paths = runtime_paths(Path(temporary))
            executor.write_failure_result(
                paths,
                executor.ExecutionError("synthetic operational failure"),
                process=None,
            )
            result = json.loads(paths.result.read_bytes())
            self.assertEqual(
                result["classification"],
                "OPERATIONAL_FAILURE_NO_SCIENTIFIC_CLAIM",
            )
            self.assertIsNone(result["status"])
            claims = result["claim_boundary"]
            self.assertFalse(claims["scientific_result_claimed"])
            self.assertFalse(claims["new_exact_gain_claimed"])
            self.assertFalse(claims["key_recovery_claimed"])
            self.assertFalse(claims["cross_query_transfer_claimed"])

    def test_dependency_and_claim_preflight_has_zero_science_calls(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-parent-fixture-", dir=HERE
        ) as temporary:
            parent_path = Path(temporary) / "O1C0161_STATUS0_RESULT.json"
            parent_path.write_bytes(b"{}\n")
            parent_record = {
                "result": target.artifact(parent_path),
                "gate_classification": "NATURAL_RESIDENT_128_STATUS0_FALLBACK_GATE",
                "classification": "RESIDENT_128_ATTEMPTS_STATUS0",
                "attempt_count": 128,
                "terminal_status": 0,
                "m240_exact_core_claimed": False,
                "q171_launch_authorized": True,
            }
            with (
                mock.patch.object(target, "O1C0161_RESULT", parent_path),
                mock.patch.object(
                    target, "validate_parent_result", return_value=parent_record
                ),
                mock.patch.object(target, "exact_projection", toy_projection),
            ):
                payload = target.build_payload()
        claims = payload["claim_boundary"]
        self.assertIsInstance(claims, Mapping)
        assert isinstance(claims, Mapping)
        self.assertEqual(claims["scientific_native_solver_calls"], 0)
        self.assertEqual(claims["full_round_calls"], 0)
        self.assertEqual(claims["target_or_reveal_reads"], 0)
        self.assertFalse(claims["cross_query_transfer_claimed"])

        direct = payload["direct_continuation"]
        self.assertIsInstance(direct, Mapping)
        assert isinstance(direct, Mapping)
        parent = direct["parent"]
        self.assertIsInstance(parent, Mapping)
        assert isinstance(parent, Mapping)
        self.assertEqual(parent["terminal_status"], 0)
        self.assertFalse(parent["m240_exact_core_claimed"])
        proven_parent = direct["proven_parent_clause"]
        self.assertIsInstance(proven_parent, Mapping)
        assert isinstance(proven_parent, Mapping)
        self.assertEqual(proven_parent["mask_hex"], target.PARENT_M244_MASK_HEX)
        self.assertEqual(
            proven_parent["clause_sha256"], target.PARENT_M244_CLAUSE_SHA256
        )
        projection = direct["conditional_exact_Q171_projection"]
        self.assertIsInstance(projection, Mapping)
        assert isinstance(projection, Mapping)
        self.assertEqual(projection["current_attic_keys"], 18_944)
        self.assertEqual(projection["projected_clause_keys"], 16_384)
        self.assertEqual(projection["intersection_keys"], 4_096)
        self.assertEqual(projection["marginal_new_keys"], 12_288)
        self.assertEqual(projection["projected_union_keys"], 31_232)

        selector = payload["selector"]
        self.assertIsInstance(selector, Mapping)
        assert isinstance(selector, Mapping)
        self.assertEqual(
            selector["frozen_source"],
            str(target.FROZEN_SELECTOR_ORDER.relative_to(target.ROOT)),
        )
        self.assertEqual(
            selector["initial_order_sha256"],
            target.FROZEN_SELECTOR_ORDER_SHA256,
        )
        self.assertFalse(selector["mutable_live_selector_read_at_execution"])

        resident = payload["resident_dependency"]
        self.assertIsInstance(resident, Mapping)
        assert isinstance(resident, Mapping)
        preflight = resident["preflight"]
        self.assertIsInstance(preflight, Mapping)
        assert isinstance(preflight, Mapping)
        self.assertEqual(preflight["sha256"], target.O1C0156_V2_PREFLIGHT_SHA256)
        launch = payload["launch"]
        self.assertIsInstance(launch, Mapping)
        assert isinstance(launch, Mapping)
        argv = launch["semantic_argv"]
        self.assertIsInstance(argv, list)
        assert isinstance(argv, list)
        self.assertEqual(
            argv[0],
            "scratch/o1c0156_explicit_mask_resident/explicit-mask-resident-v2",
        )
        self.assertIn(target.PARENT_M244_MASK_HEX, argv)
        self.assertIn(target.PARENT_M244_CLAUSE_SHA256, argv)
        self.assertEqual(os.path.commonpath([str(HERE), str(TOY)]), str(HERE))

    def test_absent_parent_is_explicitly_waiting_and_cannot_seal(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-waiting-", dir=HERE
        ) as temporary:
            missing = Path(temporary) / "ABSENT_O1C0161_RESULT.json"
            with (
                mock.patch.object(target, "O1C0161_RESULT", missing),
                mock.patch.object(target, "exact_projection", toy_projection),
                mock.patch.object(target.os, "kill") as kill,
            ):
                readiness = target.conditional_readiness()
                self.assertEqual(
                    readiness["decision"],
                    "WAITING_FOR_O1C0161_NATURAL_128_STATUS0_TERMINAL",
                )
                self.assertFalse(readiness["launchable"])
                with self.assertRaises(target.ParentNotReady):
                    target.build_preflight()
                kill.assert_not_called()

    def test_invalid_parent_artifact_is_rejected_not_treated_as_proof(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-invalid-parent-", dir=HERE
        ) as temporary:
            invalid = Path(temporary) / "INVALID_O1C0161_RESULT.json"
            invalid.write_bytes(b"{}\n")
            absent_lock = Path(temporary) / "ABSENT_RUN_LOCK"
            with (
                mock.patch.object(target, "O1C0161_RESULT", invalid),
                mock.patch.object(target, "O1C0161_RUN_LOCK", absent_lock),
            ):
                with self.assertRaisesRegex(target.PreflightError, "O1C-0161 terminal"):
                    target.validate_parent_result()

    def test_canonical_natural_status0_gate_is_accepted_and_dynamically_sealed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-valid-parent-", dir=HERE
        ) as temporary:
            paths = write_synthetic_status0_gate(Path(temporary))
            with (
                patched_gate_paths(paths),
                mock.patch.object(
                    target.os, "kill", side_effect=ProcessLookupError
                ) as kill,
            ):
                validated = target.validate_parent_result()
            result_artifact = validated["result"]
            self.assertIsInstance(result_artifact, Mapping)
            assert isinstance(result_artifact, Mapping)
            self.assertEqual(
                result_artifact["sha256"], target.sha256_path(paths["result"])
            )
            self.assertEqual(
                validated["gate_classification"],
                "NATURAL_RESIDENT_128_STATUS0_FALLBACK_GATE",
            )
            self.assertEqual(validated["attempt_count"], 128)
            self.assertEqual(validated["terminal_status"], 0)
            self.assertFalse(validated["m240_exact_core_claimed"])
            raw = validated["raw_terminal_validation"]
            self.assertIsInstance(raw, Mapping)
            assert isinstance(raw, Mapping)
            self.assertEqual(raw["receipt_count"], 128)
            self.assertEqual(raw["command_count"], 129)
            self.assertEqual(raw["ack_count"], 128)
            self.assertTrue(raw["footer_native_pid_bound"])
            self.assertTrue(raw["recorded_processes_dead"])
            self.assertEqual(kill.call_count, 2)

    def test_any_non_status0_o1c0161_terminal_disqualifies_fallback(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-disqualified-", dir=HERE
        ) as temporary:
            for classification, status in (
                ("RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES", 20),
                ("PUBLIC_8_BLOCK_KEY_RECOVERY", 10),
                ("OPERATIONAL_FAILURE_NO_SCIENTIFIC_CLAIM", None),
            ):
                with self.subTest(classification=classification):
                    root = Path(temporary) / classification
                    root.mkdir()
                    paths = write_synthetic_status0_gate(root)
                    value = json.loads(paths["result"].read_bytes())
                    value["classification"] = classification
                    value["status"] = status
                    terminal = value["terminal_outcome"]
                    assert isinstance(terminal, dict)
                    terminal["classification"] = classification
                    terminal["status"] = status
                    paths["result"].write_bytes(target.canonical(value) + b"\n")
                    with patched_gate_paths(paths):
                        readiness = target.conditional_readiness()
                    self.assertEqual(
                        readiness["decision"],
                        "REFUSED_O1C0161_NON_STATUS0_TERMINAL",
                    )
                    self.assertFalse(readiness["launchable"])

    def test_live_o1c0161_lock_refuses_even_canonical_status0_result(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-live-lock-", dir=HERE
        ) as temporary:
            paths = write_synthetic_status0_gate(Path(temporary))
            paths["run_lock"].write_text("still-live\n", encoding="ascii")
            with patched_gate_paths(paths):
                with self.assertRaises(target.ParentNotReady):
                    target.build_preflight()

    def test_raw_parent_artifact_tamper_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-raw-tamper-", dir=HERE
        ) as temporary:
            for name in ("live", "commands", "acks", "pid"):
                with self.subTest(name=name):
                    root = Path(temporary) / name
                    root.mkdir()
                    paths = write_synthetic_status0_gate(root)
                    paths[name].write_bytes(paths[name].read_bytes() + b" ")
                    with (
                        patched_gate_paths(paths),
                        mock.patch.object(
                            target.os, "kill", side_effect=ProcessLookupError
                        ),
                    ):
                        with self.assertRaisesRegex(
                            target.PreflightError, "recorded .* artifact differs"
                        ):
                            target.validate_parent_result()

    def test_semantic_raw_tamper_with_updated_result_hash_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-semantic-tamper-", dir=HERE
        ) as temporary:
            paths = write_synthetic_status0_gate(Path(temporary))
            rows = [json.loads(raw) for raw in paths["live"].read_bytes().splitlines()]
            receipt0 = rows[1]
            assert isinstance(receipt0, dict)
            receipt0["status"] = 20
            live_bytes = native_jsonl_bytes(rows)
            paths["live"].write_bytes(live_bytes)
            result = json.loads(paths["result"].read_bytes())
            artifacts = result["artifacts"]
            assert isinstance(artifacts, dict)
            artifacts["live_sha256"] = target.sha256_bytes(live_bytes)
            paths["result"].write_bytes(target.canonical(result) + b"\n")
            with (
                patched_gate_paths(paths),
                mock.patch.object(target.os, "kill", side_effect=ProcessLookupError),
            ):
                with self.assertRaisesRegex(
                    target.PreflightError, "raw receipt 0 identity differs"
                ):
                    target.validate_parent_result()

    def test_embedded_attempt_must_match_authoritative_raw_receipt(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-embedded-tamper-", dir=HERE
        ) as temporary:
            paths = write_synthetic_status0_gate(Path(temporary))
            result = json.loads(paths["result"].read_bytes())
            attempts = result["attempts"]
            assert isinstance(attempts, list)
            first = attempts[0]
            assert isinstance(first, dict)
            first["delta_decisions"] = int(first["delta_decisions"]) + 1
            paths["result"].write_bytes(target.canonical(result) + b"\n")
            with (
                patched_gate_paths(paths),
                mock.patch.object(target.os, "kill", side_effect=ProcessLookupError),
            ):
                with self.assertRaisesRegex(
                    target.PreflightError,
                    "embedded attempt 0 differs from raw artifacts",
                ):
                    target.validate_parent_result()

    def test_missing_raw_parent_artifact_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-raw-missing-", dir=HERE
        ) as temporary:
            for name in ("live", "commands", "acks", "pid"):
                with self.subTest(name=name):
                    root = Path(temporary) / name
                    root.mkdir()
                    paths = write_synthetic_status0_gate(root)
                    paths[name].unlink()
                    with (
                        patched_gate_paths(paths),
                        mock.patch.object(
                            target.os, "kill", side_effect=ProcessLookupError
                        ),
                    ):
                        with self.assertRaisesRegex(
                            target.PreflightError, "recorded .* artifact differs"
                        ):
                            target.validate_parent_result()

    def test_footer_and_pid_manifest_native_pid_must_match(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-pid-bind-", dir=HERE
        ) as temporary:
            paths = write_synthetic_status0_gate(Path(temporary))
            result = json.loads(paths["result"].read_bytes())
            footer = result["native_footer"]
            assert isinstance(footer, dict)
            footer["native_pid"] = 99999
            paths["result"].write_bytes(target.canonical(result) + b"\n")
            with patched_gate_paths(paths):
                with self.assertRaisesRegex(
                    target.PreflightError, "natural status-0 terminal contract"
                ):
                    target.validate_parent_result()

    def test_recorded_controller_or_native_pid_alive_refuses_gate(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-pid-live-", dir=HERE
        ) as temporary:
            for alive_pid in (12344, 12345):
                with self.subTest(alive_pid=alive_pid):
                    root = Path(temporary) / str(alive_pid)
                    root.mkdir()
                    paths = write_synthetic_status0_gate(root)

                    def kill(pid: int, signal: int) -> None:
                        self.assertEqual(signal, 0)
                        if pid == alive_pid:
                            return
                        raise ProcessLookupError

                    with (
                        patched_gate_paths(paths),
                        mock.patch.object(target.os, "kill", side_effect=kill),
                    ):
                        with self.assertRaisesRegex(
                            target.ParentNotReady, "PID is still alive"
                        ):
                            target.validate_parent_result()

    def test_portable_signal_zero_liveness_semantics(self) -> None:
        with mock.patch.object(target.os, "kill", side_effect=ProcessLookupError):
            self.assertFalse(target.process_is_alive(123))
        with mock.patch.object(target.os, "kill", side_effect=PermissionError):
            self.assertTrue(target.process_is_alive(123))
        with mock.patch.object(
            target.os, "kill", side_effect=OSError(target.errno.ESRCH, "gone")
        ):
            self.assertFalse(target.process_is_alive(123))
        with mock.patch.object(
            target.os, "kill", side_effect=OSError(target.errno.EPERM, "denied")
        ):
            self.assertTrue(target.process_is_alive(123))

    def test_executor_cannot_spawn_without_sealed_GO_preflight(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0164-no-preflight-", dir=HERE
        ) as temporary:
            missing = Path(temporary) / "ABSENT_PREFLIGHT.json"
            with (
                mock.patch.object(target, "PREFLIGHT_RESULT", missing),
                mock.patch.object(executor.subprocess, "Popen") as popen,
            ):
                with self.assertRaisesRegex(
                    executor.ExecutionError, "preflight is unavailable or invalid"
                ):
                    executor.execute()
                popen.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
