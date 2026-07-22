#!/usr/bin/env python3
"""Focused zero-science tests for the conditional O1C-0165 M236 runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from typing import Callable, Mapping
from unittest import mock

import execute_o1c0165 as executor
import o1c0165_preflight as target


HERE = Path(__file__).resolve().parent
TOY = HERE / "toy_explicit_mask_resident.py"
EXPECTED_M236 = "00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd773"
EXPECTED_M236_CLAUSE_SHA256 = (
    "09007191a1e21b9f893e498cbc81bacf51cf3c6ec883655a3e6769b14d809287"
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
    if core_mask_hex != target.M236_MASK_HEX:
        raise AssertionError(f"unexpected projected core: {core_mask_hex}")
    return {
        "core_mask_hex": core_mask_hex,
        "core_width": 236,
        "direct_clause_sha256": target.M236_CLAUSE_SHA256,
        "current_attic_keys": 264_704,
        "projected_clause_keys": 1_048_576,
        "intersection_keys": 262_144,
        "marginal_new_keys": 786_432,
        "projected_union_keys": 1_051_136,
        "combined_assignments_enumerated": 4_194_304,
        "method": "zero-science injected projection fixture",
    }


def synthetic_proven_parent(projection: Mapping[str, object]) -> dict[str, object]:
    return {
        "schema": "o1c0162-resident-m238-compounding-result-v1",
        "attempt_id": "O1C-0162",
        "classification": "RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES",
        "status": 20,
        "terminal_outcome": {
            "classification": "RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES",
            "status": 20,
            "attempt_index": 1,
            "attempt_count": 2,
            "result_core_mask_hex": target.PARENT_M238_MASK_HEX,
            "result_core_width": 238,
            "exact_projection": dict(projection),
        },
        "resident_contract": {
            "native_pid_count": 1,
            "same_solver_instance": True,
            "one_cadical_instance": True,
            "same_M238_query_every_attempt": True,
            "attempted_drop_variables": list(target.O1C0162_DROP_VARIABLES),
            "maximum_attempts": 128,
            "conflict_limit_per_attempt": 4096,
            "scientific_wall_timeout_seconds": None,
        },
        "parent_exact_clause": {
            "source_attempt_id": "O1C-0161",
            "source_result_sha256": "0" * 64,
            "proof_classification": "PROVEN_EXACT_STATUS20_M240",
            "parent_mask_hex": target.O1C0161_M240_MASK_HEX,
            "parent_width": 240,
            "parent_clause_sha256": target.O1C0161_M240_CLAUSE_SHA256,
            "injected_before_queries": True,
        },
        "artifacts": {
            "preflight_scientific_payload_sha256": "1" * 64,
        },
        "claim_boundary": {
            "new_exact_gain_claimed": True,
            "key_recovery_claimed": False,
            "target_or_reveal_consumed": False,
        },
        "attempts": [{"status": 0}, {"status": 20}],
    }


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


class ResidentM236Tests(unittest.TestCase):
    def test_controller_loader_ignores_preloaded_public_module_poison(self) -> None:
        poison = types.ModuleType("explicit_mask_controller_v2")
        poison.mask_width = lambda *_args, **_kwargs: -1  # type: ignore[attr-defined]
        isolated_poison = types.ModuleType(target.PINNED_CONTROLLER_MODULE)
        with mock.patch.dict(
            sys.modules,
            {
                "explicit_mask_controller_v2": poison,
                target.PINNED_CONTROLLER_MODULE: isolated_poison,
            },
        ):
            loaded = target.load_pinned_controller()
            self.assertIs(sys.modules["explicit_mask_controller_v2"], poison)
            self.assertIsNot(loaded, poison)
            self.assertIsNot(loaded, isolated_poison)
            self.assertEqual(
                Path(str(loaded.__file__)).resolve(),
                target.CONTROLLER_SOURCE.resolve(),
            )
            self.assertEqual(
                loaded.mask_width(target.PARENT_M238_MASK_HEX, "M238"), 238
            )

    def test_public_sat_verification_ignores_import_and_path_poison(self) -> None:
        chacha = executor.load_pinned_chacha_module()
        candidate = bytes.fromhex(target.CANDIDATE_HEX)
        counters = list(range(787_234_048, 787_234_056))
        nonce = bytes.fromhex("7d0702d759c7aa800896fbfe")
        outputs = chacha.chacha20_blocks(candidate, counters[0], nonce, 8)
        public_view: dict[str, object] = {
            "schema": "o1-256-public-target-view-v1",
            "cipher": "ChaCha20",
            "rounds": 20,
            "feed_forward": True,
            "unknown_key_bits": 256,
            "counter_schedule": counters,
            "nonce_hex": nonce.hex(),
            "output_blocks_hex": [block.hex() for block in outputs],
            "target_key_included": False,
            "target_trace_included": False,
        }
        public_view_sha256 = target.sha256_bytes(target.canonical(public_view))
        unsigned_publication: dict[str, object] = {
            "schema": "o1-256-sealed-publication-v1",
            "target_id": "o1c-0057-multiblock-fresh-0000",
            "entropy_source_id": "os.urandom:o1c-0057",
            "commitment_sha256": target.sha256_bytes(b"zero-science fixture"),
            "public_view": public_view,
            "public_view_sha256": public_view_sha256,
        }
        publication_sha256 = target.sha256_bytes(target.canonical(unsigned_publication))
        publication = {
            **unsigned_publication,
            "publication_sha256": publication_sha256,
        }

        poison_calls: dict[str, int] = {}

        def poison_module(name: str) -> types.ModuleType:
            module = types.ModuleType(name)
            poison_calls[name] = 0

            def poisoned(*_args: object, **_kwargs: object) -> None:
                poison_calls[name] += 1
                raise AssertionError(f"poisoned module was called: {name}")

            setattr(module, "_load_public", poisoned)
            setattr(module, "_load_publication", poisoned)
            setattr(module, "chacha20_blocks", poisoned)
            return module

        poison_names = (
            "full256_causal_registry_backbone_screen",
            "full256_k44_assumption_core_screen",
            "_o1c0165_pinned_full256_k44_assumption_core_screen",
            "chacha_trace",
            "o1_crypto_lab",
            "o1_crypto_lab.chacha_trace",
            executor.PINNED_CRYPTO_PACKAGE,
            executor.PINNED_CHACHA_MODULE,
        )
        poisoned_modules = {name: poison_module(name) for name in poison_names}

        with tempfile.TemporaryDirectory(
            prefix="o1c0165-public-verifier-", dir=HERE
        ) as temporary:
            temporary_path = Path(temporary)
            publication_path = temporary_path / "publication.json"
            publication_path.write_bytes(target.canonical(publication) + b"\n")
            publication_source_sha256 = target.sha256_path(publication_path)

            poison_path = temporary_path / "poison"
            poison_package = poison_path / "o1_crypto_lab"
            poison_package.mkdir(parents=True)
            poison_source = "raise AssertionError('path poison imported')\n"
            for name in (
                "full256_causal_registry_backbone_screen.py",
                "full256_k44_assumption_core_screen.py",
                "chacha_trace.py",
            ):
                (poison_path / name).write_text(poison_source, encoding="utf-8")
            (poison_package / "__init__.py").write_text(poison_source, encoding="utf-8")
            (poison_package / "chacha_trace.py").write_text(
                poison_source, encoding="utf-8"
            )

            patches = (
                mock.patch.object(target, "PUBLIC_TARGET_SOURCE", publication_path),
                mock.patch.object(
                    target,
                    "PUBLIC_TARGET_SOURCE_SHA256",
                    publication_source_sha256,
                ),
                mock.patch.object(
                    target,
                    "PUBLIC_TARGET_PUBLICATION_SHA256",
                    publication_sha256,
                ),
                mock.patch.object(
                    target, "PUBLIC_TARGET_VIEW_SHA256", public_view_sha256
                ),
                mock.patch.object(sys, "path", [str(poison_path), *sys.path]),
                mock.patch.dict(sys.modules, poisoned_modules),
            )
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
                verification = executor.verify_public_sat(target.CANDIDATE_HEX)
                self.assertEqual(verification["verification"], "PASS")
                self.assertEqual(
                    verification["key_sha256"], target.sha256_bytes(candidate)
                )
                self.assertEqual(verification["public_view_sha256"], public_view_sha256)
                self.assertEqual(
                    verification["public_target_source_path"],
                    str(publication_path.resolve()),
                )
                self.assertEqual(
                    verification["public_target_source_sha256"],
                    publication_source_sha256,
                )
                self.assertEqual(
                    verification["independent_chacha_source_path"],
                    str(target.CHACHA_SOURCE.resolve()),
                )
                self.assertEqual(
                    verification["independent_chacha_source_sha256"],
                    target.CHACHA_SOURCE_SHA256,
                )
                for name, poisoned in poisoned_modules.items():
                    self.assertIs(sys.modules[name], poisoned)

                wrong_key = bytearray(candidate)
                wrong_key[0] ^= 1
                with self.assertRaisesRegex(
                    executor.ExecutionError,
                    "failed independent public 8-block",
                ):
                    executor.verify_public_sat(wrong_key.hex())

        self.assertEqual(poison_calls, dict.fromkeys(poison_names, 0))

    def test_M238_minus_25_235_identity_is_exactly_M236(self) -> None:
        self.assertEqual(target.M236_MASK_HEX, EXPECTED_M236)
        self.assertEqual(len(target.M236_MASK_HEX), 64)
        self.assertEqual(target.M236_CLAUSE_SHA256, EXPECTED_M236_CLAUSE_SHA256)
        self.assertEqual(
            target.controller.mask_difference(
                bytes.fromhex(target.PARENT_M238_MASK_HEX),
                bytes.fromhex(target.DROP_MASK_HEX),
            ).hex(),
            EXPECTED_M236,
        )
        self.assertEqual(
            target.controller.mask_width(target.M236_MASK_HEX, "M236"), 236
        )
        self.assertEqual(target.DROP_VARIABLES, (25, 235))
        self.assertEqual(
            target.clause_sha256(target.CANDIDATE_HEX, target.M236_MASK_HEX),
            EXPECTED_M236_CLAUSE_SHA256,
        )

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
            "initial_mask_hex": target.PARENT_M238_MASK_HEX,
            "initial_width": 238,
            "active_generation": 0,
            "feed_order_sha256": target.FEED_ORDER_SHA256,
            "initial_selector_generation": target.INITIAL_SELECTOR_GENERATION,
            "initial_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "injected_clause_sha256": target.PARENT_M238_CLAUSE_SHA256,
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

    def test_status20_attempt0_is_direct_exact_M236(self) -> None:
        calls: list[str] = []

        def projection(core_mask_hex: str) -> dict[str, object]:
            calls.append(core_mask_hex)
            return toy_projection(core_mask_hex)

        with tempfile.TemporaryDirectory(prefix="o1c0165-direct-") as temporary:
            with mock.patch.object(target, "exact_projection", projection):
                result, paths, _native_pid = run_toy(
                    Path(temporary), "20", max_attempts=4
                )
            self.assertEqual(calls, [target.M236_MASK_HEX])
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "DIRECT_EXACT_M236_OR_STRONGER_FIRST_ATTEMPT",
            )
            terminal = result["terminal_outcome"]
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(terminal, Mapping)
            self.assertEqual(
                terminal["exact_projection"], toy_projection(EXPECTED_M236)
            )
            self.assertEqual(jsonl(paths.commands)[-1]["command"], "stop")

    def test_multiple_authorized_retries_one_pid_and_ACK_causality(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0165-retries-") as temporary:
            with mock.patch.object(target, "exact_projection", toy_projection):
                result, paths, native_pid = run_toy(
                    Path(temporary), "0,0,20", max_attempts=8
                )
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "RESIDENT_EXACT_M236_OR_STRONGER_AFTER_STATUS0_RETRIES",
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
                all(row["query_mask_hex"] == EXPECTED_M236 for row in attempts)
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
                command_id="O1C0165_M236_000",
                policy_label="resident_same_query_compounding",
                context_label="m236_p025_p235",
                phase="motif",
            )
            state.ingest_receipt(first_receipt)
            with self.assertRaises(target.controller.ControllerError):
                state.query_command(
                    target.DROP_MASK_HEX,
                    command_id="forbidden_before_ACK",
                    policy_label="resident_same_query_compounding",
                    context_label="m236_p025_p235",
                    phase="motif",
                    retry_prior_status0=True,
                )

    def test_SAT_terminal_requires_injected_public_PASS(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0165-sat-") as temporary:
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
        with tempfile.TemporaryDirectory(prefix="o1c0165-sat-fail-") as temporary:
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
        with tempfile.TemporaryDirectory(prefix="o1c0165-cap-") as temporary:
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
        with tempfile.TemporaryDirectory(prefix="o1c0165-raw-") as temporary:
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
        with tempfile.TemporaryDirectory(prefix="o1c0165-crash-") as temporary:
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
        with tempfile.TemporaryDirectory(prefix="o1c0165-duplicate-") as temporary:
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

        with tempfile.TemporaryDirectory(prefix="o1c0165-frozen-") as temporary:
            root = Path(temporary)
            frozen = root / "FROZEN_SOURCE.txt"
            frozen.write_bytes(b"25\n235\n")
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
                self.assertEqual(paths.private_order.read_bytes(), b"25\n235\n")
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
        with tempfile.TemporaryDirectory(prefix="o1c0165-failure-") as temporary:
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
            prefix=".o1c0165-parent-fixture-", dir=HERE
        ) as temporary:
            parent_path = Path(temporary) / "PROVEN_M238_RESULT.json"
            parent_path.write_bytes(b"{}\n")
            parent_record = {
                "result": target.artifact(parent_path),
                "proof_classification": "PROVEN_EXACT_STATUS20_M238",
                "classification": (
                    "RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES"
                ),
                "attempt_count": 54,
                "terminal_status": 20,
                "parent_mask_hex": target.PARENT_M238_MASK_HEX,
                "parent_clause_sha256": target.PARENT_M238_CLAUSE_SHA256,
                "evidence_reconstruction": "PASS",
            }
            real_artifact = target.artifact

            def artifact_without_live_parent(path: Path) -> dict[str, object]:
                if path.parent == target.O1C0162_DIR:
                    return {
                        "path": str(path.relative_to(target.ROOT)),
                        "bytes": 0,
                        "sha256": "0" * 64,
                    }
                return real_artifact(path)

            with (
                mock.patch.object(target, "O1C0162_RESULT", parent_path),
                mock.patch.object(
                    target, "validate_parent_result", return_value=parent_record
                ),
                mock.patch.object(target, "exact_projection", toy_projection),
                mock.patch.object(
                    target, "artifact", side_effect=artifact_without_live_parent
                ),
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
        self.assertEqual(parent["parent_mask_hex"], target.PARENT_M238_MASK_HEX)
        projection = direct["conditional_exact_M236_projection"]
        self.assertIsInstance(projection, Mapping)
        assert isinstance(projection, Mapping)
        self.assertEqual(projection["current_attic_keys"], 264_704)
        self.assertEqual(projection["projected_clause_keys"], 1_048_576)
        self.assertEqual(projection["intersection_keys"], 262_144)
        self.assertEqual(projection["marginal_new_keys"], 786_432)
        self.assertEqual(projection["projected_union_keys"], 1_051_136)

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
        self.assertIn(target.PARENT_M238_MASK_HEX, argv)
        self.assertIn(target.PARENT_M238_CLAUSE_SHA256, argv)
        self.assertEqual(os.path.commonpath([str(HERE), str(TOY)]), str(HERE))

    def test_absent_parent_is_explicitly_waiting_and_cannot_seal(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0165-waiting-", dir=HERE
        ) as temporary:
            missing = Path(temporary) / "ABSENT_M238_RESULT.json"
            with (
                mock.patch.object(target, "O1C0162_RESULT", missing),
                mock.patch.object(target, "exact_projection", toy_projection),
            ):
                readiness = target.conditional_readiness()
                self.assertEqual(
                    readiness["decision"], "WAITING_FOR_PROVEN_M238_PARENT"
                )
                self.assertFalse(readiness["launchable"])
                with self.assertRaises(target.ParentNotReady):
                    target.build_preflight()

    def test_invalid_parent_artifact_is_rejected_not_treated_as_proof(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0165-invalid-parent-", dir=HERE
        ) as temporary:
            invalid = Path(temporary) / "INVALID_M238_RESULT.json"
            invalid.write_bytes(b"{}\n")
            missing_lock = Path(temporary) / ".ABSENT_RUNNING"
            with (
                mock.patch.object(target, "O1C0162_RESULT", invalid),
                mock.patch.object(target, "O1C0162_RUN_LOCK", missing_lock),
                mock.patch.object(
                    target,
                    "validate_parent_preflight",
                    return_value=(
                        {"scientific_payload_sha256": "1" * 64},
                        {
                            "direct_continuation": {
                                "parent": {"result": {"sha256": "0" * 64}}
                            }
                        },
                        {},
                    ),
                ),
            ):
                with self.assertRaisesRegex(target.PreflightError, "O1C-0162 terminal"):
                    target.validate_parent_result()

    def test_canonical_proven_parent_is_accepted_and_dynamically_sealed(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0165-valid-parent-", dir=HERE
        ) as temporary:
            projection = {"fixture": "sealed exact M238 projection"}
            proven = Path(temporary) / "PROVEN_M238_RESULT.json"
            proven.write_bytes(
                target.canonical(synthetic_proven_parent(projection)) + b"\n"
            )
            missing_lock = Path(temporary) / ".ABSENT_RUNNING"
            with (
                mock.patch.object(target, "O1C0162_RESULT", proven),
                mock.patch.object(target, "O1C0162_RUN_LOCK", missing_lock),
                mock.patch.object(
                    target,
                    "validate_parent_preflight",
                    return_value=(
                        {"scientific_payload_sha256": "1" * 64},
                        {
                            "direct_continuation": {
                                "parent": {"result": {"sha256": "0" * 64}}
                            }
                        },
                        projection,
                    ),
                ),
                mock.patch.object(target, "validate_parent_evidence") as evidence,
                mock.patch.object(
                    target,
                    "O1C0162_PREFLIGHT",
                    proven,
                ),
            ):
                validated = target.validate_parent_result()
            evidence.assert_called_once()
            result_artifact = validated["result"]
            self.assertIsInstance(result_artifact, Mapping)
            assert isinstance(result_artifact, Mapping)
            self.assertEqual(result_artifact["sha256"], target.sha256_path(proven))
            self.assertEqual(
                validated["proof_classification"], "PROVEN_EXACT_STATUS20_M238"
            )
            self.assertEqual(validated["parent_mask_hex"], target.PARENT_M238_MASK_HEX)
            self.assertEqual(validated["evidence_reconstruction"], "PASS")

    def test_stronger_but_nonexact_parent_core_is_ineligible(self) -> None:
        projection = {"fixture": "sealed exact M238 projection"}
        result = synthetic_proven_parent(projection)
        raw_terminal = result["terminal_outcome"]
        self.assertIsInstance(raw_terminal, Mapping)
        assert isinstance(raw_terminal, Mapping)
        terminal = dict(raw_terminal)
        terminal["result_core_mask_hex"] = target.M236_MASK_HEX
        terminal["result_core_width"] = 236
        result["terminal_outcome"] = terminal
        with tempfile.TemporaryDirectory(
            prefix=".o1c0165-nonexact-parent-", dir=HERE
        ) as temporary:
            parent = Path(temporary) / "NONEXACT_PARENT.json"
            parent.write_bytes(target.canonical(result) + b"\n")
            missing_lock = Path(temporary) / ".ABSENT_RUNNING"
            with (
                mock.patch.object(target, "O1C0162_RESULT", parent),
                mock.patch.object(target, "O1C0162_RUN_LOCK", missing_lock),
                mock.patch.object(
                    target,
                    "validate_parent_preflight",
                    return_value=(
                        {"scientific_payload_sha256": "1" * 64},
                        {
                            "direct_continuation": {
                                "parent": {"result": {"sha256": "0" * 64}}
                            }
                        },
                        projection,
                    ),
                ),
                mock.patch.object(target, "validate_parent_evidence") as evidence,
            ):
                with self.assertRaisesRegex(
                    target.PreflightError, "required PROVEN exact M238"
                ):
                    target.validate_parent_result()
            evidence.assert_not_called()

    def test_parent_running_lock_keeps_child_ineligible(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0165-parent-running-", dir=HERE
        ) as temporary:
            parent = Path(temporary) / "PARENT_RESULT.json"
            parent.write_bytes(b"{}\n")
            running = Path(temporary) / ".RUNNING"
            running.write_bytes(b"{}\n")
            with (
                mock.patch.object(target, "O1C0162_RESULT", parent),
                mock.patch.object(target, "O1C0162_RUN_LOCK", running),
                mock.patch.object(target, "validate_parent_preflight") as preflight,
            ):
                with self.assertRaisesRegex(target.ParentNotReady, "running lock"):
                    target.validate_parent_result()
            preflight.assert_not_called()

    def test_parent_evidence_is_reconstructed_from_protocol_only_artifacts(
        self,
    ) -> None:
        parent_source = HERE.parent / "o1c0162_resident_m238_compounding"
        if str(parent_source) not in sys.path:
            sys.path.insert(0, str(parent_source))
        import execute_o1c0162 as parent_executor  # pyright: ignore[reportMissingImports]
        import o1c0162_preflight as parent_target  # pyright: ignore[reportMissingImports]

        projection: dict[str, object] = {
            "core_mask_hex": target.PARENT_M238_MASK_HEX,
            "core_width": 238,
            "direct_clause_sha256": target.PARENT_M238_CLAUSE_SHA256,
            "method": "protocol-only exact parent fixture",
        }
        with tempfile.TemporaryDirectory(
            prefix="o1c0165-parent-evidence-"
        ) as temporary:
            paths = parent_executor.RuntimePaths(
                live=Path(temporary) / "LIVE.jsonl",
                commands=Path(temporary) / "COMMANDS.jsonl",
                acks=Path(temporary) / "ACKS.jsonl",
                stderr=Path(temporary) / "STDERR.log",
                checkpoint=Path(temporary) / "CHECKPOINT.json",
                result=Path(temporary) / "RESULT.json",
                pid_manifest=Path(temporary) / "PID.json",
                private_order=Path(temporary) / "PRIVATE_ORDER.txt",
                private_metadata=Path(temporary) / "PRIVATE_METADATA.json",
                run_lock=Path(temporary) / ".RUNNING",
            )
            parent_executor.reserve_outputs(
                paths, parent_executor.frozen_selector_payload()
            )
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [
                        sys.executable,
                        str(parent_source / "toy_explicit_mask_resident.py"),
                        "0,20",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with mock.patch.object(
                    parent_target, "exact_projection", return_value=projection
                ):
                    result = parent_executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["protocol-only-parent", "0,20"],
                        preflight_payload_sha256="1" * 64,
                        parent_result_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=4,
                    )
            attempts = result["attempts"]
            terminal = result["terminal_outcome"]
            self.assertIsInstance(attempts, list)
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(attempts, list)
            assert isinstance(terminal, Mapping)
            with mock.patch.multiple(
                target,
                O1C0162_LIVE=paths.live,
                O1C0162_COMMANDS=paths.commands,
                O1C0162_ACKS=paths.acks,
                O1C0162_STDERR=paths.stderr,
                O1C0162_CHECKPOINT=paths.checkpoint,
                O1C0162_PID_MANIFEST=paths.pid_manifest,
                O1C0162_PRIVATE_ORDER=paths.private_order,
                O1C0162_PRIVATE_METADATA=paths.private_metadata,
            ):
                target.validate_parent_evidence(result, attempts, terminal, projection)

                corrupted = dict(result)
                corrupted_artifacts = dict(result["artifacts"])
                corrupted_artifacts["live_sha256"] = "f" * 64
                corrupted["artifacts"] = corrupted_artifacts
                with self.assertRaisesRegex(
                    target.PreflightError, "result evidence differs"
                ):
                    target.validate_parent_evidence(
                        corrupted, attempts, terminal, projection
                    )

    def test_executor_cannot_spawn_without_sealed_GO_preflight(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0165-no-preflight-", dir=HERE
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
