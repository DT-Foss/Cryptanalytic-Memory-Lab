#!/usr/bin/env python3
"""Zero-science tests for the O1C-0168 matched M240 memory-off control."""

from __future__ import annotations

import json
import select
import subprocess
import sys
import tempfile
import time
import unittest
from functools import lru_cache
from pathlib import Path
from typing import IO, Any, Mapping, cast
from unittest import mock

import execute_o1c0168 as executor
import o1c0168_preflight as target


HERE = Path(__file__).resolve().parent
TOY = HERE / "toy_o1c0168_memory_off.py"


def runtime_paths(root: Path) -> executor.RuntimePaths:
    return executor.RuntimePaths(
        live=root / "LIVE.jsonl",
        commands=root / "COMMANDS.jsonl",
        acks=root / "ACKS.jsonl",
        stderr=root / "STDERR.log",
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


@lru_cache(maxsize=1)
def archived_snapshot() -> executor.ArchivedSnapshot:
    header, receipts, footer = target.archived_trajectory()
    audit = target.audit_archived_trajectory(header, receipts, footer)
    archived_target = {
        "o1c0161_trajectory": {
            "header": dict(header),
            "receipts": [dict(receipt) for receipt in receipts],
            "footer": dict(footer),
        },
        "o1c0161_trajectory_audit": audit,
        "o1c0161_attempt0_receipt": dict(receipts[0]),
        "o1c0161_hot_receipt": dict(receipts[-1]),
        "o1c0161_footer": dict(footer),
    }
    return executor.archived_snapshot_from_payload(archived_target)


def run_toy(
    root: Path,
    mode: str,
    snapshot: executor.ArchivedSnapshot | None = None,
) -> tuple[Mapping[str, object], executor.RuntimePaths]:
    paths = runtime_paths(root)
    executor.reserve_outputs(paths, executor.frozen_selector_payload())
    started = time.monotonic()
    with paths.stderr.open("ab", buffering=0) as stderr:
        process = subprocess.Popen(
            [sys.executable, str(TOY), mode],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
        )
        result = executor.drive_process(
            process,
            paths=paths,
            semantic_argv=["toy_o1c0168_memory_off.py", mode],
            archived_snapshot=archived_snapshot() if snapshot is None else snapshot,
            preflight_payload_sha256="0" * 64,
            started_monotonic=started,
        )
    executor.atomic_create(paths.result, target.canonical(result) + b"\n", 0o444)
    return result, paths


def object_(value: object) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AssertionError("expected object")
    return cast(Mapping[str, Any], value)


def tempdir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix=prefix, dir=HERE)


def preflight_envelope(payload: Mapping[str, object]) -> dict[str, object]:
    return {
        "schema": "o1c0168-m240-memory-off-control-preflight-envelope-v1",
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": "2026-07-22T00:00:00+02:00",
        "decision": "GO",
        "classification": "PREPARE_MATCHED_M240_MEMORY_OFF_CONTROL",
        "scientific_payload_sha256": target.sha256_bytes(target.canonical(payload)),
        "scientific_payload": payload,
    }


def write_preflight(
    path: Path,
    payload: Mapping[str, object],
    envelope: Mapping[str, object] | None = None,
) -> None:
    if envelope is None:
        envelope = preflight_envelope(payload)
    path.write_bytes(target.canonical(envelope) + b"\n")


def clone(value: object) -> Any:
    return json.loads(target.canonical(value))


def read_line_with_timeout(stream: IO[bytes], timeout: float) -> bytes:
    ready, _writable, _exceptional = select.select([stream], [], [], timeout)
    if not ready:
        raise AssertionError("native process did not emit a line before timeout")
    return stream.readline(executor.MAXIMUM_LINE_BYTES + 1)


class MemoryOffControlTests(unittest.TestCase):
    def test_preflight_freezes_archived_r0_and_hot_r106(self) -> None:
        payload = target.build_payload()
        archived = object_(payload["archived_match_target"])
        self.assertEqual(
            object_(archived["o1c0161_attempt0_receipt"])["command_id"],
            "O1C0161_M240_000",
        )
        self.assertEqual(object_(archived["o1c0161_attempt0_receipt"])["status"], 0)
        self.assertEqual(object_(archived["o1c0161_hot_receipt"])["status"], 20)
        self.assertEqual(object_(payload["query"])["maximum_queries"], 1)
        self.assertEqual(
            object_(payload["query"])["native_capacity"],
            target.NATIVE_QUERY_CAPACITY,
        )
        self.assertEqual(
            object_(payload["query"])["executor_scientific_query_cap"],
            target.EXECUTOR_SCIENTIFIC_QUERY_CAP,
        )
        trajectory_audit = object_(archived["o1c0161_trajectory_audit"])
        self.assertTrue(trajectory_audit["validated"])
        self.assertEqual(trajectory_audit["receipt_count"], 107)
        self.assertEqual(
            object_(object_(payload["selector"])["initial_metadata"])["generation"],
            target.INITIAL_SELECTOR_GENERATION,
        )
        contract = object_(object_(payload["comparison_contract"])[
            "cold_restart_representativity_requires_frozen_contract"
        ])
        self.assertEqual(contract["seed"], 0)
        self.assertEqual(contract["formula_sha256"], target.CNF_SHA256)
        self.assertEqual(
            contract["frozen_selector_order_sha256"], target.FROZEN_SELECTOR_ORDER_SHA256
        )

    def test_load_preflight_rejects_missing_implementation_key_even_with_recomputed_sha(self) -> None:
        with tempdir("o1c0168-preflight-impl-") as temporary:
            payload = dict(target.build_payload())
            implementation = dict(object_(payload["implementation"]))
            implementation.pop("readme")
            payload["implementation"] = implementation
            preflight = Path(temporary) / "PREFLIGHT.json"
            write_preflight(preflight, payload)
            with mock.patch.object(target, "PREFLIGHT_RESULT", preflight):
                with self.assertRaisesRegex(
                    executor.ExecutionError, "scientific payload differs"
                ):
                    executor.load_preflight()

    def test_load_preflight_rejects_missing_comparison_field_even_with_recomputed_sha(self) -> None:
        with tempdir("o1c0168-preflight-claim-") as temporary:
            payload = dict(target.build_payload())
            comparison = dict(object_(payload["comparison_contract"]))
            comparison.pop("generalize_beyond_this_exact_M240_identity")
            payload["comparison_contract"] = comparison
            preflight = Path(temporary) / "PREFLIGHT.json"
            write_preflight(preflight, payload)
            with mock.patch.object(target, "PREFLIGHT_RESULT", preflight):
                with self.assertRaisesRegex(
                    executor.ExecutionError, "scientific payload differs"
                ):
                    executor.load_preflight()

    def test_load_preflight_rejects_numeric_type_mutation_with_recomputed_sha(
        self,
    ) -> None:
        with tempdir("o1c0168-preflight-type-") as temporary:
            payload = dict(target.build_payload())
            query = dict(object_(payload["query"]))
            query["query_width"] = 240.0
            payload["query"] = query
            preflight = Path(temporary) / "PREFLIGHT.json"
            write_preflight(preflight, payload)
            with mock.patch.object(target, "PREFLIGHT_RESULT", preflight):
                with self.assertRaisesRegex(
                    executor.ExecutionError, "scientific payload differs"
                ):
                    executor.load_preflight()

    def test_load_preflight_rejects_envelope_shape_classification_and_time_mutations(
        self,
    ) -> None:
        payload = target.build_payload()
        base = preflight_envelope(payload)
        mutated: dict[str, dict[str, object]] = {}
        extra_key = clone(base)
        extra_key["unexpected"] = True
        mutated["extra-key"] = extra_key
        missing_key = clone(base)
        missing_key.pop("classification")
        mutated["missing-key"] = missing_key
        wrong_classification = clone(base)
        wrong_classification["classification"] = "GO_BUT_UNCLASSIFIED"
        mutated["classification"] = wrong_classification
        null_time = clone(base)
        null_time["recorded_at"] = None
        mutated["null-time"] = null_time
        invalid_time = clone(base)
        invalid_time["recorded_at"] = "not-an-aware-ISO-8601-time"
        mutated["invalid-time"] = invalid_time
        with tempdir("o1c0168-envelope-") as temporary:
            preflight = Path(temporary) / "PREFLIGHT.json"
            for label, envelope in mutated.items():
                with self.subTest(label=label):
                    write_preflight(preflight, payload, envelope)
                    with mock.patch.object(target, "PREFLIGHT_RESULT", preflight):
                        with self.assertRaisesRegex(
                            executor.ExecutionError, "preflight envelope differs"
                        ):
                            executor.load_preflight()

    def test_archived_trajectory_audit_rejects_middle_receipt_mutations(self) -> None:
        header, receipts, footer = target.archived_trajectory()
        mutations = {
            "pid": ("native_pid", int(receipts[53]["native_pid"]) + 1),
            "sequence": ("command_sequence", 54),
            "query": ("query_mask_hex", target.PARENT_M242_MASK_HEX),
            "status": ("status", 20),
        }
        for label, (field, value) in mutations.items():
            with self.subTest(label=label):
                mutated_receipts = [dict(receipt) for receipt in receipts]
                mutated_receipts[53][field] = value
                with self.assertRaises(target.PreflightError):
                    target.audit_archived_trajectory(
                        header, mutated_receipts, footer
                    )

    def test_bridge_fails_closed_if_in_memory_trajectory_is_mutated(self) -> None:
        snapshot = archived_snapshot()
        receipts = [dict(receipt) for receipt in snapshot.receipts]
        receipts[53]["query_mask_hex"] = target.PARENT_M242_MASK_HEX
        mutated = executor.ArchivedSnapshot(
            snapshot.header,
            tuple(receipts),
            snapshot.footer,
            snapshot.audit,
        )
        with self.assertRaisesRegex(
            executor.ExecutionError, "in-memory archived trajectory audit failed"
        ):
            executor.compare_receipts(snapshot.receipts[0], mutated)

    def test_receipt_comparison_uses_exact_mapping_and_canonical_types(self) -> None:
        snapshot = archived_snapshot()
        missing_null = dict(snapshot.receipts[0])
        missing_null.pop("key_model_hex")
        matched, comparison = executor.compare_receipts(missing_null, snapshot)
        self.assertFalse(matched)
        self.assertIn(
            "key_model_hex", cast(list[object], comparison["mismatch_fields"])
        )

        float_counter = dict(snapshot.receipts[0])
        float_counter["delta_conflicts"] = float(
            cast(int, float_counter["delta_conflicts"])
        )
        matched, comparison = executor.compare_receipts(float_counter, snapshot)
        self.assertFalse(matched)
        self.assertIn(
            "delta_conflicts", cast(list[object], comparison["mismatch_fields"])
        )

    def test_executor_uses_prevalidated_archive_snapshot_after_process_start(self) -> None:
        snapshot = archived_snapshot()
        with tempdir("o1c0168-no-post-start-archive-read-") as temporary:
            with mock.patch.object(
                target,
                "archived_trajectory",
                side_effect=AssertionError("post-start archive read"),
            ), mock.patch.object(
                target,
                "archived_rows",
                side_effect=AssertionError("post-start archive read"),
            ):
                result, _paths = run_toy(Path(temporary), "match", snapshot)
        self.assertEqual(
            result["classification"], "DETERMINISTIC_MATCHED_COLD_R0_CONTROL"
        )

    def test_executor_sends_only_command0_then_durable_stop1(self) -> None:
        with tempdir("o1c0168-one-query-") as temporary:
            result, paths = run_toy(Path(temporary), "match")
            commands = jsonl(paths.commands)
            self.assertEqual(
                [command["command"] for command in commands], ["query", "stop"]
            )
            self.assertEqual([command["sequence"] for command in commands], [0, 1])
            self.assertEqual(
                sum(command["command"] == "query" for command in commands), 1
            )
            acks = jsonl(paths.acks)
            self.assertEqual(len(acks), 1)
            self.assertEqual(acks[0]["receipt_sequence"], 0)
        execution = object_(result["execution"])
        self.assertEqual(execution["native_capacity"], 512)
        self.assertEqual(execution["executor_scientific_query_cap"], 1)

        header = object_(result["native_header"])
        receipt = object_(result["native_receipt"])
        state = executor.validate_header(header, int(header["native_pid"]))
        executor.command_payload(state)
        state.ingest_receipt(receipt)
        state.acknowledge_receipt(
            0,
            target.INITIAL_SELECTOR_GENERATION + 1,
            target.FROZEN_SELECTOR_ORDER_SHA256,
        )
        with self.assertRaisesRegex(
            executor.ExecutionError, "executor scientific query cap reached"
        ):
            executor.command_payload(state)

    def test_footer_rejects_terminal_and_status_count_mutations(self) -> None:
        with tempdir("o1c0168-footer-") as temporary:
            result, _paths = run_toy(Path(temporary), "match")
        header = object_(result["native_header"])
        receipt = object_(result["native_receipt"])
        footer = object_(result["native_footer"])
        state = executor.validate_header(header, int(header["native_pid"]))
        executor.command_payload(state)
        state.ingest_receipt(receipt)
        state.acknowledge_receipt(
            0,
            target.INITIAL_SELECTOR_GENERATION + 1,
            target.FROZEN_SELECTOR_ORDER_SHA256,
        )
        executor.validate_footer(
            footer,
            native_pid=int(header["native_pid"]),
            state=state,
            receipt=receipt,
        )
        mutations = {
            "initial_width": 240,
            "terminal_detail": "wrong_stop",
            "sat_count": 1,
            "unsat_count": 1,
            "unknown_count": 0,
            "adopted_core_count": 1,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                mutated = dict(footer)
                mutated[field] = value
                with self.assertRaisesRegex(executor.ExecutionError, "native footer"):
                    executor.validate_footer(
                        mutated,
                        native_pid=int(header["native_pid"]),
                        state=state,
                        receipt=receipt,
                    )

    def test_real_sealed_native_header_reports_capacity_512_without_query(
        self,
    ) -> None:
        with tempdir("o1c0168-native-header-") as temporary:
            root = Path(temporary)
            private_order = root / "PRIVATE_ORDER.txt"
            private_metadata = root / "PRIVATE_METADATA.json"
            private_order.write_bytes(executor.frozen_selector_payload())
            private_metadata.write_bytes(executor.runtime_metadata_payload())
            command = executor.absolute_command(target.semantic_argv())
            command[command.index("--live-order") + 1] = str(private_order)
            command[command.index("--order-metadata") + 1] = str(private_metadata)
            process = subprocess.Popen(
                command,
                cwd=target.ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdin = process.stdin
            stdout = process.stdout
            stderr = process.stderr
            if stdin is None or stdout is None or stderr is None:
                self.fail("native smoke pipes are absent")
            try:
                header_raw = read_line_with_timeout(stdout, 60.0)
                header = executor.parse_raw_json(header_raw, "native smoke header")
                self.assertEqual(header["query_limit"], target.NATIVE_QUERY_CAPACITY)
                executor.validate_header(header, process.pid)

                stdin.close()
                footer_raw = read_line_with_timeout(stdout, 10.0)
                footer = executor.parse_raw_json(footer_raw, "native EOF footer")
                self.assertEqual(footer["terminal_reason"], "command_eof")
                self.assertEqual(footer["query_count"], 0)
                self.assertEqual(footer["next_sequence"], 0)
                self.assertEqual(process.wait(timeout=10.0), 0)
                self.assertEqual(stdout.read(), b"")
                self.assertEqual(stderr.read(), b"")
            finally:
                if not stdin.closed:
                    stdin.close()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5.0)
                stdout.close()
                stderr.close()

    def test_matched_cold_receipt_classifies_match_and_bridges_hot_archive(self) -> None:
        with tempdir("o1c0168-match-") as temporary:
            result, _paths = run_toy(Path(temporary), "match")
            self.assertEqual(
                result["classification"], "DETERMINISTIC_MATCHED_COLD_R0_CONTROL"
            )
            self.assertTrue(
                object_(result["claim_boundary"])["equal_total_budget_causal_bridge_claimed"]
            )
            self.assertEqual(result["status"], 0)
            comparison = object_(result["comparison"])
            self.assertEqual(comparison["mismatch_fields"], [])
            self.assertIn("matched_control_capsule", result)
            self.assertEqual(
                object_(object_(result["matched_control_capsule"])["archived_resident_hot_endpoint"])["status"],
                20,
            )

    def test_mismatch_fails_closed_without_causal_bridge(self) -> None:
        with tempdir("o1c0168-mismatch-") as temporary:
            result, _paths = run_toy(Path(temporary), "mismatch")
            self.assertEqual(
                result["classification"], "DETERMINISTIC_COLD_R0_MISMATCH"
            )
            self.assertFalse(
                object_(result["claim_boundary"])["equal_total_budget_causal_bridge_claimed"]
            )
            self.assertNotIn("matched_control_capsule", result)
            self.assertEqual(
                object_(result["comparison"])["mismatch_fields"],
                ["cumulative_decisions", "delta_decisions"],
            )

    def test_reserve_outputs_refuses_preexisting_owned_paths(self) -> None:
        with tempdir("o1c0168-refuse-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            paths.live.write_text("", encoding="ascii")
            with self.assertRaisesRegex(executor.ExecutionError, "refusing overwrite"):
                executor.reserve_outputs(paths, executor.frozen_selector_payload())

    def test_malformed_paid_receipt_stays_durable_and_raises(self) -> None:
        with tempdir("o1c0168-malformed-") as temporary:
            paths = runtime_paths(Path(temporary))
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
            started = time.monotonic()
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "malformed"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths=paths,
                        semantic_argv=["toy_o1c0168_memory_off.py", "malformed"],
                        archived_snapshot=archived_snapshot(),
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=started,
                    )
            live = paths.live.read_bytes()
            self.assertIn(b"paid-but-malformed", live)
            self.assertFalse(paths.result.exists())


if __name__ == "__main__":
    raise SystemExit(unittest.main())
