#!/usr/bin/env python3
"""Process-free integration tests for the O1C-0236 publication executor."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import adaptive_assumption_controller as controller
import execute_o1c0236 as executor
import o1c0236_preflight as target


def frozen_base_order() -> tuple[int, ...]:
    return target.parse_order(
        target.FROZEN_O1_ORDER,
        target.O1_ORDER_SHA256,
        "test frozen O1 order",
    )


def native_header(native_pid: int = 12345) -> dict[str, object]:
    return {
        "schema": controller.HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "native_pid": native_pid,
        "variables": 259_616,
        "key_variables": controller.KEY_BITS,
        "conflict_limit_per_query": controller.CONFLICT_LIMIT,
        "query_limit": controller.MAX_ATTEMPTS,
        "seed": controller.SEED,
        "assumption_feed_mode": "selector-crossover",
        "assumption_crossover_sequence": controller.CROSSOVER_SEQUENCE,
        "candidate_hex": controller.CANDIDATE_HEX,
        "initial_mask_hex": controller.PARENT_M240_MASK_HEX,
        "initial_width": 240,
        "active_generation": 0,
        "feed_order_sha256": controller.NATURAL_ORDER_SHA256,
        "initial_selector_generation": target.INITIAL_SELECTOR_GENERATION,
        "initial_selector_order_sha256": controller.O1_ORDER_SHA256,
        "injected_clause_sha256": controller.PARENT_M240_CLAUSE_SHA256,
        "command_schema": controller.COMMAND_SCHEMA,
        "receipt_schema": controller.RECEIPT_SCHEMA,
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }


def new_state() -> controller.AdaptiveAssumptionController:
    return controller.AdaptiveAssumptionController(
        native_header(),
        frozen_base_order(),
        controller.variables_from_mask(controller.QUERY_M238_MASK_HEX),
    )


def synthetic_receipt(
    state: controller.AdaptiveAssumptionController,
    command: dict[str, object],
    *,
    status: int = 0,
) -> dict[str, object]:
    raw_sequence = command["sequence"]
    if isinstance(raw_sequence, bool) or not isinstance(raw_sequence, int):
        raise AssertionError("test command sequence is not an integer")
    sequence = raw_sequence
    source, order_hash = controller.expected_assumption_order(
        sequence,
        state.selector_order_sha256,
    )
    active_before = state.active.hex()
    query = controller.mask_difference(
        state.active,
        bytes.fromhex(controller.DROP_MASK_HEX),
    )
    if status == 20:
        result_core = query
        active_after = result_core
        generation_after = state.active_generation + 1
        adopted_core = True
    else:
        result_core = bytes(32)
        active_after = state.active
        generation_after = state.active_generation
        adopted_core = False
    model = controller.CANDIDATE_HEX if status == 10 else None
    return {
        "schema": controller.RECEIPT_SCHEMA,
        "native_pid": state.native_pid,
        "command_sequence": sequence,
        "command_id": command["command_id"],
        "previous_receipt_sequence": command["previous_receipt_sequence"],
        "policy_label": command["policy_label"],
        "context_label": command["context_label"],
        "phase": command["phase"],
        "attempted_count": command["attempted_count"],
        "mask_attempt_ordinal": command["mask_attempt_ordinal"],
        "retry_of_sequence": command["retry_of_sequence"],
        "parent_id": command["parent_id"],
        "child_index": command["child_index"],
        "depth": command["depth"],
        "expected_selector_generation": command["expected_selector_generation"],
        "expected_selector_order_sha256": command[
            "expected_selector_order_sha256"
        ],
        "observed_selector_generation": command["expected_selector_generation"],
        "observed_selector_order_sha256": command[
            "expected_selector_order_sha256"
        ],
        "selector_reload_status": "metadata_advanced" if sequence else "unchanged",
        "assumption_order_source": source,
        "assumption_order_sha256": order_hash,
        "assumption_count": 238,
        "active_generation_before": state.active_generation,
        "active_generation_after": generation_after,
        "active_mask_before_hex": active_before,
        "attempted_drop_mask_hex": controller.DROP_MASK_HEX,
        "query_mask_hex": query.hex(),
        "query_width": 238,
        "status": status,
        "result_core_mask_hex": result_core.hex(),
        "result_core_width": sum(byte.bit_count() for byte in result_core),
        "active_mask_after_hex": active_after.hex(),
        "active_width_after": sum(byte.bit_count() for byte in active_after),
        "adopted_core": adopted_core,
        "delta_conflicts": controller.CONFLICT_LIMIT,
        "delta_decisions": 1_000 + sequence,
        "delta_propagations": 1_000_000 + 17 * sequence,
        "cumulative_conflicts": controller.CONFLICT_LIMIT * (sequence + 1),
        "cumulative_decisions": sum(1_000 + item for item in range(sequence + 1)),
        "cumulative_propagations": sum(
            1_000_000 + 17 * item for item in range(sequence + 1)
        ),
        "wall_microseconds": 10_000,
        "key_model_hex": model,
        "public_verification_required": status == 10,
    }


def control_receipt(
    state: controller.AdaptiveAssumptionController,
    command: dict[str, object],
    sequence: int,
) -> dict[str, object]:
    receipt = dict(target.control_prefix_receipts()[sequence])
    receipt["native_pid"] = state.native_pid
    receipt["command_id"] = command["command_id"]
    return receipt


def advance_control_prefix(
    *,
    leave_r199_pending: bool,
) -> controller.AdaptiveAssumptionController:
    state = new_state()
    for sequence in range(controller.ADAPTIVE_START):
        command_mapping, _payload = executor.command_payload(state, sequence)
        command = dict(command_mapping)
        receipt = control_receipt(state, command, sequence)
        executor.assert_pre_adaptive_parity(
            receipt,
            sequence=sequence,
            controls=target.control_prefix_receipts(),
        )
        state.ingest_receipt(receipt)
        if leave_r199_pending and sequence == controller.ADAPTIVE_START - 1:
            break
        pending = state.pending_selector_update()
        state.acknowledge_receipt(
            sequence,
            state.selector_generation + 1,
            str(pending["order_sha256"]),
        )
    return state


class ControlAndActuationTests(unittest.TestCase):
    def test_pre_r200_selector_identity_and_exact_control_projection(self) -> None:
        state = new_state()
        for sequence in (0, 191, 192, 199):
            self.assertEqual(
                state.order_sha256_for_sequence(sequence),
                target.O1_ORDER_SHA256,
            )
        controls = target.control_prefix_receipts()
        receipt = dict(controls[199])
        receipt["native_pid"] = 999_999
        receipt["wall_microseconds"] = 1
        executor.assert_pre_adaptive_parity(
            receipt,
            sequence=199,
            controls=controls,
        )
        delta_decisions = receipt["delta_decisions"]
        if isinstance(delta_decisions, bool) or not isinstance(delta_decisions, int):
            raise AssertionError("control delta_decisions is not an integer")
        receipt["delta_decisions"] = delta_decisions + 1
        with self.assertRaises(executor.ExecutionError):
            executor.assert_pre_adaptive_parity(
                receipt,
                sequence=199,
                controls=controls,
            )

    def test_r199_ack_accepts_exact_r200_order_and_rejects_wrong_or_stale(self) -> None:
        state = advance_control_prefix(leave_r199_pending=True)
        pending = state.pending_selector_update()
        self.assertEqual(pending["receipt_sequence"], 199)
        self.assertEqual(pending["publish_for_sequence"], 200)
        self.assertNotEqual(pending["order_sha256"], target.O1_ORDER_SHA256)
        with self.assertRaises(controller.ControllerError):
            state.acknowledge_receipt(
                199,
                state.selector_generation + 1,
                "0" * 64,
            )
        with self.assertRaises(controller.ControllerError):
            state.acknowledge_receipt(
                199,
                state.selector_generation,
                str(pending["order_sha256"]),
            )
        accepted = state.acknowledge_receipt(
            199,
            state.selector_generation + 1,
            str(pending["order_sha256"]),
        )
        self.assertTrue(accepted["order_changed"])
        command, _payload = executor.command_payload(state, 200)
        evidence = executor.actuation_evidence(state, 200)
        self.assertEqual(
            command["expected_selector_order_sha256"],
            evidence["actuated_full_order_sha256"],
        )
        self.assertEqual(evidence["actuated_query_order_count"], 238)
        self.assertEqual(
            evidence["policy_full_order_sha256"],
            evidence["actuated_full_order_sha256"],
        )


class PublicationTests(unittest.TestCase):
    def _temporary_runtime(
        self, root: Path, state: controller.AdaptiveAssumptionController
    ) -> tuple[Path, Path, Path]:
        order = root / "selector.txt"
        metadata = root / "selector.json"
        acks = root / "acks.jsonl"
        if state.next_sequence < controller.MAX_ATTEMPTS:
            current_bytes = state.order_bytes_for_sequence(state.next_sequence)
        else:
            pending = state.pending_selector_update()
            raw_bytes = pending["order_bytes"]
            if not isinstance(raw_bytes, bytes):
                raise AssertionError("terminal pending order bytes differ")
            current_bytes = raw_bytes
        order.write_bytes(current_bytes)
        metadata.write_bytes(
            target.canonical(
                executor.selector_metadata(
                    state.selector_generation,
                    state.selector_order_sha256,
                )
            )
            + b"\n"
        )
        acks.write_bytes(b"")
        return order, metadata, acks

    def test_order_and_metadata_are_durable_before_controller_ack(self) -> None:
        state = advance_control_prefix(leave_r199_pending=True)
        pending_sha = str(state.pending_selector_update()["order_sha256"])
        with tempfile.TemporaryDirectory(prefix="o1c0236-publish-") as temporary:
            root = Path(temporary)
            order, metadata, acks = self._temporary_runtime(root, state)
            events: list[str] = []
            real_replace = executor.atomic_replace
            real_append = executor.append_fsync
            real_acknowledge = state.acknowledge_receipt

            def replace(path: Path, payload: bytes, mode: int = 0o444) -> None:
                events.append("order" if path == order else "metadata")
                real_replace(path, payload, mode)

            def acknowledge(
                sequence: int, generation: int, order_sha256: str
            ) -> dict[str, object]:
                events.append("controller_ack")
                return real_acknowledge(sequence, generation, order_sha256)

            def append(path: Path, payload: bytes) -> None:
                events.append("ack_fsync")
                real_append(path, payload)

            with (
                mock.patch.object(target, "RUNTIME_SELECTOR_ORDER", order),
                mock.patch.object(target, "RUNTIME_SELECTOR_METADATA", metadata),
                mock.patch.object(target, "ACKS", acks),
                mock.patch.object(executor, "atomic_replace", side_effect=replace),
                mock.patch.object(executor, "append_fsync", side_effect=append),
                mock.patch.object(
                    state,
                    "acknowledge_receipt",
                    side_effect=acknowledge,
                ),
            ):
                ack = executor.publish_ack(state, 199)

            self.assertEqual(
                events,
                ["order", "metadata", "controller_ack", "ack_fsync"],
            )
            self.assertEqual(ack["selector_order_sha256"], pending_sha)
            persisted = executor.validate_selector_pair(
                order,
                metadata,
                expected_generation=state.selector_generation,
                expected_sha256=pending_sha,
            )
            self.assertEqual(target.sha256_bytes(target.order_bytes(persisted)), pending_sha)
            logged = json.loads(acks.read_bytes())
            self.assertEqual(logged["selector_order_sha256"], pending_sha)

    def test_wrong_stale_or_malformed_selector_pair_fails_closed(self) -> None:
        state = new_state()
        with tempfile.TemporaryDirectory(prefix="o1c0236-pair-") as temporary:
            root = Path(temporary)
            order, metadata, _acks = self._temporary_runtime(root, state)
            executor.validate_selector_pair(
                order,
                metadata,
                expected_generation=state.selector_generation,
                expected_sha256=state.selector_order_sha256,
            )
            metadata.write_bytes(
                target.canonical(
                    executor.selector_metadata(
                        state.selector_generation - 1,
                        state.selector_order_sha256,
                    )
                )
                + b"\n"
            )
            with self.assertRaises(executor.ExecutionError):
                executor.validate_selector_pair(
                    order,
                    metadata,
                    expected_generation=state.selector_generation,
                    expected_sha256=state.selector_order_sha256,
                )
            malformed = list(frozen_base_order())
            malformed[-1] = malformed[0]
            malformed_bytes = "".join(f"{value}\n" for value in malformed).encode("ascii")
            malformed_sha = target.sha256_bytes(malformed_bytes)
            order.write_bytes(malformed_bytes)
            metadata.write_bytes(
                target.canonical(
                    executor.selector_metadata(
                        state.selector_generation,
                        malformed_sha,
                    )
                )
                + b"\n"
            )
            with self.assertRaises(executor.ExecutionError):
                executor.validate_selector_pair(
                    order,
                    metadata,
                    expected_generation=state.selector_generation,
                    expected_sha256=malformed_sha,
                )

    def test_terminal_r511_ack_reuses_current_order_without_sequence512(self) -> None:
        state = new_state()
        for sequence in range(controller.MAX_ATTEMPTS):
            command_mapping, _payload = executor.command_payload(state, sequence)
            command = dict(command_mapping)
            state.ingest_receipt(synthetic_receipt(state, command))
            pending = state.pending_selector_update()
            if sequence < controller.MAX_ATTEMPTS - 1:
                self.assertEqual(pending["publish_for_sequence"], sequence + 1)
                state.acknowledge_receipt(
                    sequence,
                    state.selector_generation + 1,
                    str(pending["order_sha256"]),
                )
        pending = state.pending_selector_update()
        self.assertIsNone(pending["publish_for_sequence"])
        self.assertEqual(pending["order_sha256"], state.selector_order_sha256)
        current_hash = state.selector_order_sha256
        with tempfile.TemporaryDirectory(prefix="o1c0236-terminal-") as temporary:
            root = Path(temporary)
            order, metadata, acks = self._temporary_runtime(root, state)
            with (
                mock.patch.object(target, "RUNTIME_SELECTOR_ORDER", order),
                mock.patch.object(target, "RUNTIME_SELECTOR_METADATA", metadata),
                mock.patch.object(target, "ACKS", acks),
            ):
                ack = executor.publish_ack(state, 511)
        self.assertIsNone(ack["publish_for_sequence"])
        self.assertEqual(ack["selector_order_sha256"], current_hash)
        self.assertEqual(state.selector_order_sha256, current_hash)
        self.assertEqual(state.next_sequence, 512)
        with self.assertRaises(controller.ControllerError):
            state.order_for_sequence(512)

    def test_early_status20_ack_reuses_current_order(self) -> None:
        state = advance_control_prefix(leave_r199_pending=True)
        pending = state.pending_selector_update()
        state.acknowledge_receipt(
            199,
            state.selector_generation + 1,
            str(pending["order_sha256"]),
        )
        command_mapping, _payload = executor.command_payload(state, 200)
        state.ingest_receipt(
            synthetic_receipt(state, dict(command_mapping), status=20)
        )
        pending = state.pending_selector_update()
        self.assertIsNone(pending["publish_for_sequence"])
        self.assertEqual(pending["terminal_status"], 20)
        self.assertEqual(pending["order_sha256"], state.selector_order_sha256)
        with tempfile.TemporaryDirectory(prefix="o1c0236-status20-") as temporary:
            root = Path(temporary)
            order, metadata, acks = self._temporary_runtime(root, state)
            with (
                mock.patch.object(target, "RUNTIME_SELECTOR_ORDER", order),
                mock.patch.object(target, "RUNTIME_SELECTOR_METADATA", metadata),
                mock.patch.object(target, "ACKS", acks),
            ):
                ack = executor.publish_ack(state, 200)
        self.assertEqual(ack["terminal_status"], 20)
        self.assertIsNone(ack["publish_for_sequence"])


class PersistenceAndGateTests(unittest.TestCase):
    def test_bounded_policy_state_persists_in_checkpoint_and_result(self) -> None:
        state = advance_control_prefix(leave_r199_pending=True)
        pending = state.pending_selector_update()
        state.acknowledge_receipt(
            199,
            state.selector_generation + 1,
            str(pending["order_sha256"]),
        )
        attempt = {
            "sequence": 199,
            "status": 0,
            "assumption_order_source": "selector",
            "actuated_query_order_count": 238,
        }
        checkpoint = executor.checkpoint_value(
            state=state,
            native_pid=12345,
            attempt_count=200,
            last_attempt=attempt,
            terminal=None,
            parity_matched_count=200,
        )
        policy_state = checkpoint["policy_state"]
        self.assertIsInstance(policy_state, dict)
        assert isinstance(policy_state, dict)
        self.assertEqual(len(policy_state["carriers"]), 238)
        self.assertLessEqual(len(policy_state["failure_hashes"]), 8)
        self.assertTrue(checkpoint["bounded_checkpoint"])

        with tempfile.TemporaryDirectory(prefix="o1c0236-result-") as temporary:
            root = Path(temporary)
            paths = {
                "CONTROL_LIVE": root / "control",
                "LIVE": root / "live",
                "COMMANDS": root / "commands",
                "ACKS": root / "acks",
                "CHECKPOINT": root / "checkpoint",
                "PID_MANIFEST": root / "pid",
            }
            for path in paths.values():
                path.write_bytes(b"sealed\n")
            capsule = root / "capsule"
            gate = root / "gate"
            capsule.write_bytes(b"capsule\n")
            gate.write_bytes(b"gate\n")
            terminal = {
                "classification": "TEST_TERMINAL",
                "status": 0,
                "sequence": 199,
            }
            footer = {"schema": controller.FOOTER_SCHEMA}
            patches = [
                mock.patch.object(target, name, path)
                for name, path in paths.items()
            ]
            for patcher in patches:
                patcher.start()
            try:
                result = executor.result_value(
                    state=state,
                    terminal=terminal,
                    attempts=[attempt],
                    footer=footer,
                    parity_matched_count=200,
                    preflight_capsule=capsule,
                    resource_gate=gate,
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
        final_policy = executor.object_(
            result["final_policy_state"], "result final policy state"
        )
        bounded = executor.object_(
            final_policy["bounded_state"], "result bounded policy state"
        )
        self.assertEqual(final_policy, policy_state)
        self.assertEqual(
            bounded["failure_hash_ring_max"],
            8,
        )
        target.canonical(result)

    def test_absent_resource_gate_cannot_spawn_or_reserve_outputs(self) -> None:
        fake_payload = {"launch": {"semantic_argv_sha256": "a" * 64}}
        with tempfile.TemporaryDirectory(prefix="o1c0236-no-gate-") as temporary:
            capsule = Path(temporary) / "capsule.json"
            capsule.write_bytes(b"{}\n")
            missing = Path(temporary) / "missing.json"
            with (
                mock.patch.object(
                    executor,
                    "load_preflight",
                    return_value=(capsule, {}, fake_payload),
                ),
                mock.patch.object(executor, "reserve_outputs") as reserve,
                mock.patch.object(executor.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(executor.ExecutionError):
                    executor.execute(missing)
                reserve.assert_not_called()
                popen.assert_not_called()

    def test_full_preflight_is_reconstructible_zero_science(self) -> None:
        payload = target.build_payload()
        self.assertEqual(payload["decision"], target.DECISION)
        self.assertEqual(payload["captured_science_calls"], 0)
        control = target.object_(payload["committed_control"], "committed control")
        authorization = target.object_(
            payload["authorization"], "preflight authorization"
        )
        self.assertEqual(
            control["prefix_receipt_count"],
            controller.ADAPTIVE_START,
        )
        self.assertEqual(
            control["terminal_live_expected_sha256"],
            target.CONTROL_LIVE_SHA256,
        )
        self.assertFalse(authorization["scientific_native_executed"])
        self.assertFalse(authorization["solver_called"])
        self.assertFalse(target.RUNTIME_DIR.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
