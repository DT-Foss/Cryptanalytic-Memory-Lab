#!/usr/bin/env python3
"""Focused zero-science tests for the O1C-0236 controller adapter."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

import adaptive_assumption_controller as controller


HERE = Path(__file__).resolve().parent
FROZEN_O1_ORDER = (
    HERE.parent
    / "o1c0213_assumption_crossover_arm_preflight"
    / "FROZEN_O1_SELECTOR_ORDER_20260723.txt"
)
INITIAL_SELECTOR_GENERATION = 1698


def frozen_o1_order() -> tuple[int, ...]:
    return tuple(int(row) for row in FROZEN_O1_ORDER.read_text(encoding="ascii").splitlines())


def native_header() -> dict[str, object]:
    return {
        "schema": controller.HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "native_pid": 12345,
        "variables": 6_000_000,
        "key_variables": 256,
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
        "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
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
        frozen_o1_order(),
        sorted(controller.EXPECTED_QUERY_VARIABLES),
    )


def query_command(
    state: controller.AdaptiveAssumptionController,
) -> dict[str, object]:
    sequence = state.next_sequence
    command, _payload = state.query_command(
        controller.DROP_MASK_HEX,
        command_id=f"O1C0236_M238_{sequence:03d}",
        policy_label="adaptive_assumption_m238",
        context_label="m238_p200_p18",
        phase="motif",
        retry_prior_status0=sequence > 0,
    )
    return dict(command)


def receipt_for(
    command: dict[str, object],
    *,
    status: int = 0,
    decision_scale: int = 1,
) -> dict[str, object]:
    raw_sequence = command["sequence"]
    if isinstance(raw_sequence, bool) or not isinstance(raw_sequence, int):
        raise AssertionError("test command sequence is not an integer")
    sequence = raw_sequence
    selector_hash = command["expected_selector_order_sha256"]
    if not isinstance(selector_hash, str):
        raise AssertionError("test selector hash is not a string")
    source, assumption_hash = controller.expected_assumption_order(
        sequence, selector_hash
    )
    if status == 20:
        result_core = controller.QUERY_M238_MASK_HEX
        active_after = controller.QUERY_M238_MASK_HEX
        active_generation_after = 1
        result_core_width = controller.QUERY_WIDTH
        active_width_after = controller.QUERY_WIDTH
        adopted_core = True
        key_model = None
        verification_required = False
    else:
        result_core = "00" * 32
        active_after = controller.PARENT_M240_MASK_HEX
        active_generation_after = 0
        result_core_width = 0
        active_width_after = 240
        adopted_core = False
        key_model = controller.CANDIDATE_HEX if status == 10 else None
        verification_required = status == 10
    return {
        "schema": controller.RECEIPT_SCHEMA,
        "native_pid": 12345,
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
        "expected_selector_order_sha256": selector_hash,
        "observed_selector_generation": command["expected_selector_generation"],
        "observed_selector_order_sha256": selector_hash,
        "selector_reload_status": "unchanged"
        if sequence == 0
        else "metadata_advanced",
        "assumption_order_source": source,
        "assumption_order_sha256": assumption_hash,
        "assumption_count": controller.QUERY_WIDTH,
        "active_generation_before": 0,
        "active_generation_after": active_generation_after,
        "active_mask_before_hex": controller.PARENT_M240_MASK_HEX,
        "attempted_drop_mask_hex": controller.DROP_MASK_HEX,
        "query_mask_hex": controller.QUERY_M238_MASK_HEX,
        "query_width": controller.QUERY_WIDTH,
        "status": status,
        "result_core_mask_hex": result_core,
        "result_core_width": result_core_width,
        "active_mask_after_hex": active_after,
        "active_width_after": active_width_after,
        "adopted_core": adopted_core,
        "delta_conflicts": controller.CONFLICT_LIMIT if status == 0 else 1,
        "delta_decisions": decision_scale * (17 + sequence % 5),
        "delta_propagations": decision_scale * (101 + sequence % 11),
        "cumulative_conflicts": (sequence + 1) * controller.CONFLICT_LIMIT,
        "cumulative_decisions": (sequence + 1) * 17,
        "cumulative_propagations": (sequence + 1) * 101,
        "wall_microseconds": 1_000,
        "key_model_hex": key_model,
        "public_verification_required": verification_required,
    }


def ingest_and_ack(
    state: controller.AdaptiveAssumptionController,
    *,
    status: int = 0,
    decision_scale: int = 1,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    command = query_command(state)
    receipt = receipt_for(command, status=status, decision_scale=decision_scale)
    ingest = state.ingest_receipt(receipt)
    pending = dict(state.pending_selector_update())
    pending_sequence = pending["receipt_sequence"]
    if isinstance(pending_sequence, bool) or not isinstance(pending_sequence, int):
        raise AssertionError("pending receipt sequence is not an integer")
    state.acknowledge_receipt(
        pending_sequence,
        state.selector_generation + 1,
        str(pending["order_sha256"]),
    )
    return receipt, ingest, pending


class AdaptiveAssumptionControllerTests(unittest.TestCase):
    def test_header_base_order_and_query_identity_fail_closed(self) -> None:
        state = new_state()
        self.assertEqual(state.next_sequence, 0)
        self.assertEqual(state.selector_order_sha256, controller.O1_ORDER_SHA256)
        self.assertEqual(
            state.order_sha256_for_sequence(199), controller.O1_ORDER_SHA256
        )

        for field, value in {
            "query_limit": 511,
            "seed": 1,
            "candidate_hex": "00" * 32,
            "initial_mask_hex": controller.QUERY_M238_MASK_HEX,
            "injected_clause_sha256": "0" * 64,
            "assumption_crossover_sequence": 191,
            "target_or_reveal_consumed": True,
        }.items():
            with self.subTest(field=field):
                header = native_header()
                header[field] = value
                with self.assertRaises(controller.ControllerError):
                    controller.AdaptiveAssumptionController(
                        header,
                        frozen_o1_order(),
                        sorted(controller.EXPECTED_QUERY_VARIABLES),
                    )

        bad_base = list(frozen_o1_order())
        bad_base[0], bad_base[1] = bad_base[1], bad_base[0]
        with self.assertRaises(controller.ControllerError):
            controller.AdaptiveAssumptionController(
                native_header(),
                bad_base,
                sorted(controller.EXPECTED_QUERY_VARIABLES),
            )
        bad_query = sorted(controller.EXPECTED_QUERY_VARIABLES)
        bad_query[-1] = next(
            variable
            for variable in range(1, controller.KEY_BITS + 1)
            if variable not in controller.EXPECTED_QUERY_VARIABLES
        )
        with self.assertRaises(controller.ControllerError):
            controller.AdaptiveAssumptionController(
                native_header(), frozen_o1_order(), bad_query
            )

    def test_only_exact_m238_command_is_dispatchable(self) -> None:
        state = new_state()
        with self.assertRaises(controller.ControllerError):
            state.query_command(
                controller.QUERY_M238_MASK_HEX,
                command_id="wrong",
                policy_label="test",
                context_label="m238",
                phase="motif",
            )
        command = query_command(state)
        self.assertEqual(
            command["attempted_drop_mask_hex"], controller.DROP_MASK_HEX
        )
        self.assertEqual(
            command["expected_selector_order_sha256"], controller.O1_ORDER_SHA256
        )

    def test_source_hash_count_and_masks_fail_closed_before_ingest(self) -> None:
        mutations: dict[str, object] = {
            "assumption_order_source": "selector",
            "assumption_order_sha256": controller.O1_ORDER_SHA256,
            "observed_selector_order_sha256": controller.NATURAL_ORDER_SHA256,
            "assumption_count": 237,
            "query_width": 237,
            "attempted_drop_mask_hex": controller.QUERY_M238_MASK_HEX,
            "query_mask_hex": controller.PARENT_M240_MASK_HEX,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                state = new_state()
                receipt = receipt_for(query_command(state))
                receipt[field] = value
                with self.assertRaises(controller.ControllerError):
                    state.ingest_receipt(receipt)
                self.assertEqual(state.query_count, 0)

    def test_ack_requires_exact_next_generation_and_computed_order(self) -> None:
        state = new_state()
        receipt = receipt_for(query_command(state))
        state.ingest_receipt(receipt)
        pending = state.pending_selector_update()
        with self.assertRaises(controller.ControllerError):
            state.acknowledge_receipt(
                0,
                state.selector_generation + 2,
                str(pending["order_sha256"]),
            )
        with self.assertRaises(controller.ControllerError):
            state.acknowledge_receipt(
                0,
                state.selector_generation + 1,
                controller.NATURAL_ORDER_SHA256,
            )
        with self.assertRaises(controller.ControllerError):
            query_command(state)
        ack = state.acknowledge_receipt(
            0,
            state.selector_generation + 1,
            str(pending["order_sha256"]),
        )
        self.assertFalse(ack["order_changed"])
        self.assertEqual(state.next_sequence, 1)
        query_command(state)

    def test_r191_r192_r199_r200_timing_and_eight_query_hold(self) -> None:
        state = new_state()
        observed: dict[int, tuple[object, object]] = {}
        pending_after_199: dict[str, object] | None = None
        for sequence in range(209):
            receipt, _ingest, pending = ingest_and_ack(state)
            if sequence in (191, 192, 199, 200, 207, 208):
                observed[sequence] = (
                    receipt["assumption_order_source"],
                    receipt["assumption_order_sha256"],
                )
            if sequence == 199:
                pending_after_199 = pending

        self.assertEqual(
            observed[191], ("natural-feed", controller.NATURAL_ORDER_SHA256)
        )
        self.assertEqual(
            observed[192], ("selector", controller.O1_ORDER_SHA256)
        )
        self.assertEqual(
            observed[199], ("selector", controller.O1_ORDER_SHA256)
        )
        self.assertIsNotNone(pending_after_199)
        assert pending_after_199 is not None
        self.assertEqual(pending_after_199["publish_for_sequence"], 200)
        self.assertNotEqual(
            pending_after_199["order_sha256"], controller.O1_ORDER_SHA256
        )
        self.assertEqual(
            observed[200], ("selector", pending_after_199["order_sha256"])
        )
        self.assertEqual(observed[200][1], observed[207][1])
        self.assertNotEqual(observed[207][1], observed[208][1])

    def test_pair_update_occurs_only_after_complementary_r215(self) -> None:
        state = new_state()
        pending_214: dict[str, object] | None = None
        ingest_215: dict[str, object] | None = None
        pending_215: dict[str, object] | None = None
        receipt_215_hash: object = None
        for sequence in range(216):
            receipt, ingest, pending = ingest_and_ack(
                state, decision_scale=1 if sequence < 208 else 3
            )
            if sequence == 214:
                pending_214 = pending
            if sequence == 215:
                ingest_215 = ingest
                pending_215 = pending
                receipt_215_hash = receipt["assumption_order_sha256"]
        assert pending_214 is not None
        assert ingest_215 is not None
        assert pending_215 is not None
        self.assertEqual(pending_214["publish_for_sequence"], 215)
        self.assertEqual(pending_214["order_sha256"], receipt_215_hash)
        policy_event = ingest_215["adaptive_policy"]
        self.assertIsInstance(policy_event, dict)
        assert isinstance(policy_event, dict)
        self.assertTrue(policy_event["pair_complete"])
        self.assertEqual(policy_event["completed_pairs"], 1)
        self.assertEqual(pending_215["publish_for_sequence"], 216)
        self.assertNotEqual(pending_215["order_sha256"], receipt_215_hash)
        description = state.describe()
        policy = description["policy"]
        bounded = description["bounded_state"]
        self.assertIsInstance(policy, dict)
        self.assertIsInstance(bounded, dict)
        assert isinstance(policy, dict)
        assert isinstance(bounded, dict)
        self.assertEqual(policy["completed_pairs"], 1)
        self.assertEqual(
            bounded["pending_selector_updates_max"], 1
        )
        self.assertFalse(
            bounded["target_or_reveal_labels_consumed"]
        )

    def test_status10_and_status20_are_terminal_after_current_order_ack(self) -> None:
        for status in (10, 20):
            with self.subTest(status=status):
                state = new_state()
                command = query_command(state)
                current_hash = command["expected_selector_order_sha256"]
                ingest = state.ingest_receipt(receipt_for(command, status=status))
                pending = state.pending_selector_update()
                self.assertEqual(ingest["terminal_status"], status)
                self.assertIsNone(pending["publish_for_sequence"])
                self.assertEqual(pending["order_sha256"], current_hash)
                state.acknowledge_receipt(
                    0,
                    state.selector_generation + 1,
                    str(pending["order_sha256"]),
                )
                with self.assertRaises(controller.ControllerError):
                    query_command(state)

    def test_r511_ack_reuses_published_r511_order_without_r512_generation(self) -> None:
        state = new_state()
        last_receipt_hash: object = None
        last_pending: dict[str, object] | None = None
        for sequence in range(controller.MAX_ATTEMPTS):
            receipt, _ingest, pending = ingest_and_ack(state)
            if sequence == controller.MAX_ATTEMPTS - 1:
                last_receipt_hash = receipt["observed_selector_order_sha256"]
                last_pending = pending
        assert last_pending is not None
        self.assertIsNone(last_pending["publish_for_sequence"])
        self.assertEqual(last_pending["order_sha256"], last_receipt_hash)
        self.assertEqual(state.query_count, controller.MAX_ATTEMPTS)
        self.assertEqual(state.next_sequence, controller.MAX_ATTEMPTS)
        with self.assertRaises(controller.ControllerError):
            state.order_for_sequence(controller.MAX_ATTEMPTS)
        with self.assertRaises(controller.ControllerError):
            query_command(state)
        snapshot = json.loads(json.dumps(state.describe()))
        self.assertEqual(snapshot["policy"]["next_sequence"], controller.MAX_ATTEMPTS)
        self.assertEqual(snapshot["policy"]["bounded_state"]["failure_hash_ring_max"], 8)


if __name__ == "__main__":
    unittest.main()
