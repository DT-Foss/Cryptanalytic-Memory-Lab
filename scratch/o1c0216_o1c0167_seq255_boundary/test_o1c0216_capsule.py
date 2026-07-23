#!/usr/bin/env python3
"""Compact checks for the deterministic O1C-0216 package."""

from __future__ import annotations

import json
import unittest
from copy import deepcopy

import generate_capsule as g


class PackageTests(unittest.TestCase):
    def test_committed_o1c0215_dependency_is_exact(self) -> None:
        base = g.load_base()
        self.assertEqual(base.ATTEMPT_ID, "O1C-0215")
        self.assertEqual(base.LAST_SEQUENCE, 239)

    def test_parent_pin_fails_closed(self) -> None:
        if g.LEDGER_COMMIT_BEFORE_CAPSULE == "REQUIRED_PARENT_PIN":
            with self.assertRaises(g.RequiredParentPin):
                g.build_capsule()
        else:
            self.assertEqual(len(g.require_parent_pin()), 40)

    def test_fixed_identity_and_resume(self) -> None:
        self.assertEqual(g.ATTEMPT_ID, "O1C-0216")
        self.assertEqual(g.PRESERVED_ATTEMPT_ID, "O1C-0167")
        self.assertEqual(g.LAST_SEQUENCE, 255)
        self.assertEqual(g.ATTEMPT_COUNT, 256)

    def test_capture_outer_lifecycle_rejects_post_r255_checkpoint(self) -> None:
        evidence = g.collect_boundary()
        base = evidence["base"]
        current = base.mapping(
            json.loads(base.CHECKPOINT.read_bytes()),
            "checkpoint fixture",
        )
        exact = dict(current)
        last_ack = evidence["ack_objects"][-1]
        exact.update(
            {
                "schema": base.CHECKPOINT_SCHEMA,
                "attempt_id": g.PRESERVED_ATTEMPT_ID,
                "native_pid": evidence["native_pid"],
                "single_native_pid": True,
                "same_solver_instance": True,
                "active_generation": 0,
                "attempt_count": g.ATTEMPT_COUNT,
                "attempts": list(evidence["checkpoint_attempts"]),
                "stage": "receipt_ACKed",
                "terminal": None,
                "selector_generation": last_ack["selector_generation"],
                "selector_order_sha256": last_ack["selector_order_sha256"],
                "updated_at": last_ack["recorded_at"],
            }
        )
        g.validate_capture_outer_checkpoint(evidence, exact)

        post_boundary = deepcopy(exact)
        post_boundary["attempt_count"] = g.ATTEMPT_COUNT + 1
        post_boundary["attempts"].append({"attempt_index": g.ATTEMPT_COUNT})
        with self.assertRaisesRegex(g.CapsuleError, "exact atomic r255"):
            g.validate_capture_outer_checkpoint(evidence, post_boundary)


class BoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.capsule = g.build_capsule()
        except (
            g.RequiredParentPin,
            g.RequiredCheckpointPin,
            g.base_boundary_not_ready(),
        ) as exc:
            raise unittest.SkipTest(str(exc)) from exc
        cls.payload = g.load_base().pretty_json(cls.capsule)

    def test_boundary_and_claims(self) -> None:
        boundary = self.capsule["boundary"]
        self.assertEqual(boundary["receipt_count"], 256)
        self.assertEqual(boundary["ack_count"], 256)
        self.assertEqual(boundary["checkpoint_attempt_count"], 256)
        self.assertEqual(boundary["status_counts"], {"0": 256, "10": 0, "20": 0})
        self.assertEqual(boundary["nonempty_core_count"], 0)
        self.assertEqual(boundary["nonnull_model_count"], 0)
        claims = self.capsule["claim_boundary"]
        self.assertFalse(claims["green_routing_event_claimed"])
        self.assertFalse(claims["new_exact_core_claimed"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["causal_advantage_claimed"])
        self.assertFalse(claims["process_action_authorized"])

    def test_new_blocks_and_resume(self) -> None:
        blocks = self.capsule["new_blocks_since_o1c0215"]
        self.assertEqual(
            [block["receipts"] for block in blocks],
            ["r240..247", "r248..255"],
        )
        self.assertEqual(self.capsule["next_action"]["next_fixed_boundary"], 271)
        self.assertEqual(
            self.capsule["next_action"]["blocks_to_score"],
            ["r256..263", "r264..271"],
        )

    def test_serialization_and_sealed_capsule(self) -> None:
        self.assertEqual(json.loads(self.payload), self.capsule)
        self.assertTrue(self.payload.endswith(b"\n"))
        if not g.CAPSULE.exists():
            self.skipTest("final capsule has not been added yet")
        self.assertFalse(g.CAPSULE.is_symlink())
        self.assertEqual(g.CAPSULE.read_bytes(), self.payload)


if __name__ == "__main__":
    unittest.main()
