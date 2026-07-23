#!/usr/bin/env python3
"""Compact deterministic tests for the O1C-0215 boundary capsule."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import generate_capsule as g


class BoundedReaderTests(unittest.TestCase):
    def test_exact_lines_excludes_later_payload(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rows.jsonl"
            path.write_bytes(b'{"row":0}\n{"row":1}\n{"later":"sentinel"}\n')
            lines = g.exact_lines(path, 2, "fixture")
        self.assertEqual(lines, (b'{"row":0}\n', b'{"row":1}\n'))
        self.assertNotIn(b"sentinel", b"".join(lines))

    def test_checkpoint_scanner_stops_at_requested_closing_brace(self) -> None:
        attempts = [
            {"attempt_index": 0, "nested": {"text": 'brace } and quote "'}},
            {"attempt_index": 1, "nested": {"escaped": "a\\b"}},
            {"attempt_index": 2, "later": True},
        ]
        raw = (
            b'{"attempts":['
            + b",".join(g.compact_json(item) for item in attempts)
            + b'],"later_payload":"must-not-be-consumed"}\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            path.write_bytes(raw)
            parsed, prefix = g.checkpoint_attempt_prefix(path, 2)
        self.assertEqual(parsed, tuple(attempts[:2]))
        self.assertTrue(prefix.endswith(g.compact_json(attempts[1])))
        self.assertNotIn(b"later_payload", prefix)
        self.assertNotIn(g.compact_json(attempts[2]), prefix)


class CapsuleContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.capsule = g.build_capsule()
        except g.BoundaryNotReady as exc:
            raise unittest.SkipTest(str(exc)) from exc
        cls.payload = g.pretty_json(cls.capsule)

    def test_fixed_identity_and_pins(self) -> None:
        self.assertEqual(self.capsule["schema"], g.SCHEMA)
        self.assertEqual(self.capsule["attempt_id"], "O1C-0215")
        self.assertEqual(self.capsule["preserved_attempt_id"], "O1C-0167")
        self.assertEqual(
            self.capsule["pinned_parent"],
            {
                "o1c0214_commit": g.O1C0214_COMMIT,
                "ledger_commit_before_this_capsule": g.LEDGER_COMMIT,
                "o1c0214_capsule_bytes": g.O1C0214_CAPSULE_BYTES,
                "o1c0214_capsule_sha256": g.O1C0214_CAPSULE_SHA256,
                "o1c0213_commit": g.O1C0213_COMMIT,
                "o1c0167_source_commit": g.O1C0167_SOURCE_COMMIT,
            },
        )

    def test_boundary_and_claims_are_zero_science(self) -> None:
        boundary = self.capsule["boundary"]
        self.assertEqual(boundary["receipt_count"], 240)
        self.assertEqual(boundary["ack_count"], 240)
        self.assertEqual(boundary["checkpoint_attempt_count"], 240)
        self.assertEqual(boundary["status_counts"], {"0": 240, "10": 0, "20": 0})
        self.assertEqual(boundary["nonempty_core_count"], 0)
        self.assertEqual(boundary["nonnull_model_count"], 0)
        physical = self.capsule["bounded_provenance"][
            "checkpoint_physical_prefix_through_attempt_239"
        ]
        self.assertEqual(
            physical,
            {
                "bytes": g.R239_CHECKPOINT_PHYSICAL_PREFIX_BYTES,
                "sha256": g.R239_CHECKPOINT_PHYSICAL_PREFIX_SHA256,
            },
        )
        claims = self.capsule["claim_boundary"]
        self.assertFalse(claims["green_routing_event_claimed"])
        self.assertFalse(claims["new_exact_core_claimed"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["causal_advantage_claimed"])
        self.assertFalse(claims["process_action_authorized"])

    def test_two_new_score_blocks_and_resume(self) -> None:
        blocks = self.capsule["new_blocks_since_o1c0214"]
        self.assertEqual(
            [block["receipts"] for block in blocks],
            ["r224..231", "r232..239"],
        )
        for block in blocks:
            self.assertIn(block["classification"], {"GREEN", "NOT_GREEN"})
            self.assertEqual(len(block["canonical_score_document"]["sha256"]), 64)
        self.assertEqual(self.capsule["next_action"]["next_fixed_boundary"], 255)
        self.assertEqual(
            self.capsule["next_action"]["blocks_to_score"],
            ["r240..247", "r248..255"],
        )

    def test_pretty_serialization_round_trips(self) -> None:
        self.assertTrue(self.payload.endswith(b"\n"))
        self.assertEqual(json.loads(self.payload), self.capsule)

    def test_sealed_capsule_matches_bounded_rebuild_when_present(self) -> None:
        if not g.CAPSULE.exists():
            self.skipTest("final capsule has not been added yet")
        self.assertFalse(g.CAPSULE.is_symlink())
        self.assertEqual(g.CAPSULE.read_bytes(), self.payload)


if __name__ == "__main__":
    unittest.main()
