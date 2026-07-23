from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

import generate_checkpoint as g


class CapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_exact_prefix_and_blocks(self) -> None:
        prefixes = self.capsule["source"]["prefixes"]
        self.assertEqual(
            prefixes["header_and_receipts_0_71"],
            {"line_count": 73, "bytes": 113671, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(prefixes["block_56_63"]["sha256"], g.BLOCK_56_63_SHA256)
        self.assertEqual(prefixes["block_64_71"]["sha256"], g.BLOCK_64_71_SHA256)
        self.assertEqual(
            self.capsule["receipt_boundary"]["validated_status0_receipts"], 72
        )

    def test_r63_near_threshold_is_exact(self) -> None:
        near = self.capsule["r63_near_threshold"]
        self.assertEqual(near["K"], 1.7499074456632)
        self.assertAlmostEqual(near["absolute_K_gap"], 0.0000925543368, places=14)
        self.assertEqual(
            near["K_squared_gap"]["fraction"],
            "123296494275477089/380625074922518691856",
        )
        self.assertTrue(near["RD_gate_passed_first_time"])
        self.assertTrue(near["RP_is_remaining_clear_gate_failure"])

    def test_r71_first_decline_and_gate_vector(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertTrue(trajectory["strictly_monotone_through_r63"])
        self.assertTrue(trajectory["first_K_decline_at_r71"])
        self.assertGreater(trajectory["r63_K"], trajectory["r71_K"])
        for name in ("block_56_63", "block_64_71"):
            block = self.capsule["windows"][name]
            self.assertFalse(block["qualifies"])
            self.assertEqual(
                block["thresholds"],
                {
                    "K_at_least_1_75": False,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
            )

    def test_same_horizon_transition(self) -> None:
        ordering = self.capsule["same_horizon_comparator"]["ordering"]
        self.assertTrue(ordering["r63_candidate_between_references_on_K_RP_RD"])
        self.assertTrue(ordering["r71_candidate_between_references_on_K_RD"])
        self.assertTrue(ordering["r71_candidate_RP_below_terminal_negative_reference"])

    def test_event_driven_policy(self) -> None:
        policy = self.capsule["event_driven_next_observation"]
        self.assertTrue(policy["rigid_eight_receipt_sealing_disabled"])
        self.assertEqual(policy["fixed_fallback_sequence"], 95)
        self.assertTrue(policy["process_continues_unchanged"])
        self.assertTrue(policy["no_background_process_created"])

    def test_no_action_or_science_claim(self) -> None:
        decision = self.capsule["decision"]
        claims = self.capsule["claim_boundary"]
        self.assertFalse(decision["adjacent_double_green_triggered"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertFalse(claims["causal_proof_claimed"])
        self.assertFalse(claims["predictive_validity_claimed"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])

    def test_pinned_o1c0175(self) -> None:
        pins = self.capsule["pinned_o1c0175"]
        self.assertEqual(pins["source_commit"], g.O1C0175_SOURCE_COMMIT)
        self.assertEqual(pins["capsule_sha256"], g.O1C0175_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0175_GENERATOR_SHA256)

    def test_sealed_capsule_matches_regeneration(self) -> None:
        self.assertEqual(g.verify_result(self.capsule), g.sha256_path(g.RESULT))
        self.assertEqual(stat.S_IMODE(g.RESULT.stat().st_mode), 0o444)


class PrefixTests(unittest.TestCase):
    base: Any
    analyzer: Any
    raw: bytes

    @classmethod
    def setUpClass(cls) -> None:
        _, cls.base, cls.analyzer = g.load_o1c0175()
        cls.raw = cls.base.pread_exact(g.LIVE, g.PREFIX_BYTES, "test prefix")

    def test_later_append_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            path.write_bytes(self.raw + b'{"later":true}\n')
            snapshot = g.read_candidate(self.base, self.analyzer, path)
            self.assertEqual(snapshot.raw, self.raw)

    def test_mutation_and_truncation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            mutated = bytearray(self.raw)
            mutated[100] ^= 1
            path.write_bytes(mutated)
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.base, self.analyzer, path)
            path.write_bytes(self.raw[:-1])
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.base, self.analyzer, path)

    def test_atomic_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = json.dumps({"ok": True}, sort_keys=True).encode() + b"\n"
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)


if __name__ == "__main__":
    unittest.main()
