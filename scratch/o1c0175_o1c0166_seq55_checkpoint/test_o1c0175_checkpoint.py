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

    def test_exact_prefix_boundary(self) -> None:
        source = self.capsule["source"]["source_prefix_hashes"]
        self.assertEqual(
            source["header_and_receipts_0_55"],
            {"line_count": 57, "bytes": 88693, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(source["block_40_47"]["sha256"], g.BLOCK_40_47_SHA256)
        self.assertEqual(source["block_48_55"]["sha256"], g.BLOCK_48_55_SHA256)
        self.assertEqual(
            self.capsule["receipt_boundary"]["validated_status0_receipts"], 56
        )

    def test_new_blocks_are_exact_and_not_green(self) -> None:
        fifth = self.capsule["windows"]["block_40_47"]
        sixth = self.capsule["windows"]["block_48_55"]
        self.assertEqual(
            (
                fifth["relative"]["RP"]["decimal"],
                fifth["relative"]["RD"]["decimal"],
                fifth["relative"]["RW"]["decimal"],
                fifth["relative"]["K"],
            ),
            (
                1.4663846657515183,
                1.7215781471934113,
                0.5994946493057609,
                1.588866198248716,
            ),
        )
        self.assertEqual(
            (
                sixth["relative"]["RP"]["decimal"],
                sixth["relative"]["RD"]["decimal"],
                sixth["relative"]["RW"]["decimal"],
                sixth["relative"]["K"],
            ),
            (
                1.4545499284592653,
                1.7623809740882912,
                0.48312246899068134,
                1.6010843574834195,
            ),
        )
        for block in (fifth, sixth):
            self.assertFalse(block["qualifies"])
            self.assertEqual(block["routing_state"], "NOT_GREEN")

    def test_six_block_path_is_strictly_monotone(self) -> None:
        trajectory = self.capsule["trajectory"]
        values = trajectory["disjoint_K"]
        self.assertEqual(
            values,
            [
                0.8990342510485012,
                1.244822190748582,
                1.3221992675878858,
                1.474080827214843,
                1.588866198248716,
                1.6010843574834195,
            ],
        )
        self.assertTrue(trajectory["strictly_monotone_increasing"])
        self.assertTrue(
            all(left < right for left, right in zip(values, values[1:], strict=False))
        )

    def test_same_horizon_comparator(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        self.assertTrue(
            comparator["descriptive_ordering"][
                "O1C0162_lt_O1C0166_lt_O1C0161_on_K_RP_RD_at_both_horizons"
            ]
        )
        for horizon in ("40..47", "48..55"):
            metrics = comparator["metrics"][horizon]
            for key in ("K", "RP", "RD"):
                self.assertLess(
                    metrics["terminal_negative_O1C0162"][key],
                    metrics["live_O1C0166"][key],
                )
                self.assertLess(
                    metrics["live_O1C0166"][key],
                    metrics["successful_O1C0161"][key],
                )

    def test_pinned_o1c0174_contract(self) -> None:
        pins = self.capsule["pinned_shared_implementation"]
        self.assertEqual(pins["o1c0174_source_commit"], g.O1C0174_SOURCE_COMMIT)
        self.assertEqual(pins["o1c0174_capsule_sha256"], g.O1C0174_CAPSULE_SHA256)
        self.assertEqual(pins["o1c0174_generator_sha256"], g.O1C0174_GENERATOR_SHA256)
        self.assertTrue(pins["shared_protocol_and_score_logic_reused"])

    def test_checkpoint_authorizes_no_action_or_claim(self) -> None:
        decision = self.capsule["sequence55_checkpoint"]
        claims = self.capsule["claim_boundary"]
        for key in (
            "negative_routing_gate_authorized",
            "stop_authorized",
            "switch_authorized",
            "causal_claim_authorized",
            "predictive_claim_authorized",
        ):
            self.assertFalse(decision[key])
        for key in (
            "predictive_validity_claimed",
            "causal_proof_claimed",
            "scientific_result_claimed",
            "key_or_bit_recovery_claimed",
            "negative_routing_claimed",
            "stop_or_switch_authorized",
        ):
            self.assertFalse(claims[key])
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)

    def test_immutable_capsule_matches_regeneration(self) -> None:
        self.assertEqual(g.verify_result(self.capsule), g.sha256_path(g.RESULT))
        self.assertEqual(stat.S_IMODE(g.RESULT.stat().st_mode), 0o444)


class PrefixAndPublicationTests(unittest.TestCase):
    analyzer: Any
    raw: bytes

    @classmethod
    def setUpClass(cls) -> None:
        _, _, cls.analyzer = g.load_o1c0174()
        cls.raw = g.pread_exact(g.LIVE, g.PREFIX_BYTES, "test prefix")

    def test_later_appends_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            path.write_bytes(self.raw + b'{"later":true}\n')
            snapshot = g.read_candidate(self.analyzer, path)
            self.assertEqual(snapshot.raw, self.raw)

    def test_prefix_mutation_and_truncation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            mutated = bytearray(self.raw)
            mutated[100] ^= 1
            path.write_bytes(mutated)
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.analyzer, path)
            path.write_bytes(self.raw[:-1])
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.analyzer, path)

    def test_atomic_publication_is_0444_and_no_replace(self) -> None:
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
