#!/usr/bin/env python3
"""Zero-science tests for the immutable O1C-0163 Q171 geometry capsule."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import generate_capsule as generator


HERE = Path(__file__).resolve().parent


class Q171GeometryTests(unittest.TestCase):
    def test_exact_mask_drop_clause_and_free_variable_identity(self) -> None:
        drop = bytes.fromhex(generator.Q171_DROP_MASK_HEX)
        parent = bytes.fromhex(generator.INITIAL_M244_MASK_HEX)
        query = bytes(left & ~right for left, right in zip(parent, drop, strict=True))
        self.assertEqual(query.hex(), generator.Q171_MASK_HEX)
        self.assertEqual(
            tuple(
                variable for variable in range(1, 257) if generator.bit(drop, variable)
            ),
            generator.Q171_DROP_VARIABLES,
        )
        clause = generator.clause_from_key(
            generator.CANDIDATE_HEX, generator.Q171_MASK_HEX
        )
        self.assertEqual(len(clause), 242)
        self.assertEqual(generator.free_variables(clause), generator.Q171_FREE)
        self.assertEqual(
            generator.digest(generator.canonical(list(clause))),
            generator.Q171_CLAUSE_SHA256,
        )

    def test_prefix_boundary_ignores_every_mutable_suffix_byte(self) -> None:
        with generator.O1C0155_LIVE.open("rb") as handle:
            prefix = handle.read(generator.LIVE_PREFIX_BYTES)
        with tempfile.TemporaryDirectory(prefix=".prefix-test-", dir=HERE) as temporary:
            path = Path(temporary) / "LIVE_WITH_ARBITRARY_SUFFIX.jsonl"
            path.write_bytes(prefix + b'{"arbitrary_future_suffix":true}\n')
            provenance = generator.load_q171_prefix(path)
        self.assertEqual(provenance["prefix_sha256"], generator.LIVE_PREFIX_SHA256)
        self.assertEqual(provenance["suffix_bytes_read"], 0)
        self.assertFalse(provenance["suffix_affects_result"])
        q171 = provenance["q171"]
        self.assertIsInstance(q171, dict)
        assert isinstance(q171, dict)
        self.assertEqual(q171["query_ordinal"], 171)
        self.assertEqual(q171["status"], 0)

    def test_any_prefix_mutation_is_rejected(self) -> None:
        with generator.O1C0155_LIVE.open("rb") as handle:
            prefix = bytearray(handle.read(generator.LIVE_PREFIX_BYTES))
        prefix[100] ^= 1
        with tempfile.TemporaryDirectory(
            prefix=".prefix-tamper-", dir=HERE
        ) as temporary:
            path = Path(temporary) / "TAMPERED_PREFIX.jsonl"
            path.write_bytes(prefix)
            with self.assertRaisesRegex(
                generator.VerificationError, "immutable Q171 live prefix differs"
            ):
                generator.load_q171_prefix(path)

    def test_complete_geometry_is_exact_but_strictly_conditional(self) -> None:
        capsule = generator.build_capsule()
        self.assertEqual(
            capsule["classification"],
            "EXACT_CONDITIONAL_GEOMETRY_FALLBACK_BREADCRUMB",
        )
        observation = capsule["q171_observation"]
        self.assertIsInstance(observation, dict)
        assert isinstance(observation, dict)
        self.assertEqual(observation["classification"], "UNKNOWN_AT_BUDGET")
        self.assertFalse(observation["exact_core_claimed"])
        self.assertFalse(observation["conditional_clause_promoted"])
        geometry = capsule["exact_conditional_geometry"]
        self.assertIsInstance(geometry, dict)
        assert isinstance(geometry, dict)
        self.assertEqual(geometry["enumerated_complete_keys"], 16_384)
        self.assertEqual(geometry["current_exact_attic_keys"], 18_944)
        self.assertEqual(geometry["exact_attic_overlap_keys"], 4_096)
        self.assertEqual(geometry["conditional_marginal_new_keys"], 12_288)
        self.assertEqual(geometry["conditional_resulting_union_keys"], 31_232)
        self.assertEqual(
            geometry["overlap_witness_equal_sets"],
            ["P034_P110_P244_M244", "O1C0158_M242"],
        )

    def test_build_has_a_hard_zero_science_process_boundary(self) -> None:
        forbidden = AssertionError("zero-science generator attempted a process call")
        with (
            mock.patch.object(subprocess, "Popen", side_effect=forbidden),
            mock.patch.object(subprocess, "run", side_effect=forbidden),
            mock.patch.object(os, "system", side_effect=forbidden),
        ):
            capsule = generator.build_capsule()
        boundaries = capsule["boundaries"]
        self.assertIsInstance(boundaries, dict)
        assert isinstance(boundaries, dict)
        self.assertEqual(boundaries["scientific_native_solver_calls"], 0)
        self.assertEqual(boundaries["full_round_calls"], 0)
        self.assertEqual(boundaries["processes_started_stopped_or_signaled"], 0)
        self.assertFalse(boundaries["running_pids_or_logs_modified"])
        self.assertFalse(boundaries["new_exact_gain_claimed"])

    def test_immutable_capsule_exactly_matches_deterministic_rebuild(self) -> None:
        expected = generator.canonical(generator.build_capsule()) + b"\n"
        self.assertTrue(generator.RESULT.is_file())
        self.assertFalse(generator.RESULT.is_symlink())
        self.assertEqual(generator.RESULT.read_bytes(), expected)
        mode = generator.RESULT.stat().st_mode
        self.assertFalse(mode & stat.S_IWUSR)
        capsule = generator.strict_json(expected, "rebuilt capsule")
        source = capsule["source_boundary"]
        self.assertIsInstance(source, dict)
        assert isinstance(source, dict)
        self.assertFalse(source["mutable_o1c0155_suffix_consumed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
