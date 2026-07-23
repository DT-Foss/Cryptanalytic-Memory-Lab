#!/usr/bin/env python3
"""Tests for the fail-closed O1C-0197 discovery scaffold."""

from __future__ import annotations

import os
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, cast
from unittest import mock

import generate_discovery as target


def source(analysis: Mapping[str, Any], label: str) -> Mapping[str, Any]:
    sources = cast(Mapping[str, Any], analysis["sources"])
    return cast(Mapping[str, Any], sources[label])


class O1C0197Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.analysis = target.build_analysis()

    def test_classification_and_claim_boundary_are_discovery_only(self) -> None:
        self.assertEqual(
            self.analysis["classification"],
            "DISCOVERY_ONLY_PROSPECTIVE_PILOT_FILTER",
        )
        claims = cast(Mapping[str, Any], self.analysis["claim_boundary"])
        self.assertTrue(claims["discovery_only"])
        self.assertFalse(claims["routing_authorized"])
        self.assertFalse(claims["process_action_authorized"])
        self.assertFalse(claims["causal_or_endpoint_predictive_validity_claimed"])
        self.assertEqual(claims["scientific_solver_calls"], 0)

    def test_source_commit_is_the_committed_o1c0196_event_freeze(self) -> None:
        pin = cast(Mapping[str, Any], self.analysis["source_commit"])
        self.assertEqual(pin["commit"], target.SOURCE_COMMIT)
        self.assertEqual(pin["tree"], target.SOURCE_TREE)
        self.assertEqual(pin["subject"], "Seal O1C0166 sequence447 fallback K maximum")

    def test_reference_endpoints_and_seals(self) -> None:
        positive = source(self.analysis, "O1C-0161")
        negative = source(self.analysis, "O1C-0162")
        self.assertEqual(positive["live_sha256"], target.O1C0161_LIVE_SHA256)
        self.assertEqual(positive["result_sha256"], target.O1C0161_RESULT_SHA256)
        self.assertEqual(negative["live_sha256"], target.O1C0162_LIVE_SHA256)
        self.assertEqual(negative["result_sha256"], target.O1C0162_RESULT_SHA256)
        self.assertEqual(positive["endpoint"]["terminal_sequence"], 106)
        self.assertEqual(positive["endpoint"]["status"], 20)
        self.assertEqual(negative["endpoint"]["natural_budget_sequence"], 127)
        self.assertEqual(negative["endpoint"]["status"], 0)

    def test_bounded_reader_requests_exactly_the_r431_prefix(self) -> None:
        calls: list[tuple[int, int]] = []
        real_pread = os.pread

        def recording_pread(descriptor: int, length: int, offset: int) -> bytes:
            calls.append((length, offset))
            return real_pread(descriptor, length, offset)

        with mock.patch.object(target.os, "pread", side_effect=recording_pread):
            trace = target.bounded_o1c0166_trace()
        self.assertEqual(calls, [(678_004, 0)])
        self.assertEqual(len(trace.raw), 678_004)
        self.assertEqual(len(trace.receipts), 432)
        self.assertEqual(trace.receipts[-1]["command_sequence"], 431)
        self.assertIsNone(trace.footer)

    def test_bounded_source_identity_and_status0_boundary(self) -> None:
        candidate = source(self.analysis, "O1C-0166")
        prefix = candidate["bounded_prefix"]
        self.assertEqual(prefix["bytes"], 678_004)
        self.assertEqual(prefix["lines"], 433)
        self.assertEqual(prefix["receipt_count"], 432)
        self.assertEqual(prefix["sha256"], target.O1C0166_PREFIX_SHA256)
        self.assertEqual(candidate["observed_boundary"]["status0_range"], [0, 431])
        self.assertFalse(
            candidate["observed_boundary"]["terminal_present_within_prefix"]
        )

    def test_positive_envelope_is_strict_and_violation_free(self) -> None:
        positive = source(self.analysis, "O1C-0161")
        early = positive["horizon_15"]
        final = positive["preterminal_horizon_105"]
        self.assertTrue(early["strict_envelope_pass"])
        self.assertTrue(final["strict_envelope_pass"])
        self.assertEqual(final["paired_dominant_count"], 98)
        self.assertEqual(final["paired_observation_count"], 98)
        self.assertEqual(final["P_violation_indices"], [])
        self.assertEqual(final["D_violation_indices"], [])
        self.assertEqual(
            final["L_running_minimum_relative_P"]["fraction"],
            "3189725274112/2636137491199",
        )
        self.assertEqual(
            final["U_running_maximum_relative_D"]["fraction"],
            "6751232/7478887",
        )

    def test_unknown_reference_fails_on_eight_exact_p_violations(self) -> None:
        negative = source(self.analysis, "O1C-0162")
        early = negative["horizon_15"]
        final = negative["budget_horizon_127"]
        self.assertFalse(early["strict_envelope_pass"])
        self.assertFalse(final["strict_envelope_pass"])
        self.assertEqual(early["paired_dominant_count"], 6)
        self.assertEqual(final["paired_dominant_count"], 112)
        self.assertEqual(final["paired_observation_count"], 120)
        self.assertEqual(
            final["P_violation_indices"],
            [11, 14, 21, 25, 78, 98, 100, 117],
        )
        self.assertEqual(final["D_violation_indices"], [])

    def test_o1c0166_fails_early_on_d_and_later_on_p(self) -> None:
        candidate = source(self.analysis, "O1C-0166")
        early = candidate["horizon_15"]
        final = candidate["bounded_horizon_431"]
        self.assertFalse(early["strict_envelope_pass"])
        self.assertEqual(early["D_violation_indices"], [8, 10])
        self.assertEqual(early["P_violation_indices"], [])
        self.assertEqual(final["paired_dominant_count"], 413)
        self.assertEqual(final["paired_observation_count"], 424)
        self.assertEqual(
            final["P_violation_indices"],
            [67, 68, 110, 125, 148, 247, 267, 296, 352],
        )
        self.assertEqual(final["D_violation_indices"], [8, 10])

    def test_running_extrema_are_exactly_monotone(self) -> None:
        trace = target.bounded_o1c0166_trace()
        horizons = (15, 31, 63, 127, 255, 431)
        documents = [target.envelope(trace.receipts, end) for end in horizons]
        lower = [
            target.fraction_at(row, "L_running_minimum_relative_P") for row in documents
        ]
        upper = [
            target.fraction_at(row, "U_running_maximum_relative_D") for row in documents
        ]
        self.assertTrue(all(left >= right for left, right in zip(lower, lower[1:])))
        self.assertTrue(all(left <= right for left, right in zip(upper, upper[1:])))

    def test_cumulative_efficiency_is_a_rejected_negative_control(self) -> None:
        control = cast(
            Mapping[str, Any],
            self.analysis["cumulative_efficiency_negative_control"],
        )
        candidate = Fraction(control["O1C0166_bounded_431"]["fraction"])
        positive = Fraction(control["O1C0161_preterminal_105"]["fraction"])
        self.assertGreater(candidate, positive)
        self.assertEqual(control["decision"], "REJECT_AS_ENDPOINT_GATE")
        self.assertEqual(
            control["O1C0166_minus_O1C0161"]["fraction"],
            ("13840596807491120656507187349/33788593369723870803588754732"),
        )

    def test_validation_contract_is_locked_and_conditional(self) -> None:
        contract = cast(
            Mapping[str, Any], self.analysis["prospective_validation_contract"]
        )
        self.assertTrue(contract["locked_before_O1C0166_endpoint"])
        self.assertTrue(contract["no_action_on_live_O1C0166"])
        pilot = cast(
            Mapping[str, Any], contract["future_pilot_only_after_confirmation"]
        )
        self.assertEqual(pilot["pilot_query_limit"], 16)
        self.assertEqual(pilot["baseline_receipts"], [0, 7])
        self.assertEqual(pilot["evaluation_receipts"], [8, 15])
        self.assertFalse(pilot["failed_pilot_long_run_authorized"])

    def test_truncated_bounded_source_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "short.jsonl"
            path.write_bytes(b"{}\n")
            with self.assertRaisesRegex(target.AnalysisError, "shorter"):
                target.bounded_prefix(
                    path,
                    byte_count=target.O1C0166_PREFIX_BYTES,
                    line_count=target.O1C0166_PREFIX_LINES,
                    expected_sha256=target.O1C0166_PREFIX_SHA256,
                )

    def test_publication_is_fail_closed_until_scaffold_pins_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-pins.json"
            result = Path(temporary) / "result.json"
            with (
                mock.patch.object(target, "PUBLICATION_PINS", missing),
                mock.patch.object(target, "RESULT", result),
            ):
                with self.assertRaises(target.PendingPublicationPins):
                    target.write_capsule()
            self.assertFalse(result.exists())

    def test_atomic_publish_success_is_exact_read_only_and_no_replace(self) -> None:
        payload = b'{"sealed":true}\n'
        with tempfile.TemporaryDirectory() as temporary:
            result = Path(temporary) / "result.json"
            target.atomic_publish(result, payload)
            self.assertEqual(result.read_bytes(), payload)
            self.assertEqual(result.stat().st_mode & 0o777, 0o444)

    def test_atomic_publish_rejects_preexisting_destination_unchanged(self) -> None:
        original = b"preexisting-destination\n"
        with tempfile.TemporaryDirectory() as temporary:
            result = Path(temporary) / "result.json"
            result.write_bytes(original)
            with self.assertRaisesRegex(target.AnalysisError, "refusing to replace"):
                target.atomic_publish(result, b"replacement\n")
            self.assertEqual(result.read_bytes(), original)

    def test_atomic_publish_converts_link_race_and_preserves_race_winner(
        self,
    ) -> None:
        winner = b"race-winner\n"
        with tempfile.TemporaryDirectory() as temporary:
            result = Path(temporary) / "result.json"

            def collide(
                _source: str | os.PathLike[str],
                destination: str | os.PathLike[str],
            ) -> None:
                Path(destination).write_bytes(winner)
                raise FileExistsError(17, "File exists", destination)

            with (
                mock.patch.object(target.os, "link", side_effect=collide),
                self.assertRaisesRegex(
                    target.AnalysisError,
                    "refusing to replace publication destination",
                ),
            ):
                target.atomic_publish(result, b"losing-payload\n")
            self.assertEqual(result.read_bytes(), winner)

    def test_status_reports_the_single_unresolved_pin_manifest(self) -> None:
        with tempfile.TemporaryDirectory(dir=target.HERE) as temporary:
            missing = Path(temporary) / "O1C0197_PUBLICATION_PINS.json"
            with mock.patch.object(target, "PUBLICATION_PINS", missing):
                status = target.publication_status()
            self.assertFalse(status["publishable"])
            self.assertEqual(
                status["unresolved"],
                [str(missing.relative_to(target.ROOT))],
            )


if __name__ == "__main__":
    unittest.main()
