#!/usr/bin/env python3
"""Zero-science tests for the O1C-0169 productive-compounding analyzer."""

from __future__ import annotations

import json
import io
import stat
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, cast

import analyze_o1c0169 as analyzer


def write_jsonl(path: Path, rows: list[Mapping[str, Any]]) -> None:
    path.write_bytes(b"".join(analyzer.canonical(row) + b"\n" for row in rows))


def candidate_templates() -> tuple[dict[str, Any], dict[str, Any]]:
    snapshot = analyzer.jsonl_snapshot(analyzer.O1C0166_LIVE, "O1C-0166 test source")
    header = dict(snapshot.objects[0])
    receipt = dict(snapshot.objects[1])
    return header, receipt


def synthetic_candidate(
    path: Path,
    *,
    profile: str,
    count: int = 24,
    terminal_after_24: bool = False,
    footer_after_24: bool = False,
) -> None:
    if terminal_after_24 and footer_after_24:
        raise ValueError("synthetic terminal receipt and footer are mutually exclusive")
    header, template = candidate_templates()
    rows: list[Mapping[str, Any]] = [header]
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    for sequence in range(count):
        receipt = dict(template)
        if sequence < 8:
            decisions = 16_384
            propagations = 409_600
            wall = 409_600
        elif profile == "green":
            decisions = 8_192
            propagations = 655_360
            wall = 655_360
        elif profile == "cost_contended":
            decisions = 8_192
            propagations = 655_360
            wall = 1_310_720
        else:
            decisions = 12_288
            propagations = 491_520
            wall = 491_520
        conflicts = 4_096
        previous = None if sequence == 0 else sequence - 1
        receipt.update(
            {
                "command_sequence": sequence,
                "command_id": f"O1C0166_M238_{sequence:03d}",
                "previous_receipt_sequence": previous,
                "attempted_count": sequence,
                "mask_attempt_ordinal": sequence,
                "retry_of_sequence": previous,
                "expected_selector_generation": (
                    analyzer.INITIAL_SELECTOR_GENERATION + sequence
                ),
                "observed_selector_generation": (
                    analyzer.INITIAL_SELECTOR_GENERATION + sequence
                ),
                "selector_reload_status": (
                    "unchanged" if sequence == 0 else "metadata_advanced"
                ),
                "status": 0,
                "result_core_mask_hex": analyzer.ZERO_MASK_HEX,
                "result_core_width": 0,
                "active_generation_before": 0,
                "active_generation_after": 0,
                "active_mask_before_hex": analyzer.O1C0166_IDENTITY.initial_mask_hex,
                "active_mask_after_hex": analyzer.O1C0166_IDENTITY.initial_mask_hex,
                "active_width_after": analyzer.O1C0166_IDENTITY.initial_width,
                "adopted_core": False,
                "delta_conflicts": conflicts,
                "delta_decisions": decisions,
                "delta_propagations": propagations,
                "wall_microseconds": wall,
                "key_model_hex": None,
                "public_verification_required": False,
            }
        )
        for stem, value in (
            ("conflicts", conflicts),
            ("decisions", decisions),
            ("propagations", propagations),
        ):
            cumulative[stem] += value
            receipt[f"cumulative_{stem}"] = cumulative[stem]
        rows.append(receipt)

    if terminal_after_24:
        sequence = count
        receipt = dict(template)
        conflicts = 100
        decisions = 80
        propagations = 8_000
        previous = sequence - 1
        receipt.update(
            {
                "command_sequence": sequence,
                "command_id": f"O1C0166_M238_{sequence:03d}",
                "previous_receipt_sequence": previous,
                "attempted_count": sequence,
                "mask_attempt_ordinal": sequence,
                "retry_of_sequence": previous,
                "expected_selector_generation": (
                    analyzer.INITIAL_SELECTOR_GENERATION + sequence
                ),
                "observed_selector_generation": (
                    analyzer.INITIAL_SELECTOR_GENERATION + sequence
                ),
                "selector_reload_status": "metadata_advanced",
                "status": 20,
                "result_core_mask_hex": analyzer.O1C0166_IDENTITY.query_mask_hex,
                "result_core_width": analyzer.O1C0166_IDENTITY.query_width,
                "active_generation_before": 0,
                "active_generation_after": 1,
                "active_mask_before_hex": analyzer.O1C0166_IDENTITY.initial_mask_hex,
                "active_mask_after_hex": analyzer.O1C0166_IDENTITY.query_mask_hex,
                "active_width_after": analyzer.O1C0166_IDENTITY.query_width,
                "adopted_core": True,
                "delta_conflicts": conflicts,
                "delta_decisions": decisions,
                "delta_propagations": propagations,
                "wall_microseconds": 8_000,
                "key_model_hex": None,
                "public_verification_required": False,
            }
        )
        for stem, value in (
            ("conflicts", conflicts),
            ("decisions", decisions),
            ("propagations", propagations),
        ):
            cumulative[stem] += value
            receipt[f"cumulative_{stem}"] = cumulative[stem]
        rows.append(receipt)

    if footer_after_24:
        rows.append(
            {
                "schema": analyzer.FOOTER_SCHEMA,
                "native_pid": header["native_pid"],
                "append_only": True,
                "explicit_terminal": True,
                "terminal_reason": "controller_stop",
                "terminal_detail": f"attempt_limit_{count}_status0",
                "initial_width": analyzer.O1C0166_IDENTITY.initial_width,
                "query_count": count,
                "next_sequence": count + 1,
                "active_generation": 0,
                "final_active_mask_hex": analyzer.O1C0166_IDENTITY.initial_mask_hex,
                "final_width": analyzer.O1C0166_IDENTITY.initial_width,
                "sat_count": 0,
                "unsat_count": 0,
                "unknown_count": count,
                "adopted_core_count": 0,
                "total_conflicts": cumulative["conflicts"],
                "total_decisions": cumulative["decisions"],
                "total_propagations": cumulative["propagations"],
                "injected_clause_sha256": (
                    analyzer.O1C0166_IDENTITY.injected_clause_sha256
                ),
            }
        )
    write_jsonl(path, rows)


class O1C0169Tests(unittest.TestCase):
    def test_reference_hashes_receipts_change_points_and_maxima(self) -> None:
        result = analyzer.build_reference_analysis()
        self.assertEqual(result["classification"], analyzer.CLASSIFICATION)
        self.assertEqual(result["mode"], "reference_only")
        references = result["references"]
        self.assertIsInstance(references, Mapping)
        assert isinstance(references, Mapping)
        positive = references["O1C-0161"]
        negative = references["O1C-0162"]
        self.assertEqual(
            positive["source"]["result_sha256"], analyzer.O1C0161_RESULT_SHA256
        )
        self.assertEqual(
            positive["source"]["live_sha256"], analyzer.O1C0161_LIVE_SHA256
        )
        self.assertEqual(
            negative["source"]["result_sha256"], analyzer.O1C0162_RESULT_SHA256
        )
        self.assertEqual(
            negative["source"]["live_sha256"], analyzer.O1C0162_LIVE_SHA256
        )
        self.assertEqual(positive["receipt_count"], 107)
        self.assertEqual(negative["receipt_count"], 128)
        self.assertEqual(
            positive["change_points"],
            {
                "first_rolling_K_at_least_1_5": 26,
                "rolling_K_at_least_1_75_runs": [[41, 105]],
            },
        )
        self.assertEqual(positive["maximum"]["command_sequences"], [92, 93])
        self.assertEqual(positive["maximum"]["K_float_hex"], "0x1.3ecbf26f37ce6p+1")
        self.assertEqual(negative["maximum"]["command_sequences"], [126])
        self.assertEqual(negative["minimum"]["K_float_hex"], "0x1.713ef8ae147b1p-1")
        self.assertEqual(negative["terminal"]["kind"], "graceful_footer_status0_limit")

    def test_reference_double_block_and_exact_reported_values(self) -> None:
        references = cast(
            Mapping[str, Any], analyzer.build_reference_analysis()["references"]
        )
        positive = references["O1C-0161"]
        negative = references["O1C-0162"]
        self.assertEqual(positive["double_block_trigger"]["decision"], "GREEN")
        self.assertEqual(
            positive["double_block_trigger"]["available_after_sequence"], 55
        )
        self.assertEqual(negative["double_block_trigger"]["decision"], "NOT_GREEN")
        for label, reference in (("O1C-0161", positive), ("O1C-0162", negative)):
            for key, expected in analyzer.REFERENCE_WINDOW_FLOATS[label].items():
                window = reference["reference_windows"][key]
                relative = window["relative"]
                actual = (
                    relative["RP"]["decimal"],
                    relative["RD"]["decimal"],
                    relative["RW"]["decimal"],
                    relative["K"],
                )
                for left, right in zip(actual, expected, strict=True):
                    self.assertAlmostEqual(left, right, places=12)

    def test_structural_score_is_separate_from_cost_adjusted_K(self) -> None:
        references = cast(
            Mapping[str, Any], analyzer.build_reference_analysis()["references"]
        )
        reference = cast(Mapping[str, Any], references["O1C-0162"])
        window = reference["reference_windows"]["80-87"]
        relative = window["relative"]
        self.assertGreater(relative["structural_score"], relative["K"])
        self.assertEqual(
            relative["structural_score_float_hex"],
            math_hex((relative["RP"]["decimal"] * relative["RD"]["decimal"]) ** 0.5),
        )

    def test_reference_capsule_scientific_payload_equals_reference_report(
        self,
    ) -> None:
        expected = analyzer.build_reference_analysis()
        capsule = analyzer.build_reference_capsule()
        self.assertEqual(capsule["scientific_payload"], expected)
        self.assertEqual(
            capsule["scientific_payload_sha256"],
            analyzer.sha256_bytes(analyzer.canonical(expected)),
        )
        self.assertEqual(
            capsule["exact_source_sha256"], analyzer.reference_source_hashes()
        )
        recorded_at = datetime.fromisoformat(cast(str, capsule["recorded_at"]))
        self.assertIsNotNone(recorded_at.utcoffset())

    def test_reference_capsule_write_is_atomic_and_immutable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-reference-") as temporary:
            root = Path(temporary)
            output = root / "REFERENCE.json"
            capsule = analyzer.write_reference_capsule(output)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o444)
            self.assertEqual(output.read_bytes(), analyzer.canonical(capsule) + b"\n")
            self.assertFalse(any(root.glob(f".{output.name}.*.tmp")))

    def test_reference_capsule_duplicate_is_refused_without_mutation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-duplicate-") as temporary:
            output = Path(temporary) / "REFERENCE.json"
            analyzer.write_reference_capsule(output)
            original = output.read_bytes()
            with self.assertRaises(analyzer.AnalysisError):
                analyzer.write_reference_capsule(output)
            self.assertEqual(output.read_bytes(), original)

    def test_reference_capsule_zero_science_gate_refuses_mutation(self) -> None:
        payload = analyzer.build_reference_analysis()
        claims = dict(cast(Mapping[str, Any], payload["claim_boundary"]))
        claims["solver_calls"] = 1
        payload["claim_boundary"] = claims
        with self.assertRaises(analyzer.AnalysisError):
            analyzer.validate_reference_capsule_payload(payload)

    def test_tampered_archived_live_hash_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-tamper-") as temporary:
            path = Path(temporary) / "LIVE.jsonl"
            path.write_bytes(analyzer.O1C0161_LIVE.read_bytes() + b" \n")
            with self.assertRaises(analyzer.AnalysisError):
                analyzer.jsonl_snapshot(
                    path,
                    "tampered O1C-0161",
                    analyzer.O1C0161_LIVE_SHA256,
                )

    def test_candidate_refuses_before_24_status0_without_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-short-") as temporary:
            root = Path(temporary)
            live = root / "LIVE.jsonl"
            output = root / "CAPSULE.json"
            synthetic_candidate(live, profile="green", count=23)
            with self.assertRaises(analyzer.InsufficientCandidateReceipts):
                analyzer.write_candidate_capsule(live, output)
            self.assertFalse(output.exists())

    def test_header_only_candidate_is_insufficient_and_cli_exits_3(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-zero-") as temporary:
            root = Path(temporary)
            live = root / "LIVE.jsonl"
            output = root / "CAPSULE.json"
            header, _receipt = candidate_templates()
            live.write_bytes(analyzer.canonical(header) + b"\n")
            with self.assertRaises(analyzer.InsufficientCandidateReceipts):
                analyzer.build_candidate_capsule(live)
            error_output = io.StringIO()
            with redirect_stderr(error_output):
                exit_code = analyzer.main(
                    [
                        "--candidate",
                        "--candidate-live",
                        str(live),
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(exit_code, 3)
            self.assertIn(
                "INSUFFICIENT_CANDIDATE_STATUS0_RECEIPTS", error_output.getvalue()
            )
            self.assertFalse(output.exists())

    def test_candidate_green_capsule_is_atomic_immutable_and_hashes_prefixes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-green-") as temporary:
            root = Path(temporary)
            live = root / "LIVE.jsonl"
            output = root / "CAPSULE.json"
            synthetic_candidate(live, profile="green")
            capsule = cast(
                Mapping[str, Any], analyzer.write_candidate_capsule(live, output)
            )
            self.assertEqual(capsule["classification"], analyzer.CLASSIFICATION)
            self.assertEqual(capsule["decision"], "GREEN")
            self.assertEqual(
                capsule["routing_interpretation"],
                "POSITIVE_ROUTING_BREADCRUMB_CONTINUE_SAME_IDENTITY",
            )
            self.assertFalse(capsule["negative_routing_gate_authorized"])
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o444)
            self.assertEqual(output.read_bytes(), analyzer.canonical(capsule) + b"\n")
            lines = live.read_bytes().splitlines(keepends=True)
            expected = analyzer.sha256_bytes(b"".join(lines[:25]))
            prefixes = capsule["source"]["source_prefix_hashes"]
            self.assertEqual(prefixes["header_and_receipts_0_23"]["sha256"], expected)
            self.assertFalse(any(root.glob(f".{output.name}.*.tmp")))
            with self.assertRaises(analyzer.AnalysisError):
                analyzer.write_candidate_capsule(live, output)

    def test_candidate_not_green_at_23_is_explicitly_inconclusive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-not-green-") as temporary:
            live = Path(temporary) / "LIVE.jsonl"
            synthetic_candidate(live, profile="not_green")
            capsule = cast(Mapping[str, Any], analyzer.build_candidate_capsule(live))
            self.assertEqual(capsule["decision"], "NOT_GREEN")
            self.assertEqual(
                capsule["routing_interpretation"], "NOT_GREEN_YET_INCONCLUSIVE"
            )
            self.assertFalse(capsule["negative_routing_gate_authorized"])
            claims = cast(Mapping[str, Any], capsule["claim_boundary"])
            self.assertFalse(
                claims["NOT_GREEN_at_sequence_23_authorizes_stop_or_switch"]
            )
            self.assertFalse(claims["later_negative_horizon_defined"])

    def test_structural_green_cost_contention_remains_visible(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-contended-") as temporary:
            live = Path(temporary) / "LIVE.jsonl"
            synthetic_candidate(live, profile="cost_contended")
            capsule = cast(Mapping[str, Any], analyzer.build_candidate_capsule(live))
            self.assertEqual(capsule["decision"], "NOT_GREEN")
            self.assertEqual(
                capsule["routing_interpretation"],
                "STRUCTURAL_GREEN_COST_CONTENDED_YET_INCONCLUSIVE",
            )
            for key in ("first_block_8_15", "second_block_16_23"):
                window = capsule["windows"][key]
                self.assertTrue(window["structural_green"])
                self.assertEqual(
                    window["routing_state"], "STRUCTURAL_GREEN_COST_CONTENDED"
                )
                self.assertFalse(window["qualifies"])

    def test_terminal_after_complete_prefix_overrides_routing_decision(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-terminal-") as temporary:
            live = Path(temporary) / "LIVE.jsonl"
            synthetic_candidate(live, profile="green", terminal_after_24=True)
            capsule = cast(Mapping[str, Any], analyzer.build_candidate_capsule(live))
            self.assertEqual(capsule["decision"], "TERMINAL_ALREADY_OCCURRED")
            self.assertEqual(capsule["terminal"]["command_sequence"], 24)
            prefixes = capsule["source"]["source_prefix_hashes"]
            self.assertIn("header_through_terminal", prefixes)

    def test_graceful_status0_footer_is_already_terminal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-footer-") as temporary:
            live = Path(temporary) / "LIVE.jsonl"
            synthetic_candidate(live, profile="green", footer_after_24=True)
            capsule = cast(Mapping[str, Any], analyzer.build_candidate_capsule(live))
            self.assertEqual(capsule["decision"], "TERMINAL_ALREADY_OCCURRED")
            self.assertEqual(
                capsule["terminal"]["kind"], "graceful_footer_status0_limit"
            )
            prefixes = capsule["source"]["source_prefix_hashes"]
            self.assertIn("header_through_terminal", prefixes)

    def test_candidate_footer_native_invariants_are_required(self) -> None:
        mutations = {
            "initial_width": lambda footer: footer.__setitem__(
                "initial_width", analyzer.O1C0166_IDENTITY.initial_width + 1
            ),
            "initial_width_missing": lambda footer: footer.pop("initial_width"),
            "sat_count": lambda footer: footer.__setitem__("sat_count", 1),
            "sat_count_missing": lambda footer: footer.pop("sat_count"),
            "unsat_count": lambda footer: footer.__setitem__("unsat_count", 1),
            "unsat_count_missing": lambda footer: footer.pop("unsat_count"),
            "unknown_count": lambda footer: footer.__setitem__("unknown_count", 23),
            "unknown_count_missing": lambda footer: footer.pop("unknown_count"),
            "adopted_core_count": lambda footer: footer.__setitem__(
                "adopted_core_count", 1
            ),
            "adopted_core_count_missing": lambda footer: footer.pop(
                "adopted_core_count"
            ),
            "terminal_detail_missing": lambda footer: footer.pop("terminal_detail"),
            "terminal_detail_type": lambda footer: footer.__setitem__(
                "terminal_detail", 24
            ),
            "terminal_detail_inconsistent": lambda footer: footer.__setitem__(
                "terminal_detail", "status20_exact_M238_or_stronger_core"
            ),
        }
        with tempfile.TemporaryDirectory(prefix="o1c0169-footer-invalid-") as temporary:
            root = Path(temporary)
            for label, mutate in mutations.items():
                with self.subTest(field=label):
                    live = root / f"{label}.jsonl"
                    synthetic_candidate(live, profile="green", footer_after_24=True)
                    rows = [json.loads(line) for line in live.read_text().splitlines()]
                    footer = cast(dict[str, Any], rows[-1])
                    mutate(footer)
                    write_jsonl(live, rows)
                    with self.assertRaises(analyzer.AnalysisError):
                        analyzer.build_candidate_capsule(live)

    def test_malformed_candidate_cumulative_counter_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0169-invalid-") as temporary:
            live = Path(temporary) / "LIVE.jsonl"
            synthetic_candidate(live, profile="green")
            rows = [json.loads(line) for line in live.read_text().splitlines()]
            rows[10]["cumulative_propagations"] += 1
            write_jsonl(live, rows)
            with self.assertRaises(analyzer.AnalysisError):
                analyzer.build_candidate_capsule(live)

    def test_claim_boundary_is_routing_only_and_zero_science(self) -> None:
        result = analyzer.build_reference_analysis()
        claims = cast(Mapping[str, Any], result["claim_boundary"])
        self.assertTrue(claims["retrospective_routing_breadcrumb_only"])
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertEqual(claims["process_inspection_or_signals"], 0)
        self.assertFalse(claims["predictive_validity_claimed"])
        self.assertFalse(claims["causal_proof_claimed"])
        self.assertFalse(claims["scientific_result_claimed"])


def math_hex(value: float) -> str:
    return value.hex()


if __name__ == "__main__":
    unittest.main(verbosity=2)
