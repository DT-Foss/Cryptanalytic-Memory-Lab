from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import generate_checkpoint as g


class O1C0189OfflineSkeletonTests(unittest.TestCase):
    def test_provisional_ancestor_is_pinned_offline_without_final_parent_claim(
        self,
    ) -> None:
        real_open = os.open
        opened: list[Path] = []

        def tracked_open(path: Any, *args: Any, **kwargs: Any) -> int:
            resolved = Path(os.fsdecode(path)).resolve()
            opened.append(resolved)
            return real_open(path, *args, **kwargs)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(
                g.os,
                "pread",
                side_effect=AssertionError("offline parent validation used pread"),
            ),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_provisional_ancestor_artifacts()
            )
        self.assertEqual(
            set(opened), {g.O1C0187_CAPSULE.resolve(), g.O1C0187_GENERATOR.resolve()}
        )
        self.assertEqual(identity["source_commit"], g.O1C0187_SOURCE_COMMIT)
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0187_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0187_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0187_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0187_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_blob_oid"], g.O1C0187_CAPSULE_GIT_BLOB)
        self.assertEqual(
            identity["generator_git_blob_oid"], g.O1C0187_GENERATOR_GIT_BLOB
        )
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0187_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0187_GENERATOR_SHA256)
        self.assertEqual(capsule["attempt_id"], "O1C-0187")
        self.assertTrue(g.future_parent_pins_are_complete())
        self.assertEqual(g.unresolved_future_parent_placeholders(), ())

    def test_committed_o1c0188_parent_identity_and_payload_are_exact(self) -> None:
        real_open = os.open
        opened: list[Path] = []

        def tracked_open(path: Any, *args: Any, **kwargs: Any) -> int:
            resolved = Path(os.fsdecode(path)).resolve()
            opened.append(resolved)
            return real_open(path, *args, **kwargs)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(
                g.os,
                "pread",
                side_effect=AssertionError("artifact identity validation used pread"),
            ),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_o1c0188_artifacts()
            )
        self.assertEqual(
            set(opened), {g.O1C0188_CAPSULE.resolve(), g.O1C0188_GENERATOR.resolve()}
        )
        self.assertEqual(capsule["attempt_id"], "O1C-0188")
        self.assertEqual(identity["source_commit"], g.O1C0188_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0188_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0188_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0188_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0188_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0188_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 15683)
        self.assertEqual(len(generator_raw), 48407)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0188_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0188_GENERATOR_SHA256)

    def test_all_natural_r255_fields_are_exactly_pinned(self) -> None:
        self.assertEqual(g.unresolved_placeholders(), ())
        self.assertTrue(g.r255_metrics_are_complete())
        live = g.mapping(g.R255_PINS["LIVE"], "test r255 LIVE")
        ack = g.mapping(g.R255_PINS["ACK"], "test r255 ACK")
        checkpoint = g.mapping(g.R255_PINS["checkpoint"], "test checkpoint")
        self.assertEqual(
            (live["prefix_bytes"], live["prefix_lines"], live["receipt_count"]),
            (401853, 257, 256),
        )
        self.assertEqual(
            live["prefix_sha256"],
            "1fc7711f5cf9485db1ffb1a744892316685f0d7f7d1315f340b5fa3255ab238e",
        )
        self.assertEqual(
            (ack["prefix_bytes"], ack["prefix_lines"]),
            (164132, 256),
        )
        self.assertEqual(ack["selector_generation_after_255"], 1954)
        self.assertEqual(
            (checkpoint["projection_bytes"], checkpoint["attempt_count_covered"]),
            (460442, 256),
        )
        invariant = g.validate_natural_r255_pin_invariants()
        self.assertTrue(invariant["natural_r255_pins_complete"])
        self.assertTrue(invariant["later_appends_ignored"])

    def test_status_is_pure_in_memory_and_nonmutating(self) -> None:
        with (
            mock.patch.object(
                g.os,
                "open",
                side_effect=AssertionError("status opened a file"),
            ),
            mock.patch.object(
                g.os,
                "pread",
                side_effect=AssertionError("status used pread"),
            ),
            mock.patch.object(
                g.subprocess,
                "run",
                side_effect=AssertionError("status spawned a process"),
            ),
        ):
            status = g.status_document()
        self.assertEqual(
            status["state"],
            (
                "SEALED_NATURAL_R255_FIXED_FALLBACK"
                if g.RESULT.exists()
                else "READY_TO_SEAL_NATURAL_R255_FIXED_FALLBACK"
            ),
        )
        self.assertEqual(status["fixed_fallback_sequence"], 255)
        self.assertEqual(
            status["unresolved_future_parent_count"],
            len(g.unresolved_future_parent_placeholders()),
        )
        self.assertEqual(
            status["unresolved_r255_count"], len(g.unresolved_placeholders())
        )
        self.assertEqual(
            status["unresolved_total_count"],
            len(g.unresolved_future_parent_placeholders())
            + len(g.unresolved_placeholders()),
        )
        self.assertTrue(status["committed_final_parent_is_O1C0188_r247"])
        self.assertTrue(status["natural_r255_pins_complete"])
        self.assertTrue(status["natural_r255_bounded_validation_available"])
        self.assertEqual(status["unresolved_r255_count"], 0)
        self.assertEqual(
            status["unresolved_total_count"], status["unresolved_future_parent_count"]
        )
        self.assertEqual(status["result_exists"], g.RESULT.exists())
        self.assertFalse(status["LIVE_ACK_checkpoint_PID_or_process_access_by_status"])

    def test_missing_parent_pin_still_fails_before_all_IO(self) -> None:
        result_existed_before = g.RESULT.exists()
        with mock.patch.dict(
            g.FUTURE_PARENT_O1C0188_PINS,
            {"source_commit": g.UNSEALABLE},
        ):
            with (
                mock.patch.object(
                    g.os,
                    "open",
                    side_effect=AssertionError("unsealable path opened a file"),
                ),
                mock.patch.object(
                    g.os,
                    "pread",
                    side_effect=AssertionError("unsealable path used pread"),
                ),
                mock.patch.object(
                    g.subprocess,
                    "run",
                    side_effect=AssertionError("unsealable path spawned a process"),
                ),
            ):
                with self.assertRaisesRegex(
                    g.UnsealablePlaceholder,
                    "1 O1C-0188 r247 parent fields unresolved",
                ):
                    g.build_capsule()
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
        self.assertEqual(g.RESULT.exists(), result_existed_before)

    def test_provisional_six_call_fixture_and_future_ten_call_gate(self) -> None:
        self.assertEqual(
            g.PROVISIONAL_ANCESTOR_PREAD_FIXTURE,
            (
                ("LIVE", 301543, 0),
                ("ACK", 123044, 0),
                ("LIVE", 314079, 0),
                ("ACK", 128180, 0),
                ("LIVE", 351687, 0),
                ("ACK", 143588, 0),
            ),
        )
        contract = g.pread_contract_document()
        ancestor = g.mapping(
            contract["provisional_O1C0187_ancestor_regeneration"],
            "test provisional ancestor accounting",
        )
        future_parent = g.mapping(
            contract["future_O1C0188_parent_layer"],
            "test future parent layer accounting",
        )
        future_parent_full = g.mapping(
            contract["future_O1C0188_parent_full_regeneration"],
            "test future parent full accounting",
        )
        current = g.mapping(
            contract["current_O1C0189_layer"], "test current accounting"
        )
        full = g.mapping(contract["full_O1C0189_regeneration"], "test full accounting")
        ancestor_live = g.mapping(ancestor.get("LIVE"), "test ancestor LIVE")
        ancestor_ack = g.mapping(ancestor.get("ACK"), "test ancestor ACK")
        future_parent_live = g.mapping(
            future_parent.get("LIVE"), "test future parent LIVE"
        )
        future_parent_ack = g.mapping(
            future_parent.get("ACK"), "test future parent ACK"
        )
        current_live = g.mapping(current.get("LIVE"), "test current LIVE")
        current_ack = g.mapping(current.get("ACK"), "test current ACK")
        full_live = g.mapping(full.get("LIVE"), "test full LIVE")
        full_ack = g.mapping(full.get("ACK"), "test full ACK")
        self.assertEqual(ancestor.get("calls"), 6)
        self.assertEqual(ancestor_live, {"calls": 3, "bytes": 967309})
        self.assertEqual(ancestor_ack, {"calls": 3, "bytes": 394812})
        self.assertEqual(ancestor.get("combined_bytes"), 1362121)
        self.assertEqual(future_parent.get("calls"), 2)
        self.assertEqual(future_parent_live.get("bytes"), 389301)
        self.assertEqual(future_parent_ack.get("bytes"), 158996)
        self.assertEqual(future_parent_full.get("calls"), 8)
        self.assertEqual(current.get("calls"), 2)
        self.assertEqual(current_live, {"calls": 1, "bytes": 401853})
        self.assertEqual(current_ack, {"calls": 1, "bytes": 164132})
        self.assertEqual(current.get("combined_bytes"), 565985)
        self.assertEqual(full.get("calls"), 10)
        self.assertEqual(full_live, {"calls": 5, "bytes": 1758463})
        self.assertEqual(full_ack, {"calls": 5, "bytes": 717940})
        self.assertEqual(full.get("combined_bytes"), 2476403)
        self.assertEqual(len(g.expected_full_pread_calls()), 10)

    def test_adjacent_double_GREEN_branch_matches_predeclared_policy(self) -> None:
        policy = g.R255_ADJACENT_DOUBLE_GREEN_POLICY
        self.assertEqual(policy["fixed_adjacent_blocks"], ["240..247", "248..255"])
        self.assertEqual(policy["baseline"], "receipts 0..7")
        self.assertEqual(policy["window_size"], 8)
        self.assertEqual(
            policy["metric_source"],
            "exact block medians relative to exact baseline medians",
        )
        all_true = [True, True, True, True]
        self.assertEqual(
            policy["positive_condition"],
            {
                "block_240_247": all_true,
                "block_248_255": all_true,
            },
        )
        self.assertEqual(
            policy["positive_classification"],
            "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
        )
        self.assertEqual(
            policy["fallback_classification"],
            "NOT_DOUBLE_GREEN_AT_R255_INCONCLUSIVE",
        )
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])
        self.assertFalse(policy["stop_switch_or_recovery_authorized"])
        event = g.mapping(g.R255_PINS["event"], "test r255 event pins")
        self.assertTrue(event["block_240_247_all_guards_true"])
        self.assertTrue(event["block_248_255_all_guards_true"])
        self.assertEqual(
            event["adjacent_double_GREEN_branch"],
            "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
        )
        self.assertTrue(event["productive_compounding_breadcrumb"])
        self.assertTrue(event["same_PID_continues_absent_native_terminal"])
        self.assertFalse(event["terminal_or_SAT_observed"])
        self.assertFalse(event["new_K_maximum_observed"])
        self.assertTrue(event["fixed_fallback_fires"])
        self.assertEqual(event["next_fixed_fallback_sequence"], 287)

    def test_natural_r255_sources_validate_with_only_two_bounded_preads(self) -> None:
        real_open = os.open
        real_pread = os.pread
        descriptor_paths: dict[int, Path] = {}
        observed: list[tuple[Path, int, int]] = []

        def tracked_open(path: Any, *args: Any, **kwargs: Any) -> int:
            descriptor = real_open(path, *args, **kwargs)
            descriptor_paths[descriptor] = Path(os.fsdecode(path)).resolve()
            return descriptor

        def tracked_pread(descriptor: int, size: int, offset: int) -> bytes:
            path = descriptor_paths.get(descriptor)
            if path is None:
                raise AssertionError("pread descriptor has no observed path")
            observed.append((path, size, offset))
            return real_pread(descriptor, size, offset)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(g.os, "pread", side_effect=tracked_pread),
        ):
            result = g.validate_natural_r255_bounded_sources()
        self.assertEqual(
            observed,
            [
                (g.LIVE.resolve(), 401853, 0),
                (g.ACKS.resolve(), 164132, 0),
            ],
        )
        self.assertEqual(result["bounded_validation"], "PASS")
        self.assertEqual(result["native_pid"], 42472)
        self.assertEqual(result["r255_observed_selector_generation"], 1953)
        self.assertEqual(result["ACK255_selector_generation"], 1954)
        self.assertEqual(
            result["adjacent_double_GREEN_branch"],
            "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
        )

    def test_checkpoint_projection_ignores_everything_after_attempt255(self) -> None:
        prefix = g.bounded_regular_prefix(
            g.CHECKPOINT,
            g.CHECKPOINT_R255_PREFIX_READ_LIMIT,
            "test checkpoint bounded prefix",
            require_0444=True,
        )
        checkpoint_header = g.checkpoint_header_from_bounded_source(
            g.CHECKPOINT,
            prefix,
        )
        clean_projection, clean_attempts = g.checkpoint_r255_projection_from_prefix(
            prefix,
            checkpoint_header,
        )
        post_r255 = prefix.find(b'{"attempt_index":256')
        self.assertGreater(post_r255, 0)
        malformed_tail_projection, malformed_tail_attempts = (
            g.checkpoint_r255_projection_from_prefix(
                prefix[:post_r255] + b'BROKEN_POST_R255_TAIL{["unterminated"',
                checkpoint_header,
            )
        )
        self.assertLessEqual(len(prefix), g.CHECKPOINT_R255_PREFIX_READ_LIMIT)
        self.assertEqual(malformed_tail_projection, clean_projection)
        self.assertEqual(malformed_tail_attempts, clean_attempts)
        self.assertEqual(len(clean_attempts), 256)

    def test_checkpoint_invariant_header_mutations_fail_closed(self) -> None:
        prefix = g.bounded_regular_prefix(
            g.CHECKPOINT,
            g.CHECKPOINT_R255_PREFIX_READ_LIMIT,
            "test checkpoint bounded prefix",
            require_0444=True,
        )
        checkpoint_header = g.checkpoint_header_from_bounded_source(
            g.CHECKPOINT,
            prefix,
        )
        mutations = {
            "schema": "mutated-checkpoint-schema",
            "native_pid": 42473,
            "selector_order_sha256": "0" * 64,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                mutated = dict(checkpoint_header)
                mutated[field] = value
                with self.assertRaises(g.CheckpointError):
                    g.checkpoint_r255_projection_from_prefix(prefix, mutated)

    def test_checkpoint_dynamic_current_header_does_not_change_projection(
        self,
    ) -> None:
        prefix = g.bounded_regular_prefix(
            g.CHECKPOINT,
            g.CHECKPOINT_R255_PREFIX_READ_LIMIT,
            "test checkpoint bounded prefix",
            require_0444=True,
        )
        checkpoint_header = g.checkpoint_header_from_bounded_source(
            g.CHECKPOINT,
            prefix,
        )
        clean_projection, clean_attempts = g.checkpoint_r255_projection_from_prefix(
            prefix,
            checkpoint_header,
        )

        marker = b'"attempts":['
        marker_at = prefix.find(marker)
        self.assertGreater(marker_at, 0)
        dynamic_prefix_header = g.strict_json(
            prefix[:marker_at] + b'"attempts":[]}',
            "test dynamic checkpoint prefix header",
        )
        dynamic_prefix_header.update(
            {
                "active_generation": 91,
                "active_mask_hex": "dynamic-current-mask",
                "attempt_count": 999_999,
            }
        )
        encoded_dynamic_header = json.dumps(
            dynamic_prefix_header,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        self.assertTrue(encoded_dynamic_header.endswith(b"[]}"))
        dynamic_prefix = encoded_dynamic_header[:-2] + prefix[marker_at + len(marker) :]
        dynamic_current_header = {
            **checkpoint_header,
            "active_generation": 91,
            "active_mask_hex": "dynamic-current-mask",
            "attempt_count": 999_999,
            "normalizer_state": {"dynamic": True},
            "selector_generation": 999_999,
            "terminal": {"dynamic": True},
            "updated_at": "2099-01-01T00:00:00+00:00",
        }
        dynamic_projection, dynamic_attempts = g.checkpoint_r255_projection_from_prefix(
            dynamic_prefix,
            dynamic_current_header,
        )
        self.assertEqual(dynamic_projection, clean_projection)
        self.assertEqual(dynamic_attempts, clean_attempts)

    def test_structural_green_uses_unpenalized_score(self) -> None:
        baseline_receipt = {
            "delta_propagations": 100,
            "delta_conflicts": 1,
            "delta_decisions": 4,
            "wall_microseconds": 100,
            "observed_selector_generation": 1,
        }
        contended_receipt = {
            "delta_propagations": 200,
            "delta_conflicts": 1,
            "delta_decisions": 2,
            "wall_microseconds": 400,
            "observed_selector_generation": 2,
        }
        receipts = [dict(baseline_receipt) for _ in range(8)] + [
            dict(contended_receipt) for _ in range(8)
        ]
        document, exact = g.score_document(
            receipts,
            8,
            g.raw_window_medians(receipts, 0),
        )
        self.assertEqual(exact["guards"], [False, True, True, False])
        self.assertFalse(document["qualifies"])
        self.assertTrue(document["structural_green"])
        self.assertEqual(document["routing_state"], "STRUCTURAL_GREEN_COST_CONTENDED")

    def test_parent_blob_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0188_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0188_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_o1c0188_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_o1c0188_git_identity(capsule, generator + b"x")

    def test_final_capsule_contract(self) -> None:
        capsule = g.build_capsule()
        resources = g.mapping(capsule["timing_and_resources"], "test final resources")
        claims = g.mapping(capsule["claim_boundary"], "test final claims")
        decision = g.mapping(capsule["decision"], "test final decision")
        self.assertEqual(capsule["schema"], g.SCHEMA)
        self.assertEqual(
            capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R255_FIXED_FALLBACK",
        )
        self.assertEqual(resources["full_regeneration_pread_calls"], 10)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 1758463)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 717940)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 2476403)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 1120)
        projection_boundary = g.mapping(
            claims["checkpoint_frozen_projection_boundary"],
            "test checkpoint projection boundary",
        )
        self.assertFalse(projection_boundary["current_active_generation_required"])
        self.assertFalse(projection_boundary["later_attempts_projected"])
        self.assertEqual(projection_boundary["projection_active_generation"], 0)
        self.assertTrue(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])

    def test_atomic_fixture_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "offline-fixture.json"
            payload = json.dumps({"offline": True}, sort_keys=True).encode() + b"\n"
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)


@unittest.skipUnless(
    g.future_parent_pins_are_complete() and g.r255_metrics_are_complete(),
    "activates only after O1C0188 r247 parent and natural r255 pins are supplied",
)
class FutureO1C0189NaturalR255InstrumentationTest(unittest.TestCase):
    def test_full_build_observes_exact_ten_path_size_offset_preads(self) -> None:
        real_open = os.open
        real_pread = os.pread
        descriptor_paths: dict[int, Path] = {}
        observed: list[tuple[Path, int, int]] = []

        def tracked_open(path: Any, *args: Any, **kwargs: Any) -> int:
            descriptor = real_open(path, *args, **kwargs)
            descriptor_paths[descriptor] = Path(os.fsdecode(path)).resolve()
            return descriptor

        def tracked_pread(descriptor: int, size: int, offset: int) -> bytes:
            path = descriptor_paths.get(descriptor)
            if path is None:
                raise AssertionError("pread descriptor has no observed path")
            observed.append((path, size, offset))
            return real_pread(descriptor, size, offset)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(g.os, "pread", side_effect=tracked_pread),
        ):
            g.build_capsule()
        self.assertEqual(observed, list(g.expected_full_pread_calls()))


if __name__ == "__main__":
    unittest.main()
