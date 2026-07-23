#!/usr/bin/env python3
"""Fail-closed tests for the O1C0232 causal-persistence package."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Mapping

import generate_capsule as target
import materialize_sealed as materializer


def clone_bundle(bundle: Mapping[str, bytes]) -> dict[str, bytes]:
    return dict(bundle)


def mutated_jsonl(
    raw: bytes,
    row_index: int,
    field: str,
    value: object,
) -> bytes:
    rows = raw.splitlines(keepends=True)
    row = target.strict_json(rows[row_index], f"test row {row_index}")
    row[field] = value
    rows[row_index] = target.canonical_compact(row) + b"\n"
    return b"".join(rows)


class CapsuleTests(unittest.TestCase):
    bundle: dict[str, bytes]
    capsule_raw: bytes

    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = target.frozen_bundle()
        cls.capsule_raw = target.read_regular(
            target.CAPSULE,
            "test capsule",
            allowed_modes=(target.SEALED_MODE,),
        )

    def test_deterministic_capsule_regeneration(self) -> None:
        first = target.canonical_pretty(target.build_capsule(self.bundle))
        second = target.canonical_pretty(target.build_capsule(self.bundle))
        self.assertEqual(first, second)
        self.assertEqual(first, self.capsule_raw)
        self.assertEqual(
            target.canonical_pretty(target.strict_json(first, "capsule")),
            first,
        )

    def test_every_evidence_artifact_is_exact_and_0444(self) -> None:
        self.assertEqual(len(target.EVIDENCE_SPECS), len(self.bundle))
        identities: set[tuple[int, int]] = set()
        for spec in target.EVIDENCE_SPECS:
            raw = self.bundle[spec.name]
            metadata = spec.frozen.lstat()
            self.assertEqual(len(raw), spec.size)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), spec.sha256)
            self.assertEqual(stat.S_IMODE(metadata.st_mode), target.SEALED_MODE)
            self.assertFalse(spec.frozen.is_symlink())
            identity = (metadata.st_dev, metadata.st_ino)
            self.assertNotIn(identity, identities)
            identities.add(identity)
        self.assertEqual(
            stat.S_IMODE(target.CAPSULE.lstat().st_mode),
            target.SEALED_MODE,
        )

    def test_any_artifact_corruption_fails_closed(self) -> None:
        for spec in target.EVIDENCE_SPECS:
            with self.subTest(artifact=spec.name):
                corrupted = clone_bundle(self.bundle)
                raw = corrupted[spec.name]
                corrupted[spec.name] = bytes([raw[0] ^ 1]) + raw[1:] if raw else b"x"
                with self.assertRaisesRegex(
                    target.CapsuleError,
                    "evidence bytes differ",
                ):
                    target.audit_bundle(corrupted)

    def test_exact_primary_classification_and_claim_boundary(self) -> None:
        capsule = target.build_capsule(self.bundle)
        primary = target.mapping(capsule["primary_endpoint"], "primary")
        persistence = target.mapping(
            capsule["persistence_extension"],
            "persistence",
        )
        claim = target.mapping(capsule["claim_boundary"], "claim")
        fixed = target.mapping(primary["predeclared_fixed_block"], "fixed")
        self.assertEqual(capsule["classification"], target.CLASSIFICATION)
        self.assertEqual(
            primary["classification"],
            target.PRIMARY_CLASSIFICATION,
        )
        self.assertEqual(fixed["result"], target.PRIMARY_CLASSIFICATION)
        self.assertEqual(persistence["classification"], target.CLASSIFICATION)
        self.assertEqual(persistence["role"], "PROSPECTIVE_PERSISTENCE_ONLY")
        self.assertFalse(persistence["second_primary_endpoint"])
        self.assertFalse(persistence["primary_endpoint_replaced_or_reselected"])
        self.assertFalse(persistence["generalization_test"])
        self.assertTrue(claim["structural_C_D_P_causal_only"])
        self.assertFalse(claim["wall_microseconds_causal"])
        self.assertFalse(claim["new_exact_core_claimed"])
        self.assertFalse(claim["new_model_claimed"])
        self.assertFalse(claim["key_recovery_claimed"])
        self.assertFalse(claim["bit_recovery_claimed"])
        self.assertTrue(
            claim["prospective_exact_run_persistence_observed_through_r223"]
        )
        self.assertFalse(claim["second_primary_endpoint_claimed"])
        self.assertFalse(claim["generalization_beyond_exact_fixed_block_claimed"])

    def test_prehistory_gate_is_exactly_3840_of_3840(self) -> None:
        audit = target.audit_bundle(self.bundle)
        gate = target.mapping(audit["prehistory_identity"], "prehistory")
        self.assertEqual(gate["field_count"], 20)
        self.assertEqual(gate["comparison_count"], 3_840)
        self.assertEqual(gate["result"], "PASS_3840_OF_3840")
        self.assertEqual(gate["mismatches"], [])
        self.assertEqual(gate["fields"], list(target.IDENTITY_FIELDS))

    def test_prehistory_identity_mutation_is_rejected(self) -> None:
        treatment, _ = target.strict_jsonl(
            self.bundle["treatment_live"],
            "treatment",
            expected_rows=target.ATTEMPT_COUNT + 1,
            canonical_rows=False,
        )
        control, _ = target.strict_jsonl(
            self.bundle["control_live"],
            "control",
            expected_rows=target.ATTEMPT_COUNT + 1,
            canonical_rows=False,
        )
        treatment_receipts = list(treatment[1:])
        changed = dict(treatment_receipts[191])
        changed["delta_decisions"] = int(changed["delta_decisions"]) + 1
        treatment_receipts[191] = changed
        with self.assertRaisesRegex(target.CapsuleError, "identity gate"):
            target.validate_prehistory_identity(
                treatment_receipts,
                control[1:],
            )

    def test_r192_actuator_gate_is_exactly_12_of_12(self) -> None:
        audit = target.audit_bundle(self.bundle)
        gate = target.mapping(audit["actuator_gate"], "actuator gate")
        checks = target.sequence(gate["checks"], "actuator checks")
        self.assertEqual(gate["check_count"], 12)
        self.assertEqual(gate["passed_count"], 12)
        self.assertEqual(gate["result"], "PASS_12_OF_12")
        self.assertTrue(
            all(
                target.mapping(check, "actuator check").get("passed") is True
                for check in checks
            )
        )

    def test_wrong_r192_receipt_actuator_fails_closed(self) -> None:
        live, _ = target.strict_jsonl(
            self.bundle["treatment_live"],
            "treatment primary LIVE",
            expected_rows=target.ATTEMPT_COUNT + 1,
            canonical_rows=False,
        )
        changed = dict(target.mapping(live[193], "r192"))
        changed["assumption_order_source"] = "natural-feed"
        with self.assertRaisesRegex(
            target.CapsuleError,
            "assumption actuator",
        ):
            target.validate_treatment_actuator(changed, target.CROSSOVER_SEQUENCE)

    def test_wrong_nested_r192_actuator_fails_closed(self) -> None:
        projection = target.strict_json(
            self.bundle["treatment_checkpoint_projection"],
            "checkpoint",
        )
        attempts = target.sequence(projection["attempts"], "attempts")
        attempt = dict(target.mapping(attempts[192], "attempt 192"))
        ingest = dict(target.mapping(attempt["controller_ingest"], "controller ingest"))
        actuator = dict(
            target.mapping(ingest["assumption_actuator"], "assumption actuator")
        )
        actuator["assumption_order_sha256"] = target.NATURAL_ORDER_SHA256
        ingest["assumption_actuator"] = actuator
        attempt["controller_ingest"] = ingest
        attempts[192] = attempt
        projection["attempts"] = attempts
        corrupted = clone_bundle(self.bundle)
        corrupted["treatment_checkpoint_projection"] = target.canonical_compact(
            projection
        )
        with self.assertRaisesRegex(
            target.CapsuleError,
            "nested actuator",
        ):
            target.audit_bundle(corrupted, enforce_seals=False)

    def test_primary_score_and_totals_are_exact(self) -> None:
        audit = target.audit_bundle(self.bundle)
        scores = target.mapping(audit["scores"], "scores")
        treatment = scores["treatment"]
        self.assertIsInstance(treatment, target.WindowScore)
        assert isinstance(treatment, target.WindowScore)
        self.assertEqual(float(treatment.rp), 1.6438845170160234)
        self.assertEqual(float(treatment.rd), 3.75105252396956)
        self.assertEqual(float(treatment.rw), 0.8054965400330415)
        self.assertEqual(treatment.k, 2.4832030055288343)
        self.assertEqual(treatment.routing_state, "GREEN")
        self.assertEqual(scores["treatment_totals"], target.TREATMENT_TOTALS)
        self.assertEqual(scores["control_totals"], target.CONTROL_TOTALS)
        self.assertEqual(scores["deltas"], target.EXPECTED_DELTAS)

    def test_persistence_scores_are_exact_and_no_lf(self) -> None:
        audit = target.audit_bundle(self.bundle)
        persistence = target.mapping(
            audit["persistence_scores"],
            "persistence scores",
        )
        blocks = target.mapping(persistence["blocks"], "persistence blocks")
        for start in target.PERSISTENCE_BLOCK_STARTS:
            key = f"r{start}_r{start + target.BLOCK_SIZE - 1}"
            block = target.mapping(blocks[key], key)
            expected = target.PERSISTENCE_EXPECTED[start]
            for arm in ("treatment", "control"):
                score = block[arm]
                self.assertIsInstance(score, target.WindowScore)
                assert isinstance(score, target.WindowScore)
                document_raw = block[f"{arm}_document_raw"]
                self.assertIsInstance(document_raw, bytes)
                assert isinstance(document_raw, bytes)
                self.assertFalse(document_raw.endswith(b"\n"))
                self.assertEqual(len(document_raw), expected[arm]["document_bytes"])
                self.assertEqual(
                    hashlib.sha256(document_raw).hexdigest(),
                    expected[arm]["document_sha256"],
                )
                self.assertEqual(score.routing_state, expected[arm]["routing_state"])
                self.assertEqual(score.k, expected[arm]["K"])
            self.assertEqual(block["deltas"], expected["deltas"])
        self.assertEqual(
            persistence["aggregate"],
            target.PERSISTENCE_EXTENSION_TOTALS,
        )
        self.assertEqual(persistence["treatment_consecutive_green_block_count"], 4)
        self.assertEqual(persistence["treatment_extension_green_block_count"], 3)
        self.assertFalse(persistence["new_K_maximum_in_extension"])
        self.assertEqual(persistence["primary_K"], 2.4832030055288343)
        self.assertEqual(persistence["extension_K_max"], 2.446983192012691)

    def test_persistence_score_corruption_fails_closed(self) -> None:
        audit = target.audit_bundle(self.bundle)
        treatment = list(
            target.sequence(audit["treatment_receipts"], "treatment receipts")
        )
        control = target.sequence(audit["control_receipts"], "control receipts")
        scores = target.mapping(audit["scores"], "primary scores")
        changed = dict(target.mapping(treatment[223], "r223"))
        changed["delta_propagations"] = int(changed["delta_propagations"]) + 1
        treatment[223] = changed
        with self.assertRaisesRegex(target.CapsuleError, "persistence score|totals"):
            target.validate_persistence_scores(treatment, control, scores)

    def test_score_corruption_fails_closed(self) -> None:
        audit = target.audit_bundle(self.bundle)
        treatment = list(
            target.sequence(audit["treatment_receipts"], "treatment receipts")
        )
        control = target.sequence(audit["control_receipts"], "control receipts")
        changed = dict(target.mapping(treatment[199], "r199"))
        changed["delta_propagations"] = int(changed["delta_propagations"]) + 1
        treatment[199] = changed
        with self.assertRaisesRegex(target.CapsuleError, "score gate|totals"):
            target.validate_scores(treatment, control)

    def test_checkpoint_projection_and_cp203_labels_are_fail_closed(self) -> None:
        audit = target.audit_bundle(self.bundle)
        attempts = target.sequence(audit["treatment_attempts"], "attempts")
        target.validate_cp203_physical_prefix(
            self.bundle["treatment_cp203_physical_prefix"],
            attempts,
        )
        changed = bytearray(self.bundle["treatment_cp203_physical_prefix"])
        changed[17] ^= 1
        with self.assertRaisesRegex(target.CapsuleError, "physical prefix"):
            target.validate_cp203_physical_prefix(bytes(changed), attempts)
        capsule = target.build_capsule(self.bundle)
        bounded = target.mapping(capsule["bounded_provenance"], "bounded")
        checkpoint = target.mapping(
            bounded["treatment_checkpoint"],
            "checkpoint",
        )
        physical = target.mapping(
            checkpoint["auxiliary_CP203_physical_prefix_through_r199"],
            "physical",
        )
        self.assertEqual(physical["outer_attempt_count_in_raw_preamble"], 203)
        self.assertFalse(physical["historical_CP200_image"])
        self.assertFalse(physical["complete_JSON_document"])

    def test_cp224_projection_full_capture_and_prefix_are_exact(self) -> None:
        audit = target.audit_bundle(self.bundle)
        attempts = target.sequence(audit["treatment_attempts_224"], "attempts")
        self.assertEqual(len(attempts), target.FINAL_ATTEMPT_COUNT)
        target.validate_cp224_physical_prefix(
            self.bundle["treatment_cp224_physical_prefix"],
            attempts,
        )
        full = target.validate_treatment_checkpoint_full_224(
            self.bundle["treatment_checkpoint_full_224"],
            attempts,
        )
        self.assertEqual(full["attempt_count"], target.FINAL_ATTEMPT_COUNT)
        self.assertEqual(full["recorded_at"], target.TREATMENT_CP224_RECORDED_AT)
        self.assertIsNone(full["terminal"])
        self.assertEqual(
            target.canonical_compact(full) + b"\n",
            self.bundle["treatment_checkpoint_full_224"],
        )
        changed = bytearray(self.bundle["treatment_checkpoint_full_224"])
        changed[-2] ^= 1
        with self.assertRaises(target.CapsuleError):
            target.validate_treatment_checkpoint_full_224(bytes(changed), attempts)

    def test_physical_lf_pins_cover_r191_r192_r199(self) -> None:
        for sequence_index in (191, 192, 199):
            treatment = target.TREATMENT_LINE_HASHES[sequence_index]
            control = target.CONTROL_LINE_HASHES[sequence_index]
            self.assertEqual(len(str(treatment["receipt_sha256"])), 64)
            self.assertEqual(len(str(treatment["ack_sha256"])), 64)
            self.assertEqual(len(str(control["receipt_sha256"])), 64)
            self.assertEqual(len(str(control["ack_sha256"])), 64)

    def test_physical_lf_pins_cover_persistence_boundaries(self) -> None:
        for sequence_index in (200, 207, 215, 223):
            treatment = target.TREATMENT_PERSISTENCE_LINE_HASHES[sequence_index]
            self.assertEqual(treatment["receipt_bytes"], 1_711)
            self.assertEqual(treatment["ack_bytes"], 518)
            self.assertEqual(len(str(treatment["receipt_sha256"])), 64)
            self.assertEqual(len(str(treatment["ack_sha256"])), 64)

    def test_final_full_prefix_seals_are_exact(self) -> None:
        payloads = target.validate_final_prefix_seals(self.bundle)
        self.assertEqual(set(payloads), set(target.FINAL_PREFIX_SEALS))
        for name, pins in target.FINAL_PREFIX_SEALS.items():
            payload = payloads[name]
            self.assertEqual(len(payload), pins["bytes"])
            self.assertEqual(len(payload.splitlines()), pins["lines"])
            self.assertEqual(hashlib.sha256(payload).hexdigest(), pins["sha256"])

    def test_final_suffix_corruption_fails_closed_without_inventory_seals(self) -> None:
        corrupted = clone_bundle(self.bundle)
        corrupted["treatment_live_suffix"] = mutated_jsonl(
            corrupted["treatment_live_suffix"],
            23,
            "delta_propagations",
            1,
        )
        with self.assertRaisesRegex(target.CapsuleError, "full-prefix seal"):
            target.audit_bundle(corrupted, enforce_seals=False)

    def test_atomic_writer_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-atomic-",
            dir=target.HERE,
        ) as temporary:
            path = Path(temporary) / "sealed.bin"
            target.atomic_write_no_replace(path, b"sealed")
            self.assertEqual(path.read_bytes(), b"sealed")
            self.assertEqual(
                stat.S_IMODE(path.lstat().st_mode),
                target.SEALED_MODE,
            )
            with self.assertRaises(FileExistsError):
                target.write_bundle_no_replace([(path, b"replacement")])
            self.assertEqual(path.read_bytes(), b"sealed")

    def test_atomic_bundle_rejects_duplicate_output_paths(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-duplicate-",
            dir=target.HERE,
        ) as temporary:
            path = Path(temporary) / "same"
            with self.assertRaisesRegex(target.CapsuleError, "duplicate"):
                target.write_bundle_no_replace([(path, b"first"), (path, b"second")])
            self.assertFalse(path.exists())

    def test_status_does_not_read_runtime_or_process_state(self) -> None:
        status = target.status_document()
        self.assertFalse(status["source_runtime_modified_or_process_inspected"])
        self.assertTrue(status["write_requires_exact_bounded_source_seals"])


class MaterializerTests(unittest.TestCase):
    def artifact(
        self,
        path: Path,
        payload: bytes,
    ) -> materializer.SealedArtifact:
        return materializer.SealedArtifact(
            path,
            len(payload),
            hashlib.sha256(payload).hexdigest(),
        )

    def test_materializer_accepts_0644_then_seals_0444(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-materialize-",
            dir=target.HERE,
        ) as temporary:
            root = Path(temporary)
            first = root / "first"
            second = root / "second"
            first.write_bytes(b"alpha")
            second.write_bytes(b"beta")
            first.chmod(materializer.GIT_MODE)
            second.chmod(materializer.GIT_MODE)
            materializer.materialize(
                (
                    self.artifact(first, b"alpha"),
                    self.artifact(second, b"beta"),
                )
            )
            self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(second.stat().st_mode), 0o444)

    def test_materializer_rejects_corruption_and_restores_modes(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-corrupt-",
            dir=target.HERE,
        ) as temporary:
            root = Path(temporary)
            first = root / "first"
            second = root / "second"
            first.write_bytes(b"alpha")
            second.write_bytes(b"corrupt")
            first.chmod(materializer.GIT_MODE)
            second.chmod(materializer.GIT_MODE)
            artifacts = (
                self.artifact(first, b"alpha"),
                self.artifact(second, b"expected"),
            )
            with self.assertRaisesRegex(
                materializer.MaterializationError,
                "bytes|SHA-256",
            ):
                materializer.materialize(artifacts)
            self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(second.stat().st_mode), 0o644)

    def test_materializer_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-symlink-",
            dir=target.HERE,
        ) as temporary:
            root = Path(temporary)
            actual = root / "actual"
            link = root / "link"
            actual.write_bytes(b"value")
            link.symlink_to(actual)
            with self.assertRaises(materializer.MaterializationError):
                materializer.materialize((self.artifact(link, b"value"),))

    def test_materializer_rejects_hardlink_alias(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-hardlink-",
            dir=target.HERE,
        ) as temporary:
            root = Path(temporary)
            first = root / "first"
            second = root / "second"
            first.write_bytes(b"value")
            os.link(first, second)
            artifact = self.artifact(first, b"value")
            with self.assertRaisesRegex(
                materializer.MaterializationError,
                "hard-link alias",
            ):
                materializer.materialize(
                    (
                        artifact,
                        materializer.SealedArtifact(
                            second,
                            artifact.size,
                            artifact.sha256,
                        ),
                    )
                )

    def test_materializer_rejects_duplicate_path(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0232-materializer-duplicate-",
            dir=target.HERE,
        ) as temporary:
            path = Path(temporary) / "same"
            path.write_bytes(b"value")
            artifact = self.artifact(path, b"value")
            with self.assertRaisesRegex(
                materializer.MaterializationError,
                "duplicate artifact path",
            ):
                materializer.materialize((artifact, artifact))


if __name__ == "__main__":
    unittest.main()
