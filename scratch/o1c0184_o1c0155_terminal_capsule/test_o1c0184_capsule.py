from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import generate_capsule as gen
import materialize_sealed as materializer


def evidence_bytes(frozen: Path, live: Path) -> bytes:
    source = frozen if frozen.exists() else live
    return gen.read_regular(source)


class EvidenceValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.transcript_raw = evidence_bytes(gen.FROZEN_TRANSCRIPT, gen.LIVE_TRANSCRIPT)
        self.result_raw = evidence_bytes(gen.FROZEN_RESULT, gen.LIVE_RESULT)

    def test_exact_terminal_evidence_contract(self) -> None:
        summary, q488 = gen.validate_transcript(self.transcript_raw)
        result = gen.validate_result(self.result_raw, q488)
        self.assertEqual(summary["line_count"], 491)
        self.assertEqual(summary["query_count"], 489)
        self.assertTrue(result["last_query_equals_transcript_q488"])

    def test_q0_is_exact_unaccepted_m244_core_feed(self) -> None:
        summary, _ = gen.validate_transcript(self.transcript_raw)
        self.assertEqual(
            summary["q0_exact_m244"],
            {
                "accepted": False,
                "mask_hex": gen.M244_MASK_HEX,
                "status": 20,
                "width": 244,
            },
        )

    def test_footer_and_status_partition_are_exact(self) -> None:
        summary, _ = gen.validate_transcript(self.transcript_raw)
        self.assertEqual(summary["status_counts"], {"0": 488, "10": 0, "20": 1})
        footer = summary["footer"]
        self.assertIsInstance(footer, dict)
        assert isinstance(footer, dict)
        self.assertEqual(footer["accepted_shrink_count"], 0)
        self.assertEqual(footer["final_width"], 244)
        self.assertEqual(footer["total_conflicts"], 1_999_165)
        self.assertEqual(footer["total_decisions"], 3_994_677)
        self.assertEqual(footer["total_propagations"], 191_460_476_799)
        self.assertEqual(footer["peak_rss_bytes"], 816_660_480)

    def test_q062_prefix_pin_matches_committed_milestone(self) -> None:
        prefix = b"".join(self.transcript_raw.splitlines(keepends=True)[:64])
        self.assertEqual(len(prefix), gen.Q062_PREFIX_BYTES)
        self.assertEqual(gen.sha256_bytes(prefix), gen.Q062_PREFIX_SHA256)

    def test_single_byte_mutation_is_rejected(self) -> None:
        mutated = bytearray(self.transcript_raw)
        mutated[100] ^= 1
        with self.assertRaises(gen.VerificationError):
            gen.validate_transcript(bytes(mutated))

    def test_truncation_is_rejected(self) -> None:
        with self.assertRaises(gen.VerificationError):
            gen.validate_transcript(self.transcript_raw[:-1])
        with self.assertRaises(gen.VerificationError):
            gen.validate_result(self.result_raw[:-1], {})

    def test_result_mutation_is_rejected(self) -> None:
        mutated = bytearray(self.result_raw)
        mutated[-2] ^= 1
        with self.assertRaises(gen.VerificationError):
            gen.validate_result(bytes(mutated), {})

    def test_strict_json_rejects_duplicate_and_nonfinite_values(self) -> None:
        with self.assertRaises(gen.VerificationError):
            gen.strict_json_object(b'{"x":1,"x":2}', "duplicate")
        with self.assertRaises(gen.VerificationError):
            gen.strict_json_object(b'{"x":NaN}', "nonfinite")


class ImmutableOutputTests(unittest.TestCase):
    def test_git_0644_materialization_validates_bytes_then_seals(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts: list[materializer.SealedArtifact] = []
            for source in (
                gen.FROZEN_TRANSCRIPT,
                gen.FROZEN_RESULT,
                gen.CAPSULE,
            ):
                target = root / source.name
                raw = gen.read_regular(source)
                target.write_bytes(raw)
                target.chmod(0o644)
                artifacts.append(
                    materializer.SealedArtifact(
                        target,
                        len(raw),
                        gen.sha256_bytes(raw),
                    )
                )
            materializer.materialize(artifacts)
            for artifact in artifacts:
                self.assertEqual(stat.S_IMODE(artifact.path.stat().st_mode), 0o444)

    def test_materialization_rejects_mutation_before_any_mode_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            good_path = root / "good"
            bad_path = root / "bad"
            good_path.write_bytes(b"good")
            bad_path.write_bytes(b"bad")
            good_path.chmod(0o644)
            bad_path.chmod(0o644)
            artifacts = (
                materializer.SealedArtifact(good_path, 4, gen.sha256_bytes(b"good")),
                materializer.SealedArtifact(bad_path, 3, gen.sha256_bytes(b"not-bad")),
            )
            with self.assertRaises(materializer.MaterializationError):
                materializer.materialize(artifacts)
            self.assertEqual(stat.S_IMODE(good_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(bad_path.stat().st_mode), 0o644)

    def test_materialization_detects_mutation_between_validation_and_seal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"GOOD")
            path.chmod(0o644)
            artifact = materializer.SealedArtifact(path, 4, gen.sha256_bytes(b"GOOD"))
            real_fchmod = materializer.os.fchmod
            corrupted = False

            def corrupt_then_chmod(descriptor: int, mode: int) -> None:
                nonlocal corrupted
                if not corrupted and mode == 0o444:
                    path.write_bytes(b"EVIL")
                    corrupted = True
                real_fchmod(descriptor, mode)

            with (
                mock.patch.object(
                    materializer.os, "fchmod", side_effect=corrupt_then_chmod
                ),
                self.assertRaises(materializer.MaterializationError),
            ):
                materializer.materialize((artifact,))
            self.assertEqual(path.read_bytes(), b"EVIL")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_materialization_detects_path_replacement_between_phases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "artifact"
            replacement = root / "replacement"
            path.write_bytes(b"GOOD")
            replacement.write_bytes(b"EVIL")
            path.chmod(0o644)
            replacement.chmod(0o644)
            artifact = materializer.SealedArtifact(path, 4, gen.sha256_bytes(b"GOOD"))
            real_fchmod = materializer.os.fchmod
            replaced = False

            def replace_then_chmod(descriptor: int, mode: int) -> None:
                nonlocal replaced
                if not replaced and mode == 0o444:
                    replacement.replace(path)
                    replaced = True
                real_fchmod(descriptor, mode)

            with (
                mock.patch.object(
                    materializer.os, "fchmod", side_effect=replace_then_chmod
                ),
                self.assertRaises(materializer.MaterializationError),
            ):
                materializer.materialize((artifact,))
            self.assertEqual(path.read_bytes(), b"EVIL")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_materialization_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            link = root / "link"
            target.write_bytes(b"sealed")
            link.symlink_to(target)
            artifact = materializer.SealedArtifact(link, 6, gen.sha256_bytes(b"sealed"))
            with self.assertRaises(materializer.MaterializationError):
                materializer.materialize((artifact,))

    def test_atomic_writer_is_exact_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sealed.bin"
            gen.atomic_write_no_replace(target, b"first")
            self.assertEqual(target.read_bytes(), b"first")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o444)
            with self.assertRaises(FileExistsError):
                gen.atomic_write_no_replace(target, b"second")
            self.assertEqual(target.read_bytes(), b"first")

    def test_bundle_preflight_rejects_partial_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first"
            second = root / "second"
            gen.atomic_write_no_replace(first, b"existing")
            with self.assertRaises(FileExistsError):
                gen.write_bundle_no_replace([(first, b"replacement"), (second, b"new")])
            self.assertEqual(first.read_bytes(), b"existing")
            self.assertFalse(second.exists())

    def test_immutable_outputs_verify_exactly(self) -> None:
        if not gen.CAPSULE.exists():
            self.skipTest("immutable outputs are published after pre-write gates")
        digest = gen.verify_capsule()
        self.assertEqual(len(digest), 64)
        self.assertEqual(
            gen.sha256_bytes(gen.read_regular(gen.FROZEN_TRANSCRIPT)),
            gen.TRANSCRIPT_SHA256,
        )
        self.assertEqual(
            gen.sha256_bytes(gen.read_regular(gen.FROZEN_RESULT)),
            gen.RESULT_SHA256,
        )
        for path in (gen.FROZEN_TRANSCRIPT, gen.FROZEN_RESULT, gen.CAPSULE):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)

    def test_verify_is_independent_of_live_research_files(self) -> None:
        if not gen.CAPSULE.exists():
            self.skipTest("immutable outputs are published after pre-write gates")
        missing = gen.PACKAGE / "deliberately-missing-live-input"
        with (
            mock.patch.object(gen, "LIVE_TRANSCRIPT", missing),
            mock.patch.object(gen, "LIVE_RESULT", missing),
        ):
            self.assertEqual(len(gen.verify_capsule()), 64)

    def test_capsule_has_narrow_zero_science_claim_boundary(self) -> None:
        transcript = evidence_bytes(gen.FROZEN_TRANSCRIPT, gen.LIVE_TRANSCRIPT)
        result = evidence_bytes(gen.FROZEN_RESULT, gen.LIVE_RESULT)
        capsule = gen.build_capsule(transcript, result)
        boundary = capsule["claim_boundary"]
        self.assertIsInstance(boundary, dict)
        assert isinstance(boundary, dict)
        self.assertEqual(
            boundary["living_mechanism_status_before_this_capsule"], "PROVEN"
        )
        self.assertEqual(boundary["endpoint"], "terminal_local_no_gain")
        self.assertEqual(boundary["new_core_claim"], False)
        self.assertEqual(boundary["new_exact_keys"], 0)
        self.assertEqual(boundary["new_scientific_calls"], 0)
        self.assertEqual(boundary["new_solver_calls"], 0)
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])
        self.assertEqual(boundary["recovered_bits"], 0)
        self.assertEqual(boundary["recovered_keys"], 0)
        self.assertEqual(boundary["target_or_reveal_consumed"], False)

    def test_capsule_is_canonical_json(self) -> None:
        transcript = evidence_bytes(gen.FROZEN_TRANSCRIPT, gen.LIVE_TRANSCRIPT)
        result = evidence_bytes(gen.FROZEN_RESULT, gen.LIVE_RESULT)
        raw = gen.canonical_json(gen.build_capsule(transcript, result))
        parsed = json.loads(raw)
        self.assertEqual(raw, gen.canonical_json(parsed))


if __name__ == "__main__":
    unittest.main()
