from __future__ import annotations

import json
import stat
import tempfile
from pathlib import Path
from typing import Mapping
from unittest import mock

import pytest

import generate_capsule as gen
import materialize_sealed as materializer


@pytest.fixture(scope="module")
def source_bundle() -> dict[str, bytes]:
    return gen.load_bundle(frozen=False)


@pytest.fixture(scope="module")
def source_audit(source_bundle: Mapping[str, bytes]) -> dict[str, object]:
    return gen.validate_bundle(source_bundle)


def claims(*, gain: bool, recovery: bool, verified: bool) -> dict[str, bool]:
    return {
        "new_exact_gain_claimed": gain,
        "key_recovery_claimed": recovery,
        "key_recovery_requires_and_has_public_8_block_PASS": verified,
    }


def status10_case() -> tuple[
    dict[str, object],
    dict[str, object],
    dict[str, object],
    dict[str, object],
]:
    verification: dict[str, object] = {
        "verification": "PASS",
        "method": "synthetic independent public verifier",
        "verified_blocks": 8,
        "public_view_sha256": "1" * 64,
        "key_sha256": gen.sha256_bytes(bytes.fromhex(gen.CANDIDATE_HEX)),
        "historical_reveal_read": False,
    }
    result: dict[str, object] = {
        "status": 10,
        "classification": gen.STATUS10_CLASSIFICATION,
        "claim_boundary": claims(gain=False, recovery=True, verified=True),
    }
    terminal: dict[str, object] = {
        "classification": gen.STATUS10_CLASSIFICATION,
        "status": 10,
        "attempt_index": 480,
        "attempt_count": 481,
        "key_model_hex": gen.CANDIDATE_HEX,
        "independent_public_verification": verification,
        "graceful_stop_reason": "sat_public_verified",
    }
    receipt: dict[str, object] = {
        "status": 10,
        "result_core_mask_hex": gen.ZERO_MASK_HEX,
        "result_core_width": 0,
        "adopted_core": False,
        "key_model_hex": gen.CANDIDATE_HEX,
        "public_verification_required": True,
    }
    return result, terminal, receipt, verification


def status20_case(
    core_hex: str,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    width = gen.mask_width(core_hex, "synthetic core")
    coverage = 1 << (256 - width)
    intersection = 65_536
    projection: dict[str, object] = {
        "core_mask_hex": core_hex,
        "core_width": width,
        "direct_clause_sha256": gen.clause_sha256(core_hex),
        "current_attic_keys": 68_096,
        "projected_clause_keys": coverage,
        "intersection_keys": intersection,
        "marginal_new_keys": coverage - intersection,
        "projected_union_keys": 68_096 + coverage - intersection,
    }
    result: dict[str, object] = {
        "status": 20,
        "classification": gen.STATUS20_CLASSIFICATION,
        "claim_boundary": claims(gain=True, recovery=False, verified=False),
    }
    terminal: dict[str, object] = {
        "classification": gen.STATUS20_CLASSIFICATION,
        "status": 20,
        "attempt_index": 480,
        "attempt_count": 481,
        "result_core_mask_hex": core_hex,
        "result_core_width": width,
        "exact_projection": projection,
        "graceful_stop_reason": "status20_exact_M238_or_stronger_core",
    }
    receipt: dict[str, object] = {
        "status": 20,
        "result_core_mask_hex": core_hex,
        "result_core_width": width,
        "adopted_core": True,
        "key_model_hex": None,
        "public_verification_required": False,
    }
    return result, terminal, receipt


def test_exact_source_bundle_and_natural_terminal(
    source_bundle: Mapping[str, bytes],
    source_audit: Mapping[str, object],
) -> None:
    assert set(source_bundle) == set(gen.SPEC_BY_NAME)
    assert source_audit["attempt_count"] == 512
    assert source_audit["terminal_index"] == 511
    assert source_audit["status_counts"] == {"0": 512, "10": 0, "20": 0}
    assert source_audit["checkpoint_prefix_sha256"] == (
        gen.O1C0199_CHECKPOINT_PROJECTION_SHA256
    )
    assert source_audit["cumulative"] == {
        "conflicts": 2_097_476,
        "decisions": 3_181_258,
        "propagations": 221_505_270_521,
        "native_query_wall_microseconds": 45_899_900_906,
        "controller_observed_peak_rss_bytes": 709_820_416,
        "total_wall_microseconds": 45_905_992_947,
    }
    outcome = source_audit["outcome"]
    assert isinstance(outcome, Mapping)
    assert outcome["branch"] == "NATURAL_512_STATUS0"
    assert outcome["ledger_state"] == "UNKNOWN_AT_NATURAL_BUDGET"
    assert outcome["o1c0167_authorized_without_its_own_preflight"] is False


def test_source_evidence_exact_hashes_and_modes(
    source_bundle: Mapping[str, bytes],
) -> None:
    expected = {
        "preflight": (
            20_016,
            "5e978393ece0017007f0275287530b605972b768cdb5a08a96c4cc29a8a32018",
        ),
        "live": (
            804_164,
            "835f76d5d1b543d295f7ef57d27be920ea5ffcda0445d0a9d0cb532ae6accb7f",
        ),
        "commands": (
            372_312,
            "a66a3d919967514cc4e83e62c95669eb075d30b8dc6982ccc01c8ec20fea5f25",
        ),
        "acks": (
            328_484,
            "c3fb4be7e843a662e47fb5271cd624d52375a68217315136327bea604b87b9ca",
        ),
        "checkpoint": (
            926_730,
            "d2c57020fc9c5f769555937725cce4d7112839db1051d395514af0055f483f41",
        ),
        "pid_manifest": (
            1_173,
            "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa",
        ),
        "private_order": (
            916,
            "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751",
        ),
        "private_metadata": (
            150,
            "ed976e038f9c71b57677753c7702f506f0dec8ae94465b061a076715d6626838",
        ),
        "stderr": (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        "result": (
            930_929,
            "f53ad3eb28d8bf1bd4d0b62a108c1fb5ef7cb73375b4bfd7734c80bb399852b8",
        ),
    }
    for spec in gen.EVIDENCE_SPECS:
        raw = source_bundle[spec.name]
        assert (len(raw), gen.sha256_bytes(raw)) == expected[spec.name]
        assert stat.S_IMODE(spec.source.stat().st_mode) == gen.SEALED_MODE


def test_strict_o1c0199_and_o1c0167_git_pins() -> None:
    parent = gen.validate_parent_git()
    assert parent["commit"] == gen.O1C0199_COMMIT
    assert parent["root_tree"] == gen.O1C0199_ROOT_TREE
    assert parent["scratch_tree"] == gen.O1C0199_SCRATCH_TREE
    assert parent["package_tree"] == gen.O1C0199_PACKAGE_TREE
    route = gen.validate_o1c0167_route_pin()
    assert route["source_commit"] == gen.O1C0167_COMMIT
    assert route["drop_variables"] == [200, 18]


def test_committed_r479_prefix_pins(source_bundle: Mapping[str, bytes]) -> None:
    live = source_bundle["live"][: gen.O1C0199_LIVE_PREFIX_BYTES]
    acks = source_bundle["acks"][: gen.O1C0199_ACK_PREFIX_BYTES]
    assert len(live.splitlines()) == gen.O1C0199_LIVE_PREFIX_LINES
    assert gen.sha256_bytes(live) == gen.O1C0199_LIVE_PREFIX_SHA256
    assert len(acks.splitlines()) == gen.O1C0199_ACK_PREFIX_LINES
    assert gen.sha256_bytes(acks) == gen.O1C0199_ACK_PREFIX_SHA256


def test_post_r479_score_trajectory_is_exact(
    source_audit: Mapping[str, object],
) -> None:
    receipts = source_audit["receipts"]
    assert isinstance(receipts, list)
    trajectory = gen.post_r479_trajectory(
        [gen.mapping(item, "receipt") for item in receipts]
    )
    windows = trajectory["complete_status0_windows_after_r479"]
    assert isinstance(windows, list)
    assert [(item["sequence_start"], item["sequence_end"]) for item in windows] == [
        (480, 487),
        (488, 495),
        (496, 503),
        (504, 511),
    ]
    assert trajectory["strict_new_K_maximum_events"] == []
    assert trajectory["resulting_K_maximum"] == gen.RETAINED_R463_K
    assert trajectory["resulting_K_maximum_squared"] == {
        "fraction": str(gen.RETAINED_R463_K_SQUARED),
        "decimal": float(gen.RETAINED_R463_K_SQUARED),
    }


def test_capsule_build_is_deterministic(
    source_bundle: Mapping[str, bytes],
) -> None:
    first = gen.canonical_capsule(gen.build_capsule(source_bundle))
    second = gen.canonical_capsule(gen.build_capsule(source_bundle))
    assert first == second
    parsed = json.loads(first)
    assert first == gen.canonical_capsule(parsed)
    assert parsed["classification"] == (
        "IMMUTABLE_ZERO_SCIENCE_O1C0166_NATURAL_512_STATUS0_TERMINAL"
    )
    assert parsed["classification_events"] == [
        {
            "receipt_horizon": 511,
            "sole_sealing_trigger": True,
            "terminal_status": 0,
            "trigger": "NATURAL_TERMINAL",
        }
    ]
    boundary = parsed["claim_boundary"]
    assert boundary["new_scientific_calls"] == 0
    assert boundary["new_solver_calls"] == 0
    assert boundary["target_or_reveal_consumed"] is False
    assert (
        boundary[
            "resident_or_scientific_processes_started_stopped_signaled_or_inspected"
        ]
        == []
    )
    assert boundary["read_only_git_helper_used_for_committed_provenance"] is True
    assert parsed["source_boundary"]["PID_or_process_table_access"] is False


def test_prefix_mutation_and_stream_truncation_are_rejected(
    source_bundle: Mapping[str, bytes],
) -> None:
    prefix_mutation = dict(source_bundle)
    mutated = bytearray(prefix_mutation["live"])
    mutated[gen.O1C0199_LIVE_PREFIX_BYTES - 8] ^= 1
    prefix_mutation["live"] = bytes(mutated)
    with pytest.raises(gen.CapsuleError):
        gen.validate_bundle(prefix_mutation)

    truncated = dict(source_bundle)
    truncated["acks"] = truncated["acks"][:-1]
    with pytest.raises(gen.CapsuleError):
        gen.validate_bundle(truncated)


def test_result_status_rewrite_and_private_order_mutation_are_rejected(
    source_bundle: Mapping[str, bytes],
) -> None:
    rewritten = dict(source_bundle)
    result = gen.strict_json_file(rewritten["result"], "result")
    result["status"] = 10
    rewritten["result"] = gen.canonical_compact(result)
    with pytest.raises(gen.CapsuleError):
        gen.validate_bundle(rewritten)

    selector_mutation = dict(source_bundle)
    selector_mutation["private_order"] = b"x" + selector_mutation["private_order"][1:]
    with pytest.raises(gen.CapsuleError):
        gen.validate_bundle(selector_mutation)


def test_stderr_and_noncanonical_command_are_rejected(
    source_bundle: Mapping[str, bytes],
) -> None:
    stderr = dict(source_bundle)
    stderr["stderr"] = b"unexpected\n"
    with pytest.raises(gen.CapsuleError):
        gen.validate_bundle(stderr)

    commands = dict(source_bundle)
    first, rest = commands["commands"].split(b"\n", 1)
    commands["commands"] = first.replace(b":", b": ", 1) + b"\n" + rest
    with pytest.raises(gen.CapsuleError):
        gen.validate_bundle(commands)


def test_strict_json_rejects_duplicates_nonfinite_and_noncanonical() -> None:
    with pytest.raises(gen.CapsuleError):
        gen.strict_json(b'{"x":1,"x":2}', "duplicate")
    with pytest.raises(gen.CapsuleError):
        gen.strict_json(b'{"x":NaN}', "nonfinite")
    with pytest.raises(gen.CapsuleError):
        gen.strict_json_file(b'{"x": 1}\n', "noncanonical")
    with pytest.raises(gen.CapsuleError):
        gen.strict_jsonl(b'{"x": 1}\n', "noncanonical row", canonical_rows=True)


def test_status10_branch_requires_matching_independent_public_pass() -> None:
    result, terminal, receipt, verification = status10_case()
    calls: list[object] = []

    def verifier(model: object) -> Mapping[str, object]:
        calls.append(model)
        return verification

    outcome = gen.validate_outcome_contract(
        result=result,
        terminal=terminal,
        final_receipt=receipt,
        attempt_count=481,
        sat_verifier=verifier,
    )
    assert calls == [gen.CANDIDATE_HEX]
    assert outcome["branch"] == "PUBLIC_8_BLOCK_KEY_RECOVERY"
    assert outcome["key_recovery"] is True

    terminal["independent_public_verification"] = {
        **verification,
        "verification": "FAIL",
    }
    with pytest.raises(gen.CapsuleError):
        gen.validate_outcome_contract(
            result=result,
            terminal=terminal,
            final_receipt=receipt,
            attempt_count=481,
            sat_verifier=verifier,
        )


def test_status20_exact_m238_projection_rebases_to_current_attic() -> None:
    result, terminal, receipt = status20_case(gen.M238_MASK_HEX)
    outcome = gen.validate_outcome_contract(
        result=result,
        terminal=terminal,
        final_receipt=receipt,
        attempt_count=481,
        sat_verifier=lambda _model: {},
    )
    assert outcome["branch"] == "EXACT_M238_OR_STRONGER"
    exact = outcome["exact_projection"]
    assert isinstance(exact, Mapping)
    assert exact["current_attic_projection"] == {
        "target_keys": 262_144,
        "intersection_keys": 65_536,
        "marginal_new_keys": 196_608,
        "projected_union_keys": 282_112,
        "projected_union_full_keys_sha256": gen.CURRENT_M238_UNION_SHA256,
        "method": "pinned exact O1C-0172 current-attic rebase",
    }


def test_status20_stronger_core_uses_safe_deferred_rebase() -> None:
    result, terminal, receipt = status20_case(gen.M236_MASK_HEX)
    outcome = gen.validate_outcome_contract(
        result=result,
        terminal=terminal,
        final_receipt=receipt,
        attempt_count=481,
        sat_verifier=lambda _model: {},
    )
    exact = outcome["exact_projection"]
    assert isinstance(exact, Mapping)
    current = exact["current_attic_projection"]
    assert isinstance(current, Mapping)
    assert current["target_keys"] == 1_048_576
    assert current["requires_actual_core_rebase"] is True
    assert current["intersection_keys"] is None


def test_impossible_terminal_horizons_and_foreign_status20_core_are_rejected() -> None:
    status0_result = {
        "status": 0,
        "classification": gen.STATUS0_CLASSIFICATION,
        "claim_boundary": claims(gain=False, recovery=False, verified=False),
    }
    status0_terminal = {
        "classification": gen.STATUS0_CLASSIFICATION,
        "status": 0,
        "attempt_index": 510,
        "attempt_count": 511,
        "new_exact_gain": False,
        "graceful_stop_reason": "attempt_limit_512_status0",
    }
    status0_receipt = {
        "status": 0,
        "result_core_mask_hex": gen.ZERO_MASK_HEX,
        "result_core_width": 0,
        "adopted_core": False,
        "key_model_hex": None,
        "public_verification_required": False,
    }
    with pytest.raises(gen.CapsuleError):
        gen.validate_outcome_contract(
            result=status0_result,
            terminal=status0_terminal,
            final_receipt=status0_receipt,
            attempt_count=511,
            sat_verifier=lambda _model: {},
        )

    result, terminal, receipt = status20_case(gen.M238_MASK_HEX)
    terminal["attempt_index"] = 0
    terminal["attempt_count"] = 1
    with pytest.raises(gen.CapsuleError):
        gen.validate_outcome_contract(
            result=result,
            terminal=terminal,
            final_receipt=receipt,
            attempt_count=1,
            sat_verifier=lambda _model: {},
        )

    missing = (~int(gen.M238_MASK_HEX, 16)) & ((1 << 256) - 1)
    selected = int(gen.M238_MASK_HEX, 16)
    foreign = (selected | (missing & -missing)) & ~(selected & -selected)
    bad_core = f"{foreign:064x}"
    assert gen.mask_width(bad_core, "foreign core") == 238
    with pytest.raises(gen.CapsuleError):
        gen.validate_projection(
            bad_core,
            {
                "core_mask_hex": bad_core,
                "core_width": 238,
                "direct_clause_sha256": gen.clause_sha256(bad_core),
                "current_attic_keys": 68_096,
                "projected_clause_keys": 262_144,
                "intersection_keys": 65_536,
                "marginal_new_keys": 196_608,
                "projected_union_keys": 264_704,
            },
        )


def test_atomic_writer_is_exact_0444_and_no_replace() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-atomic-") as directory:
        target = Path(directory) / "sealed.bin"
        gen.atomic_write_no_replace(target, b"first")
        assert target.read_bytes() == b"first"
        assert stat.S_IMODE(target.stat().st_mode) == gen.SEALED_MODE
        with pytest.raises(FileExistsError):
            gen.atomic_write_no_replace(target, b"second")
        assert target.read_bytes() == b"first"


def test_bundle_writer_preflights_collisions_and_rolls_back() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-bundle-") as directory:
        root = Path(directory)
        first = root / "first"
        second = root / "second"
        first.write_bytes(b"existing")
        with pytest.raises(FileExistsError):
            gen.write_bundle_no_replace([(first, b"replacement"), (second, b"new")])
        assert first.read_bytes() == b"existing"
        assert not second.exists()

        first.unlink()
        real_writer = gen.atomic_write_no_replace

        def fail_second(path: Path, payload: bytes) -> None:
            if path == second:
                raise OSError("injected second-write failure")
            real_writer(path, payload)

        with (
            mock.patch.object(
                gen,
                "atomic_write_no_replace",
                side_effect=fail_second,
            ),
            pytest.raises(OSError),
        ):
            gen.write_bundle_no_replace([(first, b"first"), (second, b"second")])
        assert not first.exists()
        assert not second.exists()


def test_bundle_writer_rejects_duplicate_output_path() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-duplicate-") as directory:
        target = Path(directory) / "duplicate"
        with pytest.raises(gen.CapsuleError, match="duplicate"):
            gen.write_bundle_no_replace([(target, b"first"), (target, b"second")])
        assert not target.exists()


def test_atomic_writer_rejects_symlink_collision() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-link-") as directory:
        root = Path(directory)
        target = root / "target"
        link = root / "link"
        target.write_bytes(b"target")
        link.symlink_to(target)
        with pytest.raises(FileExistsError):
            gen.atomic_write_no_replace(link, b"replacement")
        assert target.read_bytes() == b"target"
        assert link.is_symlink()


def test_atomic_writer_rejects_symlink_parent() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-parent-link-") as directory:
        root = Path(directory)
        real = root / "real"
        link = root / "link"
        real.mkdir()
        link.symlink_to(real, target_is_directory=True)
        with pytest.raises(gen.CapsuleError, match="real directory"):
            gen.atomic_write_no_replace(link / "sealed", b"payload")
        assert not (real / "sealed").exists()


def test_git_0644_materialization_validates_then_seals() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-materialize-") as directory:
        root = Path(directory)
        artifacts: list[materializer.SealedArtifact] = []
        for index, raw in enumerate((b"alpha", b"", b"omega")):
            path = root / f"artifact-{index}"
            path.write_bytes(raw)
            path.chmod(materializer.GIT_MODE)
            artifacts.append(
                materializer.SealedArtifact(
                    path,
                    len(raw),
                    gen.sha256_bytes(raw),
                )
            )
        materializer.materialize(artifacts)
        for artifact in artifacts:
            assert stat.S_IMODE(artifact.path.stat().st_mode) == gen.SEALED_MODE


def test_materialization_rejects_bad_bytes_before_any_mode_change() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-materialize-") as directory:
        root = Path(directory)
        good = root / "good"
        bad = root / "bad"
        good.write_bytes(b"good")
        bad.write_bytes(b"bad")
        good.chmod(materializer.GIT_MODE)
        bad.chmod(materializer.GIT_MODE)
        artifacts = (
            materializer.SealedArtifact(good, 4, gen.sha256_bytes(b"good")),
            materializer.SealedArtifact(bad, 3, gen.sha256_bytes(b"not-bad")),
        )
        with pytest.raises(materializer.MaterializationError):
            materializer.materialize(artifacts)
        assert stat.S_IMODE(good.stat().st_mode) == materializer.GIT_MODE
        assert stat.S_IMODE(bad.stat().st_mode) == materializer.GIT_MODE


def test_materialization_detects_mutation_between_validation_and_seal() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-materialize-") as directory:
        path = Path(directory) / "artifact"
        path.write_bytes(b"GOOD")
        path.chmod(materializer.GIT_MODE)
        artifact = materializer.SealedArtifact(
            path,
            4,
            gen.sha256_bytes(b"GOOD"),
        )
        real_fchmod = materializer.os.fchmod
        corrupted = False

        def corrupt_then_chmod(descriptor: int, mode: int) -> None:
            nonlocal corrupted
            if not corrupted and mode == materializer.SEALED_MODE:
                path.write_bytes(b"EVIL")
                corrupted = True
            real_fchmod(descriptor, mode)

        with (
            mock.patch.object(
                materializer.os,
                "fchmod",
                side_effect=corrupt_then_chmod,
            ),
            pytest.raises(materializer.MaterializationError),
        ):
            materializer.materialize((artifact,))
        assert path.read_bytes() == b"EVIL"
        assert stat.S_IMODE(path.stat().st_mode) == materializer.GIT_MODE


def test_materialization_rejects_symlink_and_duplicate_path() -> None:
    with tempfile.TemporaryDirectory(prefix="o1c0200-materialize-") as directory:
        root = Path(directory)
        target = root / "target"
        link = root / "link"
        target.write_bytes(b"sealed")
        link.symlink_to(target)
        linked = materializer.SealedArtifact(link, 6, gen.sha256_bytes(b"sealed"))
        with pytest.raises(materializer.MaterializationError):
            materializer.materialize((linked,))

        artifact = materializer.SealedArtifact(
            target,
            6,
            gen.sha256_bytes(b"sealed"),
        )
        with pytest.raises(materializer.MaterializationError, match="duplicate"):
            materializer.materialize((artifact, artifact))


@pytest.mark.skipif(not gen.CAPSULE.exists(), reason="one-time seal not published yet")
def test_immutable_capsule_and_frozen_bundle_verify_exactly() -> None:
    assert len(materializer.ARTIFACTS) == 11
    materializer.materialize()
    digest = gen.verify_capsule()
    assert len(digest) == 64
    for artifact in materializer.ARTIFACTS:
        assert stat.S_IMODE(artifact.path.stat().st_mode) == gen.SEALED_MODE
        raw = gen.read_regular(
            artifact.path,
            "sealed artifact",
            allowed_modes=(gen.SEALED_MODE,),
        )
        assert len(raw) == artifact.size
        assert gen.sha256_bytes(raw) == artifact.sha256


@pytest.mark.skipif(not gen.CAPSULE.exists(), reason="one-time seal not published yet")
def test_verification_never_reads_live_source_bundle() -> None:
    real_reader = gen.read_regular

    def reject_live(
        path: Path,
        label: str,
        *,
        allowed_modes: tuple[int, ...] | None = None,
    ) -> bytes:
        if path.parent == gen.SOURCE_DIR:
            raise AssertionError(f"unexpected live-source read: {path}")
        return real_reader(path, label, allowed_modes=allowed_modes)

    with mock.patch.object(gen, "read_regular", side_effect=reject_live):
        assert len(gen.verify_capsule()) == 64


@pytest.mark.skipif(not gen.CAPSULE.exists(), reason="one-time seal not published yet")
def test_capsule_inventory_matches_materialization_manifest() -> None:
    capsule_raw = gen.read_regular(
        gen.CAPSULE,
        "capsule",
        allowed_modes=(gen.SEALED_MODE,),
    )
    capsule = gen.strict_json(capsule_raw, "capsule")
    inventory = capsule["evidence_inventory"]
    assert isinstance(inventory, Mapping)
    pinned = {
        artifact.path: (artifact.size, artifact.sha256)
        for artifact in materializer.ARTIFACTS
    }
    assert pinned[gen.CAPSULE] == (len(capsule_raw), gen.sha256_bytes(capsule_raw))
    for spec in gen.EVIDENCE_SPECS:
        record = inventory[spec.name]
        assert isinstance(record, Mapping)
        assert pinned[spec.frozen] == (record["bytes"], record["sha256"])


@pytest.mark.skipif(not gen.CAPSULE.exists(), reason="one-time seal not published yet")
def test_second_one_time_seal_is_rejected_without_changes() -> None:
    before = {
        artifact.path: gen.sha256_bytes(
            gen.read_regular(
                artifact.path,
                "sealed artifact",
                allowed_modes=(gen.SEALED_MODE,),
            )
        )
        for artifact in materializer.ARTIFACTS
    }
    with pytest.raises(FileExistsError):
        gen.write_capsule()
    after = {
        artifact.path: gen.sha256_bytes(
            gen.read_regular(
                artifact.path,
                "sealed artifact",
                allowed_modes=(gen.SEALED_MODE,),
            )
        )
        for artifact in materializer.ARTIFACTS
    }
    assert after == before
