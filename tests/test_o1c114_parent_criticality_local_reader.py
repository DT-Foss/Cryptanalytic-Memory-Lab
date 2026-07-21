from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
import pytest

from o1_crypto_lab.o1c114_parent_criticality_local_reader import (
    BUILD_FIELD_SEALS,
    FEATURE_ORDER,
    FROZEN_STATE_SHA256,
    LAMBDA_GRID,
    O1C114ReaderError,
    RAW_SIGN_STATE_SHA256,
    RAW_SIGN_SELECTED_LAMBDA,
    SELECTED_LAMBDA,
    ReaderState,
    extract_local_features,
    frozen_reader_state,
    load_build_corpus,
    parse_sealed_build_field,
    reproduce_build_freeze,
)
from o1_crypto_lab.proof_parent_criticality import (
    ParentCriticalityFactor,
    ParentCriticalityField,
)


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def build_corpus():  # type: ignore[no-untyped-def]
    return load_build_corpus(ROOT)


@pytest.fixture(scope="module")
def reproduced_freeze():  # type: ignore[no-untyped-def]
    return reproduce_build_freeze(ROOT)


def test_feature_order_and_exact_pivot_predicates() -> None:
    assert FEATURE_ORDER == (
        "r1_all_count",
        "r1_all_score",
        "r1_latent_count",
        "r1_latent_score",
        "r1_self_count",
        "r1_self_score",
        "r1_pair_count",
        "r1_pair_score",
        "r2_all_count",
        "r2_all_score",
        "r2_latent_count",
        "r2_latent_score",
        "r2_self_count",
        "r2_self_score",
        "r2_pair_count",
        "r2_pair_score",
    )
    field = ParentCriticalityField(
        conflict_horizon=16,
        minimum_abs_units=1,
        capacity=4,
        source_sha256="1" * 64,
        factors=(
            ParentCriticalityFactor(1, 1, 1, 300, 2, (300, -400)),
            ParentCriticalityFactor(1, 1, 2, 1, -3, (1, 400)),
            ParentCriticalityFactor(1, 1, 3, 2, 1, (2, 400)),
            ParentCriticalityFactor(2, 2, 4, -301, -4, (-301, 401)),
        ),
        metrics={},
    )
    panel = extract_local_features(field)
    assert panel.raw[0].tolist() == [6, 0, 2, 2, 3, -3, 1, 1] + [0] * 8
    assert panel.raw[1].tolist() == [0] * 8 + [4, -4, 4, -4, 0, 0, 0, 0]
    assert np.flatnonzero(panel.active).tolist() == [0, 1]
    assert panel.raw_sign[:2].tolist() == [0.0, -1.0]


def test_build_artifacts_and_labels_are_fully_sealed(build_corpus) -> None:  # type: ignore[no-untyped-def]
    assert [target.seal.index for target in build_corpus] == [0, 1, 2, 3]
    assert [len(target.field.factors) for target in build_corpus] == [
        930,
        908,
        412,
        1095,
    ]
    assert [int(np.sum(target.features.active)) for target in build_corpus] == [
        131,
        141,
        73,
        146,
    ]
    assert [int(np.sum(target.labels)) for target in build_corpus] == [
        117,
        119,
        118,
        124,
    ]
    assert sum(seal.byte_count for seal in BUILD_FIELD_SEALS) == 106_776


def test_build_field_parser_fails_closed_on_any_byte_change() -> None:
    seal = BUILD_FIELD_SEALS[0]
    payload = (ROOT / seal.relative_path).read_bytes()
    parsed = parse_sealed_build_field(0, payload)
    assert parsed.state_sha256 == seal.sha256

    changed = bytearray(payload)
    changed[-1] ^= 1
    with pytest.raises(O1C114ReaderError, match="bytes differ"):
        parse_sealed_build_field(0, bytes(changed))
    with pytest.raises(O1C114ReaderError, match="bytes differ"):
        parse_sealed_build_field(0, payload[:-1])
    with pytest.raises(O1C114ReaderError, match="index differs"):
        parse_sealed_build_field(4, payload)


def test_lambda_grid_selects_exact_build_reader(reproduced_freeze) -> None:  # type: ignore[no-untyped-def]
    selection = reproduced_freeze.reader_selection
    assert tuple(candidate.l2 for candidate in selection.candidates) == LAMBDA_GRID
    assert selection.selected.l2 == SELECTED_LAMBDA == 0.1
    assert selection.selected.active_correct == 294
    assert selection.selected.active_count == 491
    assert selection.selected.deterministic_correct == 567
    assert selection.selected.active_accuracy == pytest.approx(
        0.5987780040733197, abs=1e-15
    )
    assert selection.selected.neutral_tie_accuracy == 0.54736328125
    assert selection.selected.mean_nll == pytest.approx(
        0.6851812377661513, abs=1e-12
    )
    assert selection.selected.mean_brier == pytest.approx(
        0.24599552839672953, abs=1e-12
    )
    assert [
        (fold.active_correct, fold.active_count, fold.deterministic_correct)
        for fold in selection.selected.folds
    ] == [(79, 131, 152), (85, 141, 143), (48, 73, 138), (82, 146, 134)]


def test_raw_sign_is_a_matched_build_only_control(reproduced_freeze) -> None:  # type: ignore[no-untyped-def]
    selection = reproduced_freeze.raw_sign_selection
    assert selection.selected.l2 == RAW_SIGN_SELECTED_LAMBDA == 0.001
    assert selection.selected.active_correct == 273
    assert selection.selected.active_count == 491
    assert selection.selected.deterministic_correct == 546
    assert selection.selected.active_accuracy == pytest.approx(
        0.5560081466395111, abs=1e-15
    )
    assert selection.selected.neutral_tie_accuracy == 0.52685546875
    assert selection.selected.mean_nll == pytest.approx(
        0.6879217269861749, abs=1e-12
    )
    assert selection.selected.mean_brier == pytest.approx(
        0.24738505423855844, abs=1e-12
    )
    assert reproduced_freeze.raw_sign_state.weights_bias_first == (
        -0.5181595441807412,
        -0.4804220546049734,
    )
    assert len(reproduced_freeze.raw_sign_state.to_bytes()) == 16
    assert reproduced_freeze.raw_sign_state.sha256 == RAW_SIGN_STATE_SHA256
    assert reproduced_freeze.reader_selection.selected.active_correct - (
        selection.selected.active_correct
    ) == 21
    assert selection.selected.mean_nll - (
        reproduced_freeze.reader_selection.selected.mean_nll
    ) == pytest.approx(0.0027404892200236, abs=1e-12)


def test_frozen_state_is_exactly_seventeen_little_endian_f64(
    reproduced_freeze,
) -> None:  # type: ignore[no-untyped-def]
    payload = reproduced_freeze.state.to_bytes()
    assert len(payload) == 17 * 8 == 136
    assert hashlib.sha256(payload).hexdigest() == FROZEN_STATE_SHA256
    assert reproduced_freeze.state == frozen_reader_state()
    assert (
        ReaderState.from_bytes(payload, expected_sha256=FROZEN_STATE_SHA256)
        == reproduced_freeze.state
    )

    changed = bytearray(payload)
    changed[17] ^= 1
    with pytest.raises(O1C114ReaderError, match="SHA-256 differs"):
        ReaderState.from_bytes(
            bytes(changed), expected_sha256=FROZEN_STATE_SHA256
        )
    with pytest.raises(O1C114ReaderError, match="state differs"):
        ReaderState.from_bytes(payload[:-8])


def test_inactive_coordinates_are_exactly_neutral(
    build_corpus, reproduced_freeze
) -> None:  # type: ignore[no-untyped-def]
    for target in build_corpus:
        probabilities = reproduced_freeze.state.probabilities(target.features)
        assert np.all(probabilities[~target.features.active] == 0.5)
        assert np.all(
            reproduced_freeze.state.logits(target.features)[
                ~target.features.active
            ]
            == 0.0
        )
