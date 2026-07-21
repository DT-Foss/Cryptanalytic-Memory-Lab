from __future__ import annotations

import numpy as np
import pytest

from o1_crypto_lab.o1c114_parent_criticality_local_reader import LocalFeaturePanel
from o1_crypto_lab.o1c117_chronology_residual import (
    ALPHA_GRID,
    BASE_STATE_BYTES,
    COMPOSED_READOUT_BYTES,
    RESIDUAL_STATE_BYTES,
    RESPONSE_FEATURE_COUNT,
    InnerOOF,
    O1C117ResidualError,
    ResidualTarget,
    base_logits,
    fit_base,
    fit_offset_ridge,
    fit_outer_fold,
    select_nonnegative_alpha,
)


def _target(
    index: int,
    *,
    zero_response: bool = False,
    response_width: int = RESPONSE_FEATURE_COUNT,
) -> ResidualTarget:
    coordinate = np.arange(256, dtype=np.float64)
    normalized = np.zeros((256, 16), dtype=np.float64)
    normalized[:, 0] = np.where((coordinate.astype(int) + index) % 2, 1.0, -1.0)
    normalized[:, 1] = ((coordinate % 7.0) - 3.0) / 3.0
    active = np.ones(256, dtype=np.bool_)
    panel = LocalFeaturePanel(
        raw=normalized.copy(),
        transformed=normalized.copy(),
        population_std=np.ones(16, dtype=np.float64),
        normalized=normalized.copy(),
        active=active,
        raw_sign=np.sign(normalized[:, 0]),
    )
    response = np.zeros((256, response_width), dtype=np.float64)
    if not zero_response:
        response[:, 0] = normalized[:, 0]
        response[:, 1] = np.cos((coordinate + 3.0 * index) / 13.0)
    labels = ((coordinate.astype(int) + index) % 2).astype(np.float64)
    return ResidualTarget(index=index, local=panel, response=response, labels=labels)


def test_state_sizes_and_zero_residual_are_exact() -> None:
    targets = tuple(_target(index, zero_response=True) for index in range(3))
    base = fit_base(targets[:2])
    assert len(base.to_bytes()) == BASE_STATE_BYTES == 136
    offsets = tuple(base_logits(base, target) for target in targets[:2])
    residual = fit_offset_ridge(targets[:2], offsets)
    assert residual.regularization == 0.0
    assert np.array_equal(residual.weights, np.zeros(RESPONSE_FEATURE_COUNT))
    assert RESIDUAL_STATE_BYTES == 64
    assert COMPOSED_READOUT_BYTES == 200


def test_alpha_zero_is_exact_identity_and_smallest_tie() -> None:
    labels = np.tile(np.arange(256) % 2, (3, 1)).astype(np.float64)
    offsets = np.where(labels == 1.0, 2.0, -2.0)
    raw = -np.where(labels == 1.0, 1.0, -1.0)
    inner = InnerOOF(
        target_indices=(0, 1, 2),
        training_indices=((1, 2), (0, 2), (0, 1)),
        raw_predictions=raw,
        offsets=offsets,
        labels=labels,
        regularizations=(1.0, 1.0, 1.0),
    )
    alpha, evaluations = select_nonnegative_alpha(inner)
    assert alpha == ALPHA_GRID[0] == 0.0
    assert evaluations == len(ALPHA_GRID) * 3 * 256


def test_outer_fold_is_deterministic_and_excludes_holdout() -> None:
    corpus = tuple(_target(index) for index in range(4))
    first = fit_outer_fold(corpus, 2)
    repeated = fit_outer_fold(corpus, 2)
    assert first.training_indices == (0, 1, 3)
    assert 2 not in first.training_indices
    assert all(
        held not in trained
        for held, trained in zip(
            first.inner.target_indices, first.inner.training_indices, strict=True
        )
    )
    assert first.alpha == repeated.alpha
    assert np.array_equal(first.logits, repeated.logits)
    assert len(first.residual_state_bytes()) == RESIDUAL_STATE_BYTES
    assert np.array_equal(
        first.logits, first.base_logits + first.effective_residual
    )


def test_positive_synthetic_chronology_channel_is_selected() -> None:
    corpus = tuple(_target(index) for index in range(4))
    predictions = tuple(fit_outer_fold(corpus, index) for index in range(4))
    assert all(prediction.alpha > 0.0 for prediction in predictions)
    base_nll = np.mean(
        [
            np.mean(
                np.logaddexp(0.0, prediction.base_logits)
                - corpus[index].labels * prediction.base_logits
            )
            for index, prediction in enumerate(predictions)
        ]
    )
    combined_nll = np.mean(
        [
            np.mean(
                np.logaddexp(0.0, prediction.logits)
                - corpus[index].labels * prediction.logits
            )
            for index, prediction in enumerate(predictions)
        ]
    )
    assert combined_nll < base_nll


def test_response_width_and_split_contracts_fail_closed() -> None:
    with pytest.raises(O1C117ResidualError, match="response panel"):
        _target(0, response_width=7)
    corpus = tuple(_target(index) for index in range(4))
    with pytest.raises(O1C117ResidualError, match="held-out"):
        fit_outer_fold(corpus, 9)
    duplicate = (corpus[0], corpus[0], corpus[2], corpus[3])
    with pytest.raises(O1C117ResidualError, match="target split"):
        fit_outer_fold(duplicate, 0)
