from __future__ import annotations

import numpy as np

from o1_crypto_lab.o1c114_parent_criticality_local_reader import LocalFeaturePanel
from o1_crypto_lab.o1c116_hamir_residual import (
    ALPHA_GRID,
    BASE_STATE_BYTES,
    RESIDUAL_STATE_BYTES,
    InnerOOF,
    ResidualTarget,
    base_logits,
    fit_base,
    fit_offset_ridge,
    fit_outer_fold,
    select_nonnegative_alpha,
)


def _target(index: int, *, zero_response: bool = False) -> ResidualTarget:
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
    response = np.zeros((256, 16), dtype=np.float64)
    if not zero_response:
        response[:, 0] = normalized[:, 0]
        response[:, 1] = np.cos((coordinate + 3.0 * index) / 13.0)
    labels = ((coordinate.astype(int) + index) % 2).astype(np.float64)
    return ResidualTarget(index=index, local=panel, response=response, labels=labels)


def test_base_state_and_zero_residual_are_exact() -> None:
    targets = tuple(_target(index, zero_response=True) for index in range(3))
    base = fit_base(targets[:2])
    assert len(base.to_bytes()) == BASE_STATE_BYTES == 136
    offsets = tuple(base_logits(base, target) for target in targets[:2])
    residual = fit_offset_ridge(targets[:2], offsets)
    assert residual.regularization == 0.0
    assert np.array_equal(residual.weights, np.zeros(16))
    assert RESIDUAL_STATE_BYTES == 128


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
    assert all(held not in trained for held, trained in zip(
        first.inner.target_indices, first.inner.training_indices, strict=True
    ))
    assert np.array_equal(first.logits, repeated.logits)
    assert first.alpha == repeated.alpha
    assert len(first.residual_state_bytes()) == RESIDUAL_STATE_BYTES
    assert np.array_equal(
        first.logits,
        first.base_logits + first.effective_residual,
    )
