"""Nested BUILD-only identity residual for eight chronology features.

This module has no artifact, split-name, solver, Page, DEVELOPMENT, fresh-target
or file-loading interface.  Callers must freeze every label-free chronological
panel before constructing :class:`ResidualTarget` objects.
"""

from __future__ import annotations

import hashlib
import math
import warnings
from dataclasses import dataclass
from typing import Sequence, cast

import numpy as np

from .o1c114_parent_criticality_local_reader import LocalFeaturePanel


KEY_BITS = 256
RESPONSE_FEATURE_COUNT = 8
BASE_L2 = 0.1
ALPHA_GRID = tuple(index / 200.0 for index in range(401))
BASE_PARAMETER_COUNT = 17
BASE_STATE_BYTES = BASE_PARAMETER_COUNT * np.dtype("<f8").itemsize
RESIDUAL_STATE_BYTES = RESPONSE_FEATURE_COUNT * np.dtype("<f8").itemsize
COMPOSED_READOUT_BYTES = BASE_STATE_BYTES + RESIDUAL_STATE_BYTES


class O1C117ResidualError(ValueError):
    """A chronology response, split, fit, or serialized readout differs."""


def _frozen_float64(value: object, shape: tuple[int, ...], label: str) -> np.ndarray:
    array = np.asarray(value)
    if array.dtype != np.float64 or array.shape != shape or not np.all(np.isfinite(array)):
        raise O1C117ResidualError(f"{label} differs")
    frozen = np.frombuffer(
        array.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8"
    ).reshape(shape)
    frozen.setflags(write=False)
    return frozen


def _finite_matmul(left: np.ndarray, right: np.ndarray, label: str) -> np.ndarray:
    with warnings.catch_warnings(), np.errstate(
        divide="ignore", invalid="ignore", over="ignore"
    ):
        warnings.simplefilter("ignore", RuntimeWarning)
        result = np.asarray(left @ right, dtype=np.float64)
    if not np.all(np.isfinite(result)):
        raise O1C117ResidualError(f"{label} produced non-finite output")
    return result


@dataclass(frozen=True, eq=False)
class ResidualTarget:
    """One already-frozen chronology panel with late-bound BUILD labels."""

    index: int
    local: LocalFeaturePanel
    response: np.ndarray
    labels: np.ndarray

    def __post_init__(self) -> None:
        if (
            isinstance(self.index, bool)
            or not isinstance(self.index, int)
            or self.index < 0
            or not isinstance(self.local, LocalFeaturePanel)
        ):
            raise O1C117ResidualError("residual target identity differs")
        response = _frozen_float64(
            self.response,
            (KEY_BITS, RESPONSE_FEATURE_COUNT),
            "chronology response panel",
        )
        labels = _frozen_float64(self.labels, (KEY_BITS,), "BUILD labels")
        if not np.all((labels == 0.0) | (labels == 1.0)):
            raise O1C117ResidualError("BUILD labels must be binary")
        object.__setattr__(self, "response", response)
        object.__setattr__(self, "labels", labels)


@dataclass(frozen=True, eq=False)
class BaseFit:
    """Fold-specific O1C-0114-compatible bias plus sixteen coefficients."""

    parameters: np.ndarray
    training_indices: tuple[int, ...]

    def __post_init__(self) -> None:
        parameters = _frozen_float64(
            self.parameters, (BASE_PARAMETER_COUNT,), "base parameters"
        )
        if (
            not self.training_indices
            or len(set(self.training_indices)) != len(self.training_indices)
            or tuple(sorted(self.training_indices)) != self.training_indices
        ):
            raise O1C117ResidualError("base training split differs")
        object.__setattr__(self, "parameters", parameters)

    def to_bytes(self) -> bytes:
        payload = self.parameters.astype("<f8", copy=False).tobytes()
        if len(payload) != BASE_STATE_BYTES:
            raise O1C117ResidualError("base state byte count differs")
        return payload

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()


@dataclass(frozen=True, eq=False)
class OffsetRidgeFit:
    """No-bias scale-invariant chronology residual fit."""

    weights: np.ndarray
    regularization: float
    training_indices: tuple[int, ...]

    def __post_init__(self) -> None:
        weights = _frozen_float64(
            self.weights, (RESPONSE_FEATURE_COUNT,), "offset-ridge weights"
        )
        if (
            not math.isfinite(self.regularization)
            or self.regularization < 0.0
            or not self.training_indices
            or len(set(self.training_indices)) != len(self.training_indices)
            or tuple(sorted(self.training_indices)) != self.training_indices
        ):
            raise O1C117ResidualError("offset-ridge fit differs")
        object.__setattr__(self, "weights", weights)


@dataclass(frozen=True, eq=False)
class InnerOOF:
    """Three inner-held-out raw corrections and fold-safe offsets."""

    target_indices: tuple[int, int, int]
    training_indices: tuple[tuple[int, int], tuple[int, int], tuple[int, int]]
    raw_predictions: np.ndarray
    offsets: np.ndarray
    labels: np.ndarray
    regularizations: tuple[float, float, float]

    def __post_init__(self) -> None:
        if (
            tuple(sorted(self.target_indices)) != self.target_indices
            or len(set(self.target_indices)) != 3
            or any(
                held in trained
                or len(set(trained)) != 2
                or tuple(sorted(trained)) != trained
                or set(trained) != set(self.target_indices) - {held}
                for held, trained in zip(
                    self.target_indices, self.training_indices, strict=True
                )
            )
            or any(
                not math.isfinite(value) or value < 0.0
                for value in self.regularizations
            )
        ):
            raise O1C117ResidualError("inner OOF split differs")
        object.__setattr__(
            self,
            "raw_predictions",
            _frozen_float64(
                self.raw_predictions, (3, KEY_BITS), "inner raw predictions"
            ),
        )
        object.__setattr__(
            self,
            "offsets",
            _frozen_float64(self.offsets, (3, KEY_BITS), "inner offsets"),
        )
        labels = _frozen_float64(self.labels, (3, KEY_BITS), "inner labels")
        if not np.all((labels == 0.0) | (labels == 1.0)):
            raise O1C117ResidualError("inner labels differ")
        object.__setattr__(self, "labels", labels)


@dataclass(frozen=True, eq=False)
class OuterPrediction:
    """One nested target-left-out identity-residual prediction."""

    held_out_index: int
    training_indices: tuple[int, int, int]
    alpha: float
    base_fit: BaseFit
    residual_fit: OffsetRidgeFit
    effective_weights: np.ndarray
    base_logits: np.ndarray
    raw_residual: np.ndarray
    effective_residual: np.ndarray
    logits: np.ndarray
    inner: InnerOOF
    alpha_bit_evaluations: int

    def __post_init__(self) -> None:
        if (
            self.held_out_index in self.training_indices
            or tuple(sorted(self.training_indices)) != self.training_indices
            or self.base_fit.training_indices != self.training_indices
            or self.residual_fit.training_indices != self.training_indices
            or self.alpha not in ALPHA_GRID
            or self.alpha_bit_evaluations != len(ALPHA_GRID) * 3 * KEY_BITS
        ):
            raise O1C117ResidualError("outer split or alpha differs")
        effective = _frozen_float64(
            self.effective_weights,
            (RESPONSE_FEATURE_COUNT,),
            "effective residual weights",
        )
        base = _frozen_float64(self.base_logits, (KEY_BITS,), "base logits")
        raw = _frozen_float64(self.raw_residual, (KEY_BITS,), "raw residual")
        correction = _frozen_float64(
            self.effective_residual, (KEY_BITS,), "effective residual"
        )
        logits = _frozen_float64(self.logits, (KEY_BITS,), "outer logits")
        if (
            not np.array_equal(effective, self.alpha * self.residual_fit.weights)
            or not np.array_equal(logits, base + correction)
            or not np.allclose(
                correction,
                self.alpha * raw,
                rtol=0.0,
                atol=2e-15,
            )
        ):
            raise O1C117ResidualError("outer identity-residual equation differs")
        object.__setattr__(self, "effective_weights", effective)
        object.__setattr__(self, "base_logits", base)
        object.__setattr__(self, "raw_residual", raw)
        object.__setattr__(self, "effective_residual", correction)
        object.__setattr__(self, "logits", logits)

    def residual_state_bytes(self) -> bytes:
        payload = self.effective_weights.astype("<f8", copy=False).tobytes()
        if len(payload) != RESIDUAL_STATE_BYTES:
            raise O1C117ResidualError("effective residual byte count differs")
        return payload


def _checked_targets(
    targets: Sequence[ResidualTarget], *, allowed_counts: tuple[int, ...]
) -> tuple[ResidualTarget, ...]:
    if isinstance(targets, (str, bytes, bytearray)) or not isinstance(
        targets, Sequence
    ):
        raise O1C117ResidualError("targets must be a sequence")
    checked = tuple(targets)
    indices = tuple(target.index for target in checked)
    if (
        len(checked) not in allowed_counts
        or any(not isinstance(target, ResidualTarget) for target in checked)
        or tuple(sorted(indices)) != indices
        or len(set(indices)) != len(indices)
    ):
        raise O1C117ResidualError("target split differs")
    return checked


def _fit_logistic(
    design: np.ndarray,
    labels: np.ndarray,
    sample_weights: np.ndarray,
    *,
    l2: float,
) -> np.ndarray:
    if (
        design.ndim != 2
        or design.shape[1] != BASE_PARAMETER_COUNT
        or design.shape[0] != labels.size
        or labels.shape != sample_weights.shape
        or not np.all(np.isfinite(design))
        or not np.all((labels == 0.0) | (labels == 1.0))
        or not np.all(np.isfinite(sample_weights))
        or np.any(sample_weights <= 0.0)
        or not math.isfinite(l2)
        or l2 < 0.0
    ):
        raise O1C117ResidualError("base logistic input differs")
    normalized_weights = sample_weights / np.sum(sample_weights, dtype=np.float64)
    parameters = np.zeros(BASE_PARAMETER_COUNT, dtype=np.float64)
    penalty = np.ones(BASE_PARAMETER_COUNT, dtype=np.float64)
    penalty[0] = 0.0
    for _ in range(100):
        logits = _finite_matmul(design, parameters, "base logits")
        probabilities = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
        gradient = _finite_matmul(
            design.T,
            normalized_weights * (probabilities - labels),
            "base gradient",
        )
        gradient += l2 * penalty * parameters
        curvature = normalized_weights * probabilities * (1.0 - probabilities)
        hessian = _finite_matmul(design.T * curvature, design, "base Hessian")
        hessian += np.diag(l2 * penalty + 1e-12)
        try:
            step = np.linalg.solve(hessian, gradient)
        except np.linalg.LinAlgError as exc:
            raise O1C117ResidualError("base logistic solve failed") from exc
        if not np.all(np.isfinite(step)):
            raise O1C117ResidualError("base logistic step is non-finite")
        parameters -= step
        if float(np.max(np.abs(step))) < 1e-12:
            break
    return _frozen_float64(parameters, (BASE_PARAMETER_COUNT,), "base fit")


def fit_base(targets: Sequence[ResidualTarget]) -> BaseFit:
    """Fit the exact O1C-0114 local reader on two, three, or four targets."""

    checked = _checked_targets(targets, allowed_counts=(2, 3, 4))
    designs: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    weights: list[np.ndarray] = []
    for target in checked:
        active = target.local.active
        active_count = int(np.sum(active))
        if active_count == 0:
            raise O1C117ResidualError("base target has no active coordinates")
        designs.append(
            np.column_stack(
                (
                    np.ones(active_count, dtype=np.float64),
                    target.local.normalized[active],
                )
            )
        )
        labels.append(target.labels[active])
        weights.append(
            np.full(
                active_count,
                1.0 / (len(checked) * active_count),
                dtype=np.float64,
            )
        )
    parameters = _fit_logistic(
        np.concatenate(designs),
        np.concatenate(labels),
        np.concatenate(weights),
        l2=BASE_L2,
    )
    return BaseFit(parameters, tuple(target.index for target in checked))


def base_logits(fit: BaseFit, target: ResidualTarget) -> np.ndarray:
    """Read one target with a fold-specific O1C-0114 base fit."""

    if not isinstance(fit, BaseFit) or not isinstance(target, ResidualTarget):
        raise O1C117ResidualError("base read input differs")
    active = target.local.active
    logits = np.zeros(KEY_BITS, dtype=np.float64)
    logits[active] = _finite_matmul(
        np.column_stack(
            (
                np.ones(int(np.sum(active)), dtype=np.float64),
                target.local.normalized[active],
            )
        ),
        fit.parameters,
        "base readout",
    )
    return _frozen_float64(logits, (KEY_BITS,), "base readout")


def fit_offset_ridge(
    targets: Sequence[ResidualTarget], offsets: Sequence[np.ndarray]
) -> OffsetRidgeFit:
    """Fit the fixed scale-invariant no-bias eight-feature residual."""

    checked = _checked_targets(targets, allowed_counts=(2, 3, 4))
    if len(offsets) != len(checked):
        raise O1C117ResidualError("offset target count differs")
    checked_offsets = tuple(
        _frozen_float64(offset, (KEY_BITS,), f"offset[{index}]")
        for index, offset in enumerate(offsets)
    )
    matrix = np.concatenate([target.response for target in checked])
    signed_labels = np.concatenate([2.0 * target.labels - 1.0 for target in checked])
    offset_vector = np.concatenate(checked_offsets)
    residual = signed_labels - np.tanh(offset_vector / 2.0)
    regularization = float(
        np.sum(np.square(matrix), dtype=np.float64) / RESPONSE_FEATURE_COUNT
    )
    if not math.isfinite(regularization):
        raise O1C117ResidualError("offset-ridge scale is non-finite")
    if regularization == 0.0:
        weights = np.zeros(RESPONSE_FEATURE_COUNT, dtype=np.float64)
    else:
        scale = math.sqrt(regularization)
        standardized = matrix / scale
        gram = _finite_matmul(standardized, standardized.T, "offset-ridge Gram")
        gram = 0.5 * (gram + gram.T)
        gram.flat[:: gram.shape[0] + 1] += 1.0
        try:
            dual = np.linalg.solve(gram, residual)
        except np.linalg.LinAlgError as exc:
            raise O1C117ResidualError("offset-ridge solve failed") from exc
        weights = _finite_matmul(
            standardized.T, dual, "offset-ridge weights"
        ) / scale
    weights[weights == 0.0] = 0.0
    return OffsetRidgeFit(
        weights=weights,
        regularization=regularization,
        training_indices=tuple(target.index for target in checked),
    )


def fit_inner_oof(targets: Sequence[ResidualTarget]) -> InnerOOF:
    """Generate three fold-safe inner predictions without selecting alpha."""

    checked = _checked_targets(targets, allowed_counts=(3,))
    raw = np.empty((3, KEY_BITS), dtype=np.float64)
    offsets = np.empty((3, KEY_BITS), dtype=np.float64)
    labels = np.empty((3, KEY_BITS), dtype=np.float64)
    splits: list[tuple[int, int]] = []
    regularizations: list[float] = []
    for position, held_out in enumerate(checked):
        training = tuple(target for target in checked if target.index != held_out.index)
        base = fit_base(training)
        training_offsets = tuple(base_logits(base, target) for target in training)
        residual = fit_offset_ridge(training, training_offsets)
        raw[position] = _finite_matmul(
            held_out.response, residual.weights, "inner raw prediction"
        )
        offsets[position] = base_logits(base, held_out)
        labels[position] = held_out.labels
        splits.append(cast(tuple[int, int], base.training_indices))
        regularizations.append(residual.regularization)
    return InnerOOF(
        target_indices=cast(tuple[int, int, int], tuple(t.index for t in checked)),
        training_indices=cast(
            tuple[tuple[int, int], tuple[int, int], tuple[int, int]], tuple(splits)
        ),
        raw_predictions=raw,
        offsets=offsets,
        labels=labels,
        regularizations=cast(tuple[float, float, float], tuple(regularizations)),
    )


def select_nonnegative_alpha(inner: InnerOOF) -> tuple[float, int]:
    """Choose the first grid value attaining minimum inner-OOF NLL."""

    if not isinstance(inner, InnerOOF):
        raise O1C117ResidualError("inner freeze differs")
    raw = inner.raw_predictions.reshape(-1)
    offsets = inner.offsets.reshape(-1)
    labels = inner.labels.reshape(-1)
    best_alpha = ALPHA_GRID[0]
    best_nll = math.inf
    for alpha in ALPHA_GRID:
        logits = offsets + alpha * raw
        nll = float(
            np.mean(np.logaddexp(0.0, logits) - labels * logits, dtype=np.float64)
        )
        if not math.isfinite(nll):
            raise O1C117ResidualError("alpha NLL is non-finite")
        if nll < best_nll:
            best_nll = nll
            best_alpha = alpha
    return best_alpha, len(ALPHA_GRID) * raw.size


def finish_outer_fold(
    corpus: Sequence[ResidualTarget], held_out_index: int, inner: InnerOOF
) -> OuterPrediction:
    """Finish one outer fold from an already-persisted inner OOF freeze."""

    checked = _checked_targets(corpus, allowed_counts=(4,))
    matches = [target for target in checked if target.index == held_out_index]
    if len(matches) != 1 or not isinstance(inner, InnerOOF):
        raise O1C117ResidualError("outer held-out target differs")
    held_out = matches[0]
    training = tuple(target for target in checked if target.index != held_out_index)
    training_indices = tuple(target.index for target in training)
    if inner.target_indices != training_indices:
        raise O1C117ResidualError("inner freeze does not match outer training split")
    alpha, evaluations = select_nonnegative_alpha(inner)
    base = fit_base(training)
    training_offsets = tuple(base_logits(base, target) for target in training)
    residual = fit_offset_ridge(training, training_offsets)
    held_base = base_logits(base, held_out)
    raw = _finite_matmul(held_out.response, residual.weights, "outer raw prediction")
    effective = alpha * residual.weights
    effective[effective == 0.0] = 0.0
    correction = _finite_matmul(
        held_out.response, effective, "outer effective residual"
    )
    logits = held_base + correction
    return OuterPrediction(
        held_out_index=held_out_index,
        training_indices=cast(tuple[int, int, int], base.training_indices),
        alpha=alpha,
        base_fit=base,
        residual_fit=residual,
        effective_weights=effective,
        base_logits=held_base,
        raw_residual=raw,
        effective_residual=correction,
        logits=logits,
        inner=inner,
        alpha_bit_evaluations=evaluations,
    )


def fit_outer_fold(
    corpus: Sequence[ResidualTarget], held_out_index: int
) -> OuterPrediction:
    """Run one complete nested target-left-out identity-residual fold."""

    checked = _checked_targets(corpus, allowed_counts=(4,))
    training = tuple(target for target in checked if target.index != held_out_index)
    if len(training) != 3:
        raise O1C117ResidualError("outer held-out target differs")
    return finish_outer_fold(checked, held_out_index, fit_inner_oof(training))


__all__ = [
    "ALPHA_GRID",
    "BASE_L2",
    "BASE_STATE_BYTES",
    "COMPOSED_READOUT_BYTES",
    "BaseFit",
    "InnerOOF",
    "O1C117ResidualError",
    "OffsetRidgeFit",
    "OuterPrediction",
    "RESIDUAL_STATE_BYTES",
    "RESPONSE_FEATURE_COUNT",
    "ResidualTarget",
    "base_logits",
    "finish_outer_fold",
    "fit_base",
    "fit_inner_oof",
    "fit_offset_ridge",
    "fit_outer_fold",
    "select_nonnegative_alpha",
]
