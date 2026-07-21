"""Frozen BUILD-only local reader for parent-criticality fields.

O1C-0114 keeps the smallest reader selected by the O1C-0113 BUILD-only
prototype.  Each key coordinate receives sixteen local channels: proof-parent
roles one and two, crossed with all/latent/self/pair pivot classes and
count/score statistics.  Missing coordinates are deliberately neutral.

This module binds only the four already-consumed O1C-0043 BUILD fields.  It has
no path or API for DEVELOPMENT, fresh-target, or reveal labels.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence

import numpy as np

from .full256_proof_pool import make_deterministic_known_target
from .living_inverse import KEY_BITS, key_bits
from .proof_parent_criticality import ParentCriticalityField


ATTEMPT_ID = "O1C-0114"
STATE_SCHEMA = "o1c114-parent-criticality-local-reader-state-v1"
BUILD_SEED = 180_018_180_018
BUILD_SPLIT = "BUILD"
BUILD_INDICES = (0, 1, 2, 3)
LAMBDA_GRID = (0.0003, 0.001, 0.003, 0.01, 0.03, 0.1, 0.3, 1.0)
SELECTED_LAMBDA = 0.1
RAW_SIGN_SELECTED_LAMBDA = 0.001
FEATURE_ORDER = tuple(
    f"r{role}_{pivot_type}_{statistic}"
    for role in (1, 2)
    for pivot_type in ("all", "latent", "self", "pair")
    for statistic in ("count", "score")
)
FEATURE_COUNT = len(FEATURE_ORDER)
STATE_VALUE_COUNT = FEATURE_COUNT + 1
STATE_STRUCT = struct.Struct(f"<{STATE_VALUE_COUNT}d")
FROZEN_STATE_SHA256 = (
    "27121a6e3dee2d4852d31d3e5b392e77de79924661995344bc1f5cd37a8b82c0"
)
FROZEN_WEIGHTS_BIAS_FIRST = (
    -0.06930048028558423,
    -0.01301350546091875,
    0.12930899683588643,
    -0.042692539417509716,
    -0.044350606136337505,
    0.0,
    0.0,
    0.09107978150942163,
    0.07654071843870111,
    -0.04178795105922282,
    -0.07049966653786262,
    -0.10256540223536817,
    0.007545274784040951,
    0.0,
    0.0,
    0.025262259715515684,
    -0.03830229063110916,
)
RAW_SIGN_STATE_STRUCT = struct.Struct("<2d")
RAW_SIGN_STATE_SHA256 = (
    "c592173eceadb51f4f06f673826d3bb353a42f94acc2e3a97aeecda837bf2382"
)
RAW_SIGN_WEIGHTS_BIAS_FIRST = (-0.5181595441807412, -0.4804220546049734)


class O1C114ReaderError(RuntimeError):
    """A bound BUILD artifact, reader state, or fit contract differs."""


@dataclass(frozen=True)
class BuildFieldSeal:
    """Immutable identity of one consumed O1C-0043 BUILD field."""

    index: int
    target_id: str
    relative_path: Path
    byte_count: int
    sha256: str
    factor_count: int
    source_sha256: str
    truth_key_sha256: str
    public_view_sha256: str


BUILD_FIELD_SEALS = (
    BuildFieldSeal(
        index=0,
        target_id="build-0000",
        relative_path=Path(
            "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/"
            "fields/build-0000.bin"
        ),
        byte_count=29_816,
        sha256="cd1addc3910fcb76c569cbd578e74be7ab3f635b939bbd899b39bbf7eb0bed54",
        factor_count=930,
        source_sha256=(
            "a766f8668b8d64b0e7d2ca997670c5d72689ce26dff82f0b8fbdb4532b07da9a"
        ),
        truth_key_sha256=(
            "73fd24bc18f0613b5525b63a6554c12b00c6cafab640cddc57469fc1e14a8093"
        ),
        public_view_sha256=(
            "aac539310b1e6ee49a3a82a7e3757afd232f4d5c513a3562489ff98409990481"
        ),
    ),
    BuildFieldSeal(
        index=1,
        target_id="build-0001",
        relative_path=Path(
            "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/"
            "fields/build-0001.bin"
        ),
        byte_count=29_112,
        sha256="e7ca8e47db9a53e3076aa69e4dbc89d627a5658728b753f83f037dfe334bc7d9",
        factor_count=908,
        source_sha256=(
            "05ced5fbfbe8f7180e7d9f5b3ce5b602a2257f400722e8c87a43d304b8dccfc3"
        ),
        truth_key_sha256=(
            "65f5183baadc21598a435203963274ab01104d128d45466e55d63549810328cd"
        ),
        public_view_sha256=(
            "b82e8a060db376cba821ba7143cc2facede4e38db9d785b450343c66e53dce8d"
        ),
    ),
    BuildFieldSeal(
        index=2,
        target_id="build-0002",
        relative_path=Path(
            "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/"
            "fields/build-0002.bin"
        ),
        byte_count=12_752,
        sha256="afda42d32975edfd15cec5a7e2353787298db7a08a0e6e7645423c6427504021",
        factor_count=412,
        source_sha256=(
            "d8362958514d186f7b34b801f2fdcec5a8ffa71b50c01d9dc0857c6486ab3917"
        ),
        truth_key_sha256=(
            "2f4df7b1e0555e0d6eafa9cb2b525c8fa92b9cd9fa8e1ee3762241e4e591da3d"
        ),
        public_view_sha256=(
            "9cb6ad51b47ebf531855a78380e941f423b09f9ec600daa88bd4449ae832d611"
        ),
    ),
    BuildFieldSeal(
        index=3,
        target_id="build-0003",
        relative_path=Path(
            "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/"
            "fields/build-0003.bin"
        ),
        byte_count=35_096,
        sha256="497d31f8131b2b9fd8d7187283dda4707fe5bb734aff7996000190d19afc479a",
        factor_count=1_095,
        source_sha256=(
            "5b05f62fcbd2a46251f0b85f055a66e335cf8fe07a4e3ac531a5d0e65c380285"
        ),
        truth_key_sha256=(
            "a9b2b997f8fec8ffe6f599ea2fd9df0558c5e5209b3ab1b6a6120654bdf54e1d"
        ),
        public_view_sha256=(
            "826c8915e2c4009865637e069d88cda7b1cd981295de45aac020a220c7c96a72"
        ),
    ),
)


@dataclass(frozen=True)
class LocalFeaturePanel:
    """One field's raw, transformed, and neutral-missing local channels."""

    raw: np.ndarray
    transformed: np.ndarray
    population_std: np.ndarray
    normalized: np.ndarray
    active: np.ndarray
    raw_sign: np.ndarray

    def __post_init__(self) -> None:
        matrices = (self.raw, self.transformed, self.normalized)
        if (
            any(matrix.shape != (KEY_BITS, FEATURE_COUNT) for matrix in matrices)
            or self.population_std.shape != (FEATURE_COUNT,)
            or self.active.shape != (KEY_BITS,)
            or self.raw_sign.shape != (KEY_BITS,)
            or self.active.dtype != np.bool_
            or not all(np.all(np.isfinite(matrix)) for matrix in matrices)
            or not np.all(np.isfinite(self.population_std))
            or not np.all(np.isfinite(self.raw_sign))
        ):
            raise O1C114ReaderError("local feature panel differs")


@dataclass(frozen=True)
class BuildTarget:
    """One sealed BUILD field with deterministically regenerated BUILD labels."""

    seal: BuildFieldSeal
    field: ParentCriticalityField
    labels: np.ndarray
    features: LocalFeaturePanel

    def __post_init__(self) -> None:
        if (
            self.labels.shape != (KEY_BITS,)
            or not np.all((self.labels == 0.0) | (self.labels == 1.0))
            or len(self.field.factors) != self.seal.factor_count
        ):
            raise O1C114ReaderError("BUILD target differs")


@dataclass(frozen=True)
class ReaderState:
    """Bias followed by sixteen weights, serialized as little-endian f64."""

    weights_bias_first: tuple[float, ...]

    def __post_init__(self) -> None:
        if (
            len(self.weights_bias_first) != STATE_VALUE_COUNT
            or not all(math.isfinite(value) for value in self.weights_bias_first)
        ):
            raise O1C114ReaderError("reader state differs")

    def to_bytes(self) -> bytes:
        payload = STATE_STRUCT.pack(*self.weights_bias_first)
        if len(payload) != 136:
            raise O1C114ReaderError("reader state byte count differs")
        return payload

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    @classmethod
    def from_bytes(
        cls, payload: bytes, *, expected_sha256: str | None = None
    ) -> ReaderState:
        if not isinstance(payload, bytes) or len(payload) != STATE_STRUCT.size:
            raise O1C114ReaderError("serialized reader state differs")
        digest = hashlib.sha256(payload).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise O1C114ReaderError("reader state SHA-256 differs")
        return cls(tuple(float(value) for value in STATE_STRUCT.unpack(payload)))

    def logits(self, panel: LocalFeaturePanel) -> np.ndarray:
        weights = np.asarray(self.weights_bias_first[1:], dtype=np.float64)
        logits = np.zeros(KEY_BITS, dtype=np.float64)
        logits[panel.active] = (
            self.weights_bias_first[0]
            + _finite_matmul(
                panel.normalized[panel.active], weights, "reader logits"
            )
        )
        return logits

    def probabilities(self, panel: LocalFeaturePanel) -> np.ndarray:
        logits = np.clip(self.logits(panel), -35.0, 35.0)
        return 1.0 / (1.0 + np.exp(-logits))


@dataclass(frozen=True)
class RawSignState:
    """Matched BUILD-only raw-sign control: bias and one coefficient."""

    weights_bias_first: tuple[float, float]

    def __post_init__(self) -> None:
        if not all(math.isfinite(value) for value in self.weights_bias_first):
            raise O1C114ReaderError("raw-sign state differs")

    def to_bytes(self) -> bytes:
        return RAW_SIGN_STATE_STRUCT.pack(*self.weights_bias_first)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    def logits(self, panel: LocalFeaturePanel) -> np.ndarray:
        logits = np.zeros(KEY_BITS, dtype=np.float64)
        logits[panel.active] = (
            self.weights_bias_first[0]
            + self.weights_bias_first[1] * panel.raw_sign[panel.active]
        )
        return logits

    def probabilities(self, panel: LocalFeaturePanel) -> np.ndarray:
        logits = np.clip(self.logits(panel), -35.0, 35.0)
        return 1.0 / (1.0 + np.exp(-logits))


@dataclass(frozen=True)
class FoldMetrics:
    """One target-left-out prospective BUILD score."""

    target_index: int
    active_count: int
    active_correct: int
    deterministic_correct: int
    nll: float
    active_nll: float
    brier: float


@dataclass(frozen=True)
class CrossValidationMetrics:
    """Target-LOO metrics for one fixed reader family and ridge value."""

    reader_kind: Literal["local", "raw_sign"]
    l2: float
    folds: tuple[FoldMetrics, ...]

    @property
    def mean_nll(self) -> float:
        return float(np.mean([fold.nll for fold in self.folds]))

    @property
    def mean_brier(self) -> float:
        return float(np.mean([fold.brier for fold in self.folds]))

    @property
    def active_count(self) -> int:
        return sum(fold.active_count for fold in self.folds)

    @property
    def active_correct(self) -> int:
        return sum(fold.active_correct for fold in self.folds)

    @property
    def deterministic_correct(self) -> int:
        return sum(fold.deterministic_correct for fold in self.folds)

    @property
    def active_accuracy(self) -> float:
        return self.active_correct / self.active_count

    @property
    def neutral_tie_accuracy(self) -> float:
        inactive = KEY_BITS * len(self.folds) - self.active_count
        return (self.active_correct + 0.5 * inactive) / (
            KEY_BITS * len(self.folds)
        )


@dataclass(frozen=True)
class LambdaSelection:
    """A completely enumerated frozen lambda-grid selection."""

    candidates: tuple[CrossValidationMetrics, ...]
    selected: CrossValidationMetrics


@dataclass(frozen=True)
class BuildFreeze:
    """The reproduced BUILD-only model and its matched raw-sign control."""

    state: ReaderState
    raw_sign_state: RawSignState
    reader_selection: LambdaSelection
    raw_sign_selection: LambdaSelection


def _default_lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _sealed_path(root: Path, relative_path: Path) -> Path:
    resolved_root = root.resolve(strict=True)
    path = (resolved_root / relative_path).resolve(strict=True)
    if not path.is_relative_to(resolved_root):
        raise O1C114ReaderError("BUILD field escapes lab root")
    return path


def _seal_for_index(index: int) -> BuildFieldSeal:
    if isinstance(index, bool) or index not in BUILD_INDICES:
        raise O1C114ReaderError("BUILD field index differs")
    return BUILD_FIELD_SEALS[index]


def parse_sealed_build_field(index: int, payload: bytes) -> ParentCriticalityField:
    """Parse one BUILD field only after all immutable byte seals match."""

    seal = _seal_for_index(index)
    if (
        not isinstance(payload, bytes)
        or len(payload) != seal.byte_count
        or hashlib.sha256(payload).hexdigest() != seal.sha256
    ):
        raise O1C114ReaderError("sealed BUILD field bytes differ")
    field = ParentCriticalityField.from_bytes(payload)
    if (
        field.to_bytes() != payload
        or field.state_sha256 != seal.sha256
        or len(field.factors) != seal.factor_count
        or field.source_sha256 != seal.source_sha256
        or field.conflict_horizon != 16
        or field.minimum_abs_units != 1
    ):
        raise O1C114ReaderError("sealed BUILD field metadata differs")
    return field


def load_sealed_build_field(
    index: int, root: str | Path | None = None
) -> ParentCriticalityField:
    """Load exactly one of the four bound O1C-0043 BUILD artifacts."""

    seal = _seal_for_index(index)
    lab_root = _default_lab_root() if root is None else Path(root)
    return parse_sealed_build_field(
        index, _sealed_path(lab_root, seal.relative_path).read_bytes()
    )


def _build_labels(seal: BuildFieldSeal) -> np.ndarray:
    target = make_deterministic_known_target(
        seed=BUILD_SEED, split=BUILD_SPLIT, index=seal.index
    )
    if (
        target.target_id != seal.target_id
        or target.key_sha256 != seal.truth_key_sha256
        or target.public.digest() != seal.public_view_sha256
    ):
        raise O1C114ReaderError("deterministic BUILD target seal differs")
    labels = key_bits(target._key).astype(np.float64)  # noqa: SLF001
    labels.setflags(write=False)
    return labels


def extract_local_features(field: ParentCriticalityField) -> LocalFeaturePanel:
    """Extract the frozen role/pivot local features without label access."""

    if not isinstance(field, ParentCriticalityField):
        raise O1C114ReaderError("parent-criticality field differs")
    raw = np.zeros((KEY_BITS, FEATURE_COUNT), dtype=np.float64)
    raw_sign_accumulator = np.zeros(KEY_BITS, dtype=np.float64)
    feature_index = {name: index for index, name in enumerate(FEATURE_ORDER)}
    for factor in field.factors:
        coordinate = factor.key_variable - 1
        raw_sign_accumulator[coordinate] += factor.score_units
        role = min(factor.parent_role, 4)
        if role not in (1, 2):
            continue
        pivot_variable = abs(factor.expected_pivot)
        if pivot_variable > KEY_BITS:
            pivot_type = "latent"
        elif pivot_variable == factor.key_variable:
            pivot_type = "self"
        else:
            pivot_type = "pair"
        for feature_type in ("all", pivot_type):
            count_index = feature_index[f"r{role}_{feature_type}_count"]
            score_index = feature_index[f"r{role}_{feature_type}_score"]
            raw[coordinate, count_index] += abs(factor.score_units)
            raw[coordinate, score_index] += factor.score_units

    transformed = np.sign(raw) * np.log1p(np.abs(raw))
    population_std = np.std(transformed, axis=0, ddof=0, dtype=np.float64)
    normalized = np.zeros_like(transformed)
    variable_channels = population_std > 0.0
    normalized[:, variable_channels] = (
        transformed[:, variable_channels] / population_std[variable_channels]
    )
    active = np.any(raw != 0.0, axis=1)
    raw_sign = np.sign(raw_sign_accumulator)
    for array in (
        raw,
        transformed,
        population_std,
        normalized,
        active,
        raw_sign,
    ):
        array.setflags(write=False)
    return LocalFeaturePanel(
        raw=raw,
        transformed=transformed,
        population_std=population_std,
        normalized=normalized,
        active=active,
        raw_sign=raw_sign,
    )


def load_build_corpus(root: str | Path | None = None) -> tuple[BuildTarget, ...]:
    """Load the four sealed BUILD fields and regenerate only BUILD labels."""

    targets = []
    for seal in BUILD_FIELD_SEALS:
        field = load_sealed_build_field(seal.index, root)
        targets.append(
            BuildTarget(
                seal=seal,
                field=field,
                labels=_build_labels(seal),
                features=extract_local_features(field),
            )
        )
    return tuple(targets)


def _finite_matmul(
    left: np.ndarray, right: np.ndarray, label: str
) -> np.ndarray:
    """Multiply while rejecting real non-finite output from either NumPy stack."""

    # NumPy 2/Accelerate can surface stale floating-point status flags as a
    # RuntimeWarning here even when every operand and result is finite.  The
    # explicit result check preserves fail-closed behavior across both stacks.
    with np.errstate(divide="ignore", invalid="ignore", over="ignore"):
        result = np.asarray(left @ right, dtype=np.float64)
    if not np.all(np.isfinite(result)):
        raise O1C114ReaderError(f"{label} produced non-finite output")
    return result


def _fit_logistic(
    design: np.ndarray,
    labels: np.ndarray,
    sample_weights: np.ndarray,
    *,
    l2: float,
) -> np.ndarray:
    if (
        design.ndim != 2
        or design.shape[0] != labels.shape[0]
        or labels.shape != sample_weights.shape
        or design.shape[1] < 1
        or not math.isfinite(l2)
        or l2 < 0.0
        or not np.all(np.isfinite(design))
        or not np.all((labels == 0.0) | (labels == 1.0))
        or not np.all(np.isfinite(sample_weights))
        or np.any(sample_weights <= 0.0)
    ):
        raise O1C114ReaderError("logistic fit input differs")
    weights = np.asarray(sample_weights, dtype=np.float64)
    weights = weights / np.sum(weights, dtype=np.float64)
    parameters = np.zeros(design.shape[1], dtype=np.float64)
    penalty = np.ones(design.shape[1], dtype=np.float64)
    penalty[0] = 0.0
    for _ in range(100):
        logits = _finite_matmul(design, parameters, "logistic logits")
        probabilities = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
        gradient = _finite_matmul(
            design.T,
            weights * (probabilities - labels),
            "logistic gradient",
        )
        gradient += l2 * penalty * parameters
        curvature = weights * probabilities * (1.0 - probabilities)
        hessian = _finite_matmul(
            design.T * curvature, design, "logistic Hessian"
        )
        hessian += np.diag(l2 * penalty + 1e-12)
        try:
            step = np.linalg.solve(hessian, gradient)
        except np.linalg.LinAlgError as error:
            raise O1C114ReaderError("logistic fit is singular") from error
        if not np.all(np.isfinite(step)):
            raise O1C114ReaderError("logistic fit produced non-finite step")
        parameters -= step
        if float(np.max(np.abs(step))) < 1e-12:
            break
    if not np.all(np.isfinite(parameters)):
        raise O1C114ReaderError("logistic fit produced non-finite state")
    return parameters


def _training_rows(
    corpus: Sequence[BuildTarget],
    holdout_index: int | None,
    reader_kind: Literal["local", "raw_sign"],
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    designs: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    weights: list[np.ndarray] = []
    training_targets = [
        target for target in corpus if target.seal.index != holdout_index
    ]
    if len(training_targets) not in (3, 4):
        raise O1C114ReaderError("BUILD training split differs")
    for target in training_targets:
        active = target.features.active
        if not np.any(active):
            raise O1C114ReaderError("BUILD target has no active coordinates")
        if reader_kind == "local":
            feature_rows = target.features.normalized[active]
        elif reader_kind == "raw_sign":
            feature_rows = target.features.raw_sign[active, None]
        else:
            raise O1C114ReaderError("reader kind differs")
        designs.append(
            np.column_stack(
                (np.ones(int(np.sum(active)), dtype=np.float64), feature_rows)
            )
        )
        labels.append(target.labels[active])
        weights.append(
            np.full(
                int(np.sum(active)),
                1.0 / (len(training_targets) * int(np.sum(active))),
                dtype=np.float64,
            )
        )
    return (
        np.concatenate(designs),
        np.concatenate(labels),
        np.concatenate(weights),
    )


def _fold_metrics(
    target: BuildTarget,
    parameters: np.ndarray,
    reader_kind: Literal["local", "raw_sign"],
) -> FoldMetrics:
    active = target.features.active
    if reader_kind == "local":
        feature_rows = target.features.normalized[active]
    else:
        feature_rows = target.features.raw_sign[active, None]
    logits = np.zeros(KEY_BITS, dtype=np.float64)
    logits[active] = _finite_matmul(
        np.column_stack(
            (np.ones(int(np.sum(active)), dtype=np.float64), feature_rows)
        ),
        parameters,
        "fold logits",
    )
    probabilities = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
    hard = logits > 0.0
    labels_bool = target.labels.astype(np.bool_)
    losses = np.logaddexp(0.0, logits) - target.labels * logits
    return FoldMetrics(
        target_index=target.seal.index,
        active_count=int(np.sum(active)),
        active_correct=int(np.sum(hard[active] == labels_bool[active])),
        deterministic_correct=int(np.sum(hard == labels_bool)),
        nll=float(np.mean(losses)),
        active_nll=float(np.mean(losses[active])),
        brier=float(np.mean((probabilities - target.labels) ** 2)),
    )


def cross_validate(
    corpus: Sequence[BuildTarget],
    *,
    l2: float,
    reader_kind: Literal["local", "raw_sign"] = "local",
) -> CrossValidationMetrics:
    """Run the exact four-fold target-LOO protocol for one ridge value."""

    if tuple(target.seal.index for target in corpus) != BUILD_INDICES:
        raise O1C114ReaderError("BUILD corpus order differs")
    folds = []
    for target in corpus:
        design, labels, weights = _training_rows(
            corpus, target.seal.index, reader_kind
        )
        parameters = _fit_logistic(
            design, labels, weights, l2=float(l2)
        )
        folds.append(_fold_metrics(target, parameters, reader_kind))
    return CrossValidationMetrics(
        reader_kind=reader_kind, l2=float(l2), folds=tuple(folds)
    )


def select_lambda(
    corpus: Sequence[BuildTarget],
    *,
    reader_kind: Literal["local", "raw_sign"] = "local",
) -> LambdaSelection:
    """Select solely by minimum target-LOO all-256-bit NLL."""

    candidates = tuple(
        cross_validate(corpus, l2=l2, reader_kind=reader_kind)
        for l2 in LAMBDA_GRID
    )
    selected = min(candidates, key=lambda candidate: candidate.mean_nll)
    return LambdaSelection(candidates=candidates, selected=selected)


def fit_build_reader(
    corpus: Sequence[BuildTarget], *, l2: float = SELECTED_LAMBDA
) -> ReaderState:
    """Fit the final target-balanced reader on all four BUILD targets."""

    if tuple(target.seal.index for target in corpus) != BUILD_INDICES:
        raise O1C114ReaderError("BUILD corpus order differs")
    design, labels, weights = _training_rows(corpus, None, "local")
    parameters = _fit_logistic(design, labels, weights, l2=float(l2))
    return ReaderState(tuple(float(value) for value in parameters))


def fit_build_raw_sign_control(
    corpus: Sequence[BuildTarget], *, l2: float = RAW_SIGN_SELECTED_LAMBDA
) -> RawSignState:
    """Fit the matched raw-sign control once on all four BUILD targets."""

    if tuple(target.seal.index for target in corpus) != BUILD_INDICES:
        raise O1C114ReaderError("BUILD corpus order differs")
    design, labels, weights = _training_rows(corpus, None, "raw_sign")
    parameters = _fit_logistic(design, labels, weights, l2=float(l2))
    return RawSignState((float(parameters[0]), float(parameters[1])))


def frozen_reader_state() -> ReaderState:
    """Return the exact 136-byte reader selected before O1C-0114 testing."""

    state = ReaderState(FROZEN_WEIGHTS_BIAS_FIRST)
    if state.sha256 != FROZEN_STATE_SHA256:
        raise O1C114ReaderError("embedded frozen reader state differs")
    return state


def frozen_raw_sign_state() -> RawSignState:
    """Return the immutable matched-control state selected on BUILD only."""

    state = RawSignState(RAW_SIGN_WEIGHTS_BIAS_FIRST)
    if state.sha256 != RAW_SIGN_STATE_SHA256:
        raise O1C114ReaderError("embedded raw-sign state differs")
    return state


def reproduce_build_freeze(root: str | Path | None = None) -> BuildFreeze:
    """Reproduce selection, controls, and the exact immutable model state."""

    corpus = load_build_corpus(root)
    reader_selection = select_lambda(corpus, reader_kind="local")
    raw_sign_selection = select_lambda(corpus, reader_kind="raw_sign")
    if reader_selection.selected.l2 != SELECTED_LAMBDA:
        raise O1C114ReaderError("selected local-reader lambda differs")
    if raw_sign_selection.selected.l2 != RAW_SIGN_SELECTED_LAMBDA:
        raise O1C114ReaderError("selected raw-sign lambda differs")
    state = fit_build_reader(corpus, l2=reader_selection.selected.l2)
    raw_sign_state = fit_build_raw_sign_control(
        corpus, l2=raw_sign_selection.selected.l2
    )
    frozen_state = frozen_reader_state()
    if not np.allclose(
        state.weights_bias_first,
        frozen_state.weights_bias_first,
        rtol=0.0,
        atol=2e-14,
    ):
        raise O1C114ReaderError("reproduced frozen reader state differs")
    frozen_raw_sign = frozen_raw_sign_state()
    if not np.allclose(
        raw_sign_state.weights_bias_first,
        frozen_raw_sign.weights_bias_first,
        rtol=0.0,
        atol=2e-14,
    ):
        raise O1C114ReaderError("reproduced raw-sign state differs")
    return BuildFreeze(
        state=frozen_state,
        raw_sign_state=frozen_raw_sign,
        reader_selection=reader_selection,
        raw_sign_selection=raw_sign_selection,
    )


__all__ = [
    "ATTEMPT_ID",
    "BUILD_FIELD_SEALS",
    "BUILD_INDICES",
    "BUILD_SEED",
    "BuildFieldSeal",
    "BuildFreeze",
    "BuildTarget",
    "CrossValidationMetrics",
    "FEATURE_ORDER",
    "FROZEN_STATE_SHA256",
    "FoldMetrics",
    "LAMBDA_GRID",
    "LambdaSelection",
    "LocalFeaturePanel",
    "O1C114ReaderError",
    "RAW_SIGN_STATE_SHA256",
    "RAW_SIGN_SELECTED_LAMBDA",
    "RawSignState",
    "ReaderState",
    "SELECTED_LAMBDA",
    "cross_validate",
    "extract_local_features",
    "fit_build_reader",
    "fit_build_raw_sign_control",
    "frozen_raw_sign_state",
    "frozen_reader_state",
    "load_build_corpus",
    "load_sealed_build_field",
    "parse_sealed_build_field",
    "reproduce_build_freeze",
    "select_lambda",
]
