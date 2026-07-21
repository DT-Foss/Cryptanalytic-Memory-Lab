from __future__ import annotations

import hashlib
import math
from pathlib import Path

import numpy as np

from o1_crypto_lab import o1c114_parent_criticality_local_reader_run as run


ROOT = Path(__file__).resolve().parents[1]
LABEL_PATH = (
    ROOT
    / "runs/20260717_152827_O1C-0018_full256-online-real-gate-dev-v1/"
    "artifacts/labels.bitpack"
).resolve()


def _f64_sha(values: np.ndarray) -> str:
    payload = np.ascontiguousarray(values, dtype="<f8").tobytes(order="C")
    return hashlib.sha256(payload).hexdigest()


def test_config_validation_never_reads_development_labels(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    original = Path.read_bytes

    def guarded(path: Path) -> bytes:
        if path.resolve() == LABEL_PATH:
            raise AssertionError("load_config touched DEVELOPMENT labels")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", guarded)
    config, payload, path = run.load_config(root=ROOT)
    assert config["attempt_id"] == "O1C-0114"
    assert path == ROOT / run.DEFAULT_CONFIG_RELATIVE
    assert hashlib.sha256(payload).hexdigest() == (
        "542dc198ed67ed82da91122224be0581fea1ff26175fa0954930926fc2aff361"
    )


def test_all_development_predictions_are_fixed_without_labels() -> None:
    predictions = run.prepare_development_predictions(root=ROOT)
    assert [prediction.seal.target_id for prediction in predictions] == [
        "development-0000",
        "development-0001",
    ]
    assert [int(np.sum(prediction.panel.active)) for prediction in predictions] == [
        151,
        130,
    ]
    assert [
        {name: _f64_sha(prediction.logits[name]) for name in run.CONTROL_NAMES}
        for prediction in predictions
    ] == [
        {
            "primary": (
                "89ae3339dbf57cb9310d95b82b6fe010fc40b073a391f8179ecd66631ef28782"
            ),
            "raw_sign": (
                "8f8cfe7d0b4dead20b2eb6546225869346235dcb83f3306fb2d5e86565e204cb"
            ),
            "coordinate_rotated": (
                "75d9efd96f1c0bf4987f6f722cf7dfc05598fe3a89b2dc1cf6cb27ed0ccdaf74"
            ),
        },
        {
            "primary": (
                "c69e238be2dbb17908fd8788bd82818473ff58536a3190c76c2524a7c534ba24"
            ),
            "raw_sign": (
                "786a7e58aa33992d235112ba28dab184d4dee9e90a86be5e7880073733ec25d3"
            ),
            "coordinate_rotated": (
                "75f27be8cd028270baf8d4db0438c6e5c8d28472136c5dc1e0ba2fe034ab8802"
            ),
        },
    ]


def test_inactive_coordinates_are_neutral_in_reported_metrics() -> None:
    logits = np.zeros(256, dtype=np.float64)
    active = np.zeros(256, dtype=np.bool_)
    active[:4] = True
    logits[:4] = np.array([2.0, -2.0, 2.0, -2.0])
    labels = np.zeros(256, dtype=np.float64)
    labels[:4] = np.array([1.0, 0.0, 0.0, 1.0])
    metrics = run._arm_metrics(logits, labels, active)  # noqa: SLF001
    assert metrics["active_count"] == 4
    assert metrics["active_correct"] == 2
    assert metrics["neutral_tie_expected_correct"] == 128.0
    assert metrics["neutral_tie_accuracy"] == 0.5


def test_predeclared_transfer_tiers_do_not_discard_small_positive_effects() -> None:
    gates = {
        "strong_minimum_active_accuracy": 0.57,
        "strong_minimum_baseline_nll_gain": 0.002,
        "strong_minimum_control_nll_gain": 0.001,
        "breadcrumb_minimum_active_accuracy": 0.5,
    }
    per_target = [
        {"primary": {"active_accuracy": 0.56}},
        {"primary": {"active_accuracy": 0.54}},
    ]
    pooled = {
        "primary": {"active_accuracy": 0.55, "all_bit_nll_nats": 0.692},
        "raw_sign": {"all_bit_nll_nats": 0.6925},
        "coordinate_rotated": {"all_bit_nll_nats": 0.693},
    }
    classification, checks = run.classify_transfer(per_target, pooled, gates)
    assert math.log(2.0) > 0.692
    assert classification == run.BREADCRUMB_CLASSIFICATION
    assert checks["primary_beats_both_control_nlls"] is True
    assert checks["strong_active_accuracy"] is False


def test_wrongly_aligned_or_below_half_reader_is_null() -> None:
    gates = {
        "strong_minimum_active_accuracy": 0.57,
        "strong_minimum_baseline_nll_gain": 0.002,
        "strong_minimum_control_nll_gain": 0.001,
        "breadcrumb_minimum_active_accuracy": 0.5,
    }
    per_target = [
        {"primary": {"active_accuracy": 0.51}},
        {"primary": {"active_accuracy": 0.49}},
    ]
    pooled = {
        "primary": {"active_accuracy": 0.5, "all_bit_nll_nats": 0.694},
        "raw_sign": {"all_bit_nll_nats": 0.693},
        "coordinate_rotated": {"all_bit_nll_nats": 0.693},
    }
    classification, _ = run.classify_transfer(per_target, pooled, gates)
    assert classification == run.NULL_CLASSIFICATION
