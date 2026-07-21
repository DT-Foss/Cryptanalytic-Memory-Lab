from __future__ import annotations

from copy import deepcopy
from pathlib import Path

from o1_crypto_lab.o1c114_parent_criticality_local_reader import BUILD_FIELD_SEALS
from o1_crypto_lab.o1c116_hamir_response import BASIS_SHA256
from o1_crypto_lab.o1c116_hamir_response_run import (
    ARM_NAMES,
    SIDECAR_RELATIVE,
    _decision,
    _public_from_sidecar,
    lab_root,
    load_config,
)


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs/o1c116_hamir_response_v1.json"


def test_config_is_exactly_build_only_and_source_sealed() -> None:
    config = load_config(CONFIG)
    corpus = config["corpus"]
    mechanism = config["mechanism"]
    budgets = config["budgets"]
    assert isinstance(corpus, dict)
    assert isinstance(mechanism, dict)
    assert isinstance(budgets, dict)
    assert corpus["indices"] == [0, 1, 2, 3]
    assert corpus["development_targets"] == corpus["fresh_targets"] == 0
    assert mechanism["basis_sha256"] == BASIS_SHA256
    assert mechanism["composed_deployment_bytes"] == 16_937
    assert budgets["maximum_solver_calls"] == 0
    assert budgets["maximum_page_burns"] == 0
    assert budgets["maximum_development_label_reads"] == 0
    assert list(ARM_NAMES) == [
        "primary",
        "identity_erased",
        "target_salted",
        "key_rotated",
    ]


def test_public_sidecar_parser_exposes_only_the_unknown_key_view() -> None:
    root = lab_root()
    public = _public_from_sidecar(
        root / SIDECAR_RELATIVE[0], BUILD_FIELD_SEALS[0]
    )
    assert public.block_count == 1
    assert public.rounds == 20
    assert public.digest() == BUILD_FIELD_SEALS[0].public_view_sha256


def _passing_arms() -> dict[str, object]:
    primary_folds = [
        {"nll": 0.680, "identity_improvement": 0.005}
        for _ in range(4)
    ]
    arms: dict[str, object] = {
        "primary": {
            "mean_nll": 0.680,
            "mean_base_nll": 0.685,
            "identity_improvement": 0.005,
            "active_correct": 310,
            "active_count": 491,
            "folds": primary_folds,
        }
    }
    for name in ("identity_erased", "target_salted", "key_rotated"):
        arms[name] = {
            "mean_nll": 0.684,
            "identity_improvement": 0.004,
            "active_correct": 309,
            "active_count": 491,
            "folds": [
                {"nll": 0.684, "identity_improvement": 0.001}
                for _ in range(4)
            ],
        }
    return arms


def test_decision_gate_requires_identity_and_every_control() -> None:
    config = load_config(CONFIG)
    passing = _decision(_passing_arms(), config)
    assert passing["passed"] is True

    identity_null = deepcopy(_passing_arms())
    primary = identity_null["primary"]
    assert isinstance(primary, dict)
    primary["identity_improvement"] = -0.001
    assert _decision(identity_null, config)["passed"] is False

    control_null = deepcopy(_passing_arms())
    control = control_null["key_rotated"]
    assert isinstance(control, dict)
    control["mean_nll"] = 0.679
    assert _decision(control_null, config)["passed"] is False
