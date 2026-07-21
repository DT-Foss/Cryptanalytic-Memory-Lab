from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import numpy as np
import pytest

from o1_crypto_lab import o1c117_chronological_rup_run as runner


def _success_config() -> dict[str, object]:
    return {
        "success": {
            "minimum_identity_nll_improvement": 0.002,
            "minimum_control_nll_margin": 0.001,
            "minimum_positive_folds": 3,
            "minimum_nonzero_alpha_folds": 3,
            "minimum_active_correct": 305,
            "required_active_count": 491,
        }
    }


def _passing_arms() -> dict[str, object]:
    primary_folds = [
        {"nll": 0.680, "identity_improvement": 0.003, "alpha": 0.1}
        for _ in range(4)
    ]
    arms: dict[str, object] = {
        "primary": {
            "mean_nll": 0.680,
            "mean_base_nll": 0.684,
            "identity_improvement": 0.004,
            "active_correct": 310,
            "active_count": 491,
            "folds": primary_folds,
        }
    }
    for name in ("inventory", "coordinate_rotated"):
        arms[name] = {
            "mean_nll": 0.684,
            "identity_improvement": 0.001,
            "active_correct": 306,
            "active_count": 491,
            "folds": [
                {"nll": 0.684, "identity_improvement": 0.001, "alpha": 0.1}
                for _ in range(4)
            ],
        }
    return arms


def _arm(arms: dict[str, object], name: str) -> dict[str, object]:
    value = arms[name]
    assert isinstance(value, dict)
    return value


def _folds(arm: dict[str, object]) -> list[dict[str, object]]:
    value = arm["folds"]
    assert isinstance(value, list)
    assert all(isinstance(fold, dict) for fold in value)
    return value


def test_decision_pass_requires_every_predeclared_gate() -> None:
    config = _success_config()
    passing = runner._decision(_passing_arms(), config)
    assert passing["passed"] is True
    assert passing["classification"] == "PASS"
    assert passing["checks"] == {
        "identity_nll_improvement": True,
        "identity_positive_folds": True,
        "nonzero_alpha_folds": True,
        "active_correct": True,
        "active_count_exact": True,
        "all_control_nll_margins": True,
        "all_control_positive_folds": True,
    }
    assert passing["identity_positive_folds"] == 4
    assert passing["nonzero_alpha_folds"] == 4
    assert passing["control_positive_folds"] == {
        "inventory": 4,
        "coordinate_rotated": 4,
    }

    cases: list[tuple[str, dict[str, object]]] = []

    identity = deepcopy(_passing_arms())
    _arm(identity, "primary")["identity_improvement"] = 0.0019
    cases.append(("identity_nll_improvement", identity))

    positive_folds = deepcopy(_passing_arms())
    for fold in _folds(_arm(positive_folds, "primary"))[2:]:
        fold["identity_improvement"] = 0.0
    cases.append(("identity_positive_folds", positive_folds))

    nonzero_alpha = deepcopy(_passing_arms())
    for fold in _folds(_arm(nonzero_alpha, "primary"))[2:]:
        fold["alpha"] = 0.0
    cases.append(("nonzero_alpha_folds", nonzero_alpha))

    active_correct = deepcopy(_passing_arms())
    _arm(active_correct, "primary")["active_correct"] = 304
    cases.append(("active_correct", active_correct))

    active_count = deepcopy(_passing_arms())
    _arm(active_count, "primary")["active_count"] = 490
    cases.append(("active_count_exact", active_count))

    control_margin = deepcopy(_passing_arms())
    _arm(control_margin, "inventory")["mean_nll"] = 0.6805
    cases.append(("all_control_nll_margins", control_margin))

    control_folds = deepcopy(_passing_arms())
    inventory_folds = _folds(_arm(control_folds, "inventory"))
    inventory_folds[2]["nll"] = 0.680
    inventory_folds[3]["nll"] = 0.679
    cases.append(("all_control_positive_folds", control_folds))

    for failed_check, arms in cases:
        decision = runner._decision(arms, config)
        checks = decision["checks"]
        assert isinstance(checks, dict)
        assert decision["passed"] is False
        assert checks[failed_check] is False


def test_decision_classifies_breadcrumb_unordered_response_and_null() -> None:
    config = _success_config()

    breadcrumb_arms = deepcopy(_passing_arms())
    for fold in _folds(_arm(breadcrumb_arms, "primary")):
        fold["alpha"] = 0.0
    breadcrumb = runner._decision(breadcrumb_arms, config)
    assert breadcrumb["passed"] is False
    assert breadcrumb["classification"] == "CHRONOLOGY_BREADCRUMB"
    assert breadcrumb["chronology_directed_breadcrumb"] is True

    unordered_arms = deepcopy(breadcrumb_arms)
    _arm(unordered_arms, "inventory")["mean_nll"] = 0.679
    unordered = runner._decision(unordered_arms, config)
    assert unordered["classification"] == "RESPONSE_WITHOUT_ORDER"
    assert unordered["chronology_directed_breadcrumb"] is False

    null_arms = deepcopy(_passing_arms())
    primary = _arm(null_arms, "primary")
    primary["identity_improvement"] = 0.0
    for fold in _folds(primary):
        fold["identity_improvement"] = 0.0
        fold["alpha"] = 0.0
    for name in ("inventory", "coordinate_rotated"):
        control = _arm(null_arms, name)
        control["identity_improvement"] = 0.0
        for fold in _folds(control):
            fold["identity_improvement"] = 0.0
    null = runner._decision(null_arms, config)
    assert null["passed"] is False
    assert null["classification"] == "NO_TRANSFER"
    assert null["chronology_directed_breadcrumb"] is False


def test_decision_rejects_nonfinite_or_missing_gate_values() -> None:
    malformed = _success_config()
    success = malformed["success"]
    assert isinstance(success, dict)
    success["minimum_control_nll_margin"] = float("nan")
    with pytest.raises(runner.O1C117RunError, match="finite numeric"):
        runner._decision(_passing_arms(), malformed)

    missing = _success_config()
    missing_success = missing["success"]
    assert isinstance(missing_success, dict)
    del missing_success["minimum_identity_nll_improvement"]
    with pytest.raises(runner.O1C117RunError, match="finite numeric"):
        runner._decision(_passing_arms(), missing)


def test_load_config_rejects_missing_outside_and_malformed_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "lab"
    root.mkdir()
    monkeypatch.setattr(runner, "lab_root", lambda: root)

    with pytest.raises(runner.O1C117RunError):
        runner.load_config(root / "missing.json")

    outside = tmp_path / "outside.json"
    outside.write_text("{}\n", encoding="ascii")
    with pytest.raises(runner.O1C117RunError, match="escapes lab root"):
        runner.load_config(outside)

    linked = root / "linked.json"
    linked.symlink_to(outside)
    with pytest.raises(runner.O1C117RunError, match="escapes lab root"):
        runner.load_config(linked)

    invalid_json = root / "invalid.json"
    invalid_json.write_text("{\n", encoding="ascii")
    with pytest.raises(runner.O1C117RunError, match="config JSON differs"):
        runner.load_config(invalid_json)

    nonobject = root / "array.json"
    nonobject.write_text("[]\n", encoding="ascii")
    with pytest.raises(runner.O1C117RunError, match="config must be an object"):
        runner.load_config(nonobject)

    malformed = root / "malformed.json"
    malformed.write_text(
        """{
          "source": {"expected_sha256": {}},
          "corpus": {}, "sensor": {}, "mechanism": {}, "reader": {},
          "controls": {}, "success": {}, "budgets": {}, "output": {}
        }\n""",
        encoding="ascii",
    )
    with pytest.raises(runner.O1C117RunError, match="frozen O1C-0117 config"):
        runner.load_config(malformed)


def test_relative_paths_are_regular_contained_and_existing(
    tmp_path: Path,
) -> None:
    root = tmp_path / "lab"
    root.mkdir()
    source = root / "source.txt"
    source.write_bytes(b"sealed\n")
    assert runner._relative_path(root, "source.txt", "source") == source

    with pytest.raises(runner.O1C117RunError):
        runner._relative_path(root, "missing.txt", "source")
    with pytest.raises(runner.O1C117RunError, match="path differs"):
        runner._relative_path(root, str(source), "source")

    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside\n")
    escape = root / "escape.txt"
    escape.symlink_to(outside)
    with pytest.raises(runner.O1C117RunError, match="escapes lab root"):
        runner._relative_path(root, "escape.txt", "source")
    with pytest.raises(runner.O1C117RunError, match="not a regular file"):
        runner._read_regular(escape, "source")


def test_feature_serialization_rejects_shape_dtype_and_nonfinite_values() -> None:
    features = np.arange(256 * 8, dtype=np.float64).reshape(256, 8)
    payload = runner._feature_bytes(features)
    assert len(payload) == 256 * 8 * 8
    assert np.array_equal(np.frombuffer(payload, dtype="<f8").reshape(256, 8), features)

    malformed = (
        features.astype(np.float32),
        features[:, :7],
        np.full((256, 8), np.nan, dtype=np.float64),
    )
    for value in malformed:
        with pytest.raises(runner.O1C117RunError, match="feature matrix"):
            runner._feature_bytes(value)


def test_canonical_json_and_manifest_are_deterministic(tmp_path: Path) -> None:
    assert runner._canonical_bytes({"b": 2, "a": 1}) == b'{"a":1,"b":2}\n'
    with pytest.raises(runner.O1C117RunError, match="canonical JSON"):
        runner._canonical_bytes({"value": float("inf")})

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "b.bin").write_bytes(b"bb")
    (run_dir / "a.bin").write_bytes(b"a")
    (run_dir / "artifacts.sha256").write_bytes(b"excluded")
    manifest, total = runner._manifest(run_dir)
    assert total == 3
    lines = manifest.decode("ascii").splitlines()
    assert lines[0].endswith("  a.bin")
    assert lines[1].endswith("  b.bin")
    assert all("artifacts.sha256" not in line for line in lines)
