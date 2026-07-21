from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
import pytest

from o1_crypto_lab.o1c115_boundary_landscape_run import (
    MASK_MANIFEST_SHA256,
    RADII,
    auc_direction,
    candidate_panel,
    inverse_prefix_scalar,
    load_config,
    make_mask,
    mask_manifest,
)


ROOT = Path(__file__).resolve().parents[1]


def test_mask_manifest_is_exact_and_deterministic() -> None:
    rows, payload = mask_manifest()
    assert len(rows) == 40
    assert hashlib.sha256(payload).hexdigest() == MASK_MANIFEST_SHA256
    assert make_mask(8, 0) == (35, 115, 122, 182, 206, 219, 223, 244)
    assert rows[0]["bitset_sha256"] == (
        "42fe2957d321412d8815cd571693633489c02516731ee1aef5a34a3a89ed893d"
    )
    assert rows[-1]["bitset_sha256"] == (
        "0d2192a9aeb68010db1e4c3726b367f18b5b45920ff8f16f4c6e286f503e4854"
    )
    with pytest.raises(Exception, match="mask coordinate differs"):
        make_mask(7, 0)


def test_candidate_panel_has_exact_radius_and_no_duplicate() -> None:
    truth = bytes(32)
    keys, panels = candidate_panel(truth)
    assert len(keys) == len(set(keys)) == 10_280
    assert len(panels) == 40
    for panel in panels:
        assert panel.radius in RADII
        base = keys[panel.start]
        assert sum(byte.bit_count() for byte in base) == panel.radius
        neighbors = keys[panel.start + 1 : panel.start + 257]
        assert len(neighbors) == 256
        assert {
            sum(byte.bit_count() for byte in neighbor) for neighbor in neighbors
        } == {panel.radius - 1, panel.radius + 1}


def test_inverse_scalar_uses_ascending_candidate_specific_midranks() -> None:
    decoys = np.zeros((23, 4096), dtype=np.float64)
    candidates = np.column_stack(
        (
            np.full(23, -1.0),
            np.zeros(23),
            np.full(23, 1.0),
        )
    )
    scalar = inverse_prefix_scalar(candidates, decoys)
    assert scalar[0] == pytest.approx(0.5 / 4097.0, abs=1e-18)
    assert scalar[1] == 0.5
    assert scalar[2] == pytest.approx(4096.5 / 4097.0, abs=1e-15)


def test_auc_orientation_rewards_identifying_injected_wrong_bits() -> None:
    wrong = np.zeros(256, dtype=np.bool_)
    wrong[:8] = True
    perfect = np.full(256, -1.0)
    perfect[wrong] = 1.0
    assert auc_direction(perfect, wrong) == 1.0
    assert auc_direction(-perfect, wrong) == 0.0
    assert auc_direction(np.zeros(256), wrong) == 0.5


def test_config_and_source_seals_load_without_science_call() -> None:
    config, payload, path = load_config(root=ROOT)
    assert config["attempt_id"] == "O1C-0115"
    assert path == ROOT / "configs/o1c115_boundary_landscape_v1.json"
    assert len(payload) > 1_000
