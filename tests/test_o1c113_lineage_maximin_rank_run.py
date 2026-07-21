from __future__ import annotations

import sys

import numpy as np
import pytest

from o1_crypto_lab.o1c113_lineage_maximin_rank import (
    BLOCK_ROTATED_CONTROL,
    KEY_ROTATED_CONTROL,
    PREFIXES,
    PRIMARY_CONTROL,
)
from o1_crypto_lab.o1c113_lineage_maximin_rank_run import (
    BREADCRUMB_CLASSIFICATION,
    NULL_CLASSIFICATION,
    O1C113RunError,
    STRONG_CLASSIFICATION,
    _candidate_keys,
    _classification,
    _f64_payload,
    _rank_correlation,
)


def _ranks(primary_first: int, primary_full: int, control_full: int):  # type: ignore[no-untyped-def]
    template = {prefix: 2048 for prefix in PREFIXES}
    primary = dict(template)
    primary[PREFIXES[0]] = primary_first
    primary[PREFIXES[-1]] = primary_full
    key = dict(template)
    block = dict(template)
    key[PREFIXES[-1]] = control_full
    block[PREFIXES[-1]] = control_full + 1
    return {
        PRIMARY_CONTROL: primary,
        KEY_ROTATED_CONTROL: key,
        BLOCK_ROTATED_CONTROL: block,
    }


def test_candidate_panel_is_exact_and_unique() -> None:
    payload = b"".join(index.to_bytes(32, "little") for index in range(4096))
    keys = _candidate_keys(payload)
    assert len(keys) == 4096
    assert keys[37] == (37).to_bytes(32, "little")

    duplicated = payload[:-32] + payload[:32]
    with pytest.raises(O1C113RunError, match="uniqueness"):
        _candidate_keys(duplicated)
    with pytest.raises(O1C113RunError, match="size"):
        _candidate_keys(payload[:-1])


def test_classification_gates_are_exact() -> None:
    selected, gates = _classification(_ranks(41, 40, 41))
    assert selected == STRONG_CLASSIFICATION
    assert gates["strong"]["passed"] is True  # type: ignore[index]

    selected, gates = _classification(_ranks(400, 1024, 1025))
    assert selected == BREADCRUMB_CLASSIFICATION
    assert gates["breadcrumb"]["passed"] is True  # type: ignore[index]

    selected, _ = _classification(_ranks(400, 1025, 2048))
    assert selected == NULL_CLASSIFICATION
    selected, _ = _classification(_ranks(40, 40, 41))
    assert selected == NULL_CLASSIFICATION
    selected, _ = _classification(_ranks(41, 40, 40))
    assert selected == NULL_CLASSIFICATION


def test_float_artifact_is_canonical_little_endian() -> None:
    values = np.asarray([[1.25, -2.5], [0.0, 7.0]], dtype=np.float64)
    payload = _f64_payload(values)
    assert len(payload) == 32
    assert np.array_equal(np.frombuffer(payload, dtype="<f8").reshape(2, 2), values)
    if sys.byteorder == "little":
        assert payload == values.tobytes(order="C")
    with pytest.raises(O1C113RunError, match="non-finite"):
        _f64_payload(np.asarray([np.nan]))


def test_rank_correlation_is_tie_aware_and_directional() -> None:
    values = np.asarray([9.0, 7.0, 7.0, 1.0])
    assert _rank_correlation(values, values) == pytest.approx(1.0)
    assert _rank_correlation(values, -values) == pytest.approx(-1.0)
