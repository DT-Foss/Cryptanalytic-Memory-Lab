from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest

from o1_crypto_lab.full256_forward_assignment import (
    Full256ForwardReadPlan,
    compile_full256_forward_read_plan,
)
from o1_crypto_lab.full256_proof_pool import make_deterministic_known_target
from o1_crypto_lab.living_inverse import PublicTargetView
from o1_crypto_lab.o1c116_hamir_response import (
    ANCHOR_COUNT,
    ARM_ORDER,
    BACKBONE_BYTES,
    BASIS_SHA256,
    CARRIER_BYTES,
    CARRIER_SHAPE,
    CHANNEL_COUNT,
    COVERAGE_BYTES,
    DEPLOYMENT_STATE_BYTES,
    FAMILY_ORDER,
    HAMIR_COMPONENT_BYTES,
    READOUT_BYTES,
    STATE_BYTES,
    HamirReadout,
    HamirResponse,
    O1C116HamirError,
    basis_descriptor,
    basis_sha256_from_descriptor,
    build_hamir_response,
    derive_anchor_keys,
    read_hamir_response,
    required_forward_variables,
    select_active_witness,
)
from o1_crypto_lab.proof_parent_criticality import (
    ParentCriticalityFactor,
    ParentCriticalityField,
)


ROOT = Path(__file__).resolve().parents[1]
SEMANTIC_MAP = (
    ROOT
    / "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1"
    / "artifacts/cnf/full256_chacha20.map.json"
)


@pytest.fixture(scope="module")
def public() -> PublicTargetView:
    return make_deterministic_known_target(
        seed=180_018_180_018,
        split="BUILD",
        index=0,
    ).public


@pytest.fixture(scope="module")
def field() -> ParentCriticalityField:
    factors = tuple(
        sorted(
            (
                ParentCriticalityFactor(1, 1, 10, 1, -2, (1, 2)),
                ParentCriticalityFactor(1, 1, 11, 1, 2, (1, -2)),
                ParentCriticalityFactor(1, 2, 12, -1, -3, (-1, 2)),
                ParentCriticalityFactor(1, 2, 13, -1, 3, (-1, -2)),
                ParentCriticalityFactor(2, 1, 20, 2, -2, (2, 3)),
            )
        )
    )
    return ParentCriticalityField(
        conflict_horizon=16,
        minimum_abs_units=1,
        capacity=16,
        source_sha256="11" * 32,
        factors=factors,
        metrics={"factor_count": len(factors)},
    )


@pytest.fixture(scope="module")
def plan(field: ParentCriticalityField) -> Full256ForwardReadPlan:
    assert required_forward_variables(field) == (1, 2, 3)
    return compile_full256_forward_read_plan(
        SEMANTIC_MAP, required_forward_variables(field)
    )


@pytest.fixture(scope="module")
def responses(
    field: ParentCriticalityField,
    plan: Full256ForwardReadPlan,
    public: PublicTargetView,
) -> tuple[HamirResponse, HamirResponse]:
    return (
        build_hamir_response(field, plan, public=public),
        build_hamir_response(
            field,
            plan,
            public=public,
            branch_order=(1, 0),
        ),
    )


def test_anchor_and_response_hashes_are_deterministic(
    field: ParentCriticalityField,
    plan: Full256ForwardReadPlan,
    public: PublicTargetView,
    responses: tuple[HamirResponse, HamirResponse],
) -> None:
    anchors = derive_anchor_keys(public)
    assert len(anchors) == len(set(anchors)) == ANCHOR_COUNT
    assert anchors[0].hex() == (
        "4796cb519906c2a68276a7a2be90aa2c8458b092b0f329078430669bdf8326a4"
    )
    assert anchors[-1].hex() == (
        "2747f43f1c100750222045d60047ccd552cc0addbb163cd80f1e042c5175f139"
    )
    assert hashlib.sha256(b"".join(anchors)).hexdigest() == (
        "a2ecf9dd67868dbf6821ff4201135335493bbfd2cbb900941c27bd43549bda4f"
    )

    first, _ = responses
    repeated = build_hamir_response(field, plan, public=public)
    assert repeated.aggregate_sha256 == first.aggregate_sha256
    assert repeated.state_sha256 == first.state_sha256
    assert repeated.response_sha256 == first.response_sha256
    assert repeated.witness_trace_sha256 == first.witness_trace_sha256
    for arm in ARM_ORDER:
        assert np.array_equal(repeated.arm(arm), first.arm(arm))
        assert repeated.state_bytes(arm) == first.state_bytes(arm)
    assert not np.array_equal(first.primary, first.identity_erased)
    assert not np.array_equal(first.primary, first.target_salted)


def test_minimum_witness_and_factor_order_tie_break_are_exact() -> None:
    shortest = ParentCriticalityFactor(1, 1, 5, 1, 1, (1, 2))
    tied_later = ParentCriticalityFactor(1, 1, 6, 1, 2, (1, 3))
    weakest = ParentCriticalityFactor(1, 1, 7, 1, 3, (1, 2, 3))
    assignment = {1: -1, 2: -1, 3: -1}

    selected = select_active_witness(
        (shortest, tied_later, weakest), assignment
    )
    assert selected is not None
    assert selected.factor == weakest
    assert selected.satisfied_literals == 0
    assert selected.z == pytest.approx(-np.sqrt(3.0), abs=1e-15)

    tied = select_active_witness((shortest, tied_later), assignment)
    assert tied is not None
    assert tied.factor == shortest
    assert tied.z == pytest.approx(-np.sqrt(2.0), abs=1e-15)
    with pytest.raises(O1C116HamirError, match="factor order differs"):
        select_active_witness((tied_later, shortest), assignment)


def test_dimensions_exact_state_accounting_and_no_bias_readout(
    responses: tuple[HamirResponse, HamirResponse],
) -> None:
    response, _ = responses
    assert FAMILY_ORDER == ((1, -1), (1, 1), (2, -1), (2, 1))
    assert CARRIER_SHAPE == (4, 2, 256)
    assert CARRIER_BYTES == 16_384
    assert COVERAGE_BYTES == 256
    assert STATE_BYTES == 16_673
    assert READOUT_BYTES == 128
    assert BACKBONE_BYTES == 136
    assert HAMIR_COMPONENT_BYTES == 16_801
    assert DEPLOYMENT_STATE_BYTES == 16_937
    assert CHANNEL_COUNT == 16
    assert basis_sha256_from_descriptor(basis_descriptor()) == BASIS_SHA256
    assert response.active_count == 2
    assert response.coverage[:3].tolist() == [8, 8, 0]

    for arm in ARM_ORDER:
        values = response.arm(arm)
        payload = response.state_bytes(arm)
        assert values.shape == (256, 16)
        assert values.dtype == np.float64
        assert not values.flags.writeable
        assert len(payload) == STATE_BYTES
        assert payload[CARRIER_BYTES : CARRIER_BYTES + COVERAGE_BYTES] == (
            response.coverage.tobytes()
        )
        assert payload[CARRIER_BYTES + COVERAGE_BYTES] == ANCHOR_COUNT
        assert payload[-32:] == bytes.fromhex(BASIS_SHA256)
        assert hashlib.sha256(payload).hexdigest() == response.state_sha256[arm]

    weights = np.linspace(-0.75, 0.75, CHANNEL_COUNT, dtype=np.float64)
    readout = HamirReadout(weights)
    assert len(readout.to_bytes()) == READOUT_BYTES
    assert readout.describe()["bias"] is False
    logits = read_hamir_response(response.primary, readout)
    assert logits.shape == (256,)
    assert logits.dtype == np.float64
    assert not logits.flags.writeable
    description = response.describe()
    state_description = description["state"]
    assert isinstance(state_description, dict)
    assert state_description["bounded_state_bytes_per_arm"] == STATE_BYTES
    assert state_description["optional_readout_bytes_per_arm"] == READOUT_BYTES
    assert state_description["hamir_component_bytes_per_arm"] == 16_801
    assert state_description["o1c114_backbone_bytes"] == 136
    assert state_description["composed_deployment_state_bytes"] == 16_937
    assert description["label_inputs"] == 0


def test_branch_swap_negates_all_arms_and_readout_exactly(
    responses: tuple[HamirResponse, HamirResponse],
) -> None:
    factual, swapped = responses
    assert factual.branch_order == (0, 1)
    assert swapped.branch_order == (1, 0)
    assert np.array_equal(swapped.coverage, factual.coverage)
    assert swapped.anchor_sha256 == factual.anchor_sha256
    for arm in ARM_ORDER:
        assert np.array_equal(swapped.arm(arm), -factual.arm(arm))
        assert np.max(np.abs(swapped.arm(arm) + factual.arm(arm))) == 0.0

    readout = HamirReadout(np.arange(1, CHANNEL_COUNT + 1, dtype=np.float64))
    factual_logits = read_hamir_response(factual.primary, readout)
    swapped_logits = read_hamir_response(swapped.primary, readout)
    assert np.array_equal(swapped_logits, -factual_logits)


def test_branch_swap_negates_when_active_witness_identity_switches(
    public: PublicTargetView,
) -> None:
    # BUILD-0 counter bits 0 and 1 are both zero, so the shorter positive-key
    # clause wins branch 0 while the longer negative-key clause wins branch 1.
    # Their unequal minima exercise the unordered witness-pair phase with a
    # nonzero update, not merely equal witness pairs or a zero amplitude.
    switching_field = ParentCriticalityField(
        conflict_horizon=16,
        minimum_abs_units=1,
        capacity=2,
        source_sha256="22" * 32,
        factors=tuple(
            sorted(
                (
                    ParentCriticalityFactor(1, 1, 31, 1, 1, (1, 257)),
                    ParentCriticalityFactor(
                        1, 1, 32, -1, 1, (-1, 257, 258)
                    ),
                )
            )
        ),
        metrics={"factor_count": 2},
    )
    switching_plan = compile_full256_forward_read_plan(
        SEMANTIC_MAP, required_forward_variables(switching_field)
    )
    factual = build_hamir_response(
        switching_field, switching_plan, public=public
    )
    swapped = build_hamir_response(
        switching_field,
        switching_plan,
        public=public,
        branch_order=(1, 0),
    )

    assert factual.active_count == 1
    for arm in ARM_ORDER:
        assert np.any(factual.arm(arm)[0] != 0.0)
        assert np.array_equal(swapped.arm(arm), -factual.arm(arm))


def test_strict_public_plan_and_branch_invariants(
    field: ParentCriticalityField,
    plan: Full256ForwardReadPlan,
    public: PublicTargetView,
) -> None:
    wrong_scope = replace(plan, requested_variables=(1, 2))
    with pytest.raises(O1C116HamirError, match="plan differs"):
        build_hamir_response(field, wrong_scope, public=public)
    with pytest.raises(O1C116HamirError, match="branch order"):
        build_hamir_response(field, plan, public=public, branch_order=(0, 0))
    with pytest.raises(TypeError):
        build_hamir_response(field, plan)  # type: ignore[call-arg]
    with pytest.raises(O1C116HamirError, match="one public target block"):
        build_hamir_response(
            field,
            plan,
            public=PublicTargetView(
                counter_schedule=(7, 8),
                nonce=bytes(12),
                output_blocks=(bytes(64), bytes(64)),
            ),
        )
