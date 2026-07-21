from __future__ import annotations

import hashlib
import math
from pathlib import Path

import numpy as np
import pytest

from o1_crypto_lab.chacha_trace import chacha20_blocks
from o1_crypto_lab.full256_forward_assignment import INTERNAL_FIRST_VARIABLE
from o1_crypto_lab.full256_multiblock_cnf import (
    BLOCK_VARIABLE_STRIDE,
    remap_full256_variable,
)
from o1_crypto_lab.living_inverse import PublicTargetView
from o1_crypto_lab.o1c113_lineage_maximin_rank import (
    BLOCK_ROTATED_CONTROL,
    CONTROLS,
    DERIVED_LINEAGE_CLAUSE_COUNTS,
    KEY_ROTATED_CONTROL,
    LINEAGE_CLAUSE_COUNTS,
    NATIVE_LINEAGE_CLAUSE_COUNTS,
    OBSERVED_INTERNAL_VARIABLE_COUNT,
    OBSERVED_KEY_VARIABLE_COUNT,
    OBSERVED_VARIABLE_COUNT,
    PREFIXES,
    PRIMARY_CONTROL,
    REGISTRY_CLAUSE_COUNT,
    REGISTRY_LITERAL_COUNT,
    build_forward_runtime,
    conservative_rank,
    descending_midranks,
    evaluate_candidate_assignment,
    evaluate_candidate_assignments,
    load_page23_registry,
    pack_assignments,
    prefix_rank_poe,
    registry_from_lineages,
    required_forward_variables,
    score_assignments,
    score_truth_against_decoys,
    transform_clause,
    transform_variable,
    truth_insertion_ranks,
)
from o1_crypto_lab.threshold_no_good_vault_v1 import (
    ThresholdNoGoodClause,
    partial_assignment_from_vault_clause,
    vault_clause_from_partial_assignment,
)


ROOT = Path(__file__).resolve().parents[1]
SEMANTIC_MAP = (
    ROOT
    / "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1"
    / "artifacts/cnf/full256_chacha20.map.json"
)


@pytest.fixture(scope="module")
def page23_registry():  # type: ignore[no-untyped-def]
    return load_page23_registry(ROOT)


def _scalar_clause_z(
    clause: ThresholdNoGoodClause, assignment: dict[int, int]
) -> float:
    satisfied = sum(
        assignment[abs(literal)] == (1 if literal > 0 else -1)
        for literal in clause.literals
    )
    return (2 * satisfied - clause.literal_count) / math.sqrt(
        clause.literal_count
    )


def test_vault_forbidden_spin_polarity_and_maximin_math() -> None:
    first = vault_clause_from_partial_assignment({1: 1, 2: -1})
    second = ThresholdNoGoodClause((1, 2))
    assert first.literals == (-1, 2)
    forbidden = partial_assignment_from_vault_clause(first)
    assert forbidden == {1: 1, 2: -1}

    # Repeated clauses across chronological lineages are forbidden by the
    # synthetic constructor, just as the real registry is globally deduped.
    with pytest.raises(ValueError, match="duplicate"):
        registry_from_lineages(((first,), (), (first,)))

    registry = registry_from_lineages(((first, second), (),))
    candidates = (
        forbidden,
        {1: -1, 2: 1},
        {1: 1, 2: 1},
    )
    actual = score_assignments(candidates, registry)
    expected = np.asarray(
        [
            [
                min(_scalar_clause_z(clause, candidate) for clause in (first, second))
                for candidate in candidates
            ],
            [0.0, 0.0, 0.0],
        ],
        dtype=np.float64,
    )
    assert np.array_equal(actual, expected)
    assert actual[0, 0] == pytest.approx(-math.sqrt(2.0))
    assert np.array_equal(descending_midranks(actual)[1], [2.0, 2.0, 2.0])


def test_controls_are_exact_one_step_permutations() -> None:
    internal0 = INTERNAL_FIRST_VARIABLE
    internal7 = remap_full256_variable(INTERNAL_FIRST_VARIABLE + 3, 7)
    clause = ThresholdNoGoodClause((-1, 2, -256, internal0, -internal7))

    key_rotated = transform_clause(clause, KEY_ROTATED_CONTROL)
    assert key_rotated.literals[:3] == (-1, -2, 3)
    assert key_rotated.literals[3:] == (internal0, -internal7)

    block_rotated = transform_clause(clause, BLOCK_ROTATED_CONTROL)
    assert block_rotated.literals[:3] == (-1, 2, -256)
    assert remap_full256_variable(INTERNAL_FIRST_VARIABLE + 3, 0) in tuple(
        map(abs, block_rotated.literals)
    )
    assert remap_full256_variable(INTERNAL_FIRST_VARIABLE, 1) in tuple(
        map(abs, block_rotated.literals)
    )
    assert transform_variable(385, BLOCK_ROTATED_CONTROL) == 385
    assert transform_variable(1, BLOCK_ROTATED_CONTROL) == 1
    assert transform_variable(256, KEY_ROTATED_CONTROL) == 1


def test_packed_superset_scope_is_reused_across_controls() -> None:
    clause = ThresholdNoGoodClause((-1, 2))
    registry = registry_from_lineages(((clause,),))
    rows = ({1: 1, 2: -1, 3: 1}, {1: -1, 2: 1, 3: -1})
    packed = pack_assignments(rows, (1, 2, 3))
    scores = score_assignments(packed, registry, PRIMARY_CONTROL)
    assert scores.shape == (1, 2)
    assert scores[0].tolist() == pytest.approx([-math.sqrt(2.0), math.sqrt(2.0)])


def test_descending_midranks_rank_poe_and_joint_truth_insertion() -> None:
    scores = np.asarray(
        [[3.0, 1.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0]],
        dtype=np.float64,
    )
    ranks = descending_midranks(scores)
    assert np.array_equal(ranks[0], [1.0, 2.5, 2.5, 4.0])
    assert np.array_equal(ranks[1], [2.5, 2.5, 2.5, 2.5])
    poe = prefix_rank_poe(ranks, prefixes=(1, 2))
    q1 = (ranks[0] - 0.5) / 4.0
    assert np.allclose(poe[1], q1)
    assert np.allclose(poe[2], np.sqrt(q1 * 0.5))

    truth = np.asarray([1.0, 0.0])
    inserted = truth_insertion_ranks(truth, scores)
    joint_ranks = descending_midranks(np.column_stack((scores, truth)))
    assert np.array_equal(inserted, joint_ranks[:, -1])

    result = score_truth_against_decoys(
        truth, scores, prefixes=(1, 2)
    )
    joint_poe = prefix_rank_poe(joint_ranks, prefixes=(1, 2))
    assert np.array_equal(result.decoy_midranks, joint_ranks[:, :-1])
    for prefix in (1, 2):
        assert np.array_equal(
            result.decoy_prefix_quantiles[prefix], joint_poe[prefix][:-1]
        )
        assert result.truth_prefix_quantiles[prefix] == joint_poe[prefix][-1]
        expected_rank = 1 + int(
            np.count_nonzero(joint_poe[prefix][:-1] <= joint_poe[prefix][-1])
        )
        assert result.prefix_ranks[prefix].rank == expected_rank

    tied = conservative_rank(0.5, [0.1, 0.5, 0.5, 0.9], smaller_is_better=True)
    assert (tied.rank_min, tied.rank_max, tied.rank) == (2, 4, 4)


def test_exact_page23_registry_census_scope_and_order(page23_registry) -> None:  # type: ignore[no-untyped-def]
    registry = page23_registry
    assert registry.census.lineage_count == 23
    assert registry.census.empty_lineage_count == 9
    assert registry.census.clause_count == REGISTRY_CLAUSE_COUNT == 3426
    assert registry.census.literal_count == REGISTRY_LITERAL_COUNT == 9_687_641
    assert registry.census.native_clause_count == 3136
    assert registry.census.native_occurrence_count == 3146
    assert registry.census.duplicate_native_occurrence_count == 10
    assert registry.census.derived_clause_count == 290
    assert registry.census.native_lineage_clause_counts == NATIVE_LINEAGE_CLAUSE_COUNTS
    assert registry.census.derived_lineage_clause_counts == (
        DERIVED_LINEAGE_CLAUSE_COUNTS
    )
    assert registry.census.lineage_clause_counts == LINEAGE_CLAUSE_COUNTS
    assert tuple(map(len, registry.lineages)) == LINEAGE_CLAUSE_COUNTS
    assert len(registry.ordered_clauses) == 3426
    assert registry.receipt_sha256 == (
        "1a864e7ab59ae664a87bd6f1571055bcc0f4842111dd37e944892a3484fe12a1"
    )
    assert registry.inventory_sha256 == (
        "8efb74a693e52256a0fb5707d445d0e4eaa3ab1a47f8dd009b84dd9530dcaa27"
    )
    assert hashlib.sha256(
        b"".join(clause.serialized for clause in registry.ordered_clauses)
    ).hexdigest() == (
        "265dd870cc7c076947b4a13bc9a380b54c2542cf8a99b947bedcfab859d2bdeb"
    )

    observed = registry.observed_variables
    assert len(observed) == OBSERVED_VARIABLE_COUNT
    assert sum(variable <= 256 for variable in observed) == OBSERVED_KEY_VARIABLE_COUNT
    internal = []
    for variable in observed:
        if variable <= 256:
            continue
        block = (variable - 257) // BLOCK_VARIABLE_STRIDE
        internal.append(variable - block * BLOCK_VARIABLE_STRIDE)
    assert len(internal) == OBSERVED_INTERNAL_VARIABLE_COUNT
    assert min(internal) >= INTERNAL_FIRST_VARIABLE
    for control in CONTROLS:
        required = required_forward_variables(registry, control)
        assert len(required) == OBSERVED_VARIABLE_COUNT
        assert sum(variable <= 256 for variable in required) == 255


def test_two_candidate_eight_block_forward_smoke() -> None:
    globals_ = (
        1,
        256,
        INTERNAL_FIRST_VARIABLE,
        remap_full256_variable(INTERNAL_FIRST_VARIABLE + 7, 7),
    )
    runtime = build_forward_runtime(SEMANTIC_MAP, globals_)
    keys = (bytes(32), bytes(range(32)))
    nonce = bytes(range(12))
    counter = 7
    public = PublicTargetView(
        counter_schedule=tuple(range(counter, counter + 8)),
        nonce=nonce,
        output_blocks=chacha20_blocks(keys[0], counter, nonce, 8),
    )
    public.validate()

    first = evaluate_candidate_assignment(runtime, keys[0], public)
    assert tuple(first) == globals_
    assert first[1] == -1 and first[256] == -1
    packed = evaluate_candidate_assignments(runtime, keys, public)
    assert packed.variables == globals_
    assert packed.candidate_count == 2
    assert packed.words.shape == (2, 1)


def test_default_prefix_contract_is_chronological_23() -> None:
    assert PREFIXES == (1, 2, 4, 8, 16, 23)
