from __future__ import annotations

import io
import json
import struct
from dataclasses import replace
from typing import Iterator

import numpy as np
import pytest

from o1_crypto_lab.cadical_sensor import (
    ClauseProvenanceIndex,
    ProbeRecord,
    ProofEvent,
    SolverSnapshot,
)
from o1_crypto_lab.o1c117_chronological_rup import (
    CARRIER_BYTES,
    COMPOSED_DEPLOYMENT_BYTES,
    FEATURE_COUNT,
    O1C114_BACKBONE_BYTES,
    POLES,
    READOUT_BYTES,
    SEMANTIC_BASIS_SHA256,
    BranchSemanticDeriver,
    ChronologicalRUPCarrier,
    ChronologicalRUPObserver,
    ChronologicalRUPReadout,
    FramedLedgerWriter,
    LedgerIdentity,
    O1C117ChronologicalRUPError,
    decode_framed_ledger,
    derive_branch_observations,
    observe_pairs,
    rotate_coordinate_rows,
)
from o1_crypto_lab.proof_antecedent_relations import OriginalClauseTable


def _event(
    clause_id: int,
    clause: tuple[int, ...],
    antecedents: tuple[int, ...],
    *,
    snapshot_value: int = 1,
    redundant: bool = True,
    witness: int = 0,
    conclusion: bool = False,
) -> ProofEvent:
    return ProofEvent(
        clause_id=clause_id,
        redundant=redundant,
        witness=witness,
        conclusion_phase=conclusion,
        snapshot=SolverSnapshot(
            snapshot_value,
            snapshot_value + 1,
            snapshot_value + 2,
            snapshot_value + 3,
        ),
        clause=clause,
        antecedents=antecedents,
    )


def _semantic_inputs(
    *,
    self_variable: int = 1,
    other_variable: int = 2,
    id_shift: int = 0,
    snapshot_value: int = 0,
    reverse_baseline: bool = False,
    operation_round: int = 1,
) -> tuple[
    OriginalClauseTable,
    ClauseProvenanceIndex,
    tuple[ProofEvent, ...],
    ProofEvent,
    ProofEvent,
]:
    clauses = (
        (),
        (self_variable, 257),
        (self_variable, -257),
        (-self_variable,),
        (other_variable, 258),
        (other_variable, -258),
        (-other_variable,),
    )
    originals = OriginalClauseTable(
        variable_count=300,
        clauses=clauses,
        cnf_sha256="11" * 32,
    )
    operation_ids = np.asarray((-1, 0, 1, 0, -1, -1, -1), dtype=np.int16)
    operation_bits = np.asarray((-1, 3, 4, 5, -1, -1, -1), dtype=np.int8)
    key_masks = tuple(
        sum(
            1 << (abs(literal) - 1)
            for literal in clause
            if abs(literal) <= 256
        )
        for clause in clauses
    )
    provenance = ClauseProvenanceIndex(
        variable_count=300,
        clause_count=6,
        template_clause_count=3,
        operation_ids=operation_ids,
        operation_bits=operation_bits,
        key_masks=key_masks,
        clause_lengths=np.asarray(tuple(map(len, clauses)), dtype=np.uint8),
        operation_metadata=(
            {
                "round": operation_round,
                "kind": "add32",
                "step_index": 0,
                "destination_lane": 1,
            },
            {
                "round": 2,
                "kind": "xor32",
                "step_index": 1,
                "destination_lane": 2,
            },
        ),
        cnf_sha256="11" * 32,
        map_sha256="22" * 32,
    )
    baseline_id = 7 + id_shift
    baseline_antecedents = (2, 1) if reverse_baseline else (1, 2)
    baseline = _event(
        baseline_id,
        (self_variable,),
        baseline_antecedents,
        snapshot_value=snapshot_value,
        witness=self_variable,
    )
    lineage_event = _event(
        8 + id_shift,
        (),
        (baseline_id, 3),
        snapshot_value=snapshot_value + 1,
    )
    independent_event = _event(
        9 + id_shift,
        (other_variable,),
        (4, 5),
        snapshot_value=snapshot_value + 2,
        witness=-other_variable,
    )
    return originals, provenance, (baseline,), lineage_event, independent_event


def _record(
    *,
    bit: int,
    branch: int,
    events: tuple[ProofEvent, ...],
    snapshot_salt: int = 0,
) -> ProbeRecord:
    return ProbeRecord(
        bit_index=bit,
        assumed_value=branch,
        assumption_literal=(bit + 1) * (1 if branch else -1),
        requested_conflict_horizon=16,
        status=0,
        reported_status=0,
        original_clause_count=6,
        last_original_id=6,
        reserved_original_ids=6,
        stats={
            "conflicts": 16,
            "decisions": snapshot_salt + 1,
            "propagations": snapshot_salt + 2,
            "ticks": snapshot_salt + 3,
        },
        proof_counters={"events": len(events)},
        conclusion={"kind": "bounded"},
        assumption_clauses=(),
        resources={"peak": snapshot_salt},
        final_overshoot_conflicts=0,
        events=events,
        deterministic_sha256=f"{2 * bit + branch + 1:064x}",
    )


def _branch_events(
    baseline_id: int = 7,
) -> tuple[tuple[ProofEvent, ...], tuple[ProofEvent, ...]]:
    lineage_zero = _event(8, (), (baseline_id, 3), snapshot_value=1)
    independent_zero = _event(9, (2,), (4, 5), snapshot_value=2, witness=-2)
    independent_one = replace(independent_zero, clause_id=8)
    lineage_one = replace(lineage_zero, clause_id=9)
    conclusion_zero = _event(
        10,
        (299, -1),
        (-8, 9),
        snapshot_value=16,
        redundant=False,
        witness=-299,
        conclusion=True,
    )
    conclusion_one = replace(conclusion_zero, antecedents=(8, -9))
    return (
        (lineage_zero, independent_zero, conclusion_zero),
        (independent_one, lineage_one, conclusion_one),
    )


def _pair(bit: int) -> tuple[ProbeRecord, ProbeRecord]:
    zero_events, one_events = _branch_events()
    return (
        _record(bit=bit, branch=0, events=zero_events, snapshot_salt=bit),
        _record(bit=bit, branch=1, events=one_events, snapshot_salt=bit + 1),
    )


def test_tokens_ignore_raw_ids_snapshots_coordinate_and_branch() -> None:
    originals0, provenance0, baseline0, event0, _ = _semantic_inputs()
    originals1, provenance1, baseline1, event1, _ = _semantic_inputs(
        self_variable=2,
        other_variable=3,
        id_shift=100,
        snapshot_value=10_000,
    )
    zero = _record(bit=0, branch=0, events=(event0,))
    one = _record(bit=1, branch=1, events=(event1,), snapshot_salt=99_999)
    left = derive_branch_observations(
        zero,
        baseline_events=baseline0,
        originals=originals0,
        provenance=provenance0,
    )[0]
    right = derive_branch_observations(
        one,
        baseline_events=baseline1,
        originals=originals1,
        provenance=provenance1,
    )[0]
    assert left.local_token == right.local_token
    assert left.lineage_token == right.lineage_token
    assert left.local_digest == right.local_digest
    assert left.lineage_digest == right.lineage_digest
    token = json.loads(left.local_token)
    serialized = left.local_token.decode("ascii")
    assert token["parents"][0]["namespace"] == "baseline-derived"
    assert "coordinate" not in serialized
    assert "clause_id" not in serialized
    assert "snapshot" not in serialized


def test_tokens_change_with_stable_operation_semantics_and_rup_order() -> None:
    originals, provenance, baseline, event, _ = _semantic_inputs()
    reference = BranchSemanticDeriver(
        coordinate=0,
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
    ).derive(event)
    originals_order, provenance_order, baseline_order, event_order, _ = (
        _semantic_inputs(reverse_baseline=True)
    )
    reordered = BranchSemanticDeriver(
        coordinate=0,
        baseline_events=baseline_order,
        originals=originals_order,
        provenance=provenance_order,
    ).derive(event_order)
    originals_round, provenance_round, baseline_round, event_round, _ = (
        _semantic_inputs(operation_round=9)
    )
    changed_round = BranchSemanticDeriver(
        coordinate=0,
        baseline_events=baseline_round,
        originals=originals_round,
        provenance=provenance_round,
    ).derive(event_round)
    assert reference.local_digest != reordered.local_digest
    assert reference.lineage_digest != reordered.lineage_digest
    assert reference.local_digest != changed_round.local_digest


def test_inventory_has_identical_tokens_but_destroys_noncommuting_order() -> None:
    originals, provenance, baseline, _, _ = _semantic_inputs()
    pair = _pair(0)
    zero = derive_branch_observations(
        pair[0],
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
    )
    one = derive_branch_observations(
        pair[1],
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
    )
    def inventory_key(item):
        return (
            item.local_digest,
            item.lineage_digest,
            item.occurrence_digest,
        )
    assert sorted(map(inventory_key, zero)) == sorted(map(inventory_key, one))

    observer = ChronologicalRUPObserver(
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
        conflict_horizon=16,
    )
    for bit in range(256):
        observer.observe_pair(_pair(bit))
    result = observer.finalize()
    assert np.any(result.primary_features != 0.0)
    assert np.array_equal(result.inventory_features, np.zeros((256, 8)))
    assert np.all(result.primary.counts == 2)
    assert np.all(result.inventory.counts == 2)


def test_feature_layout_normalization_and_branch_swap_negation() -> None:
    state = np.zeros((2, 2, 2, 256), dtype=np.complex64)
    counts = np.zeros((2, 256), dtype=np.uint32)
    counts[:, 0] = (2, 1)
    expected: list[float] = []
    for view in range(2):
        for pole, gamma in enumerate(POLES):
            zero = np.complex64(complex(1 + view + pole, 2 + view + pole))
            one = np.complex64(complex(4 + view + pole, 6 + view + pole))
            state[view, pole, 0, 0] = zero
            state[view, pole, 1, 0] = one
            norm_zero = np.sqrt((1.0 - gamma**4) / (1.0 - gamma**2))
            delta = complex(one) - complex(zero) / norm_zero
            expected.extend((delta.real, delta.imag))
    carrier = ChronologicalRUPCarrier(SEMANTIC_BASIS_SHA256, state, counts)
    features = carrier.features()
    assert features.shape == (256, FEATURE_COUNT)
    assert np.allclose(features[0], expected, rtol=0.0, atol=1.0e-15)
    assert np.array_equal(features[1:], np.zeros((255, FEATURE_COUNT)))
    swapped = carrier.branch_swapped().features()
    assert np.allclose(swapped, -features, rtol=0.0, atol=0.0)


def test_coordinate_rotation_is_a_positive_one_row_roll() -> None:
    features = np.arange(256 * 8, dtype=np.float64).reshape(256, 8)
    rotated = rotate_coordinate_rows(features)
    assert np.array_equal(rotated[0], features[-1])
    assert np.array_equal(rotated[1:], features[:-1])
    assert not rotated.flags.writeable


def test_exact_carrier_round_trip_and_caller_array_detachment() -> None:
    state = np.zeros((2, 2, 2, 256), dtype=np.complex64)
    state[1, 1, 1, 255] = np.complex64(3.25 - 1.5j)
    counts = np.arange(512, dtype=np.uint32).reshape(2, 256)
    carrier = ChronologicalRUPCarrier(SEMANTIC_BASIS_SHA256, state, counts)
    frozen = carrier.to_bytes()
    state[:] = np.complex64(99.0j)
    counts[:] = np.uint32(0)
    assert carrier.to_bytes() == frozen
    assert not carrier.state.flags.writeable
    assert not carrier.counts.flags.writeable
    with pytest.raises(ValueError):
        carrier.state[0, 0, 0, 0] = np.complex64(1.0)

    assert len(frozen) == CARRIER_BYTES == 18_480
    restored = ChronologicalRUPCarrier.from_bytes(frozen)
    assert restored.to_bytes() == frozen
    assert np.array_equal(restored.state, carrier.state)
    assert np.array_equal(restored.counts, carrier.counts)
    corrupt = bytearray(frozen)
    corrupt[48:56] = struct.pack("<ff", float("nan"), 0.0)
    with pytest.raises(O1C117ChronologicalRUPError, match="state"):
        ChronologicalRUPCarrier.from_bytes(bytes(corrupt))


def test_readout_and_composed_deployment_byte_contract() -> None:
    readout = ChronologicalRUPReadout(tuple(float(index) for index in range(8)))
    payload = readout.to_bytes()
    assert len(payload) == READOUT_BYTES == 64
    assert ChronologicalRUPReadout.from_bytes(payload) == readout
    assert CARRIER_BYTES + READOUT_BYTES + O1C114_BACKBONE_BYTES == (
        COMPOSED_DEPLOYMENT_BYTES
    ) == 18_680


def test_lossless_ledger_includes_baseline_conclusions_and_exact_offsets() -> None:
    originals, provenance, baseline, _, _ = _semantic_inputs()
    frames_handle = io.BytesIO()
    offsets_handle = io.BytesIO()
    writer = FramedLedgerWriter(frames_handle, offsets_handle)
    observer = ChronologicalRUPObserver(
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
        conflict_horizon=16,
        ledger_writer=writer,
        ledger_identity=LedgerIdentity("build-0000", "public-view", "cnf-sha"),
    )
    for bit in range(256):
        observer.observe_pair(_pair(bit))
    result = observer.finalize()
    frames_payload = frames_handle.getvalue()
    offsets_payload = offsets_handle.getvalue()
    frames = decode_framed_ledger(frames_payload, offsets_payload)
    assert result.ledger_frame_count == len(frames) == 1 + 2 * 3 * 256
    assert len(offsets_payload) == 8 * len(frames)

    baseline_frame = frames[0]
    assert baseline_frame["scope"] == "baseline"
    assert baseline_frame["dag_role"] == "branch-dag-seed"
    assert baseline_frame["coordinate"] is None
    assert baseline_frame["polarity"] is None
    assert baseline_frame["included_in_state"] is False
    assert baseline_frame["event"] == {
        "antecedents": [1, 2],
        "clause": [1],
        "clause_id": 7,
        "conclusion_phase": False,
        "redundant": True,
        "snapshot": {
            "conflicts": 0,
            "decisions": 1,
            "propagations": 2,
            "ticks": 3,
        },
        "witness": 1,
    }

    first_branch = frames[1]
    assert first_branch["scope"] == "branch"
    assert first_branch["coordinate"] == 0
    assert first_branch["polarity"] == 0
    assert first_branch["ordinal"] == 0
    assert first_branch["included_in_state"] is True
    derived = first_branch["derived"]
    assert isinstance(derived, dict)
    assert derived["ancestry_depth"] == 2
    assert derived["parents"][0]["namespace"] == "baseline-derived"
    assert derived["parents"][0]["signed_antecedent"] == 7

    conclusion = frames[3]
    assert conclusion["included_in_state"] is False
    conclusion_event = conclusion["event"]
    conclusion_derived = conclusion["derived"]
    assert isinstance(conclusion_event, dict)
    assert isinstance(conclusion_derived, dict)
    assert conclusion_event["conclusion_phase"] is True
    assert conclusion_event["antecedents"] == [-8, 9]
    assert conclusion_event["snapshot"] == {
        "conflicts": 16,
        "decisions": 17,
        "propagations": 18,
        "ticks": 19,
    }
    assert conclusion_derived["local_digest"] is None

    offsets = tuple(
        struct.unpack_from("<Q", offsets_payload, index)[0]
        for index in range(0, len(offsets_payload), 8)
    )
    assert offsets[0] == 0
    for previous, current in zip(offsets[:-1], offsets[1:], strict=True):
        length = struct.unpack_from("<I", frames_payload, previous)[0]
        assert current == previous + 4 + length


class _SinglePassPairs:
    def __init__(self) -> None:
        self.iterations = 0
        self.yielded = 0

    def __iter__(self) -> Iterator[tuple[ProbeRecord, ProbeRecord]]:
        self.iterations += 1
        if self.iterations != 1:
            raise AssertionError("pair source was iterated more than once")
        for bit in range(256):
            self.yielded += 1
            yield _pair(bit)

    def __len__(self) -> int:
        raise AssertionError("pair source was globally materialized")


def test_one_pass_observer_passthrough_and_exact_completion_validation() -> None:
    originals, provenance, baseline, _, _ = _semantic_inputs()
    observer = ChronologicalRUPObserver(
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
        conflict_horizon=16,
    )
    source = _SinglePassPairs()
    for bit, pair in enumerate(observe_pairs(source, observer)):
        assert pair[0].bit_index == pair[1].bit_index == bit
    result = observer.finalize()
    assert source.iterations == 1
    assert source.yielded == 256
    assert result.pair_count == 256
    assert result.branch_swap_max_abs_error == 0.0
    assert not any(
        isinstance(value, ProbeRecord) for value in vars(observer).values()
    )

    incomplete = ChronologicalRUPObserver(
        baseline_events=baseline,
        originals=originals,
        provenance=provenance,
        conflict_horizon=16,
    )
    incomplete.observe_pair(_pair(0))
    with pytest.raises(O1C117ChronologicalRUPError, match="0 through 255"):
        incomplete.finalize()
    with pytest.raises(O1C117ChronologicalRUPError, match="order"):
        incomplete.observe_pair(_pair(2))


def test_ledger_decoder_rejects_noncanonical_or_inexact_index() -> None:
    frames = io.BytesIO()
    offsets = io.BytesIO()
    writer = FramedLedgerWriter(frames, offsets)
    writer.write_frame({"b": 2, "a": 1})
    decoded = decode_framed_ledger(frames.getvalue(), offsets.getvalue())
    assert decoded == ({"a": 1, "b": 2},)
    bad_offset = struct.pack("<Q", 1)
    with pytest.raises(O1C117ChronologicalRUPError, match="offset"):
        decode_framed_ledger(frames.getvalue(), bad_offset)
