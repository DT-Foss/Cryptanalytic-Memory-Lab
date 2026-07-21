"""BUILD-only screen for a coordinate-relative raw-RUP ancestry router.

This one-shot scratch program has no DEVELOPMENT, fresh-target, Page, or
artifact-writing path.  It regenerates the four already-consumed BUILD proof
streams in a temporary directory, sends the original pair objects through the
archived O1C-0043 reducer, freezes all twelve label-free response matrices and
their event commitments, and only then materializes BUILD labels for a nested
target-left-out residual reader.
"""

from __future__ import annotations

import hashlib
import json
import math
import resource
import stat
import struct
import sys
import tempfile
import time
import warnings
from collections.abc import Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import numpy as np

from o1_crypto_lab import o1c117_chronological_rup_run as frozen_run
from o1_crypto_lab.cadical_sensor import (
    MOTIF_DIMENSIONS,
    ClauseProvenanceIndex,
    ProbeRecord,
    ProofEvent,
    _derived_local_vector,
    build_native_sensor,
    iter_native_probe_records,
    paired_records,
)
from o1_crypto_lab.full256_cnf import write_full256_instance
from o1_crypto_lab.full256_proof_pool import make_deterministic_known_target
from o1_crypto_lab.living_inverse import KEY_BITS, PublicTargetView, key_bits
from o1_crypto_lab.o1c114_parent_criticality_local_reader import (
    BUILD_FIELD_SEALS,
    BUILD_INDICES,
    BUILD_SEED,
    BUILD_SPLIT,
    BuildFieldSeal,
    LocalFeaturePanel,
    extract_local_features,
    parse_sealed_build_field,
)
from o1_crypto_lab.o1c117_chronology_residual import (
    ALPHA_GRID,
    BASE_STATE_BYTES,
    ResidualTarget as BaseResidualTarget,
    base_logits,
    fit_base,
)
from o1_crypto_lab.o1c117_chronological_rup import (
    POLES,
    BranchSemanticDeriver,
    SemanticObservation,
    _normalization,
    _rup_pivots,
)
from o1_crypto_lab.proof_antecedent_relations import OriginalClauseTable
from o1_crypto_lab.proof_parent_criticality import extract_parent_criticality_field


ATTEMPT_ID = "SCRATCH-RUP-ROUTER-A"
SCHEMA = "o1-256-raw-rup-coordinate-router-screen-v1"
ARM_NAMES = ("primary", "inventory", "coordinate_rotated")
Q_DIMENSION = 2 * MOTIF_DIMENSIONS + 8
FEATURE_DIMENSION = len(POLES) * Q_DIMENSION
BASE_RESPONSE_DIMENSION = 8
CONFLICT_HORIZON = frozen_run.CONFLICT_HORIZON
FIELD_CAPACITY = frozen_run.FIELD_CAPACITY
SENSOR_SEED = frozen_run.SENSOR_SEED
BRANCH_SWAP_ATOL = 2.0e-15
F64_BYTES = np.dtype("<f8").itemsize
U32_BYTES = np.dtype("<u4").itemsize
CURRENT_COORDINATE_STATE_BYTES = (
    len(POLES) * 2 * Q_DIMENSION * F64_BYTES + 2 * U32_BYTES
)
SIMULTANEOUS_CARRIER_BYTES = (
    len(POLES) * 2 * KEY_BITS * Q_DIMENSION * F64_BYTES
    + 2 * KEY_BITS * U32_BYTES
)
RESIDUAL_READOUT_BYTES = FEATURE_DIMENSION * F64_BYTES
COMPOSED_READOUT_BYTES = BASE_STATE_BYTES + RESIDUAL_READOUT_BYTES

if (
    MOTIF_DIMENSIONS != 64
    or tuple(POLES) != (0.75, 0.96875)
    or Q_DIMENSION != 136
    or FEATURE_DIMENSION != 272
    or len(ALPHA_GRID) != 401
    or ALPHA_GRID[0] != 0.0
    or ALPHA_GRID[-1] != 2.0
    or any(
        not math.isclose(right - left, 0.005, rel_tol=0.0, abs_tol=2.0e-16)
        for left, right in zip(ALPHA_GRID[:-1], ALPHA_GRID[1:], strict=True)
    )
):  # pragma: no cover - import-time specification guard
    raise RuntimeError("raw-RUP router specification differs")


class RouterScratchError(RuntimeError):
    """A BUILD boundary, DAG, feature, or nested-reader invariant differs."""


@dataclass(frozen=True, eq=False)
class _Node:
    clause: tuple[int, ...]
    depth: int
    key_mask: int
    vector: np.ndarray


@dataclass(frozen=True, eq=False)
class LabelFreeTarget:
    """All public response panels and commitments for one target."""

    seal: BuildFieldSeal
    public: PublicTargetView
    local: LocalFeaturePanel
    primary: np.ndarray
    inventory: np.ndarray
    coordinate_rotated: np.ndarray
    feature_sha256: Mapping[str, str]
    event_sha256: Mapping[str, str]
    field_sha256: str
    event_counts: np.ndarray
    branch_swap: Mapping[str, Mapping[str, object]]

    def __post_init__(self) -> None:
        arrays = (self.primary, self.inventory, self.coordinate_rotated)
        if (
            self.seal.index not in BUILD_INDICES
            or any(
                value.dtype != np.float64
                or value.shape != (KEY_BITS, FEATURE_DIMENSION)
                or value.flags.writeable
                or not np.all(np.isfinite(value))
                for value in arrays
            )
            or self.event_counts.dtype != np.uint32
            or self.event_counts.shape != (2, KEY_BITS)
            or self.event_counts.flags.writeable
            or set(self.feature_sha256) != set(ARM_NAMES)
            or set(self.event_sha256) != {"native_records", "primary", "inventory"}
            or not np.array_equal(
                self.coordinate_rotated, np.roll(self.primary, 1, axis=0)
            )
        ):
            raise RouterScratchError("label-free target freeze differs")


@dataclass(frozen=True, eq=False)
class ReaderTarget:
    """One dynamic-width response panel with an exact O1C-0114 wrapper."""

    index: int
    local: LocalFeaturePanel
    response: np.ndarray
    labels: np.ndarray
    base: BaseResidualTarget

    def __post_init__(self) -> None:
        response = _frozen_matrix(self.response, "reader response")
        labels = np.asarray(self.labels)
        if (
            labels.dtype != np.float64
            or labels.shape != (KEY_BITS,)
            or not np.all((labels == 0.0) | (labels == 1.0))
            or self.base.index != self.index
            or self.base.local is not self.local
            or not np.array_equal(self.base.labels, labels)
        ):
            raise RouterScratchError("reader target differs")
        frozen_labels = np.frombuffer(labels.astype("<f8", copy=False).tobytes(), "<f8")
        frozen_labels.setflags(write=False)
        object.__setattr__(self, "response", response)
        object.__setattr__(self, "labels", frozen_labels)


class _RecursiveRouter:
    """Exact cadical_sensor node recursion plus coordinate-relative queries."""

    def __init__(
        self,
        *,
        coordinate: int,
        baseline_events: Sequence[ProofEvent],
        originals: OriginalClauseTable,
        provenance: ClauseProvenanceIndex,
    ) -> None:
        if (
            not 0 <= coordinate < KEY_BITS
            or len(originals.clauses) - 1 != provenance.clause_count
            or originals.variable_count != provenance.variable_count
        ):
            raise RouterScratchError("recursive router binding differs")
        self.coordinate = coordinate
        self.originals = originals
        self.provenance = provenance
        self._nodes: dict[int, _Node] = {}
        self._original_vectors: dict[int, np.ndarray] = {}
        for event in baseline_events:
            if not event.conclusion_phase:
                self._derive_node(event)

    def _original_vector(self, clause_id: int) -> np.ndarray:
        value = self._original_vectors.get(clause_id)
        if value is None:
            value = self.provenance._clause_vector(  # noqa: SLF001
                clause_id
            )  # pyright: ignore[reportPrivateUsage]
            if value.dtype != np.float64 or value.shape != (MOTIF_DIMENSIONS,):
                raise RouterScratchError("original motif vector differs")
            self._original_vectors[clause_id] = value
        return value

    def _parent(self, raw_antecedent: int) -> _Node:
        clause_id = abs(raw_antecedent)
        if clause_id == 0:
            raise RouterScratchError("zero RUP antecedent differs")
        if clause_id <= self.provenance.clause_count:
            return _Node(
                clause=self.originals.clauses[clause_id],
                depth=0,
                key_mask=self.provenance.key_masks[clause_id],
                vector=self._original_vector(clause_id),
            )
        try:
            return self._nodes[clause_id]
        except KeyError as exc:
            raise RouterScratchError(
                "derived RUP antecedent precedes no recorded node"
            ) from exc

    def _derive_node(self, event: ProofEvent) -> tuple[_Node, tuple[int, ...]]:
        if (
            event.conclusion_phase
            or event.clause_id <= self.provenance.clause_count
            or event.clause_id in self._nodes
        ):
            raise RouterScratchError("derived RUP node identity differs")
        parents = tuple(self._parent(raw) for raw in event.antecedents)
        ancestry_mask = 0
        maximum_parent_depth = 0
        for parent in parents:
            ancestry_mask |= parent.key_mask
            maximum_parent_depth = max(maximum_parent_depth, parent.depth)
        direct_mask = 0
        for literal in event.clause:
            variable = abs(literal)
            if variable <= KEY_BITS:
                direct_mask |= 1 << (variable - 1)
        depth = maximum_parent_depth + 1
        local = _derived_local_vector(  # pyright: ignore[reportPrivateUsage]
            event, depth
        )
        if local.dtype != np.float64 or local.shape != (MOTIF_DIMENSIONS,):
            raise RouterScratchError("derived local motif differs")
        if parents:
            parent_mean = np.mean(
                np.stack([parent.vector for parent in parents]),
                axis=0,
                dtype=np.float64,
            )
            vector = local + parent_mean
        else:
            vector = local.copy()
        if vector.dtype != np.float64 or not np.all(np.isfinite(vector)):
            raise RouterScratchError("recursive node vector differs")
        pivots = _rup_pivots(  # pyright: ignore[reportPrivateUsage]
            event.clause, tuple(parent.clause for parent in parents)
        )
        node = _Node(
            clause=event.clause,
            depth=depth,
            key_mask=ancestry_mask | direct_mask,
            vector=vector,
        )
        self._nodes[event.clause_id] = node
        return node, pivots

    def derive_query(self, event: ProofEvent) -> np.ndarray:
        node, pivots = self._derive_node(event)
        scaled = node.vector / math.sqrt(node.depth)
        motif = scaled / (1.0 + np.abs(scaled))
        coordinate = self.coordinate
        self_bit = 1 << coordinate
        self_touch = float(bool(node.key_mask & self_bit))
        population = node.key_mask.bit_count()
        word_start = 32 * (coordinate // 32)
        word_mask = ((1 << 32) - 1) << word_start
        plane = coordinate % 32
        plane_mask = sum(1 << (plane + 32 * word) for word in range(8))
        denominator = float(population)
        if population:
            word_fraction = (node.key_mask & word_mask).bit_count() / denominator
            plane_fraction = (node.key_mask & plane_mask).bit_count() / denominator
            outside_fraction = (
                node.key_mask & ~(word_mask | plane_mask)
            ).bit_count() / denominator
        else:
            word_fraction = plane_fraction = outside_fraction = 0.0
        self_literals = [
            literal for literal in event.clause if abs(literal) == coordinate + 1
        ]
        if len(self_literals) > 1:
            raise RouterScratchError("event clause repeats query coordinate")
        direct_self = (
            0.0 if not self_literals else (1.0 if self_literals[0] > 0 else -1.0)
        )
        witness_self = (
            0.0
            if abs(event.witness) != coordinate + 1
            else (1.0 if event.witness > 0 else -1.0)
        )
        pivot_self = (
            math.fsum(
                (1.0 if pivot > 0 else -1.0)
                for pivot in pivots
                if abs(pivot) == coordinate + 1
            )
            / len(pivots)
            if pivots
            else 0.0
        )
        scalars = np.asarray(
            (
                self_touch,
                word_fraction,
                plane_fraction,
                outside_fraction,
                direct_self,
                witness_self,
                pivot_self,
                math.log1p(population) / math.log(257.0),
            ),
            dtype=np.float64,
        )
        query = np.concatenate((motif, self_touch * motif, scalars))
        if query.dtype != np.float64 or query.shape != (Q_DIMENSION,):
            raise RouterScratchError("coordinate-relative query shape differs")
        if not np.all(np.isfinite(query)):
            raise RouterScratchError("coordinate-relative query is non-finite")
        return query


def _root() -> Path:
    return Path(__file__).resolve().parents[1]


def _canonical_bytes(value: object) -> bytes:
    try:
        rendered = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise RouterScratchError("result is not canonical JSON") from exc
    return (rendered + "\n").encode("ascii")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise RouterScratchError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise RouterScratchError(f"{label} is not a regular file")
    return payload


def _frozen_matrix(value: np.ndarray, label: str) -> np.ndarray:
    array = np.asarray(value)
    if (
        array.shape != (KEY_BITS, FEATURE_DIMENSION)
        or array.dtype != np.float64
        or not np.all(np.isfinite(array))
    ):
        raise RouterScratchError(f"{label} feature matrix differs")
    frozen = np.frombuffer(
        array.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8"
    ).reshape(KEY_BITS, FEATURE_DIMENSION)
    frozen.setflags(write=False)
    return frozen


def _feature_payload(value: np.ndarray) -> bytes:
    if (
        value.shape != (KEY_BITS, FEATURE_DIMENSION)
        or value.dtype != np.float64
        or not np.all(np.isfinite(value))
    ):
        raise RouterScratchError("feature payload differs")
    return value.astype("<f8", copy=False).tobytes(order="C")


def _u32_payload(value: np.ndarray) -> bytes:
    if value.shape != (2, KEY_BITS) or value.dtype != np.uint32:
        raise RouterScratchError("event-count payload differs")
    return value.astype("<u4", copy=False).tobytes(order="C")


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RouterScratchError(f"{label} must be a nonnegative integer")
    return value


def _finite_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RouterScratchError(f"{label} must be finite numeric")
    converted = float(value)
    if not math.isfinite(converted):
        raise RouterScratchError(f"{label} must be finite numeric")
    return converted


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _sequence_hash(
    rows: Sequence[tuple[SemanticObservation, np.ndarray]],
) -> str:
    digest = hashlib.sha256()
    digest.update(b"SCRATCH-RUP-ROUTER-A-SEQUENCE-V1\0")
    for observation, query in rows:
        digest.update(observation.local_digest)
        digest.update(observation.lineage_digest)
        digest.update(observation.occurrence_digest)
        digest.update(query.astype("<f8", copy=False).tobytes())
    return digest.hexdigest()


def _reduce_sequence(rows: Sequence[tuple[SemanticObservation, np.ndarray]]) -> np.ndarray:
    state = np.zeros((len(POLES), Q_DIMENSION), dtype=np.float64)
    for _observation, query in rows:
        for pole_index, gamma in enumerate(POLES):
            state[pole_index] = gamma * state[pole_index] + query
    for pole_index, gamma in enumerate(POLES):
        state[pole_index] /= _normalization(  # pyright: ignore[reportPrivateUsage]
            gamma, len(rows)
        )
    if not np.all(np.isfinite(state)):
        raise RouterScratchError("normalized recurrence is non-finite")
    return state.reshape(FEATURE_DIMENSION)


def _branch_features(
    record: ProbeRecord,
    *,
    baseline_events: Sequence[ProofEvent],
    originals: OriginalClauseTable,
    provenance: ClauseProvenanceIndex,
) -> tuple[np.ndarray, np.ndarray, int, str, str]:
    semantic = BranchSemanticDeriver(
        coordinate=record.bit_index,
        baseline_events=baseline_events,
        originals=originals,
        provenance=provenance,
    )
    router = _RecursiveRouter(
        coordinate=record.bit_index,
        baseline_events=baseline_events,
        originals=originals,
        provenance=provenance,
    )
    rows: list[tuple[SemanticObservation, np.ndarray]] = []
    for event in record.events:
        if event.conclusion_phase:
            continue
        rows.append((semantic.derive(event), router.derive_query(event)))
    expected = sum(not event.conclusion_phase for event in record.events)
    if len(rows) != expected:
        raise RouterScratchError("non-conclusion query count differs")
    native = tuple(rows)
    inventory = tuple(
        sorted(
            rows,
            key=lambda item: (
                item[0].local_digest,
                item[0].lineage_digest,
                item[0].occurrence_digest,
            ),
        )
    )
    return (
        _reduce_sequence(native),
        _reduce_sequence(inventory),
        len(rows),
        _sequence_hash(native),
        _sequence_hash(inventory),
    )


def _account_pair(
    totals: dict[str, int], pair: tuple[ProbeRecord, ProbeRecord]
) -> None:
    for record in pair:
        totals["probe_records"] += 1
        totals["proof_events"] += len(record.events)
        totals["nonconclusion_events"] += sum(
            not event.conclusion_phase for event in record.events
        )
        totals["actual_conflicts"] += _integer(
            record.stats.get("conflicts"), "native conflicts"
        )
        totals["actual_decisions"] += _integer(
            record.stats.get("decisions"), "native decisions"
        )
        totals["actual_propagations"] += _integer(
            record.stats.get("propagations"), "native propagations"
        )
        totals["actual_ticks"] += _integer(record.stats.get("ticks"), "native ticks")
        totals["solver_cpu_microseconds"] += _integer(
            record.resources.get("solver_cpu_microseconds"), "native CPU"
        )
        totals["solver_wall_microseconds"] += _integer(
            record.resources.get("solver_wall_microseconds"), "native wall"
        )
        totals["solver_peak_rss_bytes"] = max(
            totals["solver_peak_rss_bytes"],
            _integer(record.resources.get("solver_peak_rss_bytes"), "native RSS"),
        )


def _swap_record(zero: np.ndarray, one: np.ndarray) -> dict[str, object]:
    forward = one - zero
    swapped = zero - one
    error = float(np.max(np.abs(swapped + forward)))
    exact = bool(np.array_equal(swapped, -forward))
    if not exact or not math.isfinite(error) or error > BRANCH_SWAP_ATOL:
        raise RouterScratchError("branch-swap oddness differs")
    return {"exact_negation": exact, "max_abs_error": error}


def _freeze_one_target(
    *,
    root: Path,
    workspace: Path,
    executable: Path,
    template: Path,
    semantic_map: Path,
    seal: BuildFieldSeal,
    sidecar_relative: Path,
    sidecar_sha256: str,
    expected_instance_sha256: str,
    totals: dict[str, int],
) -> tuple[LabelFreeTarget, dict[str, object]]:
    sidecar_path = (root / sidecar_relative).resolve(strict=True)
    if (
        not sidecar_path.is_relative_to(root)
        or _sha256(_read_regular(sidecar_path, "BUILD sidecar")) != sidecar_sha256
    ):
        raise RouterScratchError("BUILD sidecar seal differs")
    public = frozen_run._public_from_sidecar(  # noqa: SLF001
        sidecar_path, seal
    )  # pyright: ignore[reportPrivateUsage]
    cnf = workspace / f"{seal.target_id}.cnf"
    instance = write_full256_instance(
        template,
        semantic_map,
        cnf,
        counter=public.counter_schedule[0],
        nonce=public.nonce,
        output=public.output_blocks[0],
    )
    if (
        instance.instance_sha256 != expected_instance_sha256
        or instance.key_unit_clause_count != 0
        or instance.assumption_unit_clause_count != 0
        or instance.public_unit_clause_count != 640
        or instance.variable_count != 32_128
        or instance.clause_count != 188_010
    ):
        raise RouterScratchError("public full-256 instance seal differs")

    originals = OriginalClauseTable.load(cnf)
    provenance = ClauseProvenanceIndex.load(cnf, semantic_map)
    stream = iter_native_probe_records(
        executable=executable,
        cnf_path=cnf,
        first_bit=0,
        last_bit=KEY_BITS - 1,
        conflict_limit=CONFLICT_HORIZON,
        seed=SENSOR_SEED,
        timeout_seconds=120.0,
    )
    header, pairs = paired_records(iter(stream))
    if (
        header.variables != 32_128
        or header.original_clause_count != 188_010
        or header.first_bit != 0
        or header.last_bit != KEY_BITS - 1
        or header.conflict_horizon != CONFLICT_HORIZON
        or header.seed != SENSOR_SEED
        or header.branch_isolation != "single-threaded-posix-fork-cow"
        or originals.cnf_sha256 != expected_instance_sha256
        or provenance.cnf_sha256 != expected_instance_sha256
    ):
        pairs.close()
        raise RouterScratchError("native header or CNF binding differs")

    primary_by_branch = np.full(
        (2, KEY_BITS, FEATURE_DIMENSION), np.nan, dtype=np.float64
    )
    inventory_by_branch = np.full_like(primary_by_branch, np.nan)
    event_counts = np.zeros((2, KEY_BITS), dtype=np.uint32)
    record_digest = hashlib.sha256(b"SCRATCH-RUP-ROUTER-A-RECORDS-V1\0")
    primary_digest = hashlib.sha256(b"SCRATCH-RUP-ROUTER-A-PRIMARY-V1\0")
    inventory_digest = hashlib.sha256(b"SCRATCH-RUP-ROUTER-A-INVENTORY-V1\0")
    next_coordinate = 0

    def observed_pairs() -> Iterator[tuple[ProbeRecord, ProbeRecord]]:
        nonlocal next_coordinate
        for pair in pairs:
            zero, one = pair
            if (
                zero.bit_index != next_coordinate
                or one.bit_index != next_coordinate
                or zero.assumed_value != 0
                or one.assumed_value != 1
            ):
                raise RouterScratchError("paired branch order differs")
            _account_pair(totals, pair)
            for branch, record in enumerate(pair):
                primary, inventory, count, primary_hash, inventory_hash = (
                    _branch_features(
                        record,
                        baseline_events=header.baseline_events,
                        originals=originals,
                        provenance=provenance,
                    )
                )
                primary_by_branch[branch, next_coordinate] = primary
                inventory_by_branch[branch, next_coordinate] = inventory
                event_counts[branch, next_coordinate] = count
                prefix = struct.pack("<HB", next_coordinate, branch)
                record_digest.update(prefix)
                record_digest.update(bytes.fromhex(record.deterministic_sha256))
                primary_digest.update(prefix)
                primary_digest.update(bytes.fromhex(primary_hash))
                inventory_digest.update(prefix)
                inventory_digest.update(bytes.fromhex(inventory_hash))
            next_coordinate += 1
            # The archived reducer receives the original pair tuple and records.
            yield pair

    with closing(pairs):
        field = extract_parent_criticality_field(
            observed_pairs(),
            baseline_events=header.baseline_events,
            originals=originals,
            conflict_horizon=CONFLICT_HORIZON,
            capacity=FIELD_CAPACITY,
        )
    if (
        next_coordinate != KEY_BITS
        or not np.all(np.isfinite(primary_by_branch))
        or not np.all(np.isfinite(inventory_by_branch))
    ):
        raise RouterScratchError("exact coordinate coverage differs")

    field_payload = field.to_bytes()
    archived_path = (root / seal.relative_path).resolve(strict=True)
    if not archived_path.is_relative_to(root):
        raise RouterScratchError("archived O1C-0043 field escapes lab root")
    archived_payload = _read_regular(archived_path, "archived O1C-0043 field")
    archived_sha256 = _sha256(archived_payload)
    field_exact = bool(field_payload == archived_payload)
    if (
        len(archived_payload) != seal.byte_count
        or archived_sha256 != seal.sha256
        or not field_exact
    ):
        raise RouterScratchError("regenerated O1C-0043 field bytes differ")
    local = extract_local_features(parse_sealed_build_field(seal.index, field_payload))

    primary = _frozen_matrix(primary_by_branch[1] - primary_by_branch[0], "primary")
    inventory = _frozen_matrix(
        inventory_by_branch[1] - inventory_by_branch[0], "inventory"
    )
    coordinate_rotated = _frozen_matrix(
        np.roll(primary, 1, axis=0), "coordinate control"
    )
    feature_arrays = {
        "primary": primary,
        "inventory": inventory,
        "coordinate_rotated": coordinate_rotated,
    }
    feature_sha256 = {
        name: _sha256(_feature_payload(value)) for name, value in feature_arrays.items()
    }
    event_sha256 = {
        "native_records": record_digest.hexdigest(),
        "primary": primary_digest.hexdigest(),
        "inventory": inventory_digest.hexdigest(),
    }
    branch_swap = {
        "primary": _swap_record(primary_by_branch[0], primary_by_branch[1]),
        "inventory": _swap_record(inventory_by_branch[0], inventory_by_branch[1]),
        "coordinate_rotated": _swap_record(
            np.roll(primary_by_branch[0], 1, axis=0),
            np.roll(primary_by_branch[1], 1, axis=0),
        ),
    }
    frozen_counts = np.frombuffer(_u32_payload(event_counts), dtype="<u4").reshape(
        2, KEY_BITS
    )
    frozen_counts.setflags(write=False)
    target = LabelFreeTarget(
        seal=seal,
        public=public,
        local=local,
        primary=primary,
        inventory=inventory,
        coordinate_rotated=coordinate_rotated,
        feature_sha256=feature_sha256,
        event_sha256=event_sha256,
        field_sha256=archived_sha256,
        event_counts=frozen_counts,
        branch_swap=branch_swap,
    )
    target_record: dict[str, object] = {
        "target_index": seal.index,
        "target_id": seal.target_id,
        "public_sha256": public.digest(),
        "instance_sha256": instance.instance_sha256,
        "archived_field_sha256": archived_sha256,
        "field_exactly_reproduced": field_exact,
        "active_coordinates": int(np.sum(local.active)),
        "nonconclusion_events_by_branch": [
            int(np.sum(frozen_counts[branch], dtype=np.uint64)) for branch in range(2)
        ],
        "event_counts_u32le_sha256": _sha256(_u32_payload(frozen_counts)),
        "event_sha256": event_sha256,
        "feature_sha256": feature_sha256,
        "branch_swap_oddness": branch_swap,
        "baseline_event_count": len(header.baseline_events),
    }
    return target, target_record


def _arm_matrix(target: LabelFreeTarget, arm: str) -> np.ndarray:
    if arm == "primary":
        return target.primary
    if arm == "inventory":
        return target.inventory
    if arm == "coordinate_rotated":
        return target.coordinate_rotated
    raise RouterScratchError("reader arm differs")


def _late_labels(targets: Sequence[LabelFreeTarget]) -> tuple[np.ndarray, ...]:
    labels: list[np.ndarray] = []
    for target in targets:
        known = make_deterministic_known_target(
            seed=BUILD_SEED,
            split=BUILD_SPLIT,
            index=target.seal.index,
        )
        if (
            known.target_id != target.seal.target_id
            or known.key_sha256 != target.seal.truth_key_sha256
            or known.public.digest() != target.public.digest()
            or known.public.digest() != target.seal.public_view_sha256
        ):
            raise RouterScratchError("late BUILD label seal differs")
        value = key_bits(known._key).astype(np.float64)  # noqa: SLF001
        value.setflags(write=False)
        labels.append(value)
    return tuple(labels)


def _reader_target(
    target: LabelFreeTarget, label: np.ndarray, arm: str
) -> ReaderTarget:
    base = BaseResidualTarget(
        index=target.seal.index,
        local=target.local,
        response=np.zeros((KEY_BITS, BASE_RESPONSE_DIMENSION), dtype=np.float64),
        labels=label,
    )
    return ReaderTarget(
        index=target.seal.index,
        local=target.local,
        response=_arm_matrix(target, arm),
        labels=label,
        base=base,
    )


def _finite_matmul(left: np.ndarray, right: np.ndarray, label: str) -> np.ndarray:
    with warnings.catch_warnings(), np.errstate(
        divide="ignore", invalid="ignore", over="ignore"
    ):
        warnings.simplefilter("ignore", RuntimeWarning)
        result = np.asarray(left @ right, dtype=np.float64)
    if not np.all(np.isfinite(result)):
        raise RouterScratchError(f"{label} produced non-finite output")
    return result


def _fit_dynamic_ridge(
    targets: Sequence[ReaderTarget], offsets: Sequence[np.ndarray]
) -> tuple[np.ndarray, float]:
    if len(targets) not in (2, 3) or len(offsets) != len(targets):
        raise RouterScratchError("dynamic ridge split differs")
    matrix = np.concatenate([target.response for target in targets])
    labels = np.concatenate([2.0 * target.labels - 1.0 for target in targets])
    offset = np.concatenate(offsets)
    residual = labels - np.tanh(offset / 2.0)
    regularization = float(
        np.sum(np.square(matrix), dtype=np.float64) / FEATURE_DIMENSION
    )
    if not math.isfinite(regularization):
        raise RouterScratchError("dynamic ridge regularization is non-finite")
    if regularization == 0.0:
        weights = np.zeros(FEATURE_DIMENSION, dtype=np.float64)
    else:
        gram = _finite_matmul(matrix.T, matrix, "dynamic ridge Gram")
        gram = 0.5 * (gram + gram.T)
        gram.flat[:: FEATURE_DIMENSION + 1] += regularization
        right = _finite_matmul(matrix.T, residual, "dynamic ridge right side")
        try:
            weights = np.linalg.solve(gram, right)
        except np.linalg.LinAlgError as exc:
            raise RouterScratchError("dynamic ridge solve failed") from exc
        if not np.all(np.isfinite(weights)):
            raise RouterScratchError("dynamic ridge weights are non-finite")
    weights[weights == 0.0] = 0.0
    return weights, regularization


def _select_alpha(training: Sequence[ReaderTarget]) -> tuple[float, int]:
    if len(training) != 3:
        raise RouterScratchError("inner OOF target count differs")
    raw_rows: list[np.ndarray] = []
    offset_rows: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    for held in training:
        inner_train = tuple(target for target in training if target.index != held.index)
        if len(inner_train) != 2 or held.index in {item.index for item in inner_train}:
            raise RouterScratchError("inner OOF split differs")
        base = fit_base(tuple(target.base for target in inner_train))
        offsets = tuple(base_logits(base, target.base) for target in inner_train)
        weights, _regularization = _fit_dynamic_ridge(inner_train, offsets)
        raw_rows.append(_finite_matmul(held.response, weights, "inner raw response"))
        offset_rows.append(base_logits(base, held.base))
        labels.append(held.labels)
    raw = np.concatenate(raw_rows)
    offset = np.concatenate(offset_rows)
    truth = np.concatenate(labels)
    best_alpha = ALPHA_GRID[0]
    best_nll = math.inf
    for alpha in ALPHA_GRID:
        logits = offset + alpha * raw
        nll = float(
            np.mean(np.logaddexp(0.0, logits) - truth * logits, dtype=np.float64)
        )
        if not math.isfinite(nll):
            raise RouterScratchError("inner alpha NLL is non-finite")
        if nll < best_nll:
            best_nll = nll
            best_alpha = alpha
    return best_alpha, len(ALPHA_GRID) * 3 * KEY_BITS


def _outer_fold(
    corpus: Sequence[ReaderTarget], held_out_index: int
) -> tuple[np.ndarray, np.ndarray, float, dict[str, object]]:
    if len(corpus) != 4:
        raise RouterScratchError("outer corpus differs")
    held_matches = [target for target in corpus if target.index == held_out_index]
    training = tuple(target for target in corpus if target.index != held_out_index)
    if len(held_matches) != 1 or len(training) != 3:
        raise RouterScratchError("outer held target differs")
    held = held_matches[0]
    alpha, evaluations = _select_alpha(training)
    base = fit_base(tuple(target.base for target in training))
    offsets = tuple(base_logits(base, target.base) for target in training)
    weights, regularization = _fit_dynamic_ridge(training, offsets)
    held_base = base_logits(base, held.base)
    effective = alpha * weights
    effective[effective == 0.0] = 0.0
    logits = held_base + _finite_matmul(
        held.response, effective, "outer effective response"
    )
    readout = {
        "training_indices": [target.index for target in training],
        "regularization": regularization,
        "alpha_bit_evaluations": evaluations,
        "base_state_bytes": BASE_STATE_BYTES,
        "base_state_sha256": base.sha256,
        "raw_residual_readout_bytes": RESIDUAL_READOUT_BYTES,
        "raw_residual_readout_sha256": _sha256(
            weights.astype("<f8", copy=False).tobytes()
        ),
        "effective_residual_readout_bytes": RESIDUAL_READOUT_BYTES,
        "effective_residual_readout_sha256": _sha256(
            effective.astype("<f8", copy=False).tobytes()
        ),
        "composed_readout_bytes": COMPOSED_READOUT_BYTES,
    }
    return logits, held_base, alpha, readout


def _fold_metric(
    logits: np.ndarray,
    base: np.ndarray,
    alpha: float,
    readout: Mapping[str, object],
    target: ReaderTarget,
) -> dict[str, object]:
    losses = np.logaddexp(0.0, logits) - target.labels * logits
    base_losses = np.logaddexp(0.0, base) - target.labels * base
    active = target.local.active
    active_count = int(np.sum(active))
    if active_count == 0:
        raise RouterScratchError("reader target has no active coordinates")
    nll = float(np.mean(losses, dtype=np.float64))
    base_nll = float(np.mean(base_losses, dtype=np.float64))
    truth = target.labels.astype(np.bool_)
    return {
        "target_index": target.index,
        "nll": nll,
        "base_nll": base_nll,
        "base_gain": base_nll - nll,
        "active_correct": int(np.sum((logits[active] > 0.0) == truth[active])),
        "active_count": active_count,
        "alpha": alpha,
        "readout": dict(readout),
    }


def _read_arms(
    targets: Sequence[LabelFreeTarget], labels: Sequence[np.ndarray]
) -> dict[str, dict[str, object]]:
    summaries: dict[str, dict[str, object]] = {}
    for arm in ARM_NAMES:
        corpus = tuple(
            _reader_target(target, label, arm)
            for target, label in zip(targets, labels, strict=True)
        )
        by_index = {target.index: target for target in corpus}
        folds: list[dict[str, object]] = []
        for held_out in BUILD_INDICES:
            logits, base, alpha, readout = _outer_fold(corpus, held_out)
            folds.append(
                _fold_metric(
                    logits, base, alpha, readout, by_index[held_out]
                )
            )
        mean_nll = float(
            np.mean([_finite_float(fold["nll"], "fold NLL") for fold in folds])
        )
        mean_base_nll = float(
            np.mean(
                [_finite_float(fold["base_nll"], "fold base NLL") for fold in folds]
            )
        )
        summaries[arm] = {
            "folds": folds,
            "mean_nll": mean_nll,
            "mean_base_nll": mean_base_nll,
            "base_gain": mean_base_nll - mean_nll,
            "active_correct": sum(
                _integer(fold["active_correct"], "fold active correct")
                for fold in folds
            ),
            "active_count": sum(
                _integer(fold["active_count"], "fold active count")
                for fold in folds
            ),
            "alphas": [_finite_float(fold["alpha"], "fold alpha") for fold in folds],
            "positive_gain_and_alpha_folds": sum(
                _finite_float(fold["base_gain"], "fold base gain") > 0.0
                and _finite_float(fold["alpha"], "fold alpha") > 0.0
                for fold in folds
            ),
        }
    if any(_integer(arm["active_count"], "arm active count") != 491 for arm in summaries.values()):
        raise RouterScratchError("archived active-coordinate population differs")
    return summaries


def _paired_controls(
    arms: Mapping[str, Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    primary_folds = cast(list[dict[str, object]], arms["primary"]["folds"])
    controls: dict[str, dict[str, object]] = {}
    for name in ("inventory", "coordinate_rotated"):
        control_folds = cast(list[dict[str, object]], arms[name]["folds"])
        margins = [
            _finite_float(control_fold["nll"], "control fold NLL")
            - _finite_float(primary_fold["nll"], "primary fold NLL")
            for primary_fold, control_fold in zip(
                primary_folds, control_folds, strict=True
            )
        ]
        controls[name] = {
            "nll_margin_control_minus_primary": _finite_float(
                arms[name]["mean_nll"], "control mean NLL"
            )
            - _finite_float(arms["primary"]["mean_nll"], "primary mean NLL"),
            "fold_nll_margins_control_minus_primary": margins,
            "primary_better_folds": sum(value > 0.0 for value in margins),
        }
    return controls


def _classification(
    arms: Mapping[str, Mapping[str, object]],
    controls: Mapping[str, Mapping[str, object]],
) -> str:
    primary = arms["primary"]
    strong = bool(
        _finite_float(primary["base_gain"], "primary base gain") >= 0.002
        and _integer(
            primary["positive_gain_and_alpha_folds"], "positive routed folds"
        )
        >= 3
        and _integer(primary["active_correct"], "primary active correct") >= 305
        and _integer(primary["active_count"], "primary active count") == 491
        and all(
            _finite_float(control["nll_margin_control_minus_primary"], "control margin")
            >= 0.001
            and _integer(control["primary_better_folds"], "primary-better folds") >= 3
            for control in controls.values()
        )
    )
    if strong:
        return "STRONG_COORDINATE_ROUTE"
    breadcrumb = bool(
        _finite_float(primary["base_gain"], "primary base gain") > 0.0
        and all(
            _finite_float(control["nll_margin_control_minus_primary"], "control margin")
            > 0.0
            for control in controls.values()
        )
    )
    if breadcrumb:
        return "BREADCRUMB_COORDINATE_ROUTE"
    if max(_finite_float(arm["base_gain"], "arm base gain") for arm in arms.values()) > 0.0:
        return "RESPONSE_WITHOUT_ROUTE"
    return "NO_TRANSFER"


def run() -> dict[str, object]:
    started = time.monotonic()
    root = _root().resolve(strict=True)
    template = (root / frozen_run.TEMPLATE_RELATIVE).resolve(strict=True)
    semantic_map = (root / frozen_run.SEMANTIC_MAP_RELATIVE).resolve(strict=True)
    if not template.is_relative_to(root) or not semantic_map.is_relative_to(root):
        raise RouterScratchError("public source path escapes lab root")
    totals = {
        "target_processes": 0,
        "probe_records": 0,
        "probe_branches": 0,
        "requested_conflicts": 0,
        "actual_conflicts": 0,
        "actual_decisions": 0,
        "actual_propagations": 0,
        "actual_ticks": 0,
        "proof_events": 0,
        "nonconclusion_events": 0,
        "solver_cpu_microseconds": 0,
        "solver_wall_microseconds": 0,
        "solver_peak_rss_bytes": 0,
    }
    targets: list[LabelFreeTarget] = []
    target_records: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="raw-rup-router-a-") as raw_temp:
        workspace = Path(raw_temp)
        sensor_build = build_native_sensor(
            source=root / frozen_run.SENSOR_SOURCE_RELATIVE,
            tracer_header=root / frozen_run.TRACER_HEADER_RELATIVE,
            cadical_include="/opt/homebrew/opt/cadical/include",
            cadical_library="/opt/homebrew/opt/cadical/lib/libcadical.a",
            output=workspace / "cadical-pair-sensor",
            expected_cadical_header_sha256=frozen_run.CADICAL_HEADER_SHA256,
            expected_cadical_library_sha256=frozen_run.CADICAL_LIBRARY_SHA256,
        )
        for seal, sidecar, sidecar_sha256, instance_sha256 in zip(
            BUILD_FIELD_SEALS,
            frozen_run.SIDECAR_RELATIVE,
            frozen_run.SIDECAR_SHA256,
            frozen_run.INSTANCE_SHA256,
            strict=True,
        ):
            target, record = _freeze_one_target(
                root=root,
                workspace=workspace,
                executable=sensor_build.executable,
                template=template,
                semantic_map=semantic_map,
                seal=seal,
                sidecar_relative=sidecar,
                sidecar_sha256=sidecar_sha256,
                expected_instance_sha256=instance_sha256,
                totals=totals,
            )
            targets.append(target)
            target_records.append(record)
            totals["target_processes"] += 1
            totals["probe_branches"] += 2 * KEY_BITS
            totals["requested_conflicts"] += 2 * KEY_BITS * CONFLICT_HORIZON

    if (
        tuple(target.seal.index for target in targets) != BUILD_INDICES
        or totals["target_processes"] != 4
        or totals["probe_records"] != 2_048
        or totals["probe_branches"] != 2_048
        or totals["requested_conflicts"] != 32_768
        or totals["nonconclusion_events"]
        != sum(int(np.sum(target.event_counts, dtype=np.uint64)) for target in targets)
    ):
        raise RouterScratchError("four-target label-free coverage differs")

    # Every response and event commitment exists before the first BUILD key
    # constructor below.  The temporary CNFs and executable are already gone.
    feature_freeze = {
        "target_indices": [target.seal.index for target in targets],
        "feature_sha256": {
            target.seal.target_id: dict(target.feature_sha256) for target in targets
        },
        "event_sha256": {
            target.seal.target_id: dict(target.event_sha256) for target in targets
        },
        "field_sha256": {
            target.seal.target_id: target.field_sha256 for target in targets
        },
    }
    feature_hash_count = sum(len(target.feature_sha256) for target in targets)
    if feature_hash_count != 12:
        raise RouterScratchError("label-free feature hash coverage differs")
    feature_freeze_sha256 = _sha256(_canonical_bytes(feature_freeze))

    labels = _late_labels(targets)
    arms = _read_arms(targets, labels)
    controls = _paired_controls(arms)
    elapsed = time.monotonic() - started
    parent_peak = _peak_rss_bytes()
    result: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now(UTC).isoformat(),
        "scope": "BUILD_ONLY_SCRATCH",
        "hypothesis": "coordinate-relative recursive raw-RUP ancestry routes transferable key-bit residual evidence",
        "mechanism": {
            "query_dimension": Q_DIMENSION,
            "response_dimension": FEATURE_DIMENSION,
            "poles": list(POLES),
            "node_vector": "exact cadical_sensor recursive 64D motif",
            "motif_transform": "psi(vector/sqrt(depth)); psi(x)=x/(1+abs(x))",
            "query_layout": [
                "motif_64",
                "self_touch_times_motif_64",
                "self_touch",
                "ancestry_fraction_same_word",
                "ancestry_fraction_same_bit_plane",
                "ancestry_fraction_outside_word_plane_union",
                "signed_direct_self_literal",
                "signed_self_witness",
                "signed_self_pivot_fraction",
                "normalized_log_ancestry_population",
            ],
            "recurrence": "z=gamma*z+q; geometric-L2 count normalization",
            "primary_order": "native non-conclusion ProofEvent order",
            "inventory_order": "sort identical events by local,lineage,occurrence digest",
            "coordinate_control": "+1 row roll modulo 256",
            "reader": "O1C114 base plus no-bias scale-invariant 272D primal ridge",
            "ridge_regularization": "sum(X^2)/272",
            "alpha_grid": {"minimum": 0.0, "maximum": 2.0, "step": 0.005},
        },
        "classification_gate": {
            "strong": {
                "minimum_primary_base_gain": 0.002,
                "minimum_positive_gain_and_alpha_folds": 3,
                "minimum_active_correct_of_491": 305,
                "minimum_mean_margin_against_each_control": 0.001,
                "minimum_positive_paired_folds_against_each_control": 3,
            },
            "breadcrumb": "primary gain > 0 and both mean control margins > 0",
        },
        "lifecycle": {
            "all_feature_arrays_and_hashes_before_labels": True,
            "feature_hash_count_at_label_materialization": feature_hash_count,
            "feature_freeze_sha256": feature_freeze_sha256,
            "labels_materialized": len(labels),
            "development_label_reads": 0,
            "fresh_targets": 0,
            "page_burns": 0,
            "persistent_ledgers": 0,
            "temporary_workspace_removed_before_labels": True,
        },
        "source": {
            "scratch_sha256": _sha256(Path(__file__).read_bytes()),
            "native_sensor": sensor_build.describe(),
        },
        "state_and_readout_bytes": {
            "current_coordinate_recurrence_state": CURRENT_COORDINATE_STATE_BYTES,
            "simultaneous_256_coordinate_carrier": SIMULTANEOUS_CARRIER_BYTES,
            "posterior_float64_256": KEY_BITS * F64_BYTES,
            "o1c114_base_readout": BASE_STATE_BYTES,
            "residual_readout": RESIDUAL_READOUT_BYTES,
            "composed_readout": COMPOSED_READOUT_BYTES,
            "stream_grouped_deployment_total": (
                CURRENT_COORDINATE_STATE_BYTES
                + KEY_BITS * F64_BYTES
                + COMPOSED_READOUT_BYTES
            ),
        },
        "native_accounting": totals,
        "targets": target_records,
        "all_archived_o1c43_fields_exact": all(
            bool(record["field_exactly_reproduced"]) for record in target_records
        ),
        "all_branch_swap_oddness_exact": all(
            bool(arm["exact_negation"])
            for target in targets
            for arm in target.branch_swap.values()
        ),
        "arms": arms,
        "paired_control_margins": controls,
        "classification": _classification(arms, controls),
        "resources": {
            "elapsed_seconds": elapsed,
            "parent_peak_rss_bytes": parent_peak,
            "native_solver_peak_rss_bytes": totals["solver_peak_rss_bytes"],
            "aggregate_peak_rss_bytes": max(
                parent_peak, totals["solver_peak_rss_bytes"]
            ),
        },
    }
    return result


def main() -> int:
    sys.stdout.buffer.write(_canonical_bytes(run()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
