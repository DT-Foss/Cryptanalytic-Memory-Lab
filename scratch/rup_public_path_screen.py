"""BUILD-only exact public-output-rooted ordered-RUP-path screen.

This one-shot Stage-A program regenerates the four already-consumed BUILD
streams and byte-reproduces the archived O1C-0043 fields.  Before any BUILD
key is materialized it reduces each branch to a fixed 256-bucket, two-pole
CountSketch.  Tokens retain an exact public output anchor and a canonical
semantic digest of the complete contributing RUP ancestry; native clause IDs,
event IDs and native record digests are lookup/audit data only and never enter
a feature token.

The program writes no files.  Its only persistent-facing output is one compact
canonical JSON object on stdout.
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
    ClauseProvenanceIndex,
    ProbeRecord,
    ProofEvent,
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
from o1_crypto_lab.o1c117_chronological_rup import POLES, _normalization, _rup_pivots
from o1_crypto_lab.proof_antecedent_relations import OriginalClauseTable
from o1_crypto_lab.proof_parent_criticality import extract_parent_criticality_field


ATTEMPT_ID = "SCRATCH-RUP-PUBLIC-PATH-A"
SCHEMA = "o1-256-rup-public-path-screen-v1"
ARM_NAMES = (
    "primary",
    "output_anchor_deranged",
    "path_order_destroyed",
    "coordinate_rotated",
)
COUNT_SKETCH_BUCKETS = 256
FEATURE_DIMENSION = len(POLES) * COUNT_SKETCH_BUCKETS
BASE_RESPONSE_DIMENSION = 8
CONFLICT_HORIZON = frozen_run.CONFLICT_HORIZON
FIELD_CAPACITY = frozen_run.FIELD_CAPACITY
SENSOR_SEED = frozen_run.SENSOR_SEED
OUTPUT_ANCHORS = 512
PUBLIC_COUNTER_BITS = 32
PUBLIC_NONCE_BITS = 96
PUBLIC_OUTPUT_OFFSET = PUBLIC_COUNTER_BITS + PUBLIC_NONCE_BITS
BRANCH_SWAP_ATOL = 2.0e-15
F64_BYTES = np.dtype("<f8").itemsize
U32_BYTES = np.dtype("<u4").itemsize
PATH_DIGEST_BYTES = 32
CURRENT_COORDINATE_STATE_BYTES = (
    len(POLES) * COUNT_SKETCH_BUCKETS * F64_BYTES + U32_BYTES
)
SIMULTANEOUS_CARRIER_BYTES = (
    len(POLES) * KEY_BITS * COUNT_SKETCH_BUCKETS * F64_BYTES + KEY_BITS * U32_BYTES
)
EVENT_SKETCH_WORK_BYTES = COUNT_SKETCH_BUCKETS * F64_BYTES
RESIDUAL_READOUT_BYTES = FEATURE_DIMENSION * F64_BYTES
COMPOSED_READOUT_BYTES = BASE_STATE_BYTES + RESIDUAL_READOUT_BYTES

_ROOT_PATH_DOMAIN = b"SCRATCH-RUP-PUBLIC-PATH-A-ROOT-V1\0"
_PATH_DOMAIN = b"SCRATCH-RUP-PUBLIC-PATH-A-SEMANTIC-PATH-V1\0"
_SKETCH_DOMAIN = b"SCRATCH-RUP-PUBLIC-PATH-A-COUNTSKETCH-V1\0"
_SEMANTIC_DIGEST_DOMAIN = b"SCRATCH-RUP-PUBLIC-PATH-A-SEMANTIC-V1\0"

if (
    tuple(POLES) != (0.75, 0.96875)
    or COUNT_SKETCH_BUCKETS != 256
    or FEATURE_DIMENSION != 512
    or OUTPUT_ANCHORS != 512
    or len(ALPHA_GRID) != 401
    or ALPHA_GRID[0] != 0.0
    or ALPHA_GRID[-1] != 2.0
    or any(
        not math.isclose(right - left, 0.005, rel_tol=0.0, abs_tol=2.0e-16)
        for left, right in zip(ALPHA_GRID[:-1], ALPHA_GRID[1:], strict=True)
    )
):  # pragma: no cover - import-time specification guard
    raise RuntimeError("public-path scratch specification differs")


class PublicPathScratchError(RuntimeError):
    """A BUILD boundary, semantic DAG, sketch, or reader invariant differs."""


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
        raise PublicPathScratchError("value is not canonical JSON") from exc
    return rendered.encode("ascii")


def _canonical_line(value: object) -> bytes:
    return _canonical_bytes(value) + b"\n"


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _semantic_digest(value: object) -> bytes:
    return hashlib.sha256(_SEMANTIC_DIGEST_DOMAIN + _canonical_bytes(value)).digest()


def _root() -> Path:
    return Path(__file__).resolve().parents[1]


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise PublicPathScratchError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise PublicPathScratchError(f"{label} is not a regular file")
    return payload


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PublicPathScratchError(f"{label} must be a nonnegative integer")
    return value


def _finite_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PublicPathScratchError(f"{label} must be finite numeric")
    converted = float(value)
    if not math.isfinite(converted):
        raise PublicPathScratchError(f"{label} must be finite numeric")
    return converted


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _freeze_matrix(value: np.ndarray, label: str) -> np.ndarray:
    array = np.asarray(value)
    if (
        array.shape != (KEY_BITS, FEATURE_DIMENSION)
        or array.dtype != np.float64
        or not np.all(np.isfinite(array))
    ):
        raise PublicPathScratchError(f"{label} feature matrix differs")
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
        raise PublicPathScratchError("feature payload differs")
    return value.astype("<f8", copy=False).tobytes(order="C")


def _u32_payload(value: np.ndarray) -> bytes:
    if value.shape != (2, KEY_BITS) or value.dtype != np.uint32:
        raise PublicPathScratchError("event-count payload differs")
    return value.astype("<u4", copy=False).tobytes(order="C")


@dataclass(frozen=True)
class _Anchor:
    index: int
    lane: int
    bit: int
    value: int

    def __post_init__(self) -> None:
        if (
            not 0 <= self.index < OUTPUT_ANCHORS
            or self.lane != self.index // 32
            or self.bit != self.index % 32
            or self.value not in (0, 1)
        ):
            raise PublicPathScratchError("public output anchor differs")


@dataclass(frozen=True, eq=False)
class _OriginalNode:
    clause: tuple[int, ...]
    semantic: Mapping[str, object]
    anchor: _Anchor | None


@dataclass(frozen=True, eq=False)
class _DerivedNode:
    clause: tuple[int, ...]
    local_semantic: Mapping[str, object]
    primary_paths: Mapping[int, bytes]
    destroyed_paths: Mapping[int, bytes]

    def __post_init__(self) -> None:
        if set(self.primary_paths) != set(self.destroyed_paths):
            raise PublicPathScratchError("semantic path anchor sets differ")
        for anchor, digest in tuple(self.primary_paths.items()) + tuple(
            self.destroyed_paths.items()
        ):
            if not 0 <= anchor < OUTPUT_ANCHORS or len(digest) != PATH_DIGEST_BYTES:
                raise PublicPathScratchError("semantic path entry differs")


@dataclass(frozen=True)
class _BranchFeatures:
    primary: np.ndarray
    output_anchor_deranged: np.ndarray
    path_order_destroyed: np.ndarray
    event_count: int
    rooted_event_count: int
    anchor_contribution_count: int
    distinct_anchor_count: int
    maximum_anchors_per_event: int
    referenced_root_anchor_count: int
    maximum_anchors_per_dag_node: int
    semantic_dag_derived_nodes: int
    semantic_dag_path_digest_entries: int
    primary_sequence_sha256: str
    deranged_sequence_sha256: str
    destroyed_sequence_sha256: str

    def __post_init__(self) -> None:
        for value in (
            self.primary,
            self.output_anchor_deranged,
            self.path_order_destroyed,
        ):
            if (
                value.dtype != np.float64
                or value.shape != (FEATURE_DIMENSION,)
                or not np.all(np.isfinite(value))
            ):
                raise PublicPathScratchError("branch feature vector differs")
        if (
            not 0 <= self.rooted_event_count <= self.event_count
            or self.anchor_contribution_count < self.rooted_event_count
            or not 0 <= self.distinct_anchor_count <= OUTPUT_ANCHORS
            or not 0 <= self.maximum_anchors_per_event <= OUTPUT_ANCHORS
            or not self.distinct_anchor_count
            <= self.referenced_root_anchor_count
            <= OUTPUT_ANCHORS
            or not self.maximum_anchors_per_event
            <= self.maximum_anchors_per_dag_node
            <= OUTPUT_ANCHORS
            or self.semantic_dag_derived_nodes < self.event_count
            or self.semantic_dag_path_digest_entries
            < 2 * self.anchor_contribution_count
            or any(
                len(value) != 64
                for value in (
                    self.primary_sequence_sha256,
                    self.deranged_sequence_sha256,
                    self.destroyed_sequence_sha256,
                )
            )
        ):
            raise PublicPathScratchError("branch path census differs")


@dataclass(frozen=True, eq=False)
class LabelFreeTarget:
    """All public response panels and commitments for one BUILD target."""

    seal: BuildFieldSeal
    public: PublicTargetView
    local: LocalFeaturePanel
    primary: np.ndarray
    output_anchor_deranged: np.ndarray
    path_order_destroyed: np.ndarray
    coordinate_rotated: np.ndarray
    feature_sha256: Mapping[str, str]
    event_sha256: Mapping[str, str]
    field_sha256: str
    event_counts: np.ndarray
    path_census: Mapping[str, object]
    branch_swap: Mapping[str, Mapping[str, object]]

    def __post_init__(self) -> None:
        arrays = tuple(_arm_matrix(self, name) for name in ARM_NAMES)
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
            or set(self.event_sha256)
            != {
                "native_records",
                "primary_paths",
                "output_anchor_deranged",
                "path_order_destroyed",
            }
            or not np.array_equal(
                self.coordinate_rotated, np.roll(self.primary, 1, axis=0)
            )
        ):
            raise PublicPathScratchError("label-free target freeze differs")


@dataclass(frozen=True, eq=False)
class ReaderTarget:
    """One fixed-width response panel with the exact O1C-0114 backbone."""

    index: int
    local: LocalFeaturePanel
    response: np.ndarray
    labels: np.ndarray
    base: BaseResidualTarget

    def __post_init__(self) -> None:
        response = _freeze_matrix(self.response, "reader response")
        labels = np.asarray(self.labels)
        if (
            labels.dtype != np.float64
            or labels.shape != (KEY_BITS,)
            or not np.all((labels == 0.0) | (labels == 1.0))
            or self.base.index != self.index
            or self.base.local is not self.local
            or not np.array_equal(self.base.labels, labels)
        ):
            raise PublicPathScratchError("reader target differs")
        frozen_labels = np.frombuffer(labels.astype("<f8", copy=False).tobytes(), "<f8")
        frozen_labels.setflags(write=False)
        object.__setattr__(self, "response", response)
        object.__setattr__(self, "labels", frozen_labels)


def _literal_semantics(literal: int, coordinate: int) -> dict[str, object]:
    """Map a literal to public/query-relative semantics without its raw ID."""

    if literal == 0 or not 0 <= coordinate < KEY_BITS:
        raise PublicPathScratchError("literal or coordinate differs")
    variable = abs(literal)
    sign = 1 if literal > 0 else -1
    if variable <= KEY_BITS:
        kind = "self_key" if variable == coordinate + 1 else "other_key"
        position: dict[str, object] = {}
    elif 257 <= variable <= 288:
        kind = "counter"
        position = {"bit": variable - 257}
    elif 289 <= variable <= 384:
        offset = variable - 289
        kind = "nonce"
        position = {"byte": offset // 8, "bit": offset % 8}
    elif 385 <= variable <= 896:
        kind = "output"
        # Absolute output identity lives only in the separately controlled
        # anchor.  Repeating it here would let the deranged arm leak identity.
        position = {}
    else:
        kind = "internal"
        position = {}
    return {"kind": kind, "sign": sign, **position}


def _operation_semantics(
    provenance: ClauseProvenanceIndex, clause_id: int
) -> dict[str, object] | None:
    operation_id = int(provenance.operation_ids[clause_id])
    operation_bit = int(provenance.operation_bits[clause_id])
    if operation_id < 0:
        if operation_bit != -1:
            raise PublicPathScratchError("non-operation clause has operation bit")
        return None
    if not 0 <= operation_id < len(provenance.operation_metadata):
        raise PublicPathScratchError("operation lookup differs")
    operation = provenance.operation_metadata[operation_id]
    # Deliberately omit operation_id, clause ranges and internal variable ranges.
    # The whitelist below is the public ChaCha program, not generator identity.
    fields = (
        "phase",
        "round",
        "round_kind",
        "quarter",
        "kind",
        "step",
        "step_index",
        "lanes",
        "destination_lane",
        "source_lane",
        "rotation",
        "wire_layout",
    )
    semantic: dict[str, object] = {"operation_bit": operation_bit}
    for field in fields:
        value = operation.get(field)
        if isinstance(value, list):
            if not all(
                isinstance(item, int) and not isinstance(item, bool) for item in value
            ):
                raise PublicPathScratchError("operation lane list differs")
            semantic[field] = list(value)
        elif (
            value is None
            or isinstance(value, (str, int))
            and not isinstance(value, bool)
        ):
            semantic[field] = value
        else:
            raise PublicPathScratchError(f"public operation {field} differs")
    if not 0 <= operation_bit < 32:
        raise PublicPathScratchError("operation bit differs")
    return semantic


def _original_semantics(
    *,
    clause_id: int,
    clause: tuple[int, ...],
    coordinate: int,
    provenance: ClauseProvenanceIndex,
) -> tuple[dict[str, object], _Anchor | None]:
    if not 1 <= clause_id <= provenance.clause_count or not clause:
        raise PublicPathScratchError("original clause lookup differs")
    public_index = clause_id - provenance.template_clause_count - 1
    operation = _operation_semantics(provenance, clause_id)
    anchor: _Anchor | None = None
    if 0 <= public_index < 640:
        if len(clause) != 1:
            raise PublicPathScratchError("public clause is not unit")
        value = int(clause[0] > 0)
        if public_index < PUBLIC_COUNTER_BITS:
            public = {"class": "counter", "bit": public_index, "value": value}
        elif public_index < PUBLIC_OUTPUT_OFFSET:
            offset = public_index - PUBLIC_COUNTER_BITS
            public = {
                "class": "nonce",
                "byte": offset // 8,
                "bit": offset % 8,
                "value": value,
            }
        else:
            output_index = public_index - PUBLIC_OUTPUT_OFFSET
            anchor = _Anchor(output_index, output_index // 32, output_index % 32, value)
            public = {
                "class": "output_anchor",
            }
        clause_class = "public_unit"
    elif operation is not None:
        public = None
        clause_class = "operation"
    else:
        public = None
        clause_class = "template_other"
    semantic = {
        "node": "original",
        "class": clause_class,
        "public": public,
        "operation": operation,
        "clause": (
            [{"kind": "output_anchor"}]
            if anchor is not None
            else [_literal_semantics(literal, coordinate) for literal in clause]
        ),
    }
    return semantic, anchor


def _event_local_semantics(event: ProofEvent, coordinate: int) -> dict[str, object]:
    return {
        "node": "derived",
        "redundant": event.redundant,
        "clause": [_literal_semantics(literal, coordinate) for literal in event.clause],
        "witness": (
            None
            if event.witness == 0
            else _literal_semantics(event.witness, coordinate)
        ),
        "antecedent_count": len(event.antecedents),
    }


class _PublicPathDeriver:
    """Branch-local raw-ID lookup with raw-free semantic path construction."""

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
            raise PublicPathScratchError("public-path DAG binding differs")
        self.coordinate = coordinate
        self.originals = originals
        self.provenance = provenance
        self._originals: dict[int, _OriginalNode] = {}
        self._derived: dict[int, _DerivedNode] = {}
        self._root_anchor_indices: set[int] = set()
        self.maximum_anchors_per_node = 0
        self.path_digest_entry_count = 0
        for event in baseline_events:
            if not event.conclusion_phase:
                self._derive(event)

    @property
    def root_anchor_count(self) -> int:
        return len(self._root_anchor_indices)

    def anchor(self, index: int) -> _Anchor:
        if not 0 <= index < OUTPUT_ANCHORS:
            raise PublicPathScratchError("requested output anchor differs")
        clause_id = (
            self.provenance.template_clause_count + PUBLIC_OUTPUT_OFFSET + index + 1
        )
        node = self._original(clause_id)
        if node.anchor is None or node.anchor.index != index:
            raise PublicPathScratchError("public output unit ordering differs")
        expected_variable = 385 + index
        if (
            len(node.clause) != 1
            or abs(node.clause[0]) != expected_variable
            or node.anchor.value != int(node.clause[0] > 0)
        ):
            raise PublicPathScratchError("public output anchor unit differs")
        return node.anchor

    def _original(self, clause_id: int) -> _OriginalNode:
        cached = self._originals.get(clause_id)
        if cached is not None:
            return cached
        if not 1 <= clause_id <= self.provenance.clause_count:
            raise PublicPathScratchError("original parent ID differs")
        clause = self.originals.clauses[clause_id]
        semantic, anchor = _original_semantics(
            clause_id=clause_id,
            clause=clause,
            coordinate=self.coordinate,
            provenance=self.provenance,
        )
        node = _OriginalNode(clause, semantic, anchor)
        self._originals[clause_id] = node
        if anchor is not None:
            self._root_anchor_indices.add(anchor.index)
        return node

    def _parent(self, raw_antecedent: int) -> _OriginalNode | _DerivedNode:
        clause_id = abs(raw_antecedent)
        if clause_id == 0:
            raise PublicPathScratchError("zero RUP antecedent differs")
        if clause_id <= self.provenance.clause_count:
            return self._original(clause_id)
        try:
            return self._derived[clause_id]
        except KeyError as exc:
            raise PublicPathScratchError(
                "derived RUP antecedent precedes no semantic node"
            ) from exc

    @staticmethod
    def _path_semantic_original(parent: _OriginalNode) -> Mapping[str, object]:
        if parent.anchor is not None:
            # Anchor position and value are exclusively a CountSketch-side
            # binding.  The path itself sees only a public-output root marker.
            return {"node": "original", "class": "public_output_root"}
        return parent.semantic

    @staticmethod
    def _path_for(
        parent: _OriginalNode | _DerivedNode,
        anchor: int,
        *,
        destroyed: bool,
    ) -> bytes | None:
        if isinstance(parent, _OriginalNode):
            if parent.anchor is None or parent.anchor.index != anchor:
                return None
            # Anchor identity is intentionally outside this digest.
            return hashlib.sha256(
                _ROOT_PATH_DOMAIN
                + _canonical_bytes(_PublicPathDeriver._path_semantic_original(parent))
            ).digest()
        paths = parent.destroyed_paths if destroyed else parent.primary_paths
        return paths.get(anchor)

    @staticmethod
    def _parent_semantic(parent: _OriginalNode | _DerivedNode) -> Mapping[str, object]:
        return (
            _PublicPathDeriver._path_semantic_original(parent)
            if isinstance(parent, _OriginalNode)
            else parent.local_semantic
        )

    def _derive(self, event: ProofEvent) -> _DerivedNode:
        if (
            event.conclusion_phase
            or event.clause_id <= self.provenance.clause_count
            or event.clause_id in self._derived
        ):
            raise PublicPathScratchError("derived semantic node identity differs")
        parents = tuple(self._parent(raw) for raw in event.antecedents)
        pivots = _rup_pivots(event.clause, tuple(parent.clause for parent in parents))
        local = _event_local_semantics(event, self.coordinate)

        ordered_edges: list[dict[str, object]] = []
        destroyed_edges: list[dict[str, object]] = []
        for role, (parent, pivot) in enumerate(zip(parents, pivots, strict=True)):
            edge = {
                "role": role,
                "pivot": (
                    None if pivot == 0 else _literal_semantics(pivot, self.coordinate)
                ),
                "parent": dict(self._parent_semantic(parent)),
            }
            ordered_edges.append(edge)
            destroyed_edges.append(
                {"role": 0, "pivot": edge["pivot"], "parent": edge["parent"]}
            )
        destroyed_edges.sort(key=_canonical_bytes)
        primary_hyperedge = _canonical_bytes({"event": local, "parents": ordered_edges})
        destroyed_hyperedge = _canonical_bytes(
            {"event": local, "parents": destroyed_edges}
        )

        anchors: set[int] = set()
        for parent in parents:
            if isinstance(parent, _OriginalNode):
                if parent.anchor is not None:
                    anchors.add(parent.anchor.index)
            else:
                anchors.update(parent.primary_paths)
        if len(anchors) > OUTPUT_ANCHORS:
            raise PublicPathScratchError("node exceeds public output anchor bound")

        primary_paths: dict[int, bytes] = {}
        destroyed_paths: dict[int, bytes] = {}
        for anchor in sorted(anchors):
            ordered_contributors: list[bytes] = []
            destroyed_contributors: list[bytes] = []
            for role, (parent, pivot) in enumerate(zip(parents, pivots, strict=True)):
                primary_parent_path = self._path_for(parent, anchor, destroyed=False)
                destroyed_parent_path = self._path_for(parent, anchor, destroyed=True)
                if (primary_parent_path is None) != (destroyed_parent_path is None):
                    raise PublicPathScratchError("control path support differs")
                if primary_parent_path is None:
                    continue
                if destroyed_parent_path is None:  # pragma: no cover - paired above
                    raise PublicPathScratchError("destroyed path support differs")
                pivot_semantic = (
                    None if pivot == 0 else _literal_semantics(pivot, self.coordinate)
                )
                ordered_contributors.append(
                    _canonical_bytes(
                        {
                            "role": role,
                            "pivot": pivot_semantic,
                            "prior_path": primary_parent_path.hex(),
                        }
                    )
                )
                destroyed_contributors.append(
                    _canonical_bytes(
                        {
                            "role": 0,
                            "pivot": pivot_semantic,
                            "prior_path": destroyed_parent_path.hex(),
                        }
                    )
                )
            if not ordered_contributors:
                raise PublicPathScratchError("propagated anchor lacks contributor")
            destroyed_contributors.sort()
            primary = hashlib.sha256(_PATH_DOMAIN)
            primary.update(struct.pack("<I", len(primary_hyperedge)))
            primary.update(primary_hyperedge)
            for contributor in ordered_contributors:
                primary.update(struct.pack("<I", len(contributor)))
                primary.update(contributor)
            destroyed = hashlib.sha256(_PATH_DOMAIN)
            destroyed.update(struct.pack("<I", len(destroyed_hyperedge)))
            destroyed.update(destroyed_hyperedge)
            for contributor in destroyed_contributors:
                destroyed.update(struct.pack("<I", len(contributor)))
                destroyed.update(contributor)
            primary_path = primary.digest()
            destroyed_path = destroyed.digest()
            if (
                primary_hyperedge == destroyed_hyperedge
                and ordered_contributors == destroyed_contributors
                and primary_path != destroyed_path
            ):
                raise PublicPathScratchError("matched path-control hash basis differs")
            primary_paths[anchor] = primary_path
            destroyed_paths[anchor] = destroyed_path

        node = _DerivedNode(
            clause=event.clause,
            local_semantic=local,
            primary_paths=primary_paths,
            destroyed_paths=destroyed_paths,
        )
        self._derived[event.clause_id] = node
        self.path_digest_entry_count += len(primary_paths) + len(destroyed_paths)
        self.maximum_anchors_per_node = max(
            self.maximum_anchors_per_node, len(primary_paths)
        )
        return node

    def derive(self, event: ProofEvent) -> _DerivedNode:
        return self._derive(event)


def _anchor_from_index(index: int, value: int) -> _Anchor:
    return _Anchor(index, index // 32, index % 32, value)


def _sketch_update(
    sketch: np.ndarray,
    *,
    anchor: _Anchor,
    path_digest: bytes,
    coordinate: int,
) -> bytes:
    if (
        sketch.dtype != np.float64
        or sketch.shape != (COUNT_SKETCH_BUCKETS,)
        or len(path_digest) != PATH_DIGEST_BYTES
        or not 0 <= coordinate < KEY_BITS
    ):
        raise PublicPathScratchError("CountSketch update differs")
    query_lane = 4 + coordinate // 32
    query_bit = coordinate % 32
    token = _canonical_bytes(
        {
            "anchor": {
                "lane": anchor.lane,
                "bit": anchor.bit,
                "value": anchor.value,
            },
            "relative": {
                "lane_offset_mod16": (anchor.lane - query_lane) % 16,
                "bit_offset_mod32": (anchor.bit - query_bit) % 32,
            },
            "semantic_path": path_digest.hex(),
        }
    )
    digest = hashlib.sha256(_SKETCH_DOMAIN + token).digest()
    bucket = struct.unpack_from("<Q", digest, 0)[0] % COUNT_SKETCH_BUCKETS
    sign = 1.0 if digest[8] & 1 else -1.0
    sketch[bucket] += sign
    return digest


def _branch_features(
    record: ProbeRecord,
    *,
    baseline_events: Sequence[ProofEvent],
    originals: OriginalClauseTable,
    provenance: ClauseProvenanceIndex,
) -> _BranchFeatures:
    deriver = _PublicPathDeriver(
        coordinate=record.bit_index,
        baseline_events=baseline_events,
        originals=originals,
        provenance=provenance,
    )
    primary_state = np.zeros((len(POLES), COUNT_SKETCH_BUCKETS), dtype=np.float64)
    deranged_state = np.zeros_like(primary_state)
    destroyed_state = np.zeros_like(primary_state)
    primary_sequence = hashlib.sha256(b"PRIMARY-EVENT-SEQUENCE-V1\0")
    deranged_sequence = hashlib.sha256(b"DERANGED-EVENT-SEQUENCE-V1\0")
    destroyed_sequence = hashlib.sha256(b"DESTROYED-EVENT-SEQUENCE-V1\0")
    event_count = rooted_events = contributions = maximum_anchors = 0
    seen_anchors: set[int] = set()

    for event in record.events:
        if event.conclusion_phase:
            continue
        node = deriver.derive(event)
        event_count += 1
        anchor_count = len(node.primary_paths)
        if anchor_count != len(node.destroyed_paths):
            raise PublicPathScratchError("branch control support differs")
        maximum_anchors = max(maximum_anchors, anchor_count)
        boundary = struct.pack("<II", event_count - 1, anchor_count)
        primary_sequence.update(boundary)
        deranged_sequence.update(boundary)
        destroyed_sequence.update(boundary)
        primary_event = np.zeros(COUNT_SKETCH_BUCKETS, dtype=np.float64)
        deranged_event = np.zeros_like(primary_event)
        destroyed_event = np.zeros_like(primary_event)
        if anchor_count:
            rooted_events += 1
            contributions += anchor_count
            seen_anchors.update(node.primary_paths)
            for anchor_index in sorted(node.primary_paths):
                original = deriver.anchor(anchor_index)
                rotated_index = (anchor_index + 1) % OUTPUT_ANCHORS
                deranged = _anchor_from_index(rotated_index, original.value)
                primary_token = _sketch_update(
                    primary_event,
                    anchor=original,
                    path_digest=node.primary_paths[anchor_index],
                    coordinate=record.bit_index,
                )
                deranged_token = _sketch_update(
                    deranged_event,
                    anchor=deranged,
                    path_digest=node.primary_paths[anchor_index],
                    coordinate=record.bit_index,
                )
                destroyed_token = _sketch_update(
                    destroyed_event,
                    anchor=original,
                    path_digest=node.destroyed_paths[anchor_index],
                    coordinate=record.bit_index,
                )
                primary_sequence.update(primary_token)
                deranged_sequence.update(deranged_token)
                destroyed_sequence.update(destroyed_token)
            scale = math.sqrt(anchor_count)
            primary_event /= scale
            deranged_event /= scale
            destroyed_event /= scale
        for pole_index, gamma in enumerate(POLES):
            primary_state[pole_index] = (
                gamma * primary_state[pole_index] + primary_event
            )
            deranged_state[pole_index] = (
                gamma * deranged_state[pole_index] + deranged_event
            )
            destroyed_state[pole_index] = (
                gamma * destroyed_state[pole_index] + destroyed_event
            )

    expected = sum(not event.conclusion_phase for event in record.events)
    if event_count != expected:
        raise PublicPathScratchError("branch event count differs")
    for pole_index, gamma in enumerate(POLES):
        normalization = _normalization(gamma, event_count)
        primary_state[pole_index] /= normalization
        deranged_state[pole_index] /= normalization
        destroyed_state[pole_index] /= normalization
    arrays = (primary_state, deranged_state, destroyed_state)
    if any(not np.all(np.isfinite(value)) for value in arrays):
        raise PublicPathScratchError("branch recurrence is non-finite")
    return _BranchFeatures(
        primary=primary_state.reshape(FEATURE_DIMENSION),
        output_anchor_deranged=deranged_state.reshape(FEATURE_DIMENSION),
        path_order_destroyed=destroyed_state.reshape(FEATURE_DIMENSION),
        event_count=event_count,
        rooted_event_count=rooted_events,
        anchor_contribution_count=contributions,
        distinct_anchor_count=len(seen_anchors),
        maximum_anchors_per_event=maximum_anchors,
        referenced_root_anchor_count=deriver.root_anchor_count,
        maximum_anchors_per_dag_node=deriver.maximum_anchors_per_node,
        semantic_dag_derived_nodes=len(deriver._derived),  # noqa: SLF001
        semantic_dag_path_digest_entries=deriver.path_digest_entry_count,
        primary_sequence_sha256=primary_sequence.hexdigest(),
        deranged_sequence_sha256=deranged_sequence.hexdigest(),
        destroyed_sequence_sha256=destroyed_sequence.hexdigest(),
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
        raise PublicPathScratchError("branch-swap oddness differs")
    return {"exact_negation": exact, "max_abs_error": error}


def _census_record(features: _BranchFeatures) -> tuple[int, ...]:
    values = (
        features.event_count,
        features.rooted_event_count,
        features.event_count - features.rooted_event_count,
        features.anchor_contribution_count,
        features.distinct_anchor_count,
        features.maximum_anchors_per_event,
        features.referenced_root_anchor_count,
        features.maximum_anchors_per_dag_node,
        features.semantic_dag_derived_nodes,
        features.semantic_dag_path_digest_entries,
    )
    if any(not 0 <= value <= 0xFFFF_FFFF for value in values):
        raise PublicPathScratchError("path census exceeds u32")
    return values


def _summarize_census(
    rows: Sequence[Sequence[_BranchFeatures]],
) -> dict[str, object]:
    if len(rows) != 2 or any(len(branch) != KEY_BITS for branch in rows):
        raise PublicPathScratchError("path census coverage differs")
    packed = bytearray()
    branches: list[dict[str, object]] = []
    for branch_index, branch in enumerate(rows):
        branch_values = [_census_record(value) for value in branch]
        for coordinate, values in enumerate(branch_values):
            packed.extend(struct.pack("<BH10I", branch_index, coordinate, *values))
        events = sum(value[0] for value in branch_values)
        rooted = sum(value[1] for value in branch_values)
        zero_root = sum(value[2] for value in branch_values)
        contributions = sum(value[3] for value in branch_values)
        if rooted + zero_root != events:
            raise PublicPathScratchError("zero-root event census differs")
        branches.append(
            {
                "branch": branch_index,
                "nonconclusion_events": events,
                "rooted_events": rooted,
                "zero_root_events": zero_root,
                "anchor_contributions": contributions,
                "coordinates_with_rooted_event": sum(
                    value[1] > 0 for value in branch_values
                ),
                "minimum_distinct_anchors": min(value[4] for value in branch_values),
                "maximum_distinct_anchors": max(value[4] for value in branch_values),
                "maximum_anchors_per_emitted_event": max(
                    value[5] for value in branch_values
                ),
                "maximum_referenced_root_anchors": max(
                    value[6] for value in branch_values
                ),
                "maximum_anchors_per_dag_node": max(
                    value[7] for value in branch_values
                ),
                "maximum_semantic_dag_derived_nodes": max(
                    value[8] for value in branch_values
                ),
                "maximum_semantic_dag_path_digest_entries": max(
                    value[9] for value in branch_values
                ),
            }
        )
    return {
        "record_layout": [
            "event_count",
            "rooted_event_count",
            "zero_root_event_count",
            "anchor_contribution_count",
            "distinct_anchor_count",
            "maximum_anchors_per_emitted_event",
            "referenced_root_anchor_count",
            "maximum_anchors_per_dag_node",
            "semantic_dag_derived_nodes",
            "semantic_dag_path_digest_entries",
        ],
        "records": 2 * KEY_BITS,
        "u32_census_sha256": _sha256(bytes(packed)),
        "branches": branches,
    }


def _validate_output_units(
    *,
    originals: OriginalClauseTable,
    provenance: ClauseProvenanceIndex,
    public: PublicTargetView,
) -> dict[str, object]:
    output = public.output_blocks[0]
    if len(output) != 64:
        raise PublicPathScratchError("public output block length differs")
    commitment = hashlib.sha256(b"SCRATCH-RUP-PUBLIC-PATH-A-OUTPUT-UNITS-V1\0")
    observed_values = bytearray()
    for index in range(OUTPUT_ANCHORS):
        clause_id = provenance.template_clause_count + PUBLIC_OUTPUT_OFFSET + index + 1
        clause = originals.clauses[clause_id]
        expected_variable = 385 + index
        expected_value = (output[index // 8] >> (index % 8)) & 1
        if (
            len(clause) != 1
            or abs(clause[0]) != expected_variable
            or int(clause[0] > 0) != expected_value
            or int(provenance.operation_ids[clause_id]) != -1
            or int(provenance.operation_bits[clause_id]) != -1
            or provenance.key_masks[clause_id] != 0
            or int(provenance.clause_lengths[clause_id]) != 1
        ):
            raise PublicPathScratchError("public output unit census differs")
        observed_values.append(expected_value)
        commitment.update(
            struct.pack("<HHBB", index, expected_variable, expected_value, 1)
        )
    if len(observed_values) != OUTPUT_ANCHORS:
        raise PublicPathScratchError("public output unit coverage differs")
    return {
        "all_exact": True,
        "unit_count": OUTPUT_ANCHORS,
        "anchor_order": "lane=j//32,bit=j%32; output bytes little-endian bits",
        "unit_commitment_sha256": commitment.hexdigest(),
        "value_bytes_sha256": _sha256(bytes(observed_values)),
        "public_output_sha256": _sha256(output),
    }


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
        raise PublicPathScratchError("BUILD sidecar seal differs")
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
        raise PublicPathScratchError("public full-256 instance seal differs")

    originals = OriginalClauseTable.load(cnf)
    provenance = ClauseProvenanceIndex.load(cnf, semantic_map)
    output_unit_census = _validate_output_units(
        originals=originals, provenance=provenance, public=public
    )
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
        raise PublicPathScratchError("native header or CNF binding differs")

    primary_by_branch = np.full(
        (2, KEY_BITS, FEATURE_DIMENSION), np.nan, dtype=np.float64
    )
    deranged_by_branch = np.full_like(primary_by_branch, np.nan)
    destroyed_by_branch = np.full_like(primary_by_branch, np.nan)
    event_counts = np.zeros((2, KEY_BITS), dtype=np.uint32)
    census_rows: list[list[_BranchFeatures]] = [[], []]
    record_digest = hashlib.sha256(b"SCRATCH-RUP-PUBLIC-PATH-A-RECORDS-V1\0")
    primary_digest = hashlib.sha256(b"SCRATCH-RUP-PUBLIC-PATH-A-PRIMARY-V1\0")
    deranged_digest = hashlib.sha256(b"SCRATCH-RUP-PUBLIC-PATH-A-DERANGED-V1\0")
    destroyed_digest = hashlib.sha256(b"SCRATCH-RUP-PUBLIC-PATH-A-DESTROYED-V1\0")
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
                raise PublicPathScratchError("paired branch order differs")
            _account_pair(totals, pair)
            for branch, record in enumerate(pair):
                features = _branch_features(
                    record,
                    baseline_events=header.baseline_events,
                    originals=originals,
                    provenance=provenance,
                )
                primary_by_branch[branch, next_coordinate] = features.primary
                deranged_by_branch[branch, next_coordinate] = (
                    features.output_anchor_deranged
                )
                destroyed_by_branch[branch, next_coordinate] = (
                    features.path_order_destroyed
                )
                event_counts[branch, next_coordinate] = features.event_count
                census_rows[branch].append(features)
                prefix = struct.pack("<HB", next_coordinate, branch)
                record_digest.update(prefix)
                record_digest.update(bytes.fromhex(record.deterministic_sha256))
                primary_digest.update(prefix)
                primary_digest.update(bytes.fromhex(features.primary_sequence_sha256))
                deranged_digest.update(prefix)
                deranged_digest.update(bytes.fromhex(features.deranged_sequence_sha256))
                destroyed_digest.update(prefix)
                destroyed_digest.update(
                    bytes.fromhex(features.destroyed_sequence_sha256)
                )
            next_coordinate += 1
            # The archived O1C-0043 reducer sees each original pair unchanged.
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
        or any(len(branch) != KEY_BITS for branch in census_rows)
        or not np.all(np.isfinite(primary_by_branch))
        or not np.all(np.isfinite(deranged_by_branch))
        or not np.all(np.isfinite(destroyed_by_branch))
    ):
        raise PublicPathScratchError("exact coordinate coverage differs")

    field_payload = field.to_bytes()
    archived_path = (root / seal.relative_path).resolve(strict=True)
    if not archived_path.is_relative_to(root):
        raise PublicPathScratchError("archived O1C-0043 field escapes lab root")
    archived_payload = _read_regular(archived_path, "archived O1C-0043 field")
    archived_sha256 = _sha256(archived_payload)
    field_exact = bool(field_payload == archived_payload)
    if (
        len(archived_payload) != seal.byte_count
        or archived_sha256 != seal.sha256
        or not field_exact
    ):
        raise PublicPathScratchError("regenerated O1C-0043 field bytes differ")
    local = extract_local_features(parse_sealed_build_field(seal.index, field_payload))

    primary = _freeze_matrix(primary_by_branch[1] - primary_by_branch[0], "primary")
    deranged = _freeze_matrix(
        deranged_by_branch[1] - deranged_by_branch[0], "output-anchor control"
    )
    destroyed = _freeze_matrix(
        destroyed_by_branch[1] - destroyed_by_branch[0], "path-order control"
    )
    coordinate_rotated = _freeze_matrix(
        np.roll(primary, 1, axis=0), "coordinate control"
    )
    feature_arrays = {
        "primary": primary,
        "output_anchor_deranged": deranged,
        "path_order_destroyed": destroyed,
        "coordinate_rotated": coordinate_rotated,
    }
    feature_sha256 = {
        name: _sha256(_feature_payload(value)) for name, value in feature_arrays.items()
    }
    event_sha256 = {
        "native_records": record_digest.hexdigest(),
        "primary_paths": primary_digest.hexdigest(),
        "output_anchor_deranged": deranged_digest.hexdigest(),
        "path_order_destroyed": destroyed_digest.hexdigest(),
    }
    branch_swap = {
        "primary": _swap_record(primary_by_branch[0], primary_by_branch[1]),
        "output_anchor_deranged": _swap_record(
            deranged_by_branch[0], deranged_by_branch[1]
        ),
        "path_order_destroyed": _swap_record(
            destroyed_by_branch[0], destroyed_by_branch[1]
        ),
        "coordinate_rotated": _swap_record(
            np.roll(primary_by_branch[0], 1, axis=0),
            np.roll(primary_by_branch[1], 1, axis=0),
        ),
    }
    frozen_counts = np.frombuffer(_u32_payload(event_counts), dtype="<u4").reshape(
        2, KEY_BITS
    )
    frozen_counts.setflags(write=False)
    path_census = _summarize_census(census_rows)
    target = LabelFreeTarget(
        seal=seal,
        public=public,
        local=local,
        primary=primary,
        output_anchor_deranged=deranged,
        path_order_destroyed=destroyed,
        coordinate_rotated=coordinate_rotated,
        feature_sha256=feature_sha256,
        event_sha256=event_sha256,
        field_sha256=archived_sha256,
        event_counts=frozen_counts,
        path_census=path_census,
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
        "output_unit_census": output_unit_census,
        "path_census": path_census,
        "branch_swap_oddness": branch_swap,
        "baseline_event_count": len(header.baseline_events),
    }
    return target, target_record


def _arm_matrix(target: LabelFreeTarget, arm: str) -> np.ndarray:
    if arm == "primary":
        return target.primary
    if arm == "output_anchor_deranged":
        return target.output_anchor_deranged
    if arm == "path_order_destroyed":
        return target.path_order_destroyed
    if arm == "coordinate_rotated":
        return target.coordinate_rotated
    raise PublicPathScratchError("reader arm differs")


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
            raise PublicPathScratchError("late BUILD label seal differs")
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
    with (
        warnings.catch_warnings(),
        np.errstate(divide="ignore", invalid="ignore", over="ignore"),
    ):
        warnings.simplefilter("ignore", RuntimeWarning)
        result = np.asarray(left @ right, dtype=np.float64)
    if not np.all(np.isfinite(result)):
        raise PublicPathScratchError(f"{label} produced non-finite output")
    return result


def _fit_dynamic_ridge(
    targets: Sequence[ReaderTarget], offsets: Sequence[np.ndarray]
) -> tuple[np.ndarray, float]:
    if len(targets) not in (2, 3) or len(offsets) != len(targets):
        raise PublicPathScratchError("dynamic ridge split differs")
    matrix = np.concatenate([target.response for target in targets])
    labels = np.concatenate([2.0 * target.labels - 1.0 for target in targets])
    offset = np.concatenate(offsets)
    residual = labels - np.tanh(offset / 2.0)
    regularization = float(
        np.sum(np.square(matrix), dtype=np.float64) / FEATURE_DIMENSION
    )
    if not math.isfinite(regularization):
        raise PublicPathScratchError("dynamic ridge regularization is non-finite")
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
            raise PublicPathScratchError("dynamic ridge solve failed") from exc
        if not np.all(np.isfinite(weights)):
            raise PublicPathScratchError("dynamic ridge weights are non-finite")
    weights[weights == 0.0] = 0.0
    return weights, regularization


def _select_alpha(training: Sequence[ReaderTarget]) -> tuple[float, int]:
    if len(training) != 3:
        raise PublicPathScratchError("inner OOF target count differs")
    raw_rows: list[np.ndarray] = []
    offset_rows: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    for held in training:
        inner_train = tuple(target for target in training if target.index != held.index)
        if len(inner_train) != 2 or held.index in {item.index for item in inner_train}:
            raise PublicPathScratchError("inner OOF split differs")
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
            raise PublicPathScratchError("inner alpha NLL is non-finite")
        if nll < best_nll:
            best_nll = nll
            best_alpha = alpha
    return best_alpha, len(ALPHA_GRID) * 3 * KEY_BITS


def _outer_fold(
    corpus: Sequence[ReaderTarget], held_out_index: int
) -> tuple[np.ndarray, np.ndarray, float, dict[str, object]]:
    if len(corpus) != 4:
        raise PublicPathScratchError("outer corpus differs")
    held_matches = [target for target in corpus if target.index == held_out_index]
    training = tuple(target for target in corpus if target.index != held_out_index)
    if len(held_matches) != 1 or len(training) != 3:
        raise PublicPathScratchError("outer held target differs")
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
        raise PublicPathScratchError("reader target has no active coordinates")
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
            folds.append(_fold_metric(logits, base, alpha, readout, by_index[held_out]))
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
                _integer(fold["active_count"], "fold active count") for fold in folds
            ),
            "alphas": [_finite_float(fold["alpha"], "fold alpha") for fold in folds],
            "positive_gain_and_alpha_folds": sum(
                _finite_float(fold["base_gain"], "fold base gain") > 0.0
                and _finite_float(fold["alpha"], "fold alpha") > 0.0
                for fold in folds
            ),
        }
    if any(
        _integer(arm["active_count"], "arm active count") != 491
        for arm in summaries.values()
    ):
        raise PublicPathScratchError("archived active-coordinate population differs")
    return summaries


def _paired_controls(
    arms: Mapping[str, Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    primary_folds = cast(list[dict[str, object]], arms["primary"]["folds"])
    controls: dict[str, dict[str, object]] = {}
    for name in ARM_NAMES[1:]:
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
        and _integer(primary["positive_gain_and_alpha_folds"], "positive rooted folds")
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
        return "STRONG_PUBLIC_PATH_ROUTE"
    breadcrumb = bool(
        _finite_float(primary["base_gain"], "primary base gain") > 0.0
        and all(
            _finite_float(control["nll_margin_control_minus_primary"], "control margin")
            > 0.0
            for control in controls.values()
        )
    )
    if breadcrumb:
        return "BREADCRUMB_PUBLIC_PATH_ROUTE"
    if (
        max(_finite_float(arm["base_gain"], "arm base gain") for arm in arms.values())
        > 0.0
    ):
        return "RESPONSE_WITHOUT_PUBLIC_PATH_ROUTE"
    return "NO_TRANSFER"


def run() -> dict[str, object]:
    started = time.monotonic()
    root = _root().resolve(strict=True)
    template = (root / frozen_run.TEMPLATE_RELATIVE).resolve(strict=True)
    semantic_map = (root / frozen_run.SEMANTIC_MAP_RELATIVE).resolve(strict=True)
    if not template.is_relative_to(root) or not semantic_map.is_relative_to(root):
        raise PublicPathScratchError("public source path escapes lab root")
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
    with tempfile.TemporaryDirectory(prefix="rup-public-path-a-") as raw_temp:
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
        raise PublicPathScratchError("four-target label-free coverage differs")

    # All sixteen feature matrices and every event commitment exist before the
    # first BUILD key constructor below.  Temporary CNFs/executable are gone.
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
        "path_census_sha256": {
            target.seal.target_id: cast(str, target.path_census["u32_census_sha256"])
            for target in targets
        },
    }
    feature_hash_count = sum(len(target.feature_sha256) for target in targets)
    if feature_hash_count != 16:
        raise PublicPathScratchError("label-free feature hash coverage differs")
    feature_freeze_sha256 = _sha256(_canonical_line(feature_freeze))

    labels = _late_labels(targets)
    arms = _read_arms(targets, labels)
    controls = _paired_controls(arms)
    elapsed = time.monotonic() - started
    parent_peak = _peak_rss_bytes()
    census_branches: list[Mapping[str, object]] = []
    for target in targets:
        raw_branches = target.path_census.get("branches")
        if not isinstance(raw_branches, list) or len(raw_branches) != 2:
            raise PublicPathScratchError("target path-census branches differ")
        if not all(isinstance(value, Mapping) for value in raw_branches):
            raise PublicPathScratchError("target path-census branch row differs")
        census_branches.extend(cast(list[Mapping[str, object]], raw_branches))
    maximum_dag_nodes = max(
        _integer(
            branch.get("maximum_semantic_dag_derived_nodes"),
            "maximum semantic DAG nodes",
        )
        for branch in census_branches
    )
    maximum_path_entries = max(
        _integer(
            branch.get("maximum_semantic_dag_path_digest_entries"),
            "maximum semantic DAG path entries",
        )
        for branch in census_branches
    )
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now(UTC).isoformat(),
        "scope": "BUILD_ONLY_SCRATCH",
        "hypothesis": (
            "exact public-output-rooted ordered RUP operation paths route "
            "transferable key-bit residual evidence"
        ),
        "mechanism": {
            "countsketch_buckets": COUNT_SKETCH_BUCKETS,
            "countsketch_rows": 1,
            "response_dimension": FEATURE_DIMENSION,
            "chronology_poles": list(POLES),
            "root_anchor": "exact public output (lane,bit,value)",
            "anchor_path_separation": True,
            "path": (
                "recursive semantic digest of canonical public/query-relative "
                "hyperedge plus ordered contributing parent role,pivot,path"
            ),
            "raw_id_feature_tokens": 0,
            "native_digest_feature_tokens": 0,
            "event_sketch_normalization": "divide by sqrt(rooted anchors in event)",
            "recurrence_normalization": "geometric L2 over all non-conclusion events",
            "output_anchor_control": (
                "position j maps to (j+1)%512; observed value and path stay fixed"
            ),
            "path_order_control": (
                "sort parent hyperedge multiset and contributing parent paths; "
                "remove native role"
            ),
            "coordinate_control": "+1 response-row roll modulo 256",
            "reader": "O1C114 base plus no-bias scale-invariant 512D primal ridge",
            "ridge_regularization": "sum(X^2)/512",
            "alpha_grid": {"minimum": 0.0, "maximum": 2.0, "step": 0.005},
        },
        "classification_gate": {
            "strong": {
                "minimum_primary_base_gain": 0.002,
                "minimum_positive_gain_and_alpha_folds": 3,
                "minimum_active_correct_of_491": 305,
                "minimum_mean_margin_against_each_control": 0.001,
                "minimum_positive_paired_folds_against_each_control": 3,
                "controls": list(ARM_NAMES[1:]),
            },
            "breadcrumb": ("primary gain > 0 and all three mean control margins > 0"),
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
            "event_sketch_work_buffer": EVENT_SKETCH_WORK_BYTES,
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
            "semantic_dag_workspace": {
                "required_during_sensor_extraction": True,
                "reset_scope": "each fixed-H16 paired-assumption branch",
                "serialized_into_o1_carrier": False,
                "included_in_carrier_byte_count": False,
                "memory_accounting": "included in parent process peak RSS",
                "maximum_derived_nodes_per_branch": maximum_dag_nodes,
                "maximum_path_digest_entries_per_branch": maximum_path_entries,
            },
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


def main() -> int:
    sys.stdout.buffer.write(_canonical_line(run()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
