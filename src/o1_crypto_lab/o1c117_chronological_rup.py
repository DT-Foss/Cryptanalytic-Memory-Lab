"""BUILD-label-free chronological RUP recurrence for O1C-0117.

The observer in this module sits inline on the native paired-probe stream.  It
derives stable, cross-target semantic identities for every non-conclusion RUP
event, updates a bounded two-pole recurrence in native order, and writes an
optional lossless audit ledger.  It never reads a target label and never owns
or materializes the upstream pair iterator.
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterable, Iterator, Mapping, Sequence, cast

import numpy as np
from numpy.typing import NDArray

from .cadical_sensor import (
    KEY_BITS,
    ClauseProvenanceIndex,
    ProbeRecord,
    ProofEvent,
)
from .proof_antecedent_relations import OriginalClauseTable


ATTEMPT_ID = "O1C-0117"
TOKEN_SCHEMA = "o1c117-chronological-rup-semantic-token-v1"
LEDGER_FRAME_SCHEMA = "o1c117-chronological-rup-ledger-frame-v1"
CARRIER_MAGIC = b"O1C117-RUP-V1\0\0\0"
VIEW_NAMES = ("local", "lineage")
POLES = (0.75, 0.96875)
FEATURE_ORDER = tuple(
    f"{view}_gamma_{str(gamma).replace('.', '_')}_{component}"
    for view in VIEW_NAMES
    for gamma in POLES
    for component in ("real", "imag")
)
VIEW_COUNT = len(VIEW_NAMES)
POLE_COUNT = len(POLES)
BRANCH_COUNT = 2
FEATURE_COUNT = len(FEATURE_ORDER)

MAGIC_BYTES = 16
BASIS_SHA256_BYTES = 32
COMPLEX_PAYLOAD_BYTES = VIEW_COUNT * POLE_COUNT * BRANCH_COUNT * KEY_BITS * 8
COUNT_PAYLOAD_BYTES = BRANCH_COUNT * KEY_BITS * 4
CARRIER_BYTES = MAGIC_BYTES + BASIS_SHA256_BYTES + COMPLEX_PAYLOAD_BYTES + COUNT_PAYLOAD_BYTES
READOUT_BYTES = FEATURE_COUNT * 8
O1C114_BACKBONE_BYTES = 136
COMPOSED_DEPLOYMENT_BYTES = CARRIER_BYTES + READOUT_BYTES + O1C114_BACKBONE_BYTES
BRANCH_SWAP_ATOL = 1.0e-15

_FRAME_LENGTH = struct.Struct("<I")
_FRAME_OFFSET = struct.Struct("<Q")
_READOUT = struct.Struct(f"<{FEATURE_COUNT}d")
_PHASE_DOMAIN = b"O1C117-CHRONOLOGICAL-RUP-PHASE-V1\0"
_LOCAL_DIGEST_DOMAIN = b"O1C117-RUP-LOCAL-DIGEST-V1\0"
_LINEAGE_DIGEST_DOMAIN = b"O1C117-RUP-LINEAGE-DIGEST-V1\0"
_ORIGINAL_LINEAGE_DOMAIN = b"O1C117-RUP-ORIGINAL-LINEAGE-V1\0"
_OCCURRENCE_DOMAIN = b"O1C117-RUP-OCCURRENCE-V1\0"


class O1C117ChronologicalRUPError(RuntimeError):
    """A stream, semantic DAG, carrier, or lossless ledger invariant differs."""


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise O1C117ChronologicalRUPError("canonical JSON value differs") from exc


_SEMANTIC_BASIS = {
    "schema": TOKEN_SCHEMA,
    "phase": "first-u64le-sha256-domain-view-canonical-token",
    "views": list(VIEW_NAMES),
    "poles": list(POLES),
    "state_order": ["view", "pole", "branch", "coordinate"],
    "feature_order": list(FEATURE_ORDER),
    "key_bits": KEY_BITS,
    "float_state": "complex64",
    "count_state": "uint32",
}
SEMANTIC_BASIS_SHA256 = hashlib.sha256(_canonical_json(_SEMANTIC_BASIS)).hexdigest()

if (
    len(CARRIER_MAGIC) != MAGIC_BYTES
    or COMPLEX_PAYLOAD_BYTES != 16_384
    or COUNT_PAYLOAD_BYTES != 2_048
    or CARRIER_BYTES != 18_480
    or READOUT_BYTES != 64
    or COMPOSED_DEPLOYMENT_BYTES != 18_680
):  # pragma: no cover - import-time specification guard
    raise RuntimeError("O1C-0117 deployment byte contract differs")


def _validate_sha256(value: str, field: str) -> None:
    if len(value) != 64:
        raise O1C117ChronologicalRUPError(f"{field} SHA-256 differs")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise O1C117ChronologicalRUPError(f"{field} SHA-256 differs") from exc
    if len(decoded) != 32 or value != value.lower():
        raise O1C117ChronologicalRUPError(f"{field} SHA-256 differs")


def _literal_sign(literal: int) -> int:
    return 0 if literal == 0 else (1 if literal > 0 else -1)


def _literal_class(literal: int, coordinate: int) -> str:
    variable = abs(literal)
    if variable == 0:
        return "zero"
    if variable == coordinate + 1:
        return "self-key"
    if variable <= KEY_BITS:
        return "other-key"
    return "internal"


def _literal_semantics(literal: int, coordinate: int) -> dict[str, object]:
    return {
        "class": _literal_class(literal, coordinate),
        "sign": _literal_sign(literal),
    }


def phase_from_token(view: str, canonical_token: bytes) -> np.complex64:
    """Map one canonical semantic token to its frozen unit-complex phase."""

    if view not in VIEW_NAMES or not isinstance(canonical_token, bytes):
        raise O1C117ChronologicalRUPError("phase view or token differs")
    digest = hashlib.sha256(
        _PHASE_DOMAIN + view.encode("ascii") + b"\0" + canonical_token
    ).digest()
    word = struct.unpack_from("<Q", digest)[0]
    angle = math.tau * (word / float(1 << 64))
    return np.complex64(complex(math.cos(angle), math.sin(angle)))


@dataclass(frozen=True)
class _OriginalParent:
    clause_id: int
    clause: tuple[int, ...]
    semantics: Mapping[str, object]
    lineage_digest: bytes


@dataclass(frozen=True)
class _DerivedNode:
    clause_id: int
    clause: tuple[int, ...]
    namespace: str
    local_digest: bytes
    lineage_digest: bytes
    ancestry_depth: int


@dataclass(frozen=True)
class SemanticObservation:
    """One raw-ID-free event observation ready for either recurrence arm."""

    local_token: bytes
    lineage_token: bytes
    local_digest: bytes
    lineage_digest: bytes
    occurrence_digest: bytes
    local_phase: np.complex64
    lineage_phase: np.complex64
    ancestry_depth: int
    parent_metadata: tuple[Mapping[str, object], ...]

    @property
    def local_sha256(self) -> str:
        return self.local_digest.hex()

    @property
    def lineage_sha256(self) -> str:
        return self.lineage_digest.hex()

    @property
    def occurrence_sha256(self) -> str:
        return self.occurrence_digest.hex()


def _rup_pivots(
    terminal_clause: Sequence[int], parent_clauses: Sequence[Sequence[int]]
) -> tuple[int, ...]:
    """Replay the exact ordered RUP chain and return its propagated literals."""

    assignment: dict[int, int] = {}
    for literal in terminal_clause:
        variable = abs(literal)
        if variable == 0:
            raise O1C117ChronologicalRUPError("zero terminal literal differs")
        value = -1 if literal > 0 else 1
        previous = assignment.get(variable)
        if previous is not None and previous != value:
            raise O1C117ChronologicalRUPError("terminal RUP assumptions conflict")
        assignment[variable] = value
    pivots: list[int] = []
    for role, raw_clause in enumerate(parent_clauses):
        clause = tuple(int(literal) for literal in raw_clause)
        if not clause or any(literal == 0 for literal in clause):
            raise O1C117ChronologicalRUPError("RUP parent clause differs")
        statuses: list[bool | None] = []
        for literal in clause:
            spin = assignment.get(abs(literal))
            statuses.append(
                None if spin is None else spin == (1 if literal > 0 else -1)
            )
        if any(status is True for status in statuses):
            raise O1C117ChronologicalRUPError("RUP parent is already satisfied")
        unresolved = [
            index for index, status in enumerate(statuses) if status is None
        ]
        if len(unresolved) == 1:
            pivot = clause[unresolved[0]]
            assignment[abs(pivot)] = 1 if pivot > 0 else -1
            pivots.append(pivot)
        elif not unresolved:
            if role != len(parent_clauses) - 1:
                raise O1C117ChronologicalRUPError(
                    "RUP chain conflicts before its end"
                )
            pivots.append(0)
        else:
            raise O1C117ChronologicalRUPError(
                "RUP parent has multiple unresolved literals"
            )
    if not pivots or pivots[-1] != 0:
        raise O1C117ChronologicalRUPError("RUP chain lacks terminal conflict")
    return tuple(pivots)


class BranchSemanticDeriver:
    """A branch-local semantic DAG independently seeded from public baseline."""

    def __init__(
        self,
        *,
        coordinate: int,
        baseline_events: Sequence[ProofEvent],
        originals: OriginalClauseTable,
        provenance: ClauseProvenanceIndex,
    ) -> None:
        if not 0 <= coordinate < KEY_BITS:
            raise O1C117ChronologicalRUPError("semantic coordinate differs")
        original_count = len(originals.clauses) - 1
        if (
            original_count < 1
            or provenance.clause_count != original_count
            or provenance.variable_count != originals.variable_count
            or len(provenance.key_masks) != original_count + 1
            or provenance.clause_lengths.shape != (original_count + 1,)
            or provenance.operation_ids.shape != (original_count + 1,)
            or provenance.operation_bits.shape != (original_count + 1,)
        ):
            raise O1C117ChronologicalRUPError(
                "original table and provenance dimensions differ"
            )
        self.coordinate = coordinate
        self.originals = originals
        self.provenance = provenance
        self.original_count = original_count
        self._nodes: dict[int, _DerivedNode] = {}
        self._original_cache: dict[int, _OriginalParent] = {}
        for event in baseline_events:
            if event.conclusion_phase:
                continue
            self._derive(event, namespace="baseline-derived")

    def _original_parent(self, clause_id: int) -> _OriginalParent:
        cached = self._original_cache.get(clause_id)
        if cached is not None:
            return cached
        if not 1 <= clause_id <= self.original_count:
            raise O1C117ChronologicalRUPError("original parent ID differs")
        clause = self.originals.clauses[clause_id]
        if int(self.provenance.clause_lengths[clause_id]) != len(clause):
            raise O1C117ChronologicalRUPError(
                "original clause provenance length differs"
            )
        if clause_id <= self.provenance.template_clause_count:
            clause_class = "template"
        else:
            public_index = clause_id - self.provenance.template_clause_count - 1
            if public_index < 0 or public_index >= 640:
                raise O1C117ChronologicalRUPError("public clause class differs")
            if public_index < 32:
                clause_class = "public-counter"
            elif public_index < 128:
                clause_class = "public-nonce"
            else:
                clause_class = "public-output"

        operation_id = int(self.provenance.operation_ids[clause_id])
        round_value: int | None = None
        operation_kind: str | None = None
        step: int | None = None
        lane: int | None = None
        operation_bit: int | None = None
        if operation_id >= 0:
            if operation_id >= len(self.provenance.operation_metadata):
                raise O1C117ChronologicalRUPError("operation provenance ID differs")
            operation = self.provenance.operation_metadata[operation_id]
            raw_round = operation.get("round")
            if raw_round is not None:
                if isinstance(raw_round, bool) or not isinstance(raw_round, int):
                    raise O1C117ChronologicalRUPError("operation round differs")
                round_value = raw_round
            raw_kind = operation.get("kind")
            if raw_kind == "add32":
                operation_kind = "add"
            elif raw_kind == "xor32":
                operation_kind = "xor"
            else:
                raise O1C117ChronologicalRUPError("operation kind differs")
            raw_step = operation.get("step_index")
            if raw_step is not None:
                if isinstance(raw_step, bool) or not isinstance(raw_step, int):
                    raise O1C117ChronologicalRUPError("operation step differs")
                step = raw_step
            raw_lane = operation.get("destination_lane")
            if raw_lane is not None:
                if isinstance(raw_lane, bool) or not isinstance(raw_lane, int):
                    raise O1C117ChronologicalRUPError("operation lane differs")
                lane = raw_lane
            raw_bit = int(self.provenance.operation_bits[clause_id])
            if not 0 <= raw_bit < 32:
                raise O1C117ChronologicalRUPError("operation bit differs")
            operation_bit = raw_bit
        elif int(self.provenance.operation_bits[clause_id]) != -1:
            raise O1C117ChronologicalRUPError("non-operation bit differs")

        key_mask = self.provenance.key_masks[clause_id]
        self_mask = 1 << self.coordinate
        semantics: dict[str, object] = {
            "clause_class": clause_class,
            "round": round_value,
            "operation": operation_kind,
            "step": step,
            "lane": lane,
            "operation_bit": operation_bit,
            "clause_length": len(clause),
            "self_key_touch": bool(key_mask & self_mask),
            "other_key_touch": bool(key_mask & ~self_mask),
        }
        lineage_digest = hashlib.sha256(
            _ORIGINAL_LINEAGE_DOMAIN + _canonical_json(semantics)
        ).digest()
        parent = _OriginalParent(clause_id, clause, semantics, lineage_digest)
        self._original_cache[clause_id] = parent
        return parent

    def _resolve_parent(self, raw_antecedent: int) -> _OriginalParent | _DerivedNode:
        clause_id = abs(raw_antecedent)
        if clause_id == 0:
            raise O1C117ChronologicalRUPError("zero antecedent ID differs")
        if clause_id <= self.original_count:
            return self._original_parent(clause_id)
        parent = self._nodes.get(clause_id)
        if parent is None:
            raise O1C117ChronologicalRUPError(
                "derived antecedent lacks an earlier branch-local node"
            )
        return parent

    def _derive(self, event: ProofEvent, *, namespace: str) -> SemanticObservation:
        if event.conclusion_phase:
            raise O1C117ChronologicalRUPError(
                "conclusion event has no recurrence token"
            )
        if namespace not in ("baseline-derived", "branch-derived"):
            raise O1C117ChronologicalRUPError("derived namespace differs")
        if event.clause_id <= self.original_count or event.clause_id in self._nodes:
            raise O1C117ChronologicalRUPError("derived proof ID differs")

        parents = tuple(self._resolve_parent(raw) for raw in event.antecedents)
        parent_clauses = tuple(parent.clause for parent in parents)
        pivots = _rup_pivots(event.clause, parent_clauses)
        token_parents: list[dict[str, object]] = []
        ledger_parents: list[dict[str, object]] = []
        parent_lineages: list[bytes] = []
        maximum_parent_depth = 0
        for role, (raw_antecedent, parent, pivot) in enumerate(
            zip(event.antecedents, parents, pivots, strict=True)
        ):
            pivot_semantics = _literal_semantics(pivot, self.coordinate)
            if isinstance(parent, _OriginalParent):
                namespace_value = "original"
                token_parent: dict[str, object] = {
                    "namespace": namespace_value,
                    "role": role,
                    "pivot": pivot_semantics,
                    "original": dict(parent.semantics),
                }
                parent_lineage = parent.lineage_digest
                parent_depth = 0
                derived_metadata: dict[str, object] | None = None
                original_metadata: dict[str, object] | None = dict(parent.semantics)
            else:
                namespace_value = parent.namespace
                token_parent = {
                    "namespace": namespace_value,
                    "role": role,
                    "pivot": pivot_semantics,
                    "local_digest": parent.local_digest.hex(),
                }
                parent_lineage = parent.lineage_digest
                parent_depth = parent.ancestry_depth
                derived_metadata = {
                    "local_digest": parent.local_digest.hex(),
                    "lineage_digest": parent.lineage_digest.hex(),
                    "ancestry_depth": parent.ancestry_depth,
                }
                original_metadata = None
            token_parents.append(token_parent)
            parent_lineages.append(parent_lineage)
            maximum_parent_depth = max(maximum_parent_depth, parent_depth)
            ledger_parents.append(
                {
                    "role": role,
                    "signed_antecedent": raw_antecedent,
                    "parent_clause_id": abs(raw_antecedent),
                    "namespace": namespace_value,
                    "pivot_literal": pivot,
                    "pivot": pivot_semantics,
                    "original": original_metadata,
                    "derived": derived_metadata,
                }
            )

        clause = event.clause
        local_value: dict[str, object] = {
            "schema": TOKEN_SCHEMA,
            "redundant": event.redundant,
            "clause_length": len(clause),
            "positive_count": sum(literal > 0 for literal in clause),
            "negative_count": sum(literal < 0 for literal in clause),
            "self_key_count": sum(
                abs(literal) == self.coordinate + 1 for literal in clause
            ),
            "other_key_count": sum(
                abs(literal) <= KEY_BITS
                and abs(literal) != self.coordinate + 1
                for literal in clause
            ),
            "witness": _literal_semantics(event.witness, self.coordinate),
            "antecedent_count": len(event.antecedents),
            "parents": token_parents,
        }
        local_token = _canonical_json(local_value)
        local_digest = hashlib.sha256(
            _LOCAL_DIGEST_DOMAIN + local_token
        ).digest()
        lineage_value = dict(local_value)
        lineage_value["parent_lineage_digests"] = [
            digest.hex() for digest in parent_lineages
        ]
        lineage_token = _canonical_json(lineage_value)
        lineage_digest = hashlib.sha256(
            _LINEAGE_DIGEST_DOMAIN + lineage_token
        ).digest()
        occurrence_value = {
            "local_digest": local_digest.hex(),
            "lineage_digest": lineage_digest.hex(),
            "ordered_clause_semantics": [
                _literal_semantics(literal, self.coordinate) for literal in clause
            ],
        }
        occurrence_digest = hashlib.sha256(
            _OCCURRENCE_DOMAIN + _canonical_json(occurrence_value)
        ).digest()
        depth = maximum_parent_depth + 1
        observation = SemanticObservation(
            local_token=local_token,
            lineage_token=lineage_token,
            local_digest=local_digest,
            lineage_digest=lineage_digest,
            occurrence_digest=occurrence_digest,
            local_phase=phase_from_token("local", local_token),
            lineage_phase=phase_from_token("lineage", lineage_token),
            ancestry_depth=depth,
            parent_metadata=tuple(ledger_parents),
        )
        self._nodes[event.clause_id] = _DerivedNode(
            clause_id=event.clause_id,
            clause=event.clause,
            namespace=namespace,
            local_digest=local_digest,
            lineage_digest=lineage_digest,
            ancestry_depth=depth,
        )
        return observation

    def derive(self, event: ProofEvent) -> SemanticObservation:
        """Derive and register one non-conclusion branch event."""

        return self._derive(event, namespace="branch-derived")


def derive_branch_observations(
    record: ProbeRecord,
    *,
    baseline_events: Sequence[ProofEvent],
    originals: OriginalClauseTable,
    provenance: ClauseProvenanceIndex,
) -> tuple[SemanticObservation, ...]:
    """Derive one branch for semantic tests or independent bounded replay."""

    deriver = BranchSemanticDeriver(
        coordinate=record.bit_index,
        baseline_events=baseline_events,
        originals=originals,
        provenance=provenance,
    )
    return tuple(
        deriver.derive(event)
        for event in record.events
        if not event.conclusion_phase
    )


def _normalization(gamma: float, count: int) -> float:
    if count == 0:
        return 1.0
    return math.sqrt((1.0 - gamma ** (2 * count)) / (1.0 - gamma * gamma))


@dataclass(frozen=True)
class ChronologicalRUPCarrier:
    """The exact 18,480-byte bounded recurrence carrier."""

    semantic_basis_sha256: str
    state: NDArray[np.complex64]
    counts: NDArray[np.uint32]

    def __post_init__(self) -> None:
        _validate_sha256(self.semantic_basis_sha256, "semantic basis")
        if (
            not isinstance(self.state, np.ndarray)
            or self.state.shape != (VIEW_COUNT, POLE_COUNT, BRANCH_COUNT, KEY_BITS)
            or self.state.dtype != np.dtype(np.complex64)
            or not isinstance(self.counts, np.ndarray)
            or self.counts.shape != (BRANCH_COUNT, KEY_BITS)
            or self.counts.dtype != np.dtype(np.uint32)
            or not np.all(np.isfinite(self.state.real))
            or not np.all(np.isfinite(self.state.imag))
        ):
            raise O1C117ChronologicalRUPError("chronological carrier state differs")
        # A carrier is an immutable deployment artifact, not a view onto a
        # caller-owned work array.  Always detach, including for direct public
        # construction rather than only the byte parser.
        state = self.state.copy()
        counts = self.counts.copy()
        state.setflags(write=False)
        counts.setflags(write=False)
        object.__setattr__(self, "state", state)
        object.__setattr__(self, "counts", counts)

    def to_bytes(self) -> bytes:
        payload = b"".join(
            (
                CARRIER_MAGIC,
                bytes.fromhex(self.semantic_basis_sha256),
                self.state.astype("<c8", copy=False).tobytes(order="C"),
                self.counts.astype("<u4", copy=False).tobytes(order="C"),
            )
        )
        if len(payload) != CARRIER_BYTES:
            raise O1C117ChronologicalRUPError("carrier byte count differs")
        return payload

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        *,
        expected_basis_sha256: str | None = SEMANTIC_BASIS_SHA256,
    ) -> ChronologicalRUPCarrier:
        if not isinstance(payload, bytes) or len(payload) != CARRIER_BYTES:
            raise O1C117ChronologicalRUPError("serialized carrier length differs")
        if payload[:MAGIC_BYTES] != CARRIER_MAGIC:
            raise O1C117ChronologicalRUPError("serialized carrier magic differs")
        basis = payload[MAGIC_BYTES : MAGIC_BYTES + BASIS_SHA256_BYTES].hex()
        if expected_basis_sha256 is not None:
            _validate_sha256(expected_basis_sha256, "expected semantic basis")
            if basis != expected_basis_sha256:
                raise O1C117ChronologicalRUPError(
                    "serialized carrier semantic basis differs"
                )
        state_start = MAGIC_BYTES + BASIS_SHA256_BYTES
        state_end = state_start + COMPLEX_PAYLOAD_BYTES
        state = (
            np.frombuffer(payload, dtype="<c8", count=2_048, offset=state_start)
            .astype(np.complex64, copy=True)
            .reshape(VIEW_COUNT, POLE_COUNT, BRANCH_COUNT, KEY_BITS)
        )
        counts = (
            np.frombuffer(payload, dtype="<u4", count=512, offset=state_end)
            .astype(np.uint32, copy=True)
            .reshape(BRANCH_COUNT, KEY_BITS)
        )
        state.setflags(write=False)
        counts.setflags(write=False)
        return cls(basis, state, counts)

    def features(self) -> NDArray[np.float64]:
        """Return branch-1 minus branch-0 in view/pole/real-imag order."""

        result = np.empty((KEY_BITS, FEATURE_COUNT), dtype=np.float64)
        column = 0
        for view in range(VIEW_COUNT):
            for pole, gamma in enumerate(POLES):
                normalized: list[NDArray[np.complex128]] = []
                for branch in range(BRANCH_COUNT):
                    values = self.state[view, pole, branch].astype(
                        np.complex128, copy=True
                    )
                    branch_counts = self.counts[branch]
                    for coordinate in range(KEY_BITS):
                        count = int(branch_counts[coordinate])
                        if count == 0:
                            values[coordinate] = 0.0j
                        else:
                            values[coordinate] /= _normalization(gamma, count)
                    normalized.append(values)
                delta = normalized[1] - normalized[0]
                result[:, column] = delta.real
                result[:, column + 1] = delta.imag
                column += 2
        if column != FEATURE_COUNT or not np.all(np.isfinite(result)):
            raise O1C117ChronologicalRUPError("normalized feature matrix differs")
        result.setflags(write=False)
        return result

    def branch_swapped(self) -> ChronologicalRUPCarrier:
        state = self.state[:, :, ::-1, :].copy()
        counts = self.counts[::-1, :].copy()
        state.setflags(write=False)
        counts.setflags(write=False)
        return ChronologicalRUPCarrier(self.semantic_basis_sha256, state, counts)


@dataclass(frozen=True)
class ChronologicalRUPReadout:
    """Eight little-endian f64 residual weights; fitting lives elsewhere."""

    weights: tuple[float, ...]

    def __post_init__(self) -> None:
        if len(self.weights) != FEATURE_COUNT or not all(
            math.isfinite(value) for value in self.weights
        ):
            raise O1C117ChronologicalRUPError("chronological readout differs")

    def to_bytes(self) -> bytes:
        payload = _READOUT.pack(*self.weights)
        if len(payload) != READOUT_BYTES:  # pragma: no cover
            raise O1C117ChronologicalRUPError("readout byte count differs")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> ChronologicalRUPReadout:
        if not isinstance(payload, bytes) or len(payload) != READOUT_BYTES:
            raise O1C117ChronologicalRUPError("serialized readout differs")
        return cls(tuple(float(value) for value in _READOUT.unpack(payload)))


def rotate_coordinate_rows(
    features: NDArray[np.float64], *, shift: int = 1
) -> NDArray[np.float64]:
    """Apply the frozen coordinate control as a row rotation modulo 256."""

    if (
        not isinstance(features, np.ndarray)
        or features.shape != (KEY_BITS, FEATURE_COUNT)
        or not np.all(np.isfinite(features))
    ):
        raise O1C117ChronologicalRUPError("coordinate-control features differ")
    rotated = np.roll(features, shift=int(shift), axis=0).copy()
    rotated.setflags(write=False)
    return cast(NDArray[np.float64], rotated)


@dataclass(frozen=True)
class LedgerIdentity:
    """Caller-owned public identifiers copied verbatim into every ledger frame."""

    target_id: str
    public_id: str
    cnf_id: str

    def __post_init__(self) -> None:
        if not all(
            isinstance(value, str) and bool(value)
            for value in (self.target_id, self.public_id, self.cnf_id)
        ):
            raise O1C117ChronologicalRUPError("ledger identity differs")


def _write_all(handle: BinaryIO, payload: bytes, field: str) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(view):
        count = handle.write(view[written:])
        if count is None or count <= 0:
            raise O1C117ChronologicalRUPError(f"{field} write stopped early")
        written += count


class FramedLedgerWriter:
    """Streaming canonical-JSON frame writer with a parallel u64le index."""

    def __init__(
        self,
        frame_handle: BinaryIO,
        offset_handle: BinaryIO,
        *,
        initial_offset: int | None = None,
    ) -> None:
        self._frame_handle = frame_handle
        self._offset_handle = offset_handle
        if initial_offset is None:
            try:
                initial_offset = int(frame_handle.tell())
            except (AttributeError, OSError) as exc:
                raise O1C117ChronologicalRUPError(
                    "ledger initial offset is required for a non-seekable sink"
                ) from exc
        if not 0 <= initial_offset <= (1 << 64) - 1:
            raise O1C117ChronologicalRUPError("ledger initial offset differs")
        self._offset = initial_offset
        self._frame_count = 0

    @property
    def frame_count(self) -> int:
        return self._frame_count

    @property
    def byte_count(self) -> int:
        return self._offset

    def write_frame(self, frame: Mapping[str, object]) -> tuple[int, int]:
        canonical = _canonical_json(dict(frame))
        if len(canonical) > (1 << 32) - 1:
            raise O1C117ChronologicalRUPError("ledger frame is too large")
        offset = self._offset
        framed = _FRAME_LENGTH.pack(len(canonical)) + canonical
        _write_all(self._frame_handle, framed, "ledger frame")
        _write_all(self._offset_handle, _FRAME_OFFSET.pack(offset), "ledger index")
        self._offset += len(framed)
        self._frame_count += 1
        return offset, len(framed)

    def flush(self) -> None:
        self._frame_handle.flush()
        self._offset_handle.flush()


def decode_framed_ledger(
    framed_payload: bytes, offset_payload: bytes
) -> tuple[Mapping[str, object], ...]:
    """Strictly validate and decode a complete in-memory ledger and index."""

    if not isinstance(framed_payload, bytes) or not isinstance(offset_payload, bytes):
        raise O1C117ChronologicalRUPError("ledger payload type differs")
    if len(offset_payload) % _FRAME_OFFSET.size:
        raise O1C117ChronologicalRUPError("ledger offset index length differs")
    offsets = tuple(
        _FRAME_OFFSET.unpack_from(offset_payload, position)[0]
        for position in range(0, len(offset_payload), _FRAME_OFFSET.size)
    )
    frames: list[Mapping[str, object]] = []
    position = 0
    for expected_offset in offsets:
        if expected_offset != position or position + _FRAME_LENGTH.size > len(
            framed_payload
        ):
            raise O1C117ChronologicalRUPError("ledger frame offset differs")
        length = _FRAME_LENGTH.unpack_from(framed_payload, position)[0]
        start = position + _FRAME_LENGTH.size
        end = start + length
        if end > len(framed_payload):
            raise O1C117ChronologicalRUPError("ledger frame length differs")
        canonical = framed_payload[start:end]
        try:
            value = json.loads(canonical)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise O1C117ChronologicalRUPError("ledger frame JSON differs") from exc
        if not isinstance(value, dict) or _canonical_json(value) != canonical:
            raise O1C117ChronologicalRUPError("ledger frame is not canonical")
        frames.append(cast(Mapping[str, object], value))
        position = end
    if position != len(framed_payload):
        raise O1C117ChronologicalRUPError("ledger trailing bytes differ")
    return tuple(frames)


class _RecurrenceState:
    def __init__(self) -> None:
        self.state = np.zeros(
            (VIEW_COUNT, POLE_COUNT, BRANCH_COUNT, KEY_BITS),
            dtype=np.complex64,
        )
        self.counts = np.zeros((BRANCH_COUNT, KEY_BITS), dtype=np.uint32)

    def apply(
        self, observation: SemanticObservation, *, branch: int, coordinate: int
    ) -> None:
        if int(self.counts[branch, coordinate]) == np.iinfo(np.uint32).max:
            raise O1C117ChronologicalRUPError("recurrence event count overflows")
        phases = (observation.local_phase, observation.lineage_phase)
        for view, phase in enumerate(phases):
            for pole, gamma in enumerate(POLES):
                previous = self.state[view, pole, branch, coordinate]
                self.state[view, pole, branch, coordinate] = np.complex64(
                    gamma * previous + phase
                )
        self.counts[branch, coordinate] += np.uint32(1)

    def carrier(self) -> ChronologicalRUPCarrier:
        state = self.state.copy()
        counts = self.counts.copy()
        state.setflags(write=False)
        counts.setflags(write=False)
        return ChronologicalRUPCarrier(SEMANTIC_BASIS_SHA256, state, counts)


def _event_payload(event: ProofEvent) -> dict[str, object]:
    return {
        "clause_id": event.clause_id,
        "redundant": event.redundant,
        "witness": event.witness,
        "conclusion_phase": event.conclusion_phase,
        "snapshot": {
            "conflicts": event.snapshot.conflicts,
            "decisions": event.snapshot.decisions,
            "propagations": event.snapshot.propagations,
            "ticks": event.snapshot.ticks,
        },
        "clause": list(event.clause),
        "antecedents": list(event.antecedents),
    }


@dataclass(frozen=True)
class ChronologicalRUPResult:
    """Completed primary/control carriers and audit counts."""

    primary: ChronologicalRUPCarrier
    inventory: ChronologicalRUPCarrier
    pair_count: int
    ledger_frame_count: int
    branch_swap_max_abs_error: float

    @property
    def primary_features(self) -> NDArray[np.float64]:
        return self.primary.features()

    @property
    def inventory_features(self) -> NDArray[np.float64]:
        return self.inventory.features()

    @property
    def coordinate_control_features(self) -> NDArray[np.float64]:
        return rotate_coordinate_rows(self.primary_features)


class ChronologicalRUPObserver:
    """One-pass paired-record observer for the primary and inventory arms."""

    def __init__(
        self,
        *,
        baseline_events: Sequence[ProofEvent],
        originals: OriginalClauseTable,
        provenance: ClauseProvenanceIndex,
        conflict_horizon: int,
        ledger_writer: FramedLedgerWriter | None = None,
        ledger_identity: LedgerIdentity | None = None,
    ) -> None:
        if conflict_horizon < 1:
            raise O1C117ChronologicalRUPError("observer conflict horizon differs")
        if (ledger_writer is None) != (ledger_identity is None):
            raise O1C117ChronologicalRUPError(
                "ledger writer and identity must be supplied together"
            )
        original_count = len(originals.clauses) - 1
        if (
            original_count != provenance.clause_count
            or originals.variable_count != provenance.variable_count
        ):
            raise O1C117ChronologicalRUPError(
                "observer original table and provenance differ"
            )
        self._baseline_events = tuple(baseline_events)
        self._originals = originals
        self._provenance = provenance
        self._conflict_horizon = conflict_horizon
        self._original_count = original_count
        self._ledger_writer = ledger_writer
        self._ledger_identity = ledger_identity
        self._primary = _RecurrenceState()
        self._inventory = _RecurrenceState()
        self._next_coordinate = 0
        self._finalized: ChronologicalRUPResult | None = None
        if self._ledger_writer is not None:
            for ordinal, event in enumerate(self._baseline_events):
                self._ledger_writer.write_frame(
                    self._baseline_ledger_frame(ordinal=ordinal, event=event)
                )

    @property
    def observed_pair_count(self) -> int:
        return self._next_coordinate

    def _validate_pair(
        self, pair: tuple[ProbeRecord, ProbeRecord]
    ) -> tuple[ProbeRecord, ProbeRecord]:
        if (
            not isinstance(pair, tuple)
            or len(pair) != 2
            or not all(isinstance(record, ProbeRecord) for record in pair)
        ):
            raise O1C117ChronologicalRUPError("observer pair type differs")
        zero, one = pair
        coordinate = self._next_coordinate
        for branch, record in enumerate((zero, one)):
            expected_literal = (coordinate + 1) * (1 if branch else -1)
            if (
                record.bit_index != coordinate
                or record.assumed_value != branch
                or record.assumption_literal != expected_literal
                or record.status != 0
                or record.reported_status != 0
                or record.requested_conflict_horizon != self._conflict_horizon
                or record.original_clause_count != self._original_count
                or record.last_original_id != self._original_count
                or record.reserved_original_ids != self._original_count
                or int(record.stats.get("conflicts", -1)) < self._conflict_horizon
            ):
                raise O1C117ChronologicalRUPError(
                    "probe pair order, status, horizon, or original count differs"
                )
        return zero, one

    def _ledger_frame(
        self,
        *,
        record: ProbeRecord,
        branch: int,
        ordinal: int,
        event: ProofEvent,
        observation: SemanticObservation | None,
    ) -> dict[str, object]:
        identity = self._ledger_identity
        if identity is None:  # pragma: no cover - only called with a writer
            raise O1C117ChronologicalRUPError("ledger identity is absent")
        if observation is None:
            derived: dict[str, object] = {
                "local_digest": None,
                "lineage_digest": None,
                "occurrence_digest": None,
                "ancestry_depth": None,
                "parents": [],
            }
        else:
            derived = {
                "local_digest": observation.local_sha256,
                "lineage_digest": observation.lineage_sha256,
                "occurrence_digest": observation.occurrence_sha256,
                "ancestry_depth": observation.ancestry_depth,
                "parents": [dict(parent) for parent in observation.parent_metadata],
            }
        return {
            "schema": LEDGER_FRAME_SCHEMA,
            "scope": "branch",
            "dag_role": "recurrence-event",
            "target_id": identity.target_id,
            "public_id": identity.public_id,
            "cnf_id": identity.cnf_id,
            "coordinate": record.bit_index,
            "polarity": branch,
            "ordinal": ordinal,
            "included_in_state": observation is not None,
            "record": {
                "deterministic_sha256": record.deterministic_sha256,
                "requested_conflict_horizon": record.requested_conflict_horizon,
                "status": record.status,
                "reported_status": record.reported_status,
                "original_clause_count": record.original_clause_count,
            },
            "event": _event_payload(event),
            "derived": derived,
        }

    def _baseline_ledger_frame(
        self, *, ordinal: int, event: ProofEvent
    ) -> dict[str, object]:
        identity = self._ledger_identity
        if identity is None:  # pragma: no cover - only called with a writer
            raise O1C117ChronologicalRUPError("ledger identity is absent")
        return {
            "schema": LEDGER_FRAME_SCHEMA,
            "scope": "baseline",
            "dag_role": "branch-dag-seed",
            "target_id": identity.target_id,
            "public_id": identity.public_id,
            "cnf_id": identity.cnf_id,
            "coordinate": None,
            "polarity": None,
            "ordinal": ordinal,
            "included_in_state": False,
            "record": None,
            "event": _event_payload(event),
            "derived": {
                "local_digest": None,
                "lineage_digest": None,
                "occurrence_digest": None,
                "ancestry_depth": None,
                "parents": [],
            },
        }

    def _observe_branch(self, record: ProbeRecord, branch: int) -> None:
        deriver = BranchSemanticDeriver(
            coordinate=record.bit_index,
            baseline_events=self._baseline_events,
            originals=self._originals,
            provenance=self._provenance,
        )
        inventory_scratch: list[SemanticObservation] = []
        for ordinal, event in enumerate(record.events):
            observation = None if event.conclusion_phase else deriver.derive(event)
            if self._ledger_writer is not None:
                self._ledger_writer.write_frame(
                    self._ledger_frame(
                        record=record,
                        branch=branch,
                        ordinal=ordinal,
                        event=event,
                        observation=observation,
                    )
                )
            if observation is not None:
                self._primary.apply(
                    observation, branch=branch, coordinate=record.bit_index
                )
                inventory_scratch.append(observation)
        inventory_scratch.sort(
            key=lambda item: (
                item.local_digest,
                item.lineage_digest,
                item.occurrence_digest,
            )
        )
        for observation in inventory_scratch:
            self._inventory.apply(
                observation, branch=branch, coordinate=record.bit_index
            )

    def observe_pair(self, pair: tuple[ProbeRecord, ProbeRecord]) -> None:
        """Consume one pair without taking ownership of its upstream iterator."""

        if self._finalized is not None or self._next_coordinate >= KEY_BITS:
            raise O1C117ChronologicalRUPError("observer is already complete")
        zero, one = self._validate_pair(pair)
        self._observe_branch(zero, 0)
        self._observe_branch(one, 1)
        self._next_coordinate += 1

    def finalize(self) -> ChronologicalRUPResult:
        """Validate exact coverage and freeze both bounded carriers."""

        if self._finalized is not None:
            return self._finalized
        if self._next_coordinate != KEY_BITS:
            raise O1C117ChronologicalRUPError(
                "observer did not receive exact coordinates 0 through 255"
            )
        primary = self._primary.carrier()
        inventory = self._inventory.carrier()
        primary_features = primary.features()
        swapped_features = primary.branch_swapped().features()
        swap_error = float(np.max(np.abs(swapped_features + primary_features)))
        if not math.isfinite(swap_error) or swap_error > BRANCH_SWAP_ATOL:
            raise O1C117ChronologicalRUPError("branch-swap negation differs")
        if self._ledger_writer is not None:
            self._ledger_writer.flush()
            ledger_frame_count = self._ledger_writer.frame_count
        else:
            ledger_frame_count = 0
        result = ChronologicalRUPResult(
            primary=primary,
            inventory=inventory,
            pair_count=KEY_BITS,
            ledger_frame_count=ledger_frame_count,
            branch_swap_max_abs_error=swap_error,
        )
        self._finalized = result
        return result


def observe_pairs(
    pairs: Iterable[tuple[ProbeRecord, ProbeRecord]],
    observer: ChronologicalRUPObserver,
) -> Iterator[tuple[ProbeRecord, ProbeRecord]]:
    """Pass through the exact same pair objects while observing them once."""

    for pair in pairs:
        observer.observe_pair(pair)
        yield pair


__all__ = [
    "ATTEMPT_ID",
    "BASIS_SHA256_BYTES",
    "BRANCH_SWAP_ATOL",
    "CARRIER_BYTES",
    "CARRIER_MAGIC",
    "COMPLEX_PAYLOAD_BYTES",
    "COMPOSED_DEPLOYMENT_BYTES",
    "COUNT_PAYLOAD_BYTES",
    "ChronologicalRUPCarrier",
    "ChronologicalRUPObserver",
    "ChronologicalRUPReadout",
    "ChronologicalRUPResult",
    "FEATURE_COUNT",
    "FEATURE_ORDER",
    "FramedLedgerWriter",
    "LEDGER_FRAME_SCHEMA",
    "LedgerIdentity",
    "O1C114_BACKBONE_BYTES",
    "O1C117ChronologicalRUPError",
    "POLES",
    "READOUT_BYTES",
    "SEMANTIC_BASIS_SHA256",
    "SemanticObservation",
    "TOKEN_SCHEMA",
    "VIEW_NAMES",
    "BranchSemanticDeriver",
    "decode_framed_ledger",
    "derive_branch_observations",
    "observe_pairs",
    "phase_from_token",
    "rotate_coordinate_rows",
]
