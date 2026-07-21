"""Label-free HAMIR-16 active-witness intervention responses.

The core consumes one already-sealed H16 parent-criticality field, one exact
``Full256ForwardReadPlan``, and an explicitly supplied public target.  It has
no label, solver, Page, DEVELOPMENT, reveal, or file-loading interface.

Eight public-digest-derived anchor keys are intervened at every key coordinate.
For each forced branch, the weakest retained clause is selected independently
inside four fixed parent-role/score-sign families.  The odd branch response is
then carried by two bounded complex64 recurrences.  Witness-pair phases use a
canonical unordered pair so reversing the branch order negates every arm while
leaving its phase unchanged.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import warnings
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Sequence, cast

import numpy as np

from .full256_forward_assignment import Full256ForwardReadPlan
from .living_inverse import PublicTargetView
from .proof_parent_criticality import (
    ParentCriticalityFactor,
    ParentCriticalityField,
)


ATTEMPT_ID = "O1C-0116"
DOMAIN = b"O1C116/HAMIR/v1"
BASIS_SCHEMA = "o1-256-o1c116-hamir-16-basis-v1"
RESPONSE_SCHEMA = "o1-256-o1c116-hamir-16-response-v1"
READOUT_SCHEMA = "o1-256-o1c116-hamir-16-readout-v1"

KEY_BITS = 256
ANCHOR_COUNT = 8
FAMILY_ORDER = ((1, -1), (1, 1), (2, -1), (2, 1))
GAMMAS = (0.5, 0.875)
ARM_ORDER = ("primary", "identity_erased", "target_salted")
BRANCH_ORDERS = ((0, 1), (1, 0))
CHANNEL_NAMES = tuple(
    f"role{role}_score_{'positive' if score_sign > 0 else 'negative'}_"
    f"gamma_{str(gamma).replace('.', '_')}_{component}"
    for role, score_sign in FAMILY_ORDER
    for gamma in GAMMAS
    for component in ("real", "imag")
)
FAMILY_COUNT = len(FAMILY_ORDER)
POLE_COUNT = len(GAMMAS)
CHANNEL_COUNT = len(CHANNEL_NAMES)
CARRIER_SHAPE = (FAMILY_COUNT, POLE_COUNT, KEY_BITS)
CARRIER_BYTES = math.prod(CARRIER_SHAPE) * np.dtype("<c8").itemsize
COVERAGE_BYTES = KEY_BITS * np.dtype("u1").itemsize
CLOCK_BYTES = np.dtype("u1").itemsize
BASIS_COMMITMENT_BYTES = hashlib.sha256().digest_size
STATE_BYTES = CARRIER_BYTES + COVERAGE_BYTES + CLOCK_BYTES + BASIS_COMMITMENT_BYTES
READOUT_BYTES = CHANNEL_COUNT * np.dtype("<f8").itemsize
BACKBONE_BYTES = 17 * np.dtype("<f8").itemsize
HAMIR_COMPONENT_BYTES = STATE_BYTES + READOUT_BYTES
DEPLOYMENT_STATE_BYTES = HAMIR_COMPONENT_BYTES + BACKBONE_BYTES
REIM_CLIP = 8.0

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_FACTOR_PREFIX = struct.Struct("<HHQihH")
_LITERAL = struct.Struct("<i")
_PHASE_HEADER = struct.Struct("<Bb")


class O1C116HamirError(ValueError):
    """A field, public input, forward plan, witness, or state differs."""


def _canonical_json_bytes(value: object) -> bytes:
    try:
        rendered = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            ensure_ascii=True,
        )
    except (TypeError, ValueError) as exc:
        raise O1C116HamirError("descriptor is not canonical JSON") from exc
    return rendered.encode("ascii")


def basis_sha256_from_descriptor(value: Mapping[str, object]) -> str:
    """Commit a complete JSON-safe HAMIR basis descriptor."""

    if not isinstance(value, Mapping):
        raise O1C116HamirError("basis descriptor must be a mapping")
    return hashlib.sha256(_canonical_json_bytes(dict(value))).hexdigest()


_BASIS_DESCRIPTOR: dict[str, object] = {
    "schema": BASIS_SCHEMA,
    "anchors": {
        "count": ANCHOR_COUNT,
        "domain_ascii": DOMAIN.decode("ascii"),
        "formula": "sha256(domain || 00 || 'anchor' || 00 || public_sha256 || q_u8)",
        "key_bytes": 32,
        "ordinal_order": "ascending-0-through-7",
    },
    "families": [
        {"parent_role": role, "score_sign": score_sign}
        for role, score_sign in FAMILY_ORDER
    ],
    "witness": {
        "score": "(2*satisfied_literals-clause_length)/sqrt(clause_length)",
        "selection": "minimum-score-then-ParentCriticalityFactor-order",
        "amplitude": "score_sign*(psi(z_branch_first)-psi(z_branch_second))",
        "psi": "x/(1+abs(x))",
    },
    "phase": {
        "hash": "sha256-truncated-first-8-bytes-little-endian",
        "map": "complex64(cos(2*pi*u/2**64),sin(2*pi*u/2**64))",
        "primary_key": "canonical-unordered-full-factor-digest-pair-role-score-sign",
        "identity_erased_key": "anchor-ordinal-role-score-sign",
        "target_salted_key": (
            "canonical-unordered-full-factor-digest-pair-role-score-sign-public-sha256"
        ),
    },
    "recurrence": {
        "dtype": "complex64",
        "formula": "Z=clip_ReIm(gamma*Z+complex64(amplitude)*phase,-8,8)",
        "gammas": list(GAMMAS),
        "coordinate_order": "anchor-then-key-coordinate-then-family",
    },
    "channels": list(CHANNEL_NAMES),
    "state": {
        "carrier_shape": list(CARRIER_SHAPE),
        "carrier_dtype": "complex64",
        "carrier_bytes": CARRIER_BYTES,
        "coverage_shape": [KEY_BITS],
        "coverage_dtype": "uint8",
        "coverage_bytes": COVERAGE_BYTES,
        "clock_dtype": "uint8",
        "clock_bytes": CLOCK_BYTES,
        "basis_commitment_bytes": BASIS_COMMITMENT_BYTES,
        "bounded_state_bytes": STATE_BYTES,
        "optional_no_bias_readout_bytes": READOUT_BYTES,
        "hamir_component_bytes": HAMIR_COMPONENT_BYTES,
        "o1c114_backbone_bytes": BACKBONE_BYTES,
        "composed_deployment_state_bytes": DEPLOYMENT_STATE_BYTES,
        "stream_length_dependent": False,
    },
}
BASIS_SHA256 = basis_sha256_from_descriptor(_BASIS_DESCRIPTOR)

if (
    FAMILY_COUNT != 4
    or POLE_COUNT != 2
    or CHANNEL_COUNT != 16
    or CARRIER_BYTES != 16_384
    or COVERAGE_BYTES != 256
    or CLOCK_BYTES != 1
    or BASIS_COMMITMENT_BYTES != 32
    or STATE_BYTES != 16_673
    or READOUT_BYTES != 128
    or BACKBONE_BYTES != 136
    or HAMIR_COMPONENT_BYTES != 16_801
    or DEPLOYMENT_STATE_BYTES != 16_937
):  # pragma: no cover - import-time arithmetic contract
    raise AssertionError("HAMIR-16 byte accounting differs")


def basis_descriptor() -> dict[str, object]:
    """Return an independent JSON-safe copy of the frozen HAMIR basis."""

    return cast(
        dict[str, object],
        json.loads(json.dumps(_BASIS_DESCRIPTOR, allow_nan=False)),
    )


def _factor_identity_bytes(factor: ParentCriticalityFactor) -> bytes:
    if not isinstance(factor, ParentCriticalityFactor):
        raise O1C116HamirError("witness factor differs")
    payload = bytearray(
        _FACTOR_PREFIX.pack(
            factor.key_variable,
            factor.parent_role,
            factor.clause_id,
            factor.expected_pivot,
            factor.score_units,
            len(factor.clause),
        )
    )
    for literal in factor.clause:
        payload.extend(_LITERAL.pack(literal))
    return bytes(payload)


def factor_identity_sha256(factor: ParentCriticalityFactor) -> str:
    """Return the complete canonical identity of one retained factor."""

    return hashlib.sha256(_factor_identity_bytes(factor)).hexdigest()


@dataclass(frozen=True)
class ActiveWitness:
    """The canonical minimum-z factor selected under one assignment."""

    factor: ParentCriticalityFactor
    satisfied_literals: int
    z: float

    def __post_init__(self) -> None:
        if not isinstance(self.factor, ParentCriticalityFactor):
            raise O1C116HamirError("active witness factor differs")
        length = len(self.factor.clause)
        expected = (2 * self.satisfied_literals - length) / math.sqrt(length)
        if (
            isinstance(self.satisfied_literals, bool)
            or not isinstance(self.satisfied_literals, int)
            or not 0 <= self.satisfied_literals <= length
            or not isinstance(self.z, float)
            or not math.isfinite(self.z)
            or self.z != expected
        ):
            raise O1C116HamirError("active witness geometry differs")

    @property
    def identity_sha256(self) -> str:
        return factor_identity_sha256(self.factor)

    def describe(self) -> dict[str, object]:
        return {
            "key_variable": self.factor.key_variable,
            "parent_role": self.factor.parent_role,
            "clause_id": self.factor.clause_id,
            "expected_pivot": self.factor.expected_pivot,
            "score_units": self.factor.score_units,
            "clause_length": len(self.factor.clause),
            "satisfied_literals": self.satisfied_literals,
            "z": self.z,
            "identity_sha256": self.identity_sha256,
        }


def _family(factor: ParentCriticalityFactor) -> tuple[int, int]:
    return (factor.parent_role, 1 if factor.score_units > 0 else -1)


def select_active_witness(
    factors: Sequence[ParentCriticalityFactor],
    assignment: Mapping[int, int],
) -> ActiveWitness | None:
    """Select minimum standardized clause agreement with a canonical tie break.

    A non-empty input must be one exact coordinate/role/score-sign family.  The
    assignment may contain additional values, but every requested clause
    variable must be present and every provided spin must be ``-1`` or ``+1``.
    """

    if isinstance(factors, (str, bytes, bytearray)) or not isinstance(
        factors, Sequence
    ):
        raise O1C116HamirError("witness factors must be a sequence")
    rows = tuple(factors)
    if not rows:
        return None
    if not isinstance(assignment, Mapping) or any(
        isinstance(variable, bool)
        or not isinstance(variable, int)
        or variable <= 0
        or spin not in (-1, 1)
        for variable, spin in assignment.items()
    ):
        raise O1C116HamirError("witness assignment differs")
    if any(not isinstance(factor, ParentCriticalityFactor) for factor in rows):
        raise O1C116HamirError("witness factor differs")
    first = rows[0]
    family_key = (first.key_variable, *_family(first))
    if _family(first) not in FAMILY_ORDER or any(
        (factor.key_variable, *_family(factor)) != family_key for factor in rows
    ):
        raise O1C116HamirError("witness factor family differs")
    if tuple(sorted(rows)) != rows or len(set(rows)) != len(rows):
        raise O1C116HamirError("witness factor order differs")

    selected: ActiveWitness | None = None
    for factor in rows:
        try:
            satisfied = sum(
                assignment[abs(literal)] == (1 if literal > 0 else -1)
                for literal in factor.clause
            )
        except KeyError as exc:
            raise O1C116HamirError("witness assignment lacks a clause variable") from exc
        z = float(
            (2 * satisfied - len(factor.clause)) / math.sqrt(len(factor.clause))
        )
        witness = ActiveWitness(factor=factor, satisfied_literals=satisfied, z=z)
        if selected is None or (witness.z, witness.factor) < (
            selected.z,
            selected.factor,
        ):
            selected = witness
    return selected


def required_forward_variables(field: ParentCriticalityField) -> tuple[int, ...]:
    """Return the exact variable scope of the four supported field families."""

    if not isinstance(field, ParentCriticalityField):
        raise O1C116HamirError("parent-criticality field differs")
    variables = tuple(
        sorted(
            {
                abs(literal)
                for factor in field.factors
                if _family(factor) in FAMILY_ORDER
                for literal in factor.clause
            }
        )
    )
    if not variables:
        raise O1C116HamirError("field has no role-1/2 witness variables")
    return variables


def _public_digest_bytes(public: PublicTargetView) -> bytes:
    if not isinstance(public, PublicTargetView):
        raise O1C116HamirError("public target must be supplied explicitly")
    try:
        public.validate()
    except ValueError as exc:
        raise O1C116HamirError("public target differs") from exc
    if public.block_count != 1:
        raise O1C116HamirError("HAMIR H16 requires one public target block")
    digest = public.digest()
    if not _SHA256_RE.fullmatch(digest):
        raise O1C116HamirError("public target digest differs")
    return bytes.fromhex(digest)


def derive_anchor_keys(public: PublicTargetView) -> tuple[bytes, ...]:
    """Derive the eight label-free anchor keys from the public target digest."""

    public_digest = _public_digest_bytes(public)
    anchors = tuple(
        hashlib.sha256(
            DOMAIN + b"\0anchor\0" + public_digest + bytes((ordinal,))
        ).digest()
        for ordinal in range(ANCHOR_COUNT)
    )
    if len(anchors) != ANCHOR_COUNT or len(set(anchors)) != ANCHOR_COUNT:
        raise O1C116HamirError("anchor derivation differs")
    return anchors


def _force_key_bit(key: bytes, coordinate: int, bit: int) -> bytes:
    if (
        not isinstance(key, bytes)
        or len(key) != 32
        or isinstance(coordinate, bool)
        or not isinstance(coordinate, int)
        or not 0 <= coordinate < KEY_BITS
        or bit not in (0, 1)
    ):
        raise O1C116HamirError("anchor intervention differs")
    result = bytearray(key)
    mask = 1 << (coordinate % 8)
    if bit:
        result[coordinate // 8] |= mask
    else:
        result[coordinate // 8] &= 0xFF ^ mask
    return bytes(result)


def _psi(value: float) -> float:
    if not math.isfinite(value):
        raise O1C116HamirError("witness score is non-finite")
    return value / (1.0 + abs(value))


def _phase_u64(
    arm: str,
    *,
    ordinal: int,
    role: int,
    score_sign: int,
    left_identity: bytes,
    right_identity: bytes,
    public_digest: bytes,
) -> int:
    if arm not in ARM_ORDER:
        raise O1C116HamirError("phase arm differs")
    digest = hashlib.sha256()
    digest.update(DOMAIN)
    digest.update(b"\0phase\0")
    # Primary and target-salted deliberately share the same witness-pair
    # framing; the public digest is the control's only additional phase input.
    digest.update(b"identity-erased" if arm == "identity_erased" else b"witness-pair")
    digest.update(b"\0")
    digest.update(_PHASE_HEADER.pack(role, score_sign))
    if arm == "identity_erased":
        digest.update(bytes((ordinal,)))
    else:
        lower, upper = sorted((left_identity, right_identity))
        digest.update(lower)
        digest.update(upper)
        if arm == "target_salted":
            digest.update(public_digest)
    return int.from_bytes(digest.digest()[:8], "little")


def _unit_phase(value: int) -> np.complex64:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << 64:
        raise O1C116HamirError("64-bit phase differs")
    angle = math.tau * (value / float(1 << 64))
    return np.complex64(complex(math.cos(angle), math.sin(angle)))


def _update_carrier(
    carrier: np.ndarray,
    family_index: int,
    coordinate: int,
    amplitude: float,
    phase: np.complex64,
) -> None:
    amplitude32 = np.float32(amplitude)
    drive_real = np.float32(amplitude32 * np.float32(phase.real))
    drive_imag = np.float32(amplitude32 * np.float32(phase.imag))
    for pole_index, gamma in enumerate(GAMMAS):
        current = carrier[family_index, pole_index, coordinate]
        real = np.float32(
            np.float32(np.float32(gamma) * np.float32(current.real)) + drive_real
        )
        imag = np.float32(
            np.float32(np.float32(gamma) * np.float32(current.imag)) + drive_imag
        )
        real = np.float32(min(REIM_CLIP, max(-REIM_CLIP, float(real))))
        imag = np.float32(min(REIM_CLIP, max(-REIM_CLIP, float(imag))))
        carrier[family_index, pole_index, coordinate] = np.complex64(
            complex(float(real), float(imag))
        )


def _features(carrier: np.ndarray) -> np.ndarray:
    if carrier.dtype != np.complex64 or carrier.shape != CARRIER_SHAPE:
        raise O1C116HamirError("HAMIR carrier differs")
    result = np.empty((KEY_BITS, CHANNEL_COUNT), dtype=np.float64)
    channel = 0
    for family_index in range(FAMILY_COUNT):
        for pole_index in range(POLE_COUNT):
            values = carrier[family_index, pole_index]
            result[:, channel] = values.real.astype(np.float64)
            result[:, channel + 1] = values.imag.astype(np.float64)
            channel += 2
    if channel != CHANNEL_COUNT or not np.all(np.isfinite(result)):
        raise O1C116HamirError("HAMIR response features differ")
    frozen = np.frombuffer(result.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8")
    frozen = frozen.reshape((KEY_BITS, CHANNEL_COUNT))
    frozen.setflags(write=False)
    return frozen


def _carrier_from_features(features: np.ndarray) -> np.ndarray:
    """Invert the documented Re/Im channel layout without numerical loss."""

    if (
        not isinstance(features, np.ndarray)
        or features.dtype != np.float64
        or features.shape != (KEY_BITS, CHANNEL_COUNT)
        or not np.all(np.isfinite(features))
    ):
        raise O1C116HamirError("HAMIR response features differ")
    carrier = np.empty(CARRIER_SHAPE, dtype=np.complex64)
    channel = 0
    for family_index in range(FAMILY_COUNT):
        for pole_index in range(POLE_COUNT):
            real = features[:, channel].astype(np.float32)
            imag = features[:, channel + 1].astype(np.float32)
            carrier[family_index, pole_index] = np.asarray(
                real + np.complex64(1j) * imag,
                dtype=np.complex64,
            )
            channel += 2
    if channel != CHANNEL_COUNT or not np.array_equal(
        _features(carrier), features
    ):
        raise O1C116HamirError("HAMIR response is not an exact complex64 carrier")
    return carrier


def _state_payload(carrier: np.ndarray, coverage: np.ndarray, clock: int) -> bytes:
    if (
        carrier.dtype != np.complex64
        or carrier.shape != CARRIER_SHAPE
        or not np.all(np.isfinite(carrier))
        or coverage.dtype != np.uint8
        or coverage.shape != (KEY_BITS,)
        or np.any((coverage != 0) & (coverage != ANCHOR_COUNT))
        or isinstance(clock, bool)
        or not isinstance(clock, int)
        or clock != ANCHOR_COUNT
    ):
        raise O1C116HamirError("bounded HAMIR state differs")
    payload = (
        carrier.astype("<c8", copy=False).tobytes(order="C")
        + coverage.tobytes(order="C")
        + bytes((clock,))
        + bytes.fromhex(BASIS_SHA256)
    )
    if len(payload) != STATE_BYTES:
        raise O1C116HamirError("bounded HAMIR state byte count differs")
    return payload


def _array_sha256(array: np.ndarray) -> str:
    return hashlib.sha256(array.astype("<f8", copy=False).tobytes(order="C")).hexdigest()


def _frozen_digest_mapping(value: Mapping[str, str], label: str) -> Mapping[str, str]:
    if set(value) != set(ARM_ORDER) or any(
        not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest)
        for digest in value.values()
    ):
        raise O1C116HamirError(f"{label} differs")
    return MappingProxyType({arm: value[arm] for arm in ARM_ORDER})


@dataclass(frozen=True, eq=False)
class HamirResponse:
    """Three immutable matched float64 ``[256,16]`` response arms."""

    primary: np.ndarray
    identity_erased: np.ndarray
    target_salted: np.ndarray
    coverage: np.ndarray
    branch_order: tuple[int, int]
    field_sha256: str
    public_sha256: str
    forward_semantic_sha256: str
    anchor_sha256: str
    witness_trace_sha256: str
    state_sha256: Mapping[str, str]
    response_sha256: Mapping[str, str]

    def __post_init__(self) -> None:
        arrays = (self.primary, self.identity_erased, self.target_salted)
        if any(
            not isinstance(array, np.ndarray)
            or array.dtype != np.float64
            or array.shape != (KEY_BITS, CHANNEL_COUNT)
            or array.flags.writeable
            or not np.all(np.isfinite(array))
            for array in arrays
        ):
            raise O1C116HamirError("HAMIR response array differs")
        if (
            not isinstance(self.coverage, np.ndarray)
            or self.coverage.dtype != np.uint8
            or self.coverage.shape != (KEY_BITS,)
            or self.coverage.flags.writeable
            or np.any((self.coverage != 0) & (self.coverage != ANCHOR_COUNT))
            or self.branch_order not in BRANCH_ORDERS
            or any(
                not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest)
                for digest in (
                    self.field_sha256,
                    self.public_sha256,
                    self.forward_semantic_sha256,
                    self.anchor_sha256,
                    self.witness_trace_sha256,
                )
            )
        ):
            raise O1C116HamirError("HAMIR response metadata differs")
        state_hashes = _frozen_digest_mapping(self.state_sha256, "state SHA-256")
        response_hashes = _frozen_digest_mapping(
            self.response_sha256, "response SHA-256"
        )
        for arm, array in zip(ARM_ORDER, arrays, strict=True):
            if response_hashes[arm] != _array_sha256(array):
                raise O1C116HamirError("response SHA-256 differs")
        object.__setattr__(self, "state_sha256", state_hashes)
        object.__setattr__(self, "response_sha256", response_hashes)
        for arm in ARM_ORDER:
            if hashlib.sha256(self.state_bytes(arm)).hexdigest() != state_hashes[arm]:
                raise O1C116HamirError("state SHA-256 differs")

    @property
    def active(self) -> np.ndarray:
        result = np.frombuffer((self.coverage > 0).tobytes(), dtype=np.bool_)
        result.setflags(write=False)
        return result

    @property
    def active_count(self) -> int:
        return int(np.count_nonzero(self.coverage))

    @property
    def aggregate_sha256(self) -> str:
        payload = {
            "schema": RESPONSE_SCHEMA,
            "basis_sha256": BASIS_SHA256,
            "field_sha256": self.field_sha256,
            "public_sha256": self.public_sha256,
            "forward_semantic_sha256": self.forward_semantic_sha256,
            "anchor_sha256": self.anchor_sha256,
            "witness_trace_sha256": self.witness_trace_sha256,
            "branch_order": list(self.branch_order),
            "coverage_sha256": hashlib.sha256(self.coverage.tobytes()).hexdigest(),
            "state_sha256": dict(self.state_sha256),
            "response_sha256": dict(self.response_sha256),
        }
        return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()

    def arm(self, name: str) -> np.ndarray:
        if name not in ARM_ORDER:
            raise O1C116HamirError("HAMIR arm differs")
        return cast(np.ndarray, getattr(self, name))

    def state_bytes(self, arm: str) -> bytes:
        """Return one exact 16,673-byte label-free bounded carrier payload."""

        carrier = _carrier_from_features(self.arm(arm))
        return _state_payload(carrier, self.coverage, ANCHOR_COUNT)

    def describe(self) -> dict[str, object]:
        return {
            "schema": RESPONSE_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "basis_sha256": BASIS_SHA256,
            "field_sha256": self.field_sha256,
            "public_sha256": self.public_sha256,
            "forward_semantic_sha256": self.forward_semantic_sha256,
            "anchor_sha256": self.anchor_sha256,
            "witness_trace_sha256": self.witness_trace_sha256,
            "branch_order": list(self.branch_order),
            "arms": list(ARM_ORDER),
            "family_order": [list(family) for family in FAMILY_ORDER],
            "gammas": list(GAMMAS),
            "channel_names": list(CHANNEL_NAMES),
            "response_shape": [KEY_BITS, CHANNEL_COUNT],
            "response_dtype": "float64",
            "active_coordinates": self.active_count,
            "coverage_sha256": hashlib.sha256(self.coverage.tobytes()).hexdigest(),
            "state": {
                "carrier_shape": list(CARRIER_SHAPE),
                "carrier_dtype": "complex64",
                "carrier_bytes": CARRIER_BYTES,
                "coverage_bytes": COVERAGE_BYTES,
                "clock_bytes": CLOCK_BYTES,
                "basis_commitment_bytes": BASIS_COMMITMENT_BYTES,
                "bounded_state_bytes_per_arm": STATE_BYTES,
                "matched_arm_count": len(ARM_ORDER),
                "matched_bounded_state_bytes": len(ARM_ORDER) * STATE_BYTES,
                "optional_readout_bytes_per_arm": READOUT_BYTES,
                "hamir_component_bytes_per_arm": HAMIR_COMPONENT_BYTES,
                "o1c114_backbone_bytes": BACKBONE_BYTES,
                "composed_deployment_state_bytes": DEPLOYMENT_STATE_BYTES,
                "stream_length_dependent": False,
            },
            "state_sha256": dict(self.state_sha256),
            "response_sha256": dict(self.response_sha256),
            "aggregate_sha256": self.aggregate_sha256,
            "label_inputs": 0,
            "solver_calls": 0,
            "page_calls": 0,
        }


@dataclass(frozen=True, eq=False)
class HamirReadout:
    """An optional no-bias float64[16] late-bound HAMIR readout."""

    weights: np.ndarray
    basis_sha256: str = BASIS_SHA256

    def __post_init__(self) -> None:
        if (
            not isinstance(self.weights, np.ndarray)
            or self.weights.dtype != np.float64
            or self.weights.shape != (CHANNEL_COUNT,)
            or not np.all(np.isfinite(self.weights))
            or not isinstance(self.basis_sha256, str)
            or not _SHA256_RE.fullmatch(self.basis_sha256)
        ):
            raise O1C116HamirError("HAMIR readout differs")
        frozen = np.frombuffer(
            self.weights.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8"
        )
        frozen.setflags(write=False)
        object.__setattr__(self, "weights", frozen)

    def to_bytes(self) -> bytes:
        payload = self.weights.astype("<f8", copy=False).tobytes(order="C")
        if len(payload) != READOUT_BYTES:
            raise O1C116HamirError("HAMIR readout byte count differs")
        return payload

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    def describe(self) -> dict[str, object]:
        return {
            "schema": READOUT_SCHEMA,
            "basis_sha256": self.basis_sha256,
            "weight_shape": [CHANNEL_COUNT],
            "weight_dtype": "float64",
            "serialized_bytes": READOUT_BYTES,
            "sha256": self.sha256,
            "bias": False,
        }


def read_hamir_response(features: np.ndarray, readout: HamirReadout) -> np.ndarray:
    """Apply a matching no-bias readout without mutating response or weights."""

    if (
        not isinstance(features, np.ndarray)
        or features.dtype != np.float64
        or features.shape != (KEY_BITS, CHANNEL_COUNT)
        or not np.all(np.isfinite(features))
        or not isinstance(readout, HamirReadout)
        or readout.basis_sha256 != BASIS_SHA256
    ):
        raise O1C116HamirError("HAMIR readout input differs")
    # NumPy 2/Accelerate can report stale floating-point status from matmul even
    # when every operand and result is finite.  The explicit result check below
    # remains the fail-closed authority across BLAS implementations.
    with warnings.catch_warnings(), np.errstate(
        divide="ignore", over="ignore", invalid="ignore"
    ):
        warnings.simplefilter("ignore", RuntimeWarning)
        values = np.asarray(features @ readout.weights, dtype=np.float64)
    if values.shape != (KEY_BITS,) or not np.all(np.isfinite(values)):
        raise O1C116HamirError("HAMIR readout output differs")
    frozen = np.frombuffer(values.astype("<f8", copy=False).tobytes(), dtype="<f8")
    frozen.setflags(write=False)
    return frozen


def _field_families(
    field: ParentCriticalityField,
) -> tuple[tuple[tuple[ParentCriticalityFactor, ...], ...], ...]:
    buckets: list[list[list[ParentCriticalityFactor]]] = [
        [[] for _ in range(FAMILY_COUNT)] for _ in range(KEY_BITS)
    ]
    family_index = {family: index for index, family in enumerate(FAMILY_ORDER)}
    for factor in field.factors:
        index = family_index.get(_family(factor))
        if index is not None:
            buckets[factor.key_variable - 1][index].append(factor)
    result = tuple(
        tuple(tuple(factors) for factors in coordinate) for coordinate in buckets
    )
    if any(tuple(sorted(factors)) != factors for row in result for factors in row):
        raise O1C116HamirError("field factor order differs")
    return result


def _validate_plan(
    field: ParentCriticalityField, plan: Full256ForwardReadPlan
) -> tuple[int, ...]:
    required = required_forward_variables(field)
    if (
        not isinstance(plan, Full256ForwardReadPlan)
        or plan.requested_variables != required
        or isinstance(plan.variable_count, bool)
        or not isinstance(plan.variable_count, int)
        or plan.variable_count < required[-1]
        or not isinstance(plan.semantic_sha256, str)
        or not _SHA256_RE.fullmatch(plan.semantic_sha256)
    ):
        raise O1C116HamirError("forward read plan differs from field scope")
    return required


def build_hamir_response(
    field: ParentCriticalityField,
    plan: Full256ForwardReadPlan,
    *,
    public: PublicTargetView,
    branch_order: tuple[int, int] = (0, 1),
) -> HamirResponse:
    """Build all three matched label-free HAMIR-16 response arms.

    ``public`` is keyword-only and has no default.  Passing ``branch_order`` as
    ``(1, 0)`` runs the exact branch-swap audit; it is not a model parameter.
    """

    if not isinstance(field, ParentCriticalityField):
        raise O1C116HamirError("parent-criticality field differs")
    if branch_order not in BRANCH_ORDERS:
        raise O1C116HamirError("branch order must be (0,1) or (1,0)")
    required = _validate_plan(field, plan)
    public_digest = _public_digest_bytes(public)
    public_sha256 = public_digest.hex()
    anchors = derive_anchor_keys(public)
    anchor_sha256 = hashlib.sha256(b"".join(anchors)).hexdigest()
    families = _field_families(field)
    carriers = {
        arm: np.zeros(CARRIER_SHAPE, dtype=np.complex64) for arm in ARM_ORDER
    }
    coverage = np.zeros(KEY_BITS, dtype=np.uint8)
    trace = hashlib.sha256(DOMAIN + b"\0witness-trace\0")
    trace.update(bytes(branch_order))

    for ordinal, anchor in enumerate(anchors):
        for coordinate, coordinate_families in enumerate(families):
            assignments: list[Mapping[int, int]] = []
            for branch in branch_order:
                key = _force_key_bit(anchor, coordinate, branch)
                try:
                    evaluated = plan.evaluate(
                        key=key,
                        counter=public.counter_schedule[0],
                        nonce=public.nonce,
                    )
                except ValueError as exc:
                    raise O1C116HamirError("forward branch evaluation differs") from exc
                if set(evaluated) != set(required) or any(
                    spin not in (-1, 1) for spin in evaluated.values()
                ):
                    raise O1C116HamirError("forward branch assignment differs")
                assignments.append(evaluated)

            # Every key coordinate receives both exact forward interventions.
            # Coverage counts only coordinates with a retained supported family;
            # an unsupported coordinate was queried but emits no state update.
            if not any(coordinate_families):
                continue
            coverage[coordinate] = np.uint8(int(coverage[coordinate]) + 1)
            for family_index, factors in enumerate(coordinate_families):
                if not factors:
                    continue
                left = select_active_witness(factors, assignments[0])
                right = select_active_witness(factors, assignments[1])
                if left is None or right is None:  # pragma: no cover - guarded above
                    raise O1C116HamirError("active witness unexpectedly missing")
                role, score_sign = FAMILY_ORDER[family_index]
                amplitude = score_sign * (_psi(left.z) - _psi(right.z))
                left_identity = bytes.fromhex(left.identity_sha256)
                right_identity = bytes.fromhex(right.identity_sha256)
                trace.update(struct.pack("<HBBB", coordinate, ordinal, role, score_sign > 0))
                trace.update(left_identity)
                trace.update(right_identity)
                trace.update(
                    struct.pack(
                        "<HHHH",
                        left.satisfied_literals,
                        len(left.factor.clause),
                        right.satisfied_literals,
                        len(right.factor.clause),
                    )
                )
                for arm in ARM_ORDER:
                    phase = _unit_phase(
                        _phase_u64(
                            arm,
                            ordinal=ordinal,
                            role=role,
                            score_sign=score_sign,
                            left_identity=left_identity,
                            right_identity=right_identity,
                            public_digest=public_digest,
                        )
                    )
                    _update_carrier(
                        carriers[arm],
                        family_index,
                        coordinate,
                        amplitude,
                        phase,
                    )

    clock = ANCHOR_COUNT
    if np.any((coverage != 0) & (coverage != ANCHOR_COUNT)):
        raise O1C116HamirError("coordinate coverage differs")
    frozen_coverage = np.frombuffer(coverage.tobytes(), dtype=np.uint8)
    frozen_coverage.setflags(write=False)
    features = {arm: _features(carriers[arm]) for arm in ARM_ORDER}
    state_hashes = {
        arm: hashlib.sha256(
            _state_payload(carriers[arm], coverage, clock)
        ).hexdigest()
        for arm in ARM_ORDER
    }
    response_hashes = {arm: _array_sha256(features[arm]) for arm in ARM_ORDER}
    return HamirResponse(
        primary=features["primary"],
        identity_erased=features["identity_erased"],
        target_salted=features["target_salted"],
        coverage=frozen_coverage,
        branch_order=branch_order,
        field_sha256=field.state_sha256,
        public_sha256=public_sha256,
        forward_semantic_sha256=plan.semantic_sha256,
        anchor_sha256=anchor_sha256,
        witness_trace_sha256=trace.hexdigest(),
        state_sha256=state_hashes,
        response_sha256=response_hashes,
    )


__all__ = [
    "ANCHOR_COUNT",
    "ARM_ORDER",
    "ATTEMPT_ID",
    "ActiveWitness",
    "BACKBONE_BYTES",
    "BASIS_SHA256",
    "BRANCH_ORDERS",
    "CHANNEL_COUNT",
    "CHANNEL_NAMES",
    "CARRIER_BYTES",
    "CARRIER_SHAPE",
    "DEPLOYMENT_STATE_BYTES",
    "FAMILY_ORDER",
    "GAMMAS",
    "HAMIR_COMPONENT_BYTES",
    "HamirReadout",
    "HamirResponse",
    "KEY_BITS",
    "O1C116HamirError",
    "READOUT_BYTES",
    "STATE_BYTES",
    "basis_descriptor",
    "basis_sha256_from_descriptor",
    "build_hamir_response",
    "derive_anchor_keys",
    "factor_identity_sha256",
    "read_hamir_response",
    "required_forward_variables",
    "select_active_witness",
]
