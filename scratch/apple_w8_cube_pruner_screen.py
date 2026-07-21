#!/usr/bin/env python3
"""BUILD-only W8 domain-pruning screen for the Apple-6 propagator.

This Stage-A scratch has no DEVELOPMENT, fresh-target, Page, solver, artifact,
or sibling-write path.  It reuses the exact depth-30 Full20/Full256 network and
incremental c31 carry switches from ``apple_view_6_stream_transfer.py`` on the
four already-consumed deterministic BUILD targets.  Every tested object is a
supplied 2**8 key domain, never a generated key candidate or recovery claim.

For each target, eight key coordinates are selected from the public target
hash.  Three cubes then fix every other coordinate: a truth-containing
soundness control, a one-fixed-bit-corrupted sensitivity control, and an
attacker-valid cube derived solely from the public output.  All 256 completions
are independently evaluated with concrete ChaCha20 before an exact propagation
conflict is accepted as a sound domain prune.
"""

from __future__ import annotations

import gc
import hashlib
import json
import platform
import resource
import struct
import sys
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Sequence


LAB_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = LAB_ROOT / "src"
for _import_root in (LAB_ROOT, SRC_ROOT):
    if str(_import_root) not in sys.path:
        sys.path.insert(0, str(_import_root))

from o1_crypto_lab.full256_proof_pool import (  # noqa: E402
    make_deterministic_known_target,
)
from o1_crypto_lab.o1c114_parent_criticality_local_reader import (  # noqa: E402
    BUILD_FIELD_SEALS,
    BUILD_INDICES,
    BUILD_SEED,
    BUILD_SPLIT,
)
from research.apple_view_6.apple_view_6_stream_transfer import (  # noqa: E402
    ADDITIONS_PER_BLOCK,
    BASE_CARRY_DEPTH,
    KEY_BITS,
    UNKNOWN,
    CompiledNetwork,
    IncrementalPropagator,
    PublicTarget,
    WorkMeter,
    chacha20_block,
    compile_network,
    public_target_sha256,
)


ATTEMPT_ID = "SCRATCH-APPLE-W8-CUBE-PRUNER-A"
SCHEMA = "o1-256-apple-w8-supplied-cube-pruner-screen-v1"
CUBE_WIDTH = 8
FIXED_KEY_BITS = KEY_BITS - CUBE_WIDTH
COMPLETIONS_PER_CUBE = 1 << CUBE_WIDTH
CPU_BUDGET_SECONDS = 30.0
MEMORY_BUDGET_BYTES = 192 * 1024 * 1024
STRUCTURAL_SWITCH_ORDER = tuple(range(ADDITIONS_PER_BLOCK))
REVERSE_SWITCH_ORDER = tuple(reversed(STRUCTURAL_SWITCH_ORDER))
CUBE_KINDS = (
    "truth_containing",
    "single_fixed_bit_corruption",
    "public_output_hash",
)
CubeKind = Literal[
    "truth_containing", "single_fixed_bit_corruption", "public_output_hash"
]

APPLE_SOURCE = LAB_ROOT / "research/apple_view_6/apple_view_6_stream_transfer.py"

if (
    BUILD_INDICES != (0, 1, 2, 3)
    or BUILD_SPLIT != "BUILD"
    or KEY_BITS != 256
    or BASE_CARRY_DEPTH != 30
    or ADDITIONS_PER_BLOCK != 336
    or len(STRUCTURAL_SWITCH_ORDER) != len(set(STRUCTURAL_SWITCH_ORDER))
    or tuple(sorted(STRUCTURAL_SWITCH_ORDER)) != tuple(range(ADDITIONS_PER_BLOCK))
    or tuple(reversed(REVERSE_SWITCH_ORDER)) != STRUCTURAL_SWITCH_ORDER
):  # pragma: no cover - import-time specification guard
    raise RuntimeError("Apple W8 scratch specification differs")


class AppleW8ScratchError(RuntimeError):
    """A BUILD boundary, cube invariant, or exact replay differs."""


@dataclass(frozen=True)
class CubeSpec:
    """One canonical 248-assumption representation of a supplied W8 cube."""

    kind: CubeKind
    free_coordinates: tuple[int, ...]
    assumptions: tuple[tuple[int, int], ...]
    teacher_derived: bool
    corruption_coordinate: int | None = None

    def __post_init__(self) -> None:
        _validate_free_coordinates(self.free_coordinates)
        _validate_assumptions(self.assumptions, self.free_coordinates)
        if self.kind not in CUBE_KINDS:
            raise AppleW8ScratchError("cube kind differs")
        if self.kind == "public_output_hash":
            if self.teacher_derived or self.corruption_coordinate is not None:
                raise AppleW8ScratchError("public cube provenance differs")
        elif not self.teacher_derived:
            raise AppleW8ScratchError("control cube provenance differs")
        if self.kind == "single_fixed_bit_corruption":
            if not _is_plain_int(
                self.corruption_coordinate
            ) or self.corruption_coordinate not in _assumption_mapping(
                self.assumptions
            ):
                raise AppleW8ScratchError("corruption coordinate differs")
        elif self.corruption_coordinate is not None:
            raise AppleW8ScratchError("unexpected corruption coordinate")


@dataclass(frozen=True)
class CompletionAudit:
    """Concrete exhaustive audit kept independent of abstract propagation."""

    candidate_count: int
    distinct_candidate_count: int
    output_match_indices: tuple[int, ...]
    truth_membership_indices: tuple[int, ...]
    candidate_aggregate_sha256: str
    output_aggregate_sha256: str


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _public_bytes(target: PublicTarget) -> bytes:
    target.validate()
    return struct.pack("<I", target.counter) + target.nonce + target.block


def _validate_free_coordinates(free_coordinates: Sequence[int]) -> None:
    if not isinstance(free_coordinates, tuple):
        raise AppleW8ScratchError("free coordinates must be a tuple")
    if len(free_coordinates) != CUBE_WIDTH:
        raise AppleW8ScratchError("free coordinate count differs")
    if any(
        not _is_plain_int(coordinate) or not 0 <= coordinate < KEY_BITS
        for coordinate in free_coordinates
    ):
        raise AppleW8ScratchError("free coordinate outside [0,255]")
    if len(set(free_coordinates)) != CUBE_WIDTH:
        raise AppleW8ScratchError("free coordinates contain duplicates")
    if tuple(sorted(free_coordinates)) != tuple(free_coordinates):
        raise AppleW8ScratchError("free coordinates are not canonical")


def _validate_assumptions(
    assumptions: Sequence[tuple[int, int]], free_coordinates: Sequence[int]
) -> None:
    _validate_free_coordinates(free_coordinates)
    if not isinstance(assumptions, tuple):
        raise AppleW8ScratchError("assumptions must be a tuple")
    if len(assumptions) != FIXED_KEY_BITS:
        raise AppleW8ScratchError("cube must assign exactly 248 key bits")
    coordinates: list[int] = []
    for assumption in assumptions:
        if not isinstance(assumption, tuple) or len(assumption) != 2:
            raise AppleW8ScratchError("malformed key assumption")
        coordinate, value = assumption
        if not _is_plain_int(coordinate) or not 0 <= coordinate < KEY_BITS:
            raise AppleW8ScratchError("assumption coordinate outside [0,255]")
        if not _is_plain_int(value) or value not in (0, 1):
            raise AppleW8ScratchError("assumption value is not binary")
        coordinates.append(coordinate)
    if len(set(coordinates)) != FIXED_KEY_BITS:
        raise AppleW8ScratchError("assumption coordinates contain duplicates")
    if tuple(sorted(coordinates)) != tuple(coordinates):
        raise AppleW8ScratchError("assumptions are not canonical")
    free = set(free_coordinates)
    if free.intersection(coordinates):
        raise AppleW8ScratchError("assigned and free coordinates overlap")
    if free.union(coordinates) != set(range(KEY_BITS)):
        raise AppleW8ScratchError("cube does not partition all 256 key bits")


def _assumption_mapping(
    assumptions: Sequence[tuple[int, int]],
) -> dict[int, int]:
    mapping = dict(assumptions)
    if len(mapping) != len(assumptions):
        raise AppleW8ScratchError("assumption mapping lost a duplicate")
    return mapping


def _bit(key: bytes, coordinate: int) -> int:
    if len(key) != KEY_BITS // 8:
        raise AppleW8ScratchError("key width differs")
    if not _is_plain_int(coordinate) or not 0 <= coordinate < KEY_BITS:
        raise AppleW8ScratchError("key coordinate outside [0,255]")
    return (key[coordinate // 8] >> (coordinate & 7)) & 1


def _set_bit(key: bytearray, coordinate: int, value: int) -> None:
    if len(key) != KEY_BITS // 8:
        raise AppleW8ScratchError("mutable key width differs")
    if not _is_plain_int(coordinate) or not 0 <= coordinate < KEY_BITS:
        raise AppleW8ScratchError("mutable key coordinate outside [0,255]")
    if not _is_plain_int(value) or value not in (0, 1):
        raise AppleW8ScratchError("mutable key value is not binary")
    mask = 1 << (coordinate & 7)
    if value:
        key[coordinate // 8] |= mask
    else:
        key[coordinate // 8] &= ~mask


def _assumptions_from_key(
    key: bytes, free_coordinates: tuple[int, ...]
) -> tuple[tuple[int, int], ...]:
    _validate_free_coordinates(free_coordinates)
    free = set(free_coordinates)
    assumptions = tuple(
        (coordinate, _bit(key, coordinate))
        for coordinate in range(KEY_BITS)
        if coordinate not in free
    )
    _validate_assumptions(assumptions, free_coordinates)
    return assumptions


def _assumption_sha256(assumptions: Sequence[tuple[int, int]]) -> str:
    payload = b"".join(
        coordinate.to_bytes(2, "little") + bytes((value,))
        for coordinate, value in assumptions
    )
    return _sha256(payload)


def _switch_ids_sha256(switch_ids: Sequence[int]) -> str:
    if len(set(switch_ids)) != len(switch_ids) or any(
        not _is_plain_int(switch_id) or not 0 <= switch_id < ADDITIONS_PER_BLOCK
        for switch_id in switch_ids
    ):
        raise AppleW8ScratchError("switch certificate is malformed")
    return _sha256(
        b"".join(switch_id.to_bytes(2, "little") for switch_id in switch_ids)
    )


def select_public_free_coordinates(target: PublicTarget) -> tuple[int, ...]:
    """Select eight unique coordinates solely from one public target."""

    public = _public_bytes(target)
    domain = SCHEMA.encode("ascii") + b"\x00free-coordinate-rank\x00"
    ranked = sorted(
        range(KEY_BITS),
        key=lambda coordinate: (
            hashlib.sha256(domain + public + coordinate.to_bytes(2, "little")).digest(),
            coordinate,
        ),
    )
    selected = tuple(sorted(ranked[:CUBE_WIDTH]))
    _validate_free_coordinates(selected)
    return selected


def derive_public_output_key(target: PublicTarget) -> bytes:
    """Return a 256-bit public-only anchor; it is not a recovered key."""

    target.validate()
    return hashlib.shake_256(
        SCHEMA.encode("ascii") + b"\x00public-output-anchor\x00" + target.block
    ).digest(KEY_BITS // 8)


def construct_cubes(
    target: PublicTarget, truth_key: bytes
) -> tuple[CubeSpec, CubeSpec, CubeSpec]:
    """Build the public cube first, then the two BUILD teacher controls."""

    if len(truth_key) != KEY_BITS // 8:
        raise AppleW8ScratchError("BUILD truth key width differs")
    free = select_public_free_coordinates(target)

    # This object is fully fixed before either teacher-derived control exists.
    public_anchor = derive_public_output_key(target)
    public_cube = CubeSpec(
        kind="public_output_hash",
        free_coordinates=free,
        assumptions=_assumptions_from_key(public_anchor, free),
        teacher_derived=False,
    )

    truth_assumptions = _assumptions_from_key(truth_key, free)
    truth_cube = CubeSpec(
        kind="truth_containing",
        free_coordinates=free,
        assumptions=truth_assumptions,
        teacher_derived=True,
    )

    fixed_coordinates = tuple(
        coordinate for coordinate in range(KEY_BITS) if coordinate not in set(free)
    )
    if len(fixed_coordinates) != FIXED_KEY_BITS:
        raise AppleW8ScratchError("fixed-coordinate complement differs")
    corruption_coordinate = fixed_coordinates[0]
    corrupted = dict(truth_assumptions)
    corrupted[corruption_coordinate] ^= 1
    corrupted_assumptions = tuple(sorted(corrupted.items()))
    corrupted_cube = CubeSpec(
        kind="single_fixed_bit_corruption",
        free_coordinates=free,
        assumptions=corrupted_assumptions,
        teacher_derived=True,
        corruption_coordinate=corruption_coordinate,
    )

    cubes = (truth_cube, corrupted_cube, public_cube)
    hashes = tuple(_assumption_sha256(cube.assumptions) for cube in cubes)
    if len(set(hashes)) != len(hashes):
        raise AppleW8ScratchError("two cube assignments are duplicates")
    truth_mapping = _assumption_mapping(truth_assumptions)
    corrupted_mapping = _assumption_mapping(corrupted_assumptions)
    changed = tuple(
        coordinate
        for coordinate in truth_mapping
        if truth_mapping[coordinate] != corrupted_mapping[coordinate]
    )
    if changed != (corruption_coordinate,):
        raise AppleW8ScratchError("single-bit corruption is not exact")
    return cubes


def _key_for_completion(cube: CubeSpec, completion_index: int) -> bytes:
    if (
        not _is_plain_int(completion_index)
        or not 0 <= completion_index < COMPLETIONS_PER_CUBE
    ):
        raise AppleW8ScratchError("completion index outside [0,255]")
    key = bytearray(KEY_BITS // 8)
    for coordinate, value in cube.assumptions:
        _set_bit(key, coordinate, value)
    for offset, coordinate in enumerate(cube.free_coordinates):
        _set_bit(key, coordinate, (completion_index >> offset) & 1)
    return bytes(key)


def enumerate_cube(
    cube: CubeSpec,
    target: PublicTarget,
    truth_key: bytes,
    meter: WorkMeter | None = None,
) -> CompletionAudit:
    """Exhaust all 256 concrete completions without consulting propagation."""

    candidates: list[bytes] = []
    outputs: list[bytes] = []
    output_matches: list[int] = []
    truth_membership: list[int] = []
    for completion_index in range(COMPLETIONS_PER_CUBE):
        candidate = _key_for_completion(cube, completion_index)
        output = chacha20_block(candidate, target.counter, target.nonce)
        if meter is not None:
            meter.concrete_block_evaluations += 1
        candidates.append(candidate)
        outputs.append(output)
        if output == target.block:
            output_matches.append(completion_index)
        if candidate == truth_key:
            truth_membership.append(completion_index)

    audit = CompletionAudit(
        candidate_count=len(candidates),
        distinct_candidate_count=len(set(candidates)),
        output_match_indices=tuple(output_matches),
        truth_membership_indices=tuple(truth_membership),
        candidate_aggregate_sha256=_sha256(b"".join(candidates)),
        output_aggregate_sha256=_sha256(b"".join(outputs)),
    )
    if (
        audit.candidate_count != COMPLETIONS_PER_CUBE
        or audit.distinct_candidate_count != COMPLETIONS_PER_CUBE
    ):
        raise AppleW8ScratchError("cube enumeration is incomplete or duplicated")
    if cube.kind == "truth_containing":
        if (
            len(audit.truth_membership_indices) != 1
            or audit.output_match_indices != audit.truth_membership_indices
        ):
            raise AppleW8ScratchError(
                "truth cube does not contain exactly the BUILD truth solution"
            )
    elif audit.truth_membership_indices or audit.output_match_indices:
        raise AppleW8ScratchError("wrong cube contains a concrete target solution")
    return audit


def _new_partial_state(
    network: CompiledNetwork,
    target: PublicTarget,
    cube: CubeSpec,
    meter: WorkMeter | None,
) -> IncrementalPropagator:
    """Install all 248 assumptions before the first propagation call."""

    state = IncrementalPropagator(network, target, None, meter)
    if (
        state.constraint_visits != 0
        or state.inferred_variables != 0
        or state.conflict_constraint is not None
        or state.enabled_switch_ids
    ):
        raise AppleW8ScratchError("fresh propagator was already consumed")
    before = state.initial_assigned_variables
    for coordinate, value in cube.assumptions:
        variable = network.key_variables[coordinate]
        if state.values[variable] != UNKNOWN:
            raise AppleW8ScratchError("key assumption overwrites an assignment")
        state.values[variable] = value
        state._enqueue_neighbors(variable)  # noqa: SLF001 - no public partial API
    state.initial_assigned_variables += len(cube.assumptions)
    if (
        state.initial_assigned_variables != before + FIXED_KEY_BITS
        or any(
            state.values[network.key_variables[coordinate]] != value
            for coordinate, value in cube.assumptions
        )
        or any(
            state.values[network.key_variables[coordinate]] != UNKNOWN
            for coordinate in cube.free_coordinates
        )
    ):
        raise AppleW8ScratchError("pre-propagation assumption install differs")
    return state


def _validate_proof_switch_ids(
    proof_switch_ids: tuple[int, ...], enabled_switch_ids: Sequence[int]
) -> None:
    _switch_ids_sha256(proof_switch_ids)
    enabled = tuple(enabled_switch_ids)
    enabled_set = set(enabled)
    if any(switch_id not in enabled_set for switch_id in proof_switch_ids):
        raise AppleW8ScratchError("proof slice uses a dormant switch")
    positions = {switch_id: index for index, switch_id in enumerate(enabled)}
    if tuple(sorted(proof_switch_ids, key=positions.__getitem__)) != proof_switch_ids:
        raise AppleW8ScratchError("proof slice order differs from activation order")


def _fresh_replay(
    network: CompiledNetwork,
    target: PublicTarget,
    cube: CubeSpec,
    original_base_status: str,
    original_terminal_status: str,
    proof_switch_ids: tuple[int, ...],
    meter: WorkMeter | None,
) -> dict[str, object]:
    replay = _new_partial_state(network, target, cube, meter)
    replay_base_status = replay.propagate()
    activated: list[int] = []

    if original_base_status == "CONFLICT":
        mode = "zero_switch_base_conflict"
        expected = "CONFLICT"
        if proof_switch_ids:
            raise AppleW8ScratchError("base conflict has dormant proof switches")
    elif original_terminal_status == "CONFLICT":
        mode = "proof_switch_slice"
        expected = "CONFLICT"
        if replay_base_status == "CONFLICT" or not proof_switch_ids:
            raise AppleW8ScratchError("switched conflict replay contract differs")
        for switch_id in proof_switch_ids:
            activated.append(switch_id)
            if replay.activate_switch(switch_id) == "CONFLICT":
                break
    else:
        mode = "full_structural_order_nonconflict"
        expected = original_terminal_status
        if replay_base_status == "CONFLICT" or proof_switch_ids:
            raise AppleW8ScratchError("nonconflict replay contract differs")
        for switch_id in STRUCTURAL_SWITCH_ORDER:
            activated.append(switch_id)
            if replay.activate_switch(switch_id) == "CONFLICT":
                break

    if replay.status != expected:
        raise AppleW8ScratchError("fresh propagation replay status differs")
    if mode == "full_structural_order_nonconflict" and tuple(activated) != (
        STRUCTURAL_SWITCH_ORDER
    ):
        raise AppleW8ScratchError("nonconflict replay did not exhaust switch order")
    if (
        mode == "proof_switch_slice"
        and tuple(activated) != proof_switch_ids[: len(activated)]
    ):
        raise AppleW8ScratchError("proof replay activation is not a slice prefix")
    return {
        "mode": mode,
        "status": replay.status,
        "base_status": replay_base_status,
        "activated_switch_count": len(activated),
        "activated_switch_ids_sha256": _switch_ids_sha256(activated),
        "conflict_constraint": replay.conflict_constraint,
        "assigned_variables": replay.assigned_variables,
        "constraint_visits": replay.constraint_visits,
        "truth_table_rows_checked": replay.truth_table_rows_checked,
    }


def _reverse_terminal_classification(
    network: CompiledNetwork,
    target: PublicTarget,
    cube: CubeSpec,
    meter: WorkMeter | None,
) -> dict[str, object]:
    """Classify the cube afresh under the exact reverse structural order."""

    state = _new_partial_state(network, target, cube, meter)
    base_status = state.propagate()
    first_conflict_switch_id: int | None = None
    if base_status != "CONFLICT":
        for switch_id in REVERSE_SWITCH_ORDER:
            if state.activate_switch(switch_id) == "CONFLICT":
                first_conflict_switch_id = switch_id
                break
    if state.status != "CONFLICT" and tuple(state.enabled_switch_ids) != (
        REVERSE_SWITCH_ORDER
    ):
        raise AppleW8ScratchError("reverse nonconflict did not exhaust switch order")
    return {
        "base_status": base_status,
        "terminal_status": state.status,
        "pruned": state.status == "CONFLICT",
        "enabled_switch_count": len(state.enabled_switch_ids),
        "first_conflict_switch_id": first_conflict_switch_id,
        "assigned_variables": state.assigned_variables,
        "constraint_visits": state.constraint_visits,
        "truth_table_rows_checked": state.truth_table_rows_checked,
    }


def propagate_cube(
    cube: CubeSpec,
    target: PublicTarget,
    network: CompiledNetwork,
    completion_audit: CompletionAudit,
    meter: WorkMeter | None = None,
) -> dict[str, object]:
    """Run one fixed exact schedule and independently replay its conclusion."""

    state = _new_partial_state(network, target, cube, meter)
    base_status = state.propagate()
    base_assigned = state.assigned_variables
    base_visits = state.constraint_visits
    first_conflict_switch_id: int | None = None

    if base_status != "CONFLICT":
        for switch_id in STRUCTURAL_SWITCH_ORDER:
            if state.activate_switch(switch_id) == "CONFLICT":
                first_conflict_switch_id = switch_id
                break

    enabled_switch_ids = tuple(state.enabled_switch_ids)
    proof_switch_ids = state.proof_switch_ids()
    _validate_proof_switch_ids(proof_switch_ids, enabled_switch_ids)
    if (
        state.status == "CONFLICT"
        and base_status != "CONFLICT"
        and not proof_switch_ids
    ):
        raise AppleW8ScratchError("switched conflict has an empty proof slice")
    if state.status != "CONFLICT" and proof_switch_ids:
        raise AppleW8ScratchError("nonconflict has proof switch identities")

    concrete_empty = not completion_audit.output_match_indices
    pruned = state.status == "CONFLICT"
    if pruned and not concrete_empty:
        raise AppleW8ScratchError("propagator pruned a concretely nonempty cube")
    if cube.kind == "truth_containing" and pruned:
        raise AppleW8ScratchError("truth-containing cube violated soundness")
    if cube.kind != "truth_containing" and (
        completion_audit.output_match_indices
        or completion_audit.truth_membership_indices
    ):
        raise AppleW8ScratchError("wrong-cube emptiness validation differs")

    replay = _fresh_replay(
        network,
        target,
        cube,
        base_status,
        state.status,
        proof_switch_ids,
        meter,
    )
    if pruned and replay["status"] != "CONFLICT":
        raise AppleW8ScratchError("prune did not survive fresh replay")
    reverse = _reverse_terminal_classification(network, target, cube, meter)
    if bool(reverse["pruned"]) != pruned:
        raise AppleW8ScratchError(
            "forward/reverse terminal CONFLICT classification differs"
        )

    fixed_mapping = _assumption_mapping(cube.assumptions)
    return {
        "kind": cube.kind,
        "role": (
            "attacker_valid_supplied_cube"
            if cube.kind == "public_output_hash"
            else "build_teacher_control"
        ),
        "teacher_derived": cube.teacher_derived,
        "free_coordinates": list(cube.free_coordinates),
        "free_coordinate_count": len(cube.free_coordinates),
        "fixed_assumption_count": len(cube.assumptions),
        "fixed_assumptions_sha256": _assumption_sha256(cube.assumptions),
        "fixed_ones": sum(fixed_mapping.values()),
        "corruption_coordinate": cube.corruption_coordinate,
        "completion_audit": {
            "candidate_count": completion_audit.candidate_count,
            "distinct_candidate_count": completion_audit.distinct_candidate_count,
            "output_match_count": len(completion_audit.output_match_indices),
            "truth_membership_count": len(completion_audit.truth_membership_indices),
            "candidate_aggregate_sha256": (completion_audit.candidate_aggregate_sha256),
            "output_aggregate_sha256": completion_audit.output_aggregate_sha256,
        },
        "concrete_domain_size": completion_audit.candidate_count,
        "concrete_domain_empty": concrete_empty,
        "base_status": base_status,
        "base_conflict_is_prune": base_status == "CONFLICT",
        "base_assigned_variables": base_assigned,
        "base_constraint_visits": base_visits,
        "terminal_status": state.status,
        "pruned": pruned,
        "first_conflict_switch_id": first_conflict_switch_id,
        "enabled_switch_count": len(enabled_switch_ids),
        "enabled_switch_ids_sha256": _switch_ids_sha256(enabled_switch_ids),
        "proof_switch_count": len(proof_switch_ids),
        "proof_switch_ids_sha256": _switch_ids_sha256(proof_switch_ids),
        "conflict_constraint": state.conflict_constraint,
        "assigned_variables": state.assigned_variables,
        "inferred_variables": state.inferred_variables,
        "constraint_visits": state.constraint_visits,
        "truth_table_rows_checked": state.truth_table_rows_checked,
        "fresh_replay": replay,
        "reverse_terminal_classification": reverse,
        "forward_reverse_conflict_class_equal": True,
        "sound_prune": pruned and concrete_empty,
    }


def _known_build_target(index: int) -> tuple[str, PublicTarget, bytes, dict[str, str]]:
    if not _is_plain_int(index) or index not in BUILD_INDICES:
        raise AppleW8ScratchError("BUILD target index differs")
    seals = {seal.index: seal for seal in BUILD_FIELD_SEALS}
    if set(seals) != set(BUILD_INDICES) or len(seals) != len(BUILD_INDICES):
        raise AppleW8ScratchError("BUILD seal inventory differs")
    seal = seals[index]
    known = make_deterministic_known_target(
        seed=BUILD_SEED, split=BUILD_SPLIT, index=index
    )
    if (
        known.target_id != seal.target_id
        or known.key_sha256 != seal.truth_key_sha256
        or known.public.digest() != seal.public_view_sha256
        or known.public.block_count != 1
        or len(known.public.counter_schedule) != 1
    ):
        raise AppleW8ScratchError("deterministic BUILD target seal differs")
    target = PublicTarget(
        counter=known.public.counter_schedule[0],
        nonce=known.public.nonce,
        block=known.public.output_blocks[0],
    )
    target.validate()
    truth_key = known._key  # noqa: SLF001 - BUILD-only teacher validation
    if (
        len(truth_key) != KEY_BITS // 8
        or _sha256(truth_key) != seal.truth_key_sha256
        or chacha20_block(truth_key, target.counter, target.nonce) != target.block
    ):
        raise AppleW8ScratchError("BUILD truth/public relation differs")
    return (
        known.target_id,
        target,
        truth_key,
        {
            "living_inverse_public_sha256": seal.public_view_sha256,
            "apple_public_sha256": public_target_sha256(target),
            "truth_key_sha256": seal.truth_key_sha256,
        },
    )


def _max_rss_bytes(raw_value: int) -> int:
    return raw_value if sys.platform == "darwin" else raw_value * 1024


def _budget_snapshot(cpu_started: float) -> tuple[float, int]:
    return (
        time.process_time() - cpu_started,
        _max_rss_bytes(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
    )


def _enforce_budget(cpu_started: float) -> None:
    cpu_seconds, peak_rss_bytes = _budget_snapshot(cpu_started)
    if cpu_seconds > CPU_BUDGET_SECONDS:
        raise AppleW8ScratchError("fixed 30-second CPU budget exceeded")
    if peak_rss_bytes > MEMORY_BUDGET_BYTES:
        raise AppleW8ScratchError("fixed 192-MiB memory budget exceeded")


def _classification(rows: Sequence[dict[str, object]]) -> dict[str, object]:
    if len(rows) != len(BUILD_INDICES) * len(CUBE_KINDS):
        raise AppleW8ScratchError("classification row coverage differs")
    by_kind = {
        kind: [row for row in rows if row["kind"] == kind] for kind in CUBE_KINDS
    }
    if any(len(kind_rows) != len(BUILD_INDICES) for kind_rows in by_kind.values()):
        raise AppleW8ScratchError("per-kind row coverage differs")
    truth_retained = sum(not bool(row["pruned"]) for row in by_kind["truth_containing"])
    corrupted_pruned = sum(
        bool(row["pruned"]) for row in by_kind["single_fixed_bit_corruption"]
    )
    public_pruned = sum(bool(row["pruned"]) for row in by_kind["public_output_hash"])
    if truth_retained != len(BUILD_INDICES):
        raise AppleW8ScratchError("truth-control soundness failed")
    if public_pruned >= 3:
        label = "STRONG_PUBLIC_SUPPLIED_CUBE_PRUNE_SIGNAL"
    elif public_pruned:
        label = "PUBLIC_SUPPLIED_CUBE_PRUNE_BREADCRUMB"
    elif corrupted_pruned:
        label = "TEACHER_CONTROL_PRUNE_ONLY"
    else:
        label = "NO_CUBE_PRUNE_SIGNAL"
    return {
        "classification": label,
        "truth_cubes_retained": truth_retained,
        "single_fixed_bit_corruption_cubes_pruned": corrupted_pruned,
        "public_output_hash_cubes_pruned": public_pruned,
        "sound_prunes_total": sum(bool(row["sound_prune"]) for row in rows),
        "strong_gate": (
            "all four truth cubes retained and at least three of four "
            "public-output-derived wrong cubes exactly pruned"
        ),
        "strong_gate_passed": public_pruned >= 3,
        "promotion_gate": (
            "all four truth cubes retained and at least one attacker-valid "
            "public-output-derived supplied cube exactly pruned"
        ),
        "promotion_gate_passed": public_pruned >= 1,
        "claim_boundary": (
            "an exact conflict discards one supplied 2^8 domain; it neither "
            "generates that domain nor recovers any key bit"
        ),
    }


def run_screen() -> dict[str, object]:
    started_at = datetime.now(UTC).isoformat()
    wall_started = time.monotonic()
    cpu_started = time.process_time()
    usage_before = resource.getrusage(resource.RUSAGE_SELF)
    meter = WorkMeter()
    target_rows: list[dict[str, object]] = []
    flat_cube_rows: list[dict[str, object]] = []
    public_hashes: set[str] = set()
    truth_hashes: set[str] = set()

    for index in BUILD_INDICES:
        target_id, target, truth_key, seals = _known_build_target(index)
        meter.concrete_block_evaluations += 1
        if seals["apple_public_sha256"] in public_hashes:
            raise AppleW8ScratchError("duplicate BUILD public target")
        if seals["truth_key_sha256"] in truth_hashes:
            raise AppleW8ScratchError("duplicate BUILD truth key")
        public_hashes.add(seals["apple_public_sha256"])
        truth_hashes.add(seals["truth_key_sha256"])

        cubes = construct_cubes(target, truth_key)
        if tuple(cube.kind for cube in cubes) != CUBE_KINDS:
            raise AppleW8ScratchError("cube construction order differs")
        if len({cube.free_coordinates for cube in cubes}) != 1:
            raise AppleW8ScratchError("within-target free coordinates differ")

        # Concrete enumeration shares no abstract-network state or helper.
        audits = {
            cube.kind: enumerate_cube(cube, target, truth_key, meter) for cube in cubes
        }
        network = compile_network(target, meter)
        cube_rows = [
            propagate_cube(cube, target, network, audits[cube.kind], meter)
            for cube in cubes
        ]
        flat_cube_rows.extend(cube_rows)
        target_rows.append(
            {
                "index": index,
                "target_id": target_id,
                "counter": target.counter,
                "nonce_hex": target.nonce.hex(),
                "output_hex": target.block.hex(),
                **seals,
                "public_bytes_sha256": _sha256(_public_bytes(target)),
                "free_coordinates": list(cubes[0].free_coordinates),
                "free_coordinate_selection_rule": (
                    "eight minimum SHA256(schema,public-target,coordinate) "
                    "digests; canonical coordinate order"
                ),
                "cubes": cube_rows,
            }
        )
        del network
        gc.collect()
        _enforce_budget(cpu_started)

    if len(target_rows) != 4 or len(flat_cube_rows) != 12:
        raise AppleW8ScratchError("four-target screen coverage differs")
    if len(public_hashes) != 4 or len(truth_hashes) != 4:
        raise AppleW8ScratchError("BUILD target uniqueness differs")

    decision = _classification(flat_cube_rows)
    cpu_seconds, peak_rss_bytes = _budget_snapshot(cpu_started)
    _enforce_budget(cpu_started)
    usage_after = resource.getrusage(resource.RUSAGE_SELF)
    wall_seconds = time.monotonic() - wall_started
    source_path = Path(__file__).resolve()

    scientific: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "scope": "BUILD_ONLY_STAGE_A_SCRATCH",
        "hypothesis": (
            "exact public-output-rooted carry propagation can safely reject "
            "whole supplied W8 key domains non-enumeratively, while this screen "
            "uses exhaustive enumeration only as an independent BUILD validator"
        ),
        "attacker_boundary": {
            "primitive": "RFC 8439 ChaCha20 block, 20 rounds",
            "unknown_key_bits_in_base_problem": 256,
            "public_input": (
                "constants, one counter, one 96-bit nonce, one 512-bit output"
            ),
            "tested_object": "supplied cube with 248 fixed and 8 free key bits",
            "candidate_generation_claimed": False,
            "key_recovery_claimed": False,
            "key_bits_recovered": 0,
            "development_targets": 0,
            "fresh_targets": 0,
            "page_calls": 0,
            "external_solver_calls": 0,
            "boolean_search_decisions": 0,
            "network_access": False,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "filesystem_writes": 0,
            "mps_or_gpu": False,
            "truth_role": (
                "consumed BUILD teacher only for one soundness cube, one "
                "one-bit sensitivity cube, and post-construction validation"
            ),
            "public_output_hash_cube_teacher_bytes_read_during_construction": False,
        },
        "mechanism": {
            "source": "apple_view_6 exact in-process truth-table propagator",
            "base_carry_depth": BASE_CARRY_DEPTH,
            "dormant_c31_switches": ADDITIONS_PER_BLOCK,
            "fixed_switch_order": "addition identity ascending 0..335",
            "fixed_switch_order_sha256": _switch_ids_sha256(STRUCTURAL_SWITCH_ORDER),
            "reverse_classification_order": "addition identity descending 335..0",
            "reverse_classification_order_sha256": _switch_ids_sha256(
                REVERSE_SWITCH_ORDER
            ),
            "partial_assignment_timing": (
                "all 248 key assumptions installed on a fresh propagator before "
                "its first propagate call"
            ),
            "base_conflict_certificate": "fresh zero-switch replay",
            "switched_conflict_certificate": (
                "reason-DAG proof_switch_ids replayed on a fresh propagator"
            ),
            "nonconflict_control": (
                "full fixed switch order replayed on a fresh propagator"
            ),
            "concrete_oracle": (
                "independent enumeration of all 256 completions with chacha20_block"
            ),
        },
        "config": {
            "build_seed": BUILD_SEED,
            "build_split": BUILD_SPLIT,
            "build_indices": list(BUILD_INDICES),
            "cube_width": CUBE_WIDTH,
            "fixed_key_bits_per_cube": FIXED_KEY_BITS,
            "completions_per_cube": COMPLETIONS_PER_CUBE,
            "cube_kinds": list(CUBE_KINDS),
            "cpu_budget_seconds": CPU_BUDGET_SECONDS,
            "memory_budget_bytes": MEMORY_BUDGET_BYTES,
        },
        "targets": target_rows,
        "decision": decision,
    }
    scientific_sha256 = _sha256(_canonical_bytes(scientific))
    result = {
        **scientific,
        "recorded_at": started_at,
        "completed_at": datetime.now(UTC).isoformat(),
        "source": {
            "screen_path": str(source_path.relative_to(LAB_ROOT)),
            "screen_bytes": source_path.stat().st_size,
            "screen_sha256": _sha256(source_path.read_bytes()),
            "apple_source_path": str(APPLE_SOURCE.relative_to(LAB_ROOT)),
            "apple_source_bytes": APPLE_SOURCE.stat().st_size,
            "apple_source_sha256": _sha256(APPLE_SOURCE.read_bytes()),
        },
        "resources": {
            "cpu_budget_seconds": CPU_BUDGET_SECONDS,
            "memory_budget_bytes": MEMORY_BUDGET_BYTES,
            "budget_passed": (
                cpu_seconds <= CPU_BUDGET_SECONDS
                and peak_rss_bytes <= MEMORY_BUDGET_BYTES
            ),
            "wall_seconds": wall_seconds,
            "cpu_seconds": cpu_seconds,
            "process_peak_rss_bytes": peak_rss_bytes,
            "minor_page_faults_delta": (usage_after.ru_minflt - usage_before.ru_minflt),
            "major_page_faults_delta": (usage_after.ru_majflt - usage_before.ru_majflt),
            **asdict(meter),
            "targets": len(target_rows),
            "cubes": len(flat_cube_rows),
            "cube_completion_evaluations": (len(flat_cube_rows) * COMPLETIONS_PER_CUBE),
            "cpu_processes": 1,
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
        "reproducibility": {
            "scientific_payload_sha256": scientific_sha256,
            "canonical_json": "UTF-8; sort_keys; separators comma/colon; no NaN",
            "dynamic_timestamps_resources_and_source_hashes_excluded": True,
        },
    }
    if not result["resources"]["budget_passed"]:  # type: ignore[index]
        raise AppleW8ScratchError("final resource budget differs")
    return result


def main(argv: Sequence[str] | None = None) -> int:
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    if arguments:
        raise AppleW8ScratchError("this fixed scratch accepts no arguments")
    sys.stdout.write(_canonical_bytes(run_screen()).decode("utf-8") + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
