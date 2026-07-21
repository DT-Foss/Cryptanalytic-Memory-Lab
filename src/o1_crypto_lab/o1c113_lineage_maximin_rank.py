"""Zero-solver lineage maximin ranking over the sealed Page-23 registry.

The module only consumes public, immutable O1C-0110 artifacts.  It rehydrates
the chronological 23-lineage registry, evaluates complete ChaCha forward
assignments, and scores each lineage by its weakest standardized clause
agreement.  It deliberately contains no reveal, truth-source, solver, or
native-probe integration.
"""

from __future__ import annotations

import hashlib
import json
import math
import stat
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, Sequence, cast

import numpy as np

from . import o1c102_page19_causal_rollover_prepare as _o1c102
from . import o1c104_page20_causal_rollover_prepare as _o1c104
from . import o1c108_page22_type_safe_causal_rollover_prepare as _o1c108
from . import o1c110_page23_type_safe_causal_rollover_prepare as _o1c110
from .causal_attic_v1 import canonical_json_bytes, parse_self_scoping_vault
from .full256_forward_assignment import (
    INTERNAL_FIRST_VARIABLE,
    Full256ForwardReadPlan,
    compile_full256_forward_read_plan,
)
from .full256_multiblock_cnf import (
    BLOCK_VARIABLE_STRIDE,
    SHARED_KEY_VARIABLE_COUNT,
    SINGLE_BLOCK_VARIABLE_COUNT,
    multiblock_variable_count,
    remap_full256_variable,
)
from .living_inverse import PublicTargetView
from .threshold_no_good_vault_v1 import (
    O1C66_VAULT_CAPS,
    ThresholdNoGoodClause,
    ThresholdNoGoodVault,
    ThresholdNoGoodVaultIdentity,
    parse_threshold_no_good_vault,
)


ATTEMPT_ID = "O1C-0113"
BLOCK_COUNT = 8
LINEAGE_COUNT = 23
DECOY_COUNT = 4_096
PREFIXES = (1, 2, 4, 8, 16, 23)

PRIMARY_CONTROL = "primary"
KEY_ROTATED_CONTROL = "key_rotated"
BLOCK_ROTATED_CONTROL = "block_rotated"
CONTROLS = (PRIMARY_CONTROL, KEY_ROTATED_CONTROL, BLOCK_ROTATED_CONTROL)

PAGE23_BUNDLE_RELATIVE = Path(
    "research/o1c110_page23_type_safe_causal_rollover_seed_20260721"
)

NATIVE_CLAUSE_COUNT = 3_136
NATIVE_OCCURRENCE_COUNT = 3_146
NATIVE_DUPLICATE_OCCURRENCE_COUNT = 10
DERIVED_CLAUSE_COUNT = 290
REGISTRY_CLAUSE_COUNT = _o1c110.LOGICAL_KNOWN_CLAUSE_COUNT
REGISTRY_LITERAL_COUNT = _o1c110.LOGICAL_KNOWN_LITERAL_COUNT
OBSERVED_VARIABLE_COUNT = 2_981
OBSERVED_KEY_VARIABLE_COUNT = 255
OBSERVED_INTERNAL_VARIABLE_COUNT = 2_726

NATIVE_LINEAGE_CLAUSE_COUNTS = (
    202,
    311,
    0,
    37,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    257,
    23,
    202,
    259,
    260,
    261,
    262,
    264,
    265,
    266,
    267,
)
DERIVED_LINEAGE_CLAUSE_COUNTS = (
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    _o1c102.DERIVED_CLOSURE_CLAUSE_COUNT,
    _o1c104.NEW_DERIVED_CLOSURE_CLAUSE_COUNT,
    _o1c108.DERIVED_CLOSURE_CLAUSE_COUNT,
    _o1c110.DERIVED_CLOSURE_CLAUSE_COUNT,
)
LINEAGE_CLAUSE_COUNTS = tuple(
    native + derived
    for native, derived in zip(
        NATIVE_LINEAGE_CLAUSE_COUNTS,
        DERIVED_LINEAGE_CLAUSE_COUNTS,
        strict=True,
    )
)

_CONTROL_ALIASES = MappingProxyType(
    {
        PRIMARY_CONTROL: PRIMARY_CONTROL,
        KEY_ROTATED_CONTROL: KEY_ROTATED_CONTROL,
        "key_literal_rotated": KEY_ROTATED_CONTROL,
        BLOCK_ROTATED_CONTROL: BLOCK_ROTATED_CONTROL,
        "internal_block_rotated": BLOCK_ROTATED_CONTROL,
    }
)
_SCORE_CLAUSE_BATCH = 16

Clause = ThresholdNoGoodClause


class O1C113RankError(ValueError):
    """A registry seal, transform, forward assignment, or rank input differs."""


@dataclass(frozen=True)
class RegistryCensus:
    lineage_count: int
    empty_lineage_count: int
    native_clause_count: int
    native_occurrence_count: int
    duplicate_native_occurrence_count: int
    derived_clause_count: int
    clause_count: int
    literal_count: int
    observed_variable_count: int
    native_lineage_clause_counts: tuple[int, ...]
    derived_lineage_clause_counts: tuple[int, ...]
    lineage_clause_counts: tuple[int, ...]

    def describe(self) -> dict[str, object]:
        return {
            "lineage_count": self.lineage_count,
            "empty_lineage_count": self.empty_lineage_count,
            "native_clause_count": self.native_clause_count,
            "native_occurrence_count": self.native_occurrence_count,
            "duplicate_native_occurrence_count": (
                self.duplicate_native_occurrence_count
            ),
            "derived_clause_count": self.derived_clause_count,
            "clause_count": self.clause_count,
            "literal_count": self.literal_count,
            "observed_variable_count": self.observed_variable_count,
            "native_lineage_clause_counts": list(
                self.native_lineage_clause_counts
            ),
            "derived_lineage_clause_counts": list(
                self.derived_lineage_clause_counts
            ),
            "lineage_clause_counts": list(self.lineage_clause_counts),
        }


@dataclass(frozen=True)
class Registry:
    """Chronological Page-23 clauses and their immutable census."""

    lineages: tuple[tuple[Clause, ...], ...]
    ordered_clauses: tuple[Clause, ...]
    observed_variables: tuple[int, ...]
    census: RegistryCensus
    native_lineages: tuple[tuple[Clause, ...], ...]
    derived_lineages: tuple[tuple[Clause, ...], ...]
    identity: ThresholdNoGoodVaultIdentity | None = None
    receipt_sha256: str | None = None
    inventory_sha256: str | None = None

    def __post_init__(self) -> None:
        observed_set = set(self.observed_variables)
        if (
            not self.lineages
            or any(not isinstance(lineage, tuple) for lineage in self.lineages)
            or any(
                not isinstance(clause, Clause)
                for lineage in self.lineages
                for clause in lineage
            )
            or tuple(clause for lineage in self.lineages for clause in lineage)
            != self.ordered_clauses
            or tuple(sorted(set(self.observed_variables))) != self.observed_variables
            or any(
                abs(literal) not in observed_set
                for clause in self.ordered_clauses
                for literal in clause.literals
            )
            or len(self.lineages) != self.census.lineage_count
            or len(self.ordered_clauses) != self.census.clause_count
            or sum(clause.literal_count for clause in self.ordered_clauses)
            != self.census.literal_count
            or len(self.observed_variables) != self.census.observed_variable_count
            or tuple(map(len, self.lineages)) != self.census.lineage_clause_counts
            or len(self.native_lineages) != len(self.lineages)
            or len(self.derived_lineages) != len(self.lineages)
            or any(
                (*native, *derived) != combined
                for native, derived, combined in zip(
                    self.native_lineages,
                    self.derived_lineages,
                    self.lineages,
                    strict=True,
                )
            )
        ):
            raise O1C113RankError("registry structure differs")


@dataclass(frozen=True, eq=False)
class PackedAssignments:
    """Candidate spins packed little-bit-first over a sorted variable scope."""

    variables: tuple[int, ...]
    words: np.ndarray

    def __post_init__(self) -> None:
        words = np.asarray(self.words)
        expected_words = (len(self.variables) + 63) // 64
        if (
            not self.variables
            or tuple(sorted(set(self.variables))) != self.variables
            or any(
                isinstance(variable, bool)
                or not isinstance(variable, int)
                or variable <= 0
                for variable in self.variables
            )
            or words.ndim != 2
            or words.shape[0] < 1
            or words.shape[1] != expected_words
            or words.dtype != np.dtype(np.uint64)
        ):
            raise O1C113RankError("packed assignment shape differs")
        canonical = np.ascontiguousarray(words, dtype=np.uint64).copy()
        trailing = len(self.variables) % 64
        if trailing and np.any(canonical[:, -1] >> np.uint64(trailing)):
            raise O1C113RankError("packed assignment padding differs")
        canonical.flags.writeable = False
        object.__setattr__(self, "words", canonical)

    @property
    def candidate_count(self) -> int:
        return int(self.words.shape[0])


@dataclass(frozen=True)
class ForwardRuntime:
    required_globals: tuple[int, ...]
    local_variables_by_block: tuple[tuple[int, ...], ...]
    plans: tuple[Full256ForwardReadPlan | None, ...]
    semantic_sha256: str
    block_count: int = BLOCK_COUNT


@dataclass(frozen=True)
class ConservativeRank:
    value: float
    rank: int
    rank_min: int
    rank_max: int
    rank_fraction: float
    strictly_better: int
    tied: int

    def describe(self) -> dict[str, int | float]:
        return {
            "value": self.value,
            "rank": self.rank,
            "rank_min": self.rank_min,
            "rank_max": self.rank_max,
            "rank_fraction": self.rank_fraction,
            "strictly_better": self.strictly_better,
            "tied": self.tied,
        }


@dataclass(frozen=True, eq=False)
class TruthAgainstDecoys:
    decoy_midranks: np.ndarray
    truth_lineage_ranks: np.ndarray
    decoy_prefix_quantiles: Mapping[int, np.ndarray]
    truth_prefix_quantiles: Mapping[int, float]
    prefix_ranks: Mapping[int, ConservativeRank]

    def describe(self) -> dict[str, object]:
        return {
            "truth_lineage_ranks": self.truth_lineage_ranks.tolist(),
            "prefixes": {
                str(prefix): {
                    "truth_rank_product_quantile": self.truth_prefix_quantiles[
                        prefix
                    ],
                    **self.prefix_ranks[prefix].describe(),
                }
                for prefix in self.prefix_ranks
            },
        }


def _control(value: str) -> str:
    if not isinstance(value, str) or value not in _CONTROL_ALIASES:
        raise O1C113RankError("lineage control differs")
    return _CONTROL_ALIASES[value]


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        resolved = path.resolve(strict=True)
        payload = path.read_bytes()
    except OSError as exc:
        raise O1C113RankError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise O1C113RankError(f"{label} is not a regular file")
    if resolved != path.resolve():
        raise O1C113RankError(f"{label} path differs")
    return payload


def _sealed_payload(path: Path, *, size: int, sha256: str, label: str) -> bytes:
    payload = _read_regular(path, label)
    if len(payload) != size or hashlib.sha256(payload).hexdigest() != sha256:
        raise O1C113RankError(f"{label} seal differs")
    return payload


def _json_mapping(payload: bytes, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise O1C113RankError(f"{label} JSON differs") from exc
    if not isinstance(value, dict) or canonical_json_bytes(value) != payload:
        raise O1C113RankError(f"{label} canonical JSON differs")
    return cast(Mapping[str, object], value)


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise O1C113RankError(f"{label} differs")
    return cast(Mapping[str, object], value)


def _sequence(value: object, label: str) -> Sequence[object]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise O1C113RankError(f"{label} differs")
    return cast(Sequence[object], value)


def _parse_vault(
    payload: bytes,
    *,
    observed_variables: tuple[int, ...] | None,
    label: str,
) -> ThresholdNoGoodVault:
    try:
        if observed_variables is None:
            return parse_self_scoping_vault(payload, caps=O1C66_VAULT_CAPS)
        return parse_threshold_no_good_vault(
            payload,
            observed_variables=observed_variables,
            caps=O1C66_VAULT_CAPS,
        )
    except ValueError as exc:
        raise O1C113RankError(f"{label} vault differs") from exc


def _generic_census(
    lineages: tuple[tuple[Clause, ...], ...],
    observed_variables: tuple[int, ...],
) -> RegistryCensus:
    counts = tuple(map(len, lineages))
    literal_count = sum(
        clause.literal_count for lineage in lineages for clause in lineage
    )
    zeros = (0,) * len(lineages)
    return RegistryCensus(
        lineage_count=len(lineages),
        empty_lineage_count=sum(count == 0 for count in counts),
        native_clause_count=sum(counts),
        native_occurrence_count=sum(counts),
        duplicate_native_occurrence_count=0,
        derived_clause_count=0,
        clause_count=sum(counts),
        literal_count=literal_count,
        observed_variable_count=len(observed_variables),
        native_lineage_clause_counts=counts,
        derived_lineage_clause_counts=zeros,
        lineage_clause_counts=counts,
    )


def registry_from_lineages(
    lineages: Sequence[Sequence[Clause]],
) -> Registry:
    """Build an unsealed registry for deterministic unit-scale scoring."""

    normalized = tuple(tuple(lineage) for lineage in lineages)
    if not normalized or any(
        not isinstance(clause, Clause) for lineage in normalized for clause in lineage
    ):
        raise O1C113RankError("synthetic registry lineages differ")
    ordered = tuple(clause for lineage in normalized for clause in lineage)
    if len(set(ordered)) != len(ordered):
        raise O1C113RankError("synthetic registry contains duplicate clauses")
    observed = tuple(
        sorted({abs(literal) for clause in ordered for literal in clause.literals})
    )
    if not observed:
        raise O1C113RankError("synthetic registry has no observed variables")
    empty = tuple(() for _ in normalized)
    return Registry(
        lineages=normalized,
        ordered_clauses=ordered,
        observed_variables=observed,
        census=_generic_census(normalized, observed),
        native_lineages=normalized,
        derived_lineages=empty,
    )


def load_page23_registry(root: str | Path) -> Registry:
    """Load and independently validate the exact chronological Page-23 registry."""

    try:
        base = Path(root).resolve(strict=True)
    except OSError as exc:
        raise O1C113RankError("lab root is unreadable") from exc
    if not base.is_dir():
        raise O1C113RankError("lab root is not a directory")
    bundle108 = base / _o1c110.DEFAULT_O1C108_BUNDLE_RELATIVE
    bundle110 = base / PAGE23_BUNDLE_RELATIVE

    residency_payload = _sealed_payload(
        bundle110 / _o1c110.RESIDENCY_NAME,
        size=_o1c110.RESIDENCY_BYTES,
        sha256=_o1c110.RESIDENCY_SHA256,
        label="Page-23 residency",
    )
    receipt_payload = _sealed_payload(
        bundle110 / _o1c110.DERIVED_RECEIPT_NAME,
        size=_o1c110.DERIVED_RECEIPT_BYTES,
        sha256=_o1c110.DERIVED_RECEIPT_SHA256,
        label="Page-23 resolution receipt",
    )
    residency = _json_mapping(residency_payload, "Page-23 residency")
    receipt = _json_mapping(receipt_payload, "Page-23 resolution receipt")
    if receipt.get("schema") != _o1c110.DERIVED_RECEIPT_SCHEMA:
        raise O1C113RankError("Page-23 resolution receipt schema differs")

    native_paths = tuple(base / relative for relative in _o1c108.CHUNK_SOURCE_RELATIVES)
    native_paths += (
        bundle108 / _o1c108.NEW_CHUNK_NAME,
        bundle110 / _o1c110.NEW_CHUNK_NAME,
    )
    emitted = _mapping(residency.get("emitted_causal_attic"), "emitted attic")
    chunk_rows = tuple(_sequence(emitted.get("chunks"), "emitted attic chunks"))
    if len(native_paths) != LINEAGE_COUNT or len(chunk_rows) != LINEAGE_COUNT:
        raise O1C113RankError("native lineage inventory differs")

    native_lineages: list[tuple[Clause, ...]] = []
    observed: tuple[int, ...] | None = None
    identity: ThresholdNoGoodVaultIdentity | None = None
    seen: set[bytes] = set()
    for index, (path, row_value) in enumerate(
        zip(native_paths, chunk_rows, strict=True)
    ):
        payload = _read_regular(path, f"native lineage {index + 1}")
        vault = _parse_vault(
            payload,
            observed_variables=observed,
            label=f"native lineage {index + 1}",
        )
        if observed is None:
            observed = vault.observed_variables
            identity = vault.identity
        if vault.observed_variables != observed or vault.identity != identity:
            raise O1C113RankError("native lineage identity differs")
        row = _mapping(row_value, f"native lineage row {index + 1}")
        if row.get("chunk_index") != index or any(
            row.get(field) != value for field, value in vault.describe().items()
        ):
            raise O1C113RankError("native lineage seal differs")
        novel: list[Clause] = []
        for clause in vault.clauses:
            if clause.serialized not in seen:
                seen.add(clause.serialized)
                novel.append(clause)
        native_lineages.append(tuple(novel))
    if observed is None or identity is None:
        raise O1C113RankError("native observed scope differs")

    derived_specs = (
        (
            19,
            _o1c110.INHERITED_DERIVED_CLOSURE_NAME,
            _o1c102.DERIVED_CLOSURE_BYTES,
            _o1c102.DERIVED_CLOSURE_SHA256,
        ),
        (
            20,
            _o1c110.O1C104_DERIVED_CLOSURE_NAME,
            _o1c104.NEW_DERIVED_CLOSURE_BYTES,
            _o1c104.NEW_DERIVED_CLOSURE_SHA256,
        ),
        (
            21,
            _o1c110.O1C108_DERIVED_CLOSURE_NAME,
            _o1c108.DERIVED_CLOSURE_BYTES,
            _o1c108.DERIVED_CLOSURE_SHA256,
        ),
        (
            22,
            _o1c110.DERIVED_CLOSURE_NAME,
            _o1c110.DERIVED_CLOSURE_BYTES,
            _o1c110.DERIVED_CLOSURE_SHA256,
        ),
    )
    derived_lineages: list[tuple[Clause, ...]] = [() for _ in range(LINEAGE_COUNT)]
    for lineage_index, name, size, digest in derived_specs:
        payload = _sealed_payload(
            bundle110 / name,
            size=size,
            sha256=digest,
            label=f"derived lineage {lineage_index + 1}",
        )
        vault = _parse_vault(
            payload,
            observed_variables=observed,
            label=f"derived lineage {lineage_index + 1}",
        )
        if vault.identity != identity:
            raise O1C113RankError("derived lineage identity differs")
        derived_lineages[lineage_index] = vault.clauses

    native_tuple = tuple(native_lineages)
    derived_tuple = tuple(derived_lineages)
    lineages = tuple(
        (*native, *derived)
        for native, derived in zip(native_tuple, derived_tuple, strict=True)
    )
    ordered = tuple(clause for lineage in lineages for clause in lineage)
    logical = _mapping(receipt.get("logical_known_registry"), "logical registry")
    combined = _mapping(logical.get("combined"), "combined logical registry")
    inventory = tuple(
        cast(Sequence[str], _sequence(combined.get("clause_sha256"), "clause SHA order"))
    )
    actual_inventory = tuple(clause.sha256 for clause in ordered)
    inventory_sha = hashlib.sha256(
        canonical_json_bytes(list(actual_inventory))
    ).hexdigest()
    logical_vault = ThresholdNoGoodVault(identity, observed, ordered)
    encoding = _mapping(combined.get("encoding_only"), "logical registry encoding")
    if (
        tuple(map(len, native_tuple)) != NATIVE_LINEAGE_CLAUSE_COUNTS
        or tuple(map(len, derived_tuple)) != DERIVED_LINEAGE_CLAUSE_COUNTS
        or tuple(map(len, lineages)) != LINEAGE_CLAUSE_COUNTS
        or len(observed) != OBSERVED_VARIABLE_COUNT
        or sum(variable <= SHARED_KEY_VARIABLE_COUNT for variable in observed)
        != OBSERVED_KEY_VARIABLE_COUNT
        or sum(
            variable > SHARED_KEY_VARIABLE_COUNT
            and _global_block_and_local(variable)[1] >= INTERNAL_FIRST_VARIABLE
            for variable in observed
        )
        != OBSERVED_INTERNAL_VARIABLE_COUNT
        or any(
            variable > SHARED_KEY_VARIABLE_COUNT
            and _global_block_and_local(variable)[1] < INTERNAL_FIRST_VARIABLE
            for variable in observed
        )
        or emitted.get("occurrence_count") != NATIVE_OCCURRENCE_COUNT
        or emitted.get("duplicate_occurrence_count")
        != NATIVE_DUPLICATE_OCCURRENCE_COUNT
        or actual_inventory != inventory
        or len(set(actual_inventory)) != REGISTRY_CLAUSE_COUNT
        or inventory_sha != _o1c110.LOGICAL_KNOWN_INVENTORY_SHA256
        or combined.get("inventory_sha256") != inventory_sha
        or combined.get("clause_count") != REGISTRY_CLAUSE_COUNT
        or logical_vault.clause_count != REGISTRY_CLAUSE_COUNT
        or logical_vault.literal_count != REGISTRY_LITERAL_COUNT
        or logical_vault.serialized_bytes != _o1c110.LOGICAL_KNOWN_SERIALIZED_BYTES
        or logical_vault.sha256 != _o1c110.LOGICAL_KNOWN_SHA256
        or logical_vault.clause_aggregate_sha256
        != _o1c110.LOGICAL_KNOWN_AGGREGATE_SHA256
        or encoding.get("sha256") != logical_vault.sha256
    ):
        raise O1C113RankError("Page-23 chronological registry seal differs")

    census = RegistryCensus(
        lineage_count=LINEAGE_COUNT,
        empty_lineage_count=sum(count == 0 for count in LINEAGE_CLAUSE_COUNTS),
        native_clause_count=NATIVE_CLAUSE_COUNT,
        native_occurrence_count=NATIVE_OCCURRENCE_COUNT,
        duplicate_native_occurrence_count=NATIVE_DUPLICATE_OCCURRENCE_COUNT,
        derived_clause_count=DERIVED_CLAUSE_COUNT,
        clause_count=REGISTRY_CLAUSE_COUNT,
        literal_count=REGISTRY_LITERAL_COUNT,
        observed_variable_count=OBSERVED_VARIABLE_COUNT,
        native_lineage_clause_counts=NATIVE_LINEAGE_CLAUSE_COUNTS,
        derived_lineage_clause_counts=DERIVED_LINEAGE_CLAUSE_COUNTS,
        lineage_clause_counts=LINEAGE_CLAUSE_COUNTS,
    )
    return Registry(
        lineages=lineages,
        ordered_clauses=ordered,
        observed_variables=observed,
        census=census,
        native_lineages=native_tuple,
        derived_lineages=derived_tuple,
        identity=identity,
        receipt_sha256=_o1c110.DERIVED_RECEIPT_SHA256,
        inventory_sha256=inventory_sha,
    )


def _global_block_and_local(variable: int) -> tuple[int, int]:
    if (
        isinstance(variable, bool)
        or not isinstance(variable, int)
        or not SHARED_KEY_VARIABLE_COUNT < variable <= multiblock_variable_count(
            BLOCK_COUNT
        )
    ):
        raise O1C113RankError("multiblock global variable differs")
    block_index = (variable - (SHARED_KEY_VARIABLE_COUNT + 1)) // (
        BLOCK_VARIABLE_STRIDE
    )
    local = variable - block_index * BLOCK_VARIABLE_STRIDE
    if not 0 <= block_index < BLOCK_COUNT or not (
        SHARED_KEY_VARIABLE_COUNT < local <= SINGLE_BLOCK_VARIABLE_COUNT
    ):
        raise O1C113RankError("multiblock inverse remap differs")
    return block_index, local


def transform_variable(variable: int, control: str = PRIMARY_CONTROL) -> int:
    """Apply one frozen control permutation to an unsigned global variable."""

    selected = _control(control)
    if isinstance(variable, bool) or not isinstance(variable, int) or variable <= 0:
        raise O1C113RankError("control variable differs")
    if selected == PRIMARY_CONTROL:
        return variable
    if selected == KEY_ROTATED_CONTROL:
        if variable <= SHARED_KEY_VARIABLE_COUNT:
            return variable % SHARED_KEY_VARIABLE_COUNT + 1
        return variable
    if variable <= SHARED_KEY_VARIABLE_COUNT:
        return variable
    block_index, local = _global_block_and_local(variable)
    if local < INTERNAL_FIRST_VARIABLE:
        return variable
    return remap_full256_variable(local, (block_index + 1) % BLOCK_COUNT)


def transform_literal(literal: int, control: str = PRIMARY_CONTROL) -> int:
    if isinstance(literal, bool) or not isinstance(literal, int) or literal == 0:
        raise O1C113RankError("control literal differs")
    variable = transform_variable(abs(literal), control)
    return variable if literal > 0 else -variable


def transform_clause(clause: Clause, control: str = PRIMARY_CONTROL) -> Clause:
    """Return one clause under the frozen key or internal-block control."""

    if not isinstance(clause, Clause):
        raise O1C113RankError("control clause differs")
    literals = tuple(
        sorted(
            (transform_literal(literal, control) for literal in clause.literals),
            key=abs,
        )
    )
    try:
        return Clause(literals)
    except ValueError as exc:
        raise O1C113RankError("transformed clause differs") from exc


def required_forward_variables(
    registry: Registry, control: str = PRIMARY_CONTROL
) -> tuple[int, ...]:
    """Return the exact sorted global variable scope needed by one arm."""

    if not isinstance(registry, Registry):
        raise O1C113RankError("required-variable registry differs")
    selected = _control(control)
    return tuple(
        sorted(
            {
                transform_variable(variable, selected)
                for variable in registry.observed_variables
            }
        )
    )


def build_forward_runtime(
    semantic_map: str | Path | Mapping[str, object],
    required_globals: Sequence[int],
) -> ForwardRuntime:
    """Compile eight exact single-block readers for a global variable scope."""

    raw_requested = tuple(required_globals)
    requested = tuple(sorted(set(raw_requested)))
    if not requested or len(requested) != len(raw_requested):
        raise O1C113RankError("forward runtime required variables differ")
    local_by_block: list[list[int]] = [[] for _ in range(BLOCK_COUNT)]
    for variable in requested:
        if (
            isinstance(variable, bool)
            or not isinstance(variable, int)
            or not 1 <= variable <= multiblock_variable_count(BLOCK_COUNT)
        ):
            raise O1C113RankError("forward runtime global variable differs")
        if variable <= SHARED_KEY_VARIABLE_COUNT:
            local_by_block[0].append(variable)
        else:
            block_index, local = _global_block_and_local(variable)
            local_by_block[block_index].append(local)
    plans: list[Full256ForwardReadPlan | None] = []
    semantic_hashes: set[str] = set()
    try:
        for variables in local_by_block:
            plan = (
                compile_full256_forward_read_plan(semantic_map, tuple(variables))
                if variables
                else None
            )
            plans.append(plan)
            if plan is not None:
                semantic_hashes.add(plan.semantic_sha256)
    except ValueError as exc:
        raise O1C113RankError("forward runtime compilation differs") from exc
    if len(semantic_hashes) != 1:
        raise O1C113RankError("forward runtime semantic identity differs")
    return ForwardRuntime(
        required_globals=requested,
        local_variables_by_block=tuple(tuple(values) for values in local_by_block),
        plans=tuple(plans),
        semantic_sha256=next(iter(semantic_hashes)),
    )


def evaluate_candidate_assignment(
    runtime: ForwardRuntime,
    key: bytes,
    public: PublicTargetView,
) -> dict[int, int]:
    """Evaluate one complete requested global assignment without solving."""

    if not isinstance(runtime, ForwardRuntime):
        raise O1C113RankError("forward runtime differs")
    try:
        public.validate()
    except ValueError as exc:
        raise O1C113RankError("public target differs") from exc
    if public.block_count != runtime.block_count:
        raise O1C113RankError("public target block count differs")
    global_assignment: dict[int, int] = {}
    try:
        for block_index, plan in enumerate(runtime.plans):
            if plan is None:
                continue
            local = plan.evaluate(
                key=key,
                counter=public.counter_schedule[block_index],
                nonce=public.nonce,
            )
            for variable, spin in local.items():
                global_variable = remap_full256_variable(variable, block_index)
                previous = global_assignment.setdefault(global_variable, spin)
                if previous != spin:
                    raise O1C113RankError("shared-key forward spin differs")
    except ValueError as exc:
        if isinstance(exc, O1C113RankError):
            raise
        raise O1C113RankError("candidate forward assignment differs") from exc
    if set(global_assignment) != set(runtime.required_globals) or any(
        spin not in (-1, 1) for spin in global_assignment.values()
    ):
        raise O1C113RankError("candidate forward assignment is incomplete")
    return {variable: global_assignment[variable] for variable in runtime.required_globals}


def _pack_boolean_matrix(values: np.ndarray) -> np.ndarray:
    matrix = np.asarray(values, dtype=np.uint8)
    if matrix.ndim != 2 or matrix.shape[0] < 1 or matrix.shape[1] < 1:
        raise O1C113RankError("boolean packing matrix differs")
    packed = np.packbits(matrix, axis=1, bitorder="little")
    padding = (-packed.shape[1]) % 8
    if padding:
        packed = np.pad(packed, ((0, 0), (0, padding)), mode="constant")
    return np.ascontiguousarray(packed).view(np.uint64)


def pack_assignments(
    assignments: Sequence[Mapping[int, int]],
    variables: Sequence[int] | None = None,
) -> PackedAssignments:
    """Pack complete mapping assignments into the scorer's canonical layout."""

    rows = tuple(assignments)
    if not rows or any(not isinstance(row, Mapping) for row in rows):
        raise O1C113RankError("assignment rows differ")
    raw_scope = tuple(rows[0]) if variables is None else tuple(variables)
    scope = tuple(sorted(set(raw_scope)))
    if not scope or len(scope) != len(raw_scope):
        raise O1C113RankError("assignment packing scope differs")
    values = np.empty((len(rows), len(scope)), dtype=np.uint8)
    for row_index, row in enumerate(rows):
        try:
            spins = tuple(row[variable] for variable in scope)
        except KeyError as exc:
            raise O1C113RankError("assignment row lacks a required variable") from exc
        if any(
            isinstance(spin, (bool, np.bool_)) or spin not in (-1, 1)
            for spin in spins
        ):
            raise O1C113RankError("assignment row spin differs")
        values[row_index] = np.fromiter(
            (spin == 1 for spin in spins), dtype=np.uint8, count=len(scope)
        )
    return PackedAssignments(scope, _pack_boolean_matrix(values))


def evaluate_candidate_assignments(
    runtime: ForwardRuntime,
    keys: Sequence[bytes],
    public: PublicTargetView,
) -> PackedAssignments:
    """Evaluate and directly pack a candidate panel over one compiled runtime."""

    candidates = tuple(keys)
    if not candidates or any(
        not isinstance(key, bytes) or len(key) != 32 for key in candidates
    ):
        raise O1C113RankError("candidate key panel differs")
    values = np.empty(
        (len(candidates), len(runtime.required_globals)), dtype=np.uint8
    )
    for row_index, key in enumerate(candidates):
        assignment = evaluate_candidate_assignment(runtime, key, public)
        values[row_index] = np.fromiter(
            (
                assignment[variable] == 1
                for variable in runtime.required_globals
            ),
            dtype=np.uint8,
            count=len(runtime.required_globals),
        )
    return PackedAssignments(
        runtime.required_globals,
        _pack_boolean_matrix(values),
    )


def _as_packed_assignments(
    assignments: PackedAssignments | Sequence[Mapping[int, int]],
    required: tuple[int, ...],
) -> PackedAssignments:
    if isinstance(assignments, PackedAssignments):
        if not set(required).issubset(assignments.variables):
            raise O1C113RankError("packed assignment variable scope differs")
        return assignments
    return pack_assignments(assignments, required)


def _packed_clause_masks(
    clauses: Sequence[Clause],
    variables: tuple[int, ...],
    control: str,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    count = len(clauses)
    presence = np.zeros((count, len(variables)), dtype=np.uint8)
    desired = np.zeros_like(presence)
    lengths = np.empty(count, dtype=np.int32)
    variable_array = np.asarray(variables, dtype=np.int64)
    selected = _control(control)
    for row, clause in enumerate(clauses):
        literals = np.asarray(clause.literals, dtype=np.int64)
        absolute = np.abs(literals)
        if selected == KEY_ROTATED_CONTROL:
            key_mask = absolute <= SHARED_KEY_VARIABLE_COUNT
            absolute = absolute.copy()
            absolute[key_mask] = (
                absolute[key_mask] % SHARED_KEY_VARIABLE_COUNT + 1
            )
        elif selected == BLOCK_ROTATED_CONTROL:
            nonkey = absolute > SHARED_KEY_VARIABLE_COUNT
            if np.any(nonkey):
                absolute = absolute.copy()
                block = (
                    absolute[nonkey] - (SHARED_KEY_VARIABLE_COUNT + 1)
                ) // BLOCK_VARIABLE_STRIDE
                local = absolute[nonkey] - block * BLOCK_VARIABLE_STRIDE
                internal = local >= INTERNAL_FIRST_VARIABLE
                remapped = absolute[nonkey]
                remapped[internal] = (
                    local[internal]
                    + ((block[internal] + 1) % BLOCK_COUNT)
                    * BLOCK_VARIABLE_STRIDE
                )
                absolute[nonkey] = remapped
        positions = np.searchsorted(variable_array, absolute)
        if np.any(positions >= variable_array.size) or np.any(
            variable_array[positions] != absolute
        ):
            raise O1C113RankError("clause mask variable scope differs")
        presence[row, positions] = 1
        # Vault literals negate the forbidden partial-assignment spin.  A
        # positive literal is therefore satisfied by +1, and a negative one
        # by -1, exactly opposite partial_assignment_from_vault_clause.
        desired[row, positions] = literals > 0
        lengths[row] = literals.size
    return (
        _pack_boolean_matrix(presence),
        _pack_boolean_matrix(desired),
        lengths,
    )


def score_assignments(
    assignments: PackedAssignments | Sequence[Mapping[int, int]],
    registry: Registry,
    control: str = PRIMARY_CONTROL,
) -> np.ndarray:
    """Return ``[lineage, candidate]`` maximin standardized clause scores.

    A literal agreement is a satisfied literal.  Thus each clause score is
    ``(2*satisfied-length)/sqrt(length)``.  The lineage score is the minimum
    over its clauses; duplicate-only empty lineages are constant zero, which
    makes their descending rank exactly the neutral midrank.
    """

    if not isinstance(registry, Registry):
        raise O1C113RankError("scoring registry differs")
    selected = _control(control)
    required = required_forward_variables(registry, selected)
    packed = _as_packed_assignments(assignments, required)
    result = np.zeros(
        (len(registry.lineages), packed.candidate_count), dtype=np.float64
    )
    for lineage_index, lineage in enumerate(registry.lineages):
        if not lineage:
            continue
        weakest = np.full(packed.candidate_count, np.inf, dtype=np.float64)
        for start in range(0, len(lineage), _SCORE_CLAUSE_BATCH):
            batch = lineage[start : start + _SCORE_CLAUSE_BATCH]
            presence, desired, lengths = _packed_clause_masks(
                batch, packed.variables, selected
            )
            mismatch_words = np.bitwise_xor(
                packed.words[:, None, :], desired[None, :, :]
            )
            np.bitwise_and(
                mismatch_words, presence[None, :, :], out=mismatch_words
            )
            mismatches = np.bitwise_count(mismatch_words).sum(
                axis=2, dtype=np.int32
            )
            z_scores = (
                lengths[None, :].astype(np.float64)
                - 2.0 * mismatches.astype(np.float64)
            ) / np.sqrt(lengths[None, :].astype(np.float64))
            weakest = np.minimum(weakest, np.min(z_scores, axis=1))
        if not np.all(np.isfinite(weakest)):
            raise O1C113RankError("lineage maximin score is non-finite")
        result[lineage_index] = weakest
    return result


def descending_midranks(scores: Sequence[float] | np.ndarray) -> np.ndarray:
    """Rank larger scores first, assigning exact arithmetic midranks to ties."""

    values = np.asarray(scores, dtype=np.float64)
    one_dimensional = values.ndim == 1
    matrix = values[None, :] if one_dimensional else values
    if matrix.ndim != 2 or matrix.shape[1] < 1 or not np.all(np.isfinite(matrix)):
        raise O1C113RankError("descending midrank scores differ")
    ranks = np.empty(matrix.shape, dtype=np.float64)
    for row_index, row in enumerate(matrix):
        order = np.argsort(-row, kind="stable")
        ordered = row[order]
        boundaries = np.flatnonzero(
            np.r_[True, ordered[1:] != ordered[:-1], True]
        )
        for start, stop in zip(boundaries[:-1], boundaries[1:], strict=True):
            ranks[row_index, order[start:stop]] = (start + 1 + stop) / 2.0
    return ranks[0] if one_dimensional else ranks


def prefix_rank_poe(
    ranks: np.ndarray,
    prefixes: Sequence[int] = PREFIXES,
) -> dict[int, np.ndarray]:
    """Return geometric rank-product quantiles for chronological prefixes."""

    matrix = np.asarray(ranks, dtype=np.float64)
    requested = tuple(prefixes)
    if (
        matrix.ndim != 2
        or matrix.shape[0] < 1
        or matrix.shape[1] < 1
        or not np.all(np.isfinite(matrix))
        or np.any(matrix <= 0.0)
        or np.any(matrix > matrix.shape[1])
        or not requested
        or tuple(sorted(set(requested))) != requested
        or requested[-1] > matrix.shape[0]
    ):
        raise O1C113RankError("rank-product prefix input differs")
    # Symmetric empirical midrank quantiles.  A constant (including an empty
    # lineage) has rank (N+1)/2 and therefore contributes exactly 0.5.
    quantiles = (matrix - 0.5) / matrix.shape[1]
    cumulative_log = np.cumsum(np.log(quantiles), axis=0, dtype=np.float64)
    return {
        prefix: np.ascontiguousarray(
            np.exp(cumulative_log[prefix - 1] / prefix), dtype=np.float64
        )
        for prefix in requested
    }


def conservative_rank(
    value: float,
    reference: Sequence[float] | np.ndarray,
    *,
    smaller_is_better: bool,
) -> ConservativeRank:
    """Return the worst admissible rank when the value ties references."""

    values = np.asarray(reference, dtype=np.float64)
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float, np.integer, np.floating))
        or not math.isfinite(float(value))
        or values.ndim != 1
        or values.size < 1
        or not np.all(np.isfinite(values))
        or not isinstance(smaller_is_better, bool)
    ):
        raise O1C113RankError("conservative rank input differs")
    scalar = float(value)
    better_mask = values < scalar if smaller_is_better else values > scalar
    tied_mask = values == scalar
    better = int(np.count_nonzero(better_mask))
    tied = int(np.count_nonzero(tied_mask))
    rank_min = 1 + better
    rank_max = rank_min + tied
    return ConservativeRank(
        value=scalar,
        rank=rank_max,
        rank_min=rank_min,
        rank_max=rank_max,
        rank_fraction=rank_max / (values.size + 1),
        strictly_better=better,
        tied=tied,
    )


def truth_insertion_ranks(
    truth_scores: Sequence[float] | np.ndarray,
    decoy_scores: np.ndarray,
    *,
    empty_lineages: Sequence[int] = (),
) -> np.ndarray:
    """Return truth's symmetric midranks after joint insertion with decoys.

    The optional ``empty_lineages`` argument is retained for API compatibility;
    joint midranking already gives every constant empty row its neutral rank.
    """

    truth = np.asarray(truth_scores, dtype=np.float64)
    decoys = np.asarray(decoy_scores, dtype=np.float64)
    empty = tuple(empty_lineages)
    if (
        decoys.ndim != 2
        or decoys.shape[1] < 1
        or truth.shape != (decoys.shape[0],)
        or not np.all(np.isfinite(decoys))
        or not np.all(np.isfinite(truth))
        or tuple(sorted(set(empty))) != empty
        or any(index < 0 or index >= decoys.shape[0] for index in empty)
    ):
        raise O1C113RankError("truth insertion score input differs")
    joint = np.concatenate((decoys, truth[:, None]), axis=1)
    return np.asarray(descending_midranks(joint)[:, -1], dtype=np.float64)


def score_truth_against_decoys(
    truth_scores: Sequence[float] | np.ndarray,
    decoy_scores: np.ndarray,
    *,
    registry: Registry | None = None,
    prefixes: Sequence[int] = PREFIXES,
) -> TruthAgainstDecoys:
    """Jointly midrank truth plus decoys, then rank each truth prefix PoE.

    Only raw decoy lineage scores need to be frozen pre-truth.  After insertion,
    all ``N+1`` candidates are reranked symmetrically, converted using
    ``q=(rank-0.5)/(N+1)``, and aggregated.  Conservatism is applied only to the
    final prefix PoE rank, where every tied decoy is placed ahead of truth.
    """

    decoys = np.asarray(decoy_scores, dtype=np.float64)
    truth = np.asarray(truth_scores, dtype=np.float64)
    requested = tuple(prefixes)
    if decoys.ndim != 2 or truth.shape != (decoys.shape[0],):
        raise O1C113RankError("truth-versus-decoy score shape differs")
    if registry is not None and (
        not isinstance(registry, Registry)
        or len(registry.lineages) != decoys.shape[0]
    ):
        raise O1C113RankError("truth-versus-decoy registry differs")
    joint_scores = np.concatenate((decoys, truth[:, None]), axis=1)
    joint_ranks = descending_midranks(joint_scores)
    joint_prefix = prefix_rank_poe(joint_ranks, requested)
    decoy_ranks = np.ascontiguousarray(joint_ranks[:, :-1], dtype=np.float64)
    truth_ranks = np.ascontiguousarray(joint_ranks[:, -1], dtype=np.float64)
    decoy_prefix = {
        prefix: np.ascontiguousarray(values[:-1], dtype=np.float64)
        for prefix, values in joint_prefix.items()
    }
    truth_prefix = {
        prefix: float(values[-1]) for prefix, values in joint_prefix.items()
    }
    prefix_ranks = {
        prefix: conservative_rank(
            truth_prefix[prefix],
            decoy_prefix[prefix],
            smaller_is_better=True,
        )
        for prefix in requested
    }
    return TruthAgainstDecoys(
        decoy_midranks=decoy_ranks,
        truth_lineage_ranks=truth_ranks,
        decoy_prefix_quantiles=MappingProxyType(decoy_prefix),
        truth_prefix_quantiles=MappingProxyType(truth_prefix),
        prefix_ranks=MappingProxyType(prefix_ranks),
    )


__all__ = [
    "ATTEMPT_ID",
    "BLOCK_COUNT",
    "BLOCK_ROTATED_CONTROL",
    "CONTROLS",
    "Clause",
    "ConservativeRank",
    "DECOY_COUNT",
    "DERIVED_CLAUSE_COUNT",
    "DERIVED_LINEAGE_CLAUSE_COUNTS",
    "ForwardRuntime",
    "KEY_ROTATED_CONTROL",
    "LINEAGE_CLAUSE_COUNTS",
    "LINEAGE_COUNT",
    "NATIVE_CLAUSE_COUNT",
    "NATIVE_DUPLICATE_OCCURRENCE_COUNT",
    "NATIVE_LINEAGE_CLAUSE_COUNTS",
    "NATIVE_OCCURRENCE_COUNT",
    "OBSERVED_VARIABLE_COUNT",
    "OBSERVED_INTERNAL_VARIABLE_COUNT",
    "OBSERVED_KEY_VARIABLE_COUNT",
    "O1C113RankError",
    "PREFIXES",
    "PRIMARY_CONTROL",
    "PackedAssignments",
    "REGISTRY_CLAUSE_COUNT",
    "REGISTRY_LITERAL_COUNT",
    "Registry",
    "RegistryCensus",
    "TruthAgainstDecoys",
    "build_forward_runtime",
    "conservative_rank",
    "descending_midranks",
    "evaluate_candidate_assignment",
    "evaluate_candidate_assignments",
    "load_page23_registry",
    "pack_assignments",
    "prefix_rank_poe",
    "registry_from_lineages",
    "required_forward_variables",
    "score_assignments",
    "score_truth_against_decoys",
    "transform_clause",
    "transform_literal",
    "transform_variable",
    "truth_insertion_ranks",
]
