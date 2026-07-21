"""One-shot BUILD-only screen for signed chronological RUP pivots.

This scratch program deliberately has no DEVELOPMENT, fresh-target, Page, or
artifact-writing path.  It regenerates the four already-consumed BUILD proof
streams in a temporary directory, sends the exact same pair objects through
the archived O1C-0043 reducer, freezes every label-free feature hash, and only
then materializes BUILD labels for the O1C-0117 nested target-left-out reader.
"""

from __future__ import annotations

import hashlib
import json
import math
import resource
import stat
import sys
import tempfile
import time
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
from o1_crypto_lab.o1c117_chronological_rup import (
    SemanticObservation,
    derive_branch_observations,
)
from o1_crypto_lab.o1c117_chronology_residual import (
    RESPONSE_FEATURE_COUNT,
    OuterPrediction,
    ResidualTarget,
    fit_outer_fold,
)
from o1_crypto_lab.proof_antecedent_relations import OriginalClauseTable
from o1_crypto_lab.proof_parent_criticality import extract_parent_criticality_field


ATTEMPT_ID = "O1C-0118"
SCHEMA = "o1-256-o1c118-signed-pivot-screen-v1"
FEATURE_ORDER = tuple(
    f"{half}_parent_role_{role}"
    for half in ("first", "second")
    for role in ("0", "1", "2", "3plus")
)
ARM_NAMES = ("primary", "inventory", "coordinate_rotated")
CONFLICT_HORIZON = frozen_run.CONFLICT_HORIZON
FIELD_CAPACITY = frozen_run.FIELD_CAPACITY
SENSOR_SEED = frozen_run.SENSOR_SEED
BRANCH_SWAP_ATOL = 2.0e-15

if len(FEATURE_ORDER) != RESPONSE_FEATURE_COUNT:  # pragma: no cover
    raise RuntimeError("signed-pivot feature dimension differs")


class O1C118ScratchError(RuntimeError):
    """A BUILD boundary, stream, feature, or nested-reader invariant differs."""


@dataclass(frozen=True, eq=False)
class LabelFreeTarget:
    """All public features and commitments for one target, without its key."""

    seal: BuildFieldSeal
    public: PublicTargetView
    local: LocalFeaturePanel
    primary: np.ndarray
    inventory: np.ndarray
    coordinate_rotated: np.ndarray
    feature_sha256: Mapping[str, str]
    field_sha256: str
    event_counts: np.ndarray
    branch_swap: Mapping[str, Mapping[str, object]]

    def __post_init__(self) -> None:
        arrays = (self.primary, self.inventory, self.coordinate_rotated)
        if (
            self.seal.index not in BUILD_INDICES
            or any(
                value.dtype != np.float64
                or value.shape != (KEY_BITS, RESPONSE_FEATURE_COUNT)
                or value.flags.writeable
                or not np.all(np.isfinite(value))
                for value in arrays
            )
            or self.event_counts.dtype != np.uint32
            or self.event_counts.shape != (2, KEY_BITS)
            or self.event_counts.flags.writeable
            or set(self.feature_sha256) != set(ARM_NAMES)
            or not np.array_equal(
                self.coordinate_rotated, np.roll(self.primary, 1, axis=0)
            )
        ):
            raise O1C118ScratchError("label-free target freeze differs")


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
        raise O1C118ScratchError("result is not canonical JSON") from exc
    return (rendered + "\n").encode("ascii")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise O1C118ScratchError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise O1C118ScratchError(f"{label} is not a regular file")
    return payload


def _frozen_matrix(value: np.ndarray, label: str) -> np.ndarray:
    array = np.asarray(value)
    if (
        array.shape != (KEY_BITS, RESPONSE_FEATURE_COUNT)
        or array.dtype != np.float64
        or not np.all(np.isfinite(array))
    ):
        raise O1C118ScratchError(f"{label} feature matrix differs")
    frozen = np.frombuffer(
        array.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8"
    ).reshape(KEY_BITS, RESPONSE_FEATURE_COUNT)
    frozen.setflags(write=False)
    return frozen


def _feature_payload(value: np.ndarray) -> bytes:
    if (
        value.shape != (KEY_BITS, RESPONSE_FEATURE_COUNT)
        or value.dtype != np.float64
        or not np.all(np.isfinite(value))
    ):
        raise O1C118ScratchError("feature payload differs")
    return value.astype("<f8", copy=False).tobytes(order="C")


def _u32_payload(value: np.ndarray) -> bytes:
    if value.shape != (2, KEY_BITS) or value.dtype != np.uint32:
        raise O1C118ScratchError("event-count payload differs")
    return value.astype("<u4", copy=False).tobytes(order="C")


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise O1C118ScratchError(f"{label} must be a nonnegative integer")
    return value


def _finite_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise O1C118ScratchError(f"{label} must be finite numeric")
    converted = float(value)
    if not math.isfinite(converted):
        raise O1C118ScratchError(f"{label} must be finite numeric")
    return converted


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _pivot_sign(value: int) -> float:
    return 0.0 if value == 0 else (1.0 if value > 0 else -1.0)


def _parent_role_bucket(role: int) -> int:
    if role < 0:
        raise O1C118ScratchError("negative RUP parent role differs")
    return min(role, 3)


def _sequence_features(
    observations: Sequence[SemanticObservation], *, inventory: bool
) -> np.ndarray:
    """Reduce one branch sequence to first/second-half signed role means."""

    ordered = tuple(observations)
    if inventory:
        ordered = tuple(
            sorted(
                ordered,
                key=lambda item: (
                    item.local_digest,
                    item.lineage_digest,
                    item.occurrence_digest,
                ),
            )
        )
    pivot = (len(ordered) + 1) // 2
    halves = (ordered[:pivot], ordered[pivot:])
    result = np.zeros(RESPONSE_FEATURE_COUNT, dtype=np.float64)
    for half_index, half in enumerate(halves):
        if not half:
            continue
        totals = np.zeros(4, dtype=np.float64)
        for observation in half:
            roles: list[int] = []
            signs: list[list[float]] = [[], [], [], []]
            for parent in observation.parent_metadata:
                raw_role = parent.get("role")
                raw_pivot = parent.get("pivot_literal")
                if (
                    isinstance(raw_role, bool)
                    or not isinstance(raw_role, int)
                    or isinstance(raw_pivot, bool)
                    or not isinstance(raw_pivot, int)
                ):
                    raise O1C118ScratchError("semantic parent metadata differs")
                roles.append(raw_role)
                signs[_parent_role_bucket(raw_role)].append(_pivot_sign(raw_pivot))
            # Parent roles are the ordered RUP-chain ordinals, never raw IDs.
            if tuple(roles) != tuple(range(len(roles))):
                raise O1C118ScratchError("RUP parent roles are not ordinal")
            for bucket, values in enumerate(signs):
                # An event with no parent in a bucket contributes exactly zero.
                totals[bucket] += math.fsum(values) / len(values) if values else 0.0
        start = half_index * 4
        result[start : start + 4] = totals / len(half)
    if not np.all(np.isfinite(result)):
        raise O1C118ScratchError("signed-pivot reduction is non-finite")
    return result


def _branch_features(
    record: ProbeRecord,
    *,
    baseline_events: Sequence[object],
    originals: OriginalClauseTable,
    provenance: ClauseProvenanceIndex,
) -> tuple[np.ndarray, np.ndarray, int]:
    # Runtime objects are validated by derive_branch_observations; Sequence[object]
    # here prevents this scratch entry point from depending on a private alias.
    observations = derive_branch_observations(
        record,
        baseline_events=cast(Sequence, baseline_events),
        originals=originals,
        provenance=provenance,
    )
    expected = sum(not event.conclusion_phase for event in record.events)
    if len(observations) != expected:
        raise O1C118ScratchError("non-conclusion observation count differs")
    return (
        _sequence_features(observations, inventory=False),
        _sequence_features(observations, inventory=True),
        len(observations),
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
        raise O1C118ScratchError("branch-swap oddness differs")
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
        raise O1C118ScratchError("BUILD sidecar seal differs")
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
        raise O1C118ScratchError("public full-256 instance seal differs")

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
        raise O1C118ScratchError("native header or CNF binding differs")

    primary_by_branch = np.full(
        (2, KEY_BITS, RESPONSE_FEATURE_COUNT), np.nan, dtype=np.float64
    )
    inventory_by_branch = np.full_like(primary_by_branch, np.nan)
    event_counts = np.zeros((2, KEY_BITS), dtype=np.uint32)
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
                raise O1C118ScratchError("paired branch order differs")
            _account_pair(totals, pair)
            for branch, record in enumerate(pair):
                primary, inventory, count = _branch_features(
                    record,
                    baseline_events=header.baseline_events,
                    originals=originals,
                    provenance=provenance,
                )
                primary_by_branch[branch, next_coordinate] = primary
                inventory_by_branch[branch, next_coordinate] = inventory
                event_counts[branch, next_coordinate] = count
            next_coordinate += 1
            # This is the original tuple containing the original ProbeRecord
            # objects; the O1C-0043 reducer never receives a replay or copy.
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
        raise O1C118ScratchError("exact coordinate coverage differs")

    field_payload = field.to_bytes()
    archived_path = (root / seal.relative_path).resolve(strict=True)
    if not archived_path.is_relative_to(root):
        raise O1C118ScratchError("archived O1C-0043 field escapes lab root")
    archived_payload = _read_regular(archived_path, "archived O1C-0043 field")
    archived_sha256 = _sha256(archived_payload)
    field_exact = bool(field_payload == archived_payload)
    if (
        len(archived_payload) != seal.byte_count
        or archived_sha256 != seal.sha256
        or not field_exact
    ):
        raise O1C118ScratchError("regenerated O1C-0043 field bytes differ")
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
    raise O1C118ScratchError("reader arm differs")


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
            raise O1C118ScratchError("late BUILD label seal differs")
        value = key_bits(known._key).astype(np.float64)  # noqa: SLF001
        value.setflags(write=False)
        labels.append(value)
    return tuple(labels)


def _fold_metric(
    prediction: OuterPrediction, target: ResidualTarget
) -> dict[str, object]:
    labels = target.labels
    losses = np.logaddexp(0.0, prediction.logits) - labels * prediction.logits
    base_losses = (
        np.logaddexp(0.0, prediction.base_logits) - labels * prediction.base_logits
    )
    active = target.local.active
    active_count = int(np.sum(active))
    if active_count == 0:
        raise O1C118ScratchError("reader target has no active coordinates")
    nll = float(np.mean(losses, dtype=np.float64))
    base_nll = float(np.mean(base_losses, dtype=np.float64))
    truth = labels.astype(np.bool_)
    return {
        "target_index": target.index,
        "nll": nll,
        "base_nll": base_nll,
        "base_gain": base_nll - nll,
        "active_correct": int(
            np.sum((prediction.logits[active] > 0.0) == truth[active])
        ),
        "active_count": active_count,
        "alpha": prediction.alpha,
    }


def _read_arms(
    targets: Sequence[LabelFreeTarget], labels: Sequence[np.ndarray]
) -> dict[str, dict[str, object]]:
    summaries: dict[str, dict[str, object]] = {}
    for arm in ARM_NAMES:
        corpus = tuple(
            ResidualTarget(
                index=target.seal.index,
                local=target.local,
                response=_arm_matrix(target, arm),
                labels=label,
            )
            for target, label in zip(targets, labels, strict=True)
        )
        by_index = {target.index: target for target in corpus}
        folds = [
            _fold_metric(fit_outer_fold(corpus, held_out), by_index[held_out])
            for held_out in BUILD_INDICES
        ]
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
            "positive_base_gain_folds": sum(
                _finite_float(fold["base_gain"], "fold base gain") > 0.0
                for fold in folds
            ),
        }
    return summaries


def _paired_controls(
    arms: Mapping[str, Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    primary = arms["primary"]
    primary_folds = cast(list[dict[str, object]], primary["folds"])
    controls: dict[str, dict[str, object]] = {}
    for name in ("inventory", "coordinate_rotated"):
        control = arms[name]
        control_folds = cast(list[dict[str, object]], control["folds"])
        margins = [
            _finite_float(control_fold["nll"], "control fold NLL")
            - _finite_float(primary_fold["nll"], "primary fold NLL")
            for primary_fold, control_fold in zip(
                primary_folds, control_folds, strict=True
            )
        ]
        controls[name] = {
            "nll_margin_control_minus_primary": _finite_float(
                control["mean_nll"], "control mean NLL"
            )
            - _finite_float(primary["mean_nll"], "primary mean NLL"),
            "fold_nll_margins_control_minus_primary": margins,
            "primary_better_folds": sum(value > 0.0 for value in margins),
        }
    return controls


def _classification(
    arms: Mapping[str, Mapping[str, object]],
    controls: Mapping[str, Mapping[str, object]],
) -> str:
    primary = arms["primary"]
    directed = bool(
        _finite_float(primary["base_gain"], "primary base gain") > 0.0
        and _integer(primary["positive_base_gain_folds"], "positive base-gain folds")
        >= 2
        and all(
            _finite_float(control["nll_margin_control_minus_primary"], "control margin")
            > 0.0
            and _integer(control["primary_better_folds"], "primary-better folds") >= 2
            for control in controls.values()
        )
    )
    if directed:
        return "DIRECTED_NATIVE_ORDER"
    if (
        max(_finite_float(arm["base_gain"], "arm base gain") for arm in arms.values())
        > 0.0
    ):
        return "RESPONSE_WITHOUT_NATIVE_ORDER"
    return "NO_TRANSFER"


def run() -> dict[str, object]:
    started = time.monotonic()
    root = _root().resolve(strict=True)
    template = (root / frozen_run.TEMPLATE_RELATIVE).resolve(strict=True)
    semantic_map = (root / frozen_run.SEMANTIC_MAP_RELATIVE).resolve(strict=True)
    if not template.is_relative_to(root) or not semantic_map.is_relative_to(root):
        raise O1C118ScratchError("public source path escapes lab root")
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
    with tempfile.TemporaryDirectory(prefix="o1c118-signed-pivot-") as raw_temp:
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
        raise O1C118ScratchError("four-target label-free coverage differs")

    # This commitment is constructed only after every one of the 12 matrices
    # exists, is immutable, and has its exact f64le hash.  No key constructor
    # is called above this line.
    feature_freeze = {
        "target_indices": [target.seal.index for target in targets],
        "feature_sha256": {
            target.seal.target_id: dict(target.feature_sha256) for target in targets
        },
        "field_sha256": {
            target.seal.target_id: target.field_sha256 for target in targets
        },
    }
    feature_hash_count = sum(len(target.feature_sha256) for target in targets)
    if feature_hash_count != len(BUILD_INDICES) * len(ARM_NAMES):
        raise O1C118ScratchError("label-free feature hash coverage differs")
    feature_freeze_sha256 = _sha256(_canonical_bytes(feature_freeze))

    labels = _late_labels(targets)
    if len(labels) != len(BUILD_INDICES):
        raise O1C118ScratchError("late BUILD label count differs")
    arms = _read_arms(targets, labels)
    controls = _paired_controls(arms)
    elapsed = time.monotonic() - started
    parent_peak = _peak_rss_bytes()
    result: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now(UTC).isoformat(),
        "scope": "BUILD_ONLY_SCRATCH",
        "hypothesis": "native chronological half-by-parent-role signed RUP pivots transfer key-coordinate polarity",
        "feature_order": list(FEATURE_ORDER),
        "split_rule": "pivot=(n+1)//2 per branch; absent event bucket contributes 0",
        "inventory_rule": "sort identical observations by local,lineage,occurrence digests before split",
        "coordinate_control": "+1 row roll modulo 256",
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
