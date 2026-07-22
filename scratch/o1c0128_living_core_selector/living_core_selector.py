#!/usr/bin/env python3
"""Online bounded-state router for exact Full256 core-distillation traces.

The selector consumes only assumption masks, exact solver outcomes, and solver
telemetry.  It never reads a target key, reveal, SAT model, or plaintext label.
Its fixed-size coordinate bank and polyphase traces survive an unbounded JSONL
stream; after every batch it atomically emits a complete 1..256 deletion order
that the native core shrinker accepts directly through ``--order``.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import os
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"

RUN_DATE = "20260722"
ATTEMPT_ID = "O1C-0128"
CHECKPOINT = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_CHECKPOINT_{RUN_DATE}.json"
ORDER = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_ORDER_{RUN_DATE}.txt"
CURRENT = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_CURRENT_{RUN_DATE}.json"
FIRST = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_FIRST_ORDER_{RUN_DATE}.json"
PID_RECORD = RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_PID_{RUN_DATE}.json"
LOCK = WORK / "selector.lock"
SOURCE_REGISTRY = (
    RESEARCH / f"O1C0128_LIVING_CORE_SELECTOR_SOURCE_REGISTRY_{RUN_DATE}.json"
)
SOURCE_REGISTRY_SCHEMA = "o1-256-living-core-selector-source-registry-v1"

IMMUTABLE_SOURCE = (
    RESEARCH
    / "O1C0120_FULL256_RECURSIVE_CORE_DISTILLATION_RESULT_20260722_TIMEOUT_PARTIAL.jsonl"
)
IMMUTABLE_SOURCE_SHA256 = (
    "1cacd7fbde275b19b5b685e2f7898b1841977fa81bcaab2ca28b83451a87eac2"
)
LIVE_PATTERNS = (
    "O1C0126_*_20260722_LIVE.jsonl",
    "O1C0127_*_20260722_LIVE.jsonl",
    "O1C0130_*_20260722_LIVE.jsonl",
    "O1C0131_*_20260722_LIVE.jsonl",
)
HASH_BASELINE = ROOT / "scratch/o1c0126_width246_ensemble/order_core_hash.txt"

KEY_BITS = 256
POLYPHASE_DIM = 16
STATE_SCHEMA = "o1-256-living-core-selector-state-v1"
REPORT_SCHEMA = "o1-256-living-core-selector-order-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
HEADER_SCHEMAS = {
    "o1-256-cadical-core-shrinker-header-v1",
    "o1-256-cadical-dual-order-core-shrinker-header-v1",
    "o1-256-cadical-live-adaptive-core-shrinker-header-v1",
}
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"

# Exact proof memory is a gamma=1 vault.  Censored telemetry and holographic
# context are living traces and therefore decay without growing with history.
TELEMETRY_GAMMA = 0.992
POLYPHASE_GAMMA = 0.997
ATTENTION_TEMPERATURE = 0.72
ATTENTION_EPSILON = 0.08
GUMBEL_SCALE = 0.06
RNG_SEED = 0x4F31433031323821
MASK_HEX_LENGTH = KEY_BITS // 4
U64_MASK = (1 << 64) - 1


class SelectorError(RuntimeError):
    """The stream or checkpoint violates the live-selector contract."""


@dataclass(frozen=True)
class SourceBatch:
    path: Path
    rows: tuple[tuple[bytes, Mapping[str, Any]], ...]
    new_offset: int
    device: int
    inode: int
    size: int


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _atomic_bytes(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _atomic_json(path: Path, value: object) -> None:
    _atomic_bytes(path, _canonical(value) + b"\n")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _strict_object(raw: bytes, label: str) -> Mapping[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise SelectorError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SelectorError(f"invalid JSON in {label}") from exc
    if not isinstance(value, dict):
        raise SelectorError(f"non-object JSON in {label}")
    return value


def _int(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise SelectorError(f"invalid integer {label}")
    return value


def _float_list(value: object, length: int, label: str) -> list[float]:
    if not isinstance(value, list) or len(value) != length:
        raise SelectorError(f"invalid vector {label}")
    result: list[float] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise SelectorError(f"non-numeric value in {label}")
        converted = float(item)
        if not math.isfinite(converted):
            raise SelectorError(f"non-finite value in {label}")
        result.append(converted)
    return result


def _mask(value: object, label: str) -> int:
    if (
        not isinstance(value, str)
        or len(value) != MASK_HEX_LENGTH
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise SelectorError(f"invalid 256-bit mask {label}")
    # Native masks serialize bytes in coordinate order and bits little-endian
    # within each byte.  Decode explicitly instead of treating the hex as a
    # conventional big-endian integer.
    result = 0
    for byte_index, byte in enumerate(bytes.fromhex(value)):
        result |= byte << (8 * byte_index)
    return result


def _variables(bits: int) -> list[int]:
    return [variable for variable in range(1, KEY_BITS + 1) if bits >> (variable - 1) & 1]


def _mix64(value: int) -> int:
    value = (value + 0x9E3779B97F4A7C15) & U64_MASK
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & U64_MASK
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & U64_MASK
    return value ^ (value >> 31)


def _new_state() -> dict[str, Any]:
    rng_state = RNG_SEED
    tie_breakers: list[float] = []
    for _ in range(KEY_BITS):
        rng_state = _mix64(rng_state)
        tie_breakers.append((rng_state + 0.5) / float(1 << 64))
    return {
        "schema": STATE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "created_at": _now(),
        "updated_at": _now(),
        "config": {
            "key_bits": KEY_BITS,
            "polyphase_dim": POLYPHASE_DIM,
            "telemetry_gamma": TELEMETRY_GAMMA,
            "polyphase_gamma": POLYPHASE_GAMMA,
            "attention_temperature": ATTENTION_TEMPERATURE,
            "attention_epsilon": ATTENTION_EPSILON,
            "gumbel_scale": GUMBEL_SCALE,
            "input_policy": "masks+status+attacker-visible-solver-telemetry-only",
            "forbidden_inputs": ["target_key", "reveal", "historical_key", "key_model_hex"],
        },
        "generation": 0,
        "rows_seen": 0,
        "query_rows_seen": 0,
        "status_counts": {"0": 0, "10": 0, "20": 0},
        "exact_shrink_events": 0,
        "exact_bits_freed": 0,
        "best_exact_core_mask_hex": None,
        "best_exact_core_width": KEY_BITS + 1,
        "best_exact_core_provenance": None,
        "coordinates": {
            "exact_vault": [0.0] * KEY_BITS,
            "telemetry": [0.0] * KEY_BITS,
            "exposure": [0.0] * KEY_BITS,
            "exact_wins": [0.0] * KEY_BITS,
            "unknown_trials": [0.0] * KEY_BITS,
        },
        "polyphase": {
            "exact_real": [0.0] * POLYPHASE_DIM,
            "exact_imag": [0.0] * POLYPHASE_DIM,
            "telemetry_real": [0.0] * POLYPHASE_DIM,
            "telemetry_imag": [0.0] * POLYPHASE_DIM,
        },
        "telemetry_moments": {
            "count": 0,
            "efficiency_mean": 0.0,
            "efficiency_m2": 0.0,
            "depth_mean": 0.0,
            "depth_m2": 0.0,
        },
        "sources": {},
        "rng": {
            "algorithm": "splitmix64-fixed-tie-stream",
            "seed": RNG_SEED,
            "state": rng_state,
            "draws": KEY_BITS,
            "tie_breakers": tie_breakers,
        },
    }


def _load_state() -> dict[str, Any]:
    if not CHECKPOINT.exists():
        return _new_state()
    state = dict(_strict_object(CHECKPOINT.read_bytes(), str(CHECKPOINT)))
    if state.get("schema") != STATE_SCHEMA:
        raise SelectorError("checkpoint schema differs")
    config = state.get("config")
    expected = _new_state()["config"]
    if config != expected:
        raise SelectorError("checkpoint configuration differs")
    coordinates = state.get("coordinates")
    polyphase = state.get("polyphase")
    rng = state.get("rng")
    if not isinstance(coordinates, dict) or not isinstance(polyphase, dict):
        raise SelectorError("checkpoint state banks missing")
    for key in ("exact_vault", "telemetry", "exposure", "exact_wins", "unknown_trials"):
        coordinates[key] = _float_list(coordinates.get(key), KEY_BITS, f"coordinates.{key}")
    for key in ("exact_real", "exact_imag", "telemetry_real", "telemetry_imag"):
        polyphase[key] = _float_list(polyphase.get(key), POLYPHASE_DIM, f"polyphase.{key}")
    if not isinstance(rng, dict):
        raise SelectorError("checkpoint RNG missing")
    rng["tie_breakers"] = _float_list(
        rng.get("tie_breakers"), KEY_BITS, "rng.tie_breakers"
    )
    sources = state.get("sources")
    if not isinstance(sources, dict):
        raise SelectorError("checkpoint source cursors missing")
    return state


def _source_paths() -> list[Path]:
    paths: set[Path] = set()
    if IMMUTABLE_SOURCE.is_file():
        if _sha256_file(IMMUTABLE_SOURCE) != IMMUTABLE_SOURCE_SHA256:
            raise SelectorError("immutable O1C-0120 source seal differs")
        paths.add(IMMUTABLE_SOURCE)
    for pattern in LIVE_PATTERNS:
        paths.update(path for path in RESEARCH.glob(pattern) if path.is_file())
    if SOURCE_REGISTRY.is_file():
        registry = _strict_object(SOURCE_REGISTRY.read_bytes(), str(SOURCE_REGISTRY))
        if registry.get("schema") != SOURCE_REGISTRY_SCHEMA:
            raise SelectorError("live source registry schema differs")
        _int(registry.get("generation"), "source registry generation", minimum=1)
        registered = registry.get("sources")
        if not isinstance(registered, list):
            raise SelectorError("live source registry sources differ")
        seen: set[str] = set()
        for index, value in enumerate(registered):
            if not isinstance(value, str) or value in seen:
                raise SelectorError(f"invalid registered source at index {index}")
            seen.add(value)
            relative = Path(value)
            candidate = ROOT / relative
            if (
                relative.is_absolute()
                or relative.parent != Path("research")
                or not relative.name.endswith("_LIVE.jsonl")
                or candidate.parent != RESEARCH
            ):
                raise SelectorError(f"registered source escapes research: {value!r}")
            if candidate.is_symlink():
                raise SelectorError(f"registered source is a symlink: {value!r}")
            # Registration may intentionally precede process launch.  The next
            # poll discovers the inode as soon as the atomic producer creates it.
            if candidate.is_file():
                paths.add(candidate)
    return sorted(paths, key=lambda path: path.name)


def _read_batch(path: Path, cursor: Mapping[str, Any] | None) -> SourceBatch:
    stat = path.stat()
    offset = 0 if cursor is None else _int(cursor.get("offset"), f"{path.name}.offset")
    if cursor is not None:
        device = _int(cursor.get("device"), f"{path.name}.device")
        inode = _int(cursor.get("inode"), f"{path.name}.inode")
        if (device, inode) != (stat.st_dev, stat.st_ino):
            raise SelectorError(f"live source identity changed: {path.name}")
    if stat.st_size < offset:
        raise SelectorError(f"live source truncated: {path.name}")
    with path.open("rb") as handle:
        handle.seek(offset)
        payload = handle.read()
    complete_length = payload.rfind(b"\n") + 1
    complete = payload[:complete_length]
    rows: list[tuple[bytes, Mapping[str, Any]]] = []
    for relative_line, raw in enumerate(complete.splitlines()):
        if not raw:
            raise SelectorError(f"blank JSONL row in {path.name}")
        rows.append((raw, _strict_object(raw, f"{path.name}+{offset}:{relative_line}")))
    return SourceBatch(
        path=path,
        rows=tuple(rows),
        new_offset=offset + complete_length,
        device=stat.st_dev,
        inode=stat.st_ino,
        size=stat.st_size,
    )


def _phase(variable: int, slot: int) -> tuple[float, float]:
    # Prime modulus avoids byte/word aliases; every slot is an independent odd
    # reader operator over the same bounded trace.
    multiplier = (2 * slot + 1) * 17 + 3
    angle = math.tau * ((variable * multiplier + 29 * slot) % 257) / 257.0
    return math.cos(angle), math.sin(angle)


def _update_moment(moments: dict[str, Any], name: str, value: float) -> float:
    count = _int(moments.get("count"), "telemetry_moments.count")
    mean_key = f"{name}_mean"
    m2_key = f"{name}_m2"
    mean = float(moments.get(mean_key, 0.0))
    m2 = float(moments.get(m2_key, 0.0))
    if count < 2:
        z_score = 0.0
    else:
        variance = m2 / (count - 1)
        z_score = (value - mean) / max(math.sqrt(variance), 1e-6)
    next_count = count + 1
    delta = value - mean
    next_mean = mean + delta / next_count
    moments[mean_key] = next_mean
    moments[m2_key] = m2 + delta * (value - next_mean)
    return math.tanh(z_score / 2.0)


def _update_polyphase(
    real: list[float],
    imag: list[float],
    variables: Sequence[int],
    reward: float,
    gamma: float,
) -> None:
    for slot in range(POLYPHASE_DIM):
        real[slot] *= gamma
        imag[slot] *= gamma
    if not variables or reward == 0.0:
        return
    scale = reward / math.sqrt(len(variables) * POLYPHASE_DIM)
    for variable in variables:
        for slot in range(POLYPHASE_DIM):
            cosine, sine = _phase(variable, slot)
            real[slot] += scale * cosine
            imag[slot] += scale * sine


def _consume_query(state: dict[str, Any], row: Mapping[str, Any], provenance: str) -> None:
    status = _int(row.get("status"), f"{provenance}.status")
    if status not in (0, 10, 20):
        raise SelectorError(f"unsupported solver status in {provenance}: {status}")
    query_mask = _mask(row.get("query_mask_hex"), f"{provenance}.query_mask")
    attempted_mask = _mask(
        row.get("attempted_drop_mask_hex"), f"{provenance}.attempted_drop_mask"
    )
    result_mask = _mask(
        row.get("result_core_mask_hex"), f"{provenance}.result_core_mask"
    )
    query_width = _int(row.get("query_width"), f"{provenance}.query_width")
    result_width = _int(row.get("result_core_width"), f"{provenance}.result_width")
    active_width = _int(row.get("active_width_after"), f"{provenance}.active_width")
    if query_mask.bit_count() != query_width or result_mask.bit_count() != result_width:
        raise SelectorError(f"mask width differs in {provenance}")
    if attempted_mask & query_mask:
        raise SelectorError(f"attempted and retained masks overlap in {provenance}")
    if status == 20 and result_mask & ~query_mask:
        raise SelectorError(f"exact core is not a query subset in {provenance}")

    coordinates = state["coordinates"]
    polyphase = state["polyphase"]
    for index in range(KEY_BITS):
        coordinates["telemetry"][index] *= TELEMETRY_GAMMA
    for key in ("telemetry_real", "telemetry_imag"):
        vector = polyphase[key]
        for slot in range(POLYPHASE_DIM):
            vector[slot] *= POLYPHASE_GAMMA

    attempted = _variables(attempted_mask)
    exact_omissions = _variables(query_mask & ~result_mask) if status == 20 else []
    exact_freed = sorted(set(attempted) | set(exact_omissions)) if status == 20 else []
    exposed = attempted if attempted else exact_omissions
    for variable in exposed:
        coordinates["exposure"][variable - 1] += 1.0

    delta_conflicts = _int(row.get("delta_conflicts"), f"{provenance}.conflicts")
    delta_decisions = _int(row.get("delta_decisions"), f"{provenance}.decisions")
    delta_propagations = _int(
        row.get("delta_propagations"), f"{provenance}.propagations"
    )
    wall_microseconds = _int(row.get("wall_microseconds"), f"{provenance}.wall_us")

    if status == 20:
        reduction = max(query_width - result_width, len(exact_freed), 0)
        accepted = row.get("accepted") is True
        exact_reward = 2.0 + math.log2(1.0 + reduction)
        if accepted:
            exact_reward += 1.0
        # Finishing below the conflict cap is public solver evidence, not a key
        # label; reward it only as a small efficiency term.
        exact_reward += 0.25 / (1.0 + math.log1p(delta_conflicts))
        if exact_freed:
            per_bit = exact_reward / math.sqrt(len(exact_freed))
            for variable in exact_freed:
                index = variable - 1
                coordinates["exact_vault"][index] = min(
                    32.0, coordinates["exact_vault"][index] + per_bit
                )
                coordinates["exact_wins"][index] += 1.0
            _update_polyphase(
                polyphase["exact_real"],
                polyphase["exact_imag"],
                exact_freed,
                exact_reward,
                1.0,
            )
            state["exact_shrink_events"] = _int(
                state.get("exact_shrink_events"), "exact_shrink_events"
            ) + 1
            state["exact_bits_freed"] = _int(
                state.get("exact_bits_freed"), "exact_bits_freed"
            ) + len(exact_freed)

        best_width = _int(state.get("best_exact_core_width"), "best_exact_core_width")
        if result_width < best_width:
            state["best_exact_core_width"] = result_width
            state["best_exact_core_mask_hex"] = row.get("result_core_mask_hex")
            state["best_exact_core_provenance"] = provenance
    elif status == 10:
        # A SAT subcube is an attacker-visible positive route.  The selector
        # deliberately ignores key_model_hex; model verification belongs to the
        # exact arm that emitted it.
        sat_reward = 1.5 + math.log2(1.0 + len(attempted))
        for variable in attempted:
            index = variable - 1
            coordinates["exact_vault"][index] = min(
                32.0, coordinates["exact_vault"][index] + sat_reward / max(1, len(attempted))
            )
        _update_polyphase(
            polyphase["exact_real"],
            polyphase["exact_imag"],
            attempted,
            sat_reward,
            1.0,
        )
    else:
        for variable in attempted:
            coordinates["unknown_trials"][variable - 1] += 1.0
        if attempted:
            moments = state["telemetry_moments"]
            efficiency = math.log1p(
                delta_conflicts * 1_000_000.0 / max(1, wall_microseconds)
            )
            depth = math.log1p(delta_propagations / max(1, delta_conflicts))
            efficiency_z = _update_moment(moments, "efficiency", efficiency)
            depth_z = _update_moment(moments, "depth", depth)
            # The shared moment counter advances once per row, after both
            # features have read the same prior count.
            moments["count"] = _int(moments.get("count"), "moments.count") + 1
            decision_pressure = math.tanh(
                math.log1p(delta_decisions / max(1, delta_conflicts)) / 5.0
            )
            telemetry_reward = (
                0.55 * efficiency_z + 0.35 * depth_z - 0.10 * decision_pressure
            )
            per_bit = telemetry_reward / math.sqrt(len(attempted))
            for variable in attempted:
                coordinates["telemetry"][variable - 1] += per_bit
            _update_polyphase(
                polyphase["telemetry_real"],
                polyphase["telemetry_imag"],
                attempted,
                telemetry_reward,
                1.0,
            )

    counts = state["status_counts"]
    counts[str(status)] = _int(counts.get(str(status)), f"status_counts.{status}") + 1
    state["query_rows_seen"] = _int(state.get("query_rows_seen"), "query_rows_seen") + 1
    if active_width > KEY_BITS:
        raise SelectorError(f"active width exceeds key width in {provenance}")


def _consume_batch(state: dict[str, Any], batch: SourceBatch) -> int:
    sources = state["sources"]
    source_key = str(batch.path.relative_to(ROOT))
    cursor = sources.get(source_key)
    if cursor is not None and not isinstance(cursor, dict):
        raise SelectorError(f"invalid cursor for {source_key}")
    if not batch.rows and cursor is not None:
        # Poll frequency must not become model input.  In particular, preserve
        # the chain verbatim when no complete JSONL row arrived.
        cursor["observed_size"] = batch.size
        return 0
    chain = hashlib.sha256()
    if cursor is not None:
        previous_chain = cursor.get("line_chain_sha256")
        if not isinstance(previous_chain, str) or len(previous_chain) != 64:
            raise SelectorError(f"invalid line chain for {source_key}")
        chain.update(bytes.fromhex(previous_chain))
    line_count = 0 if cursor is None else _int(cursor.get("line_count"), "line_count")
    processed = 0
    for raw, row in batch.rows:
        schema = row.get("schema")
        provenance = f"{source_key}:line-{line_count + 1}"
        if schema == QUERY_SCHEMA:
            _consume_query(state, row, provenance)
        elif schema in HEADER_SCHEMAS or schema == FOOTER_SCHEMA:
            pass
        else:
            raise SelectorError(f"unsupported schema in {provenance}: {schema!r}")
        chain.update(raw)
        chain.update(b"\n")
        line_count += 1
        processed += 1
    sources[source_key] = {
        "device": batch.device,
        "inode": batch.inode,
        "offset": batch.new_offset,
        "observed_size": batch.size,
        "line_count": line_count,
        "line_chain_sha256": chain.hexdigest(),
        "immutable": batch.path == IMMUTABLE_SOURCE,
    }
    state["rows_seen"] = _int(state.get("rows_seen"), "rows_seen") + processed
    return processed


def _phase_recall(real: Sequence[float], imag: Sequence[float], variable: int) -> float:
    value = 0.0
    norm = 0.0
    for slot in range(POLYPHASE_DIM):
        cosine, sine = _phase(variable, slot)
        value += real[slot] * cosine + imag[slot] * sine
        norm += real[slot] ** 2 + imag[slot] ** 2
    return value / max(1.0, math.sqrt(norm * POLYPHASE_DIM))


def _attention_and_order(state: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[int]]:
    coordinates = state["coordinates"]
    polyphase = state["polyphase"]
    rng = state["rng"]
    exact_vault = coordinates["exact_vault"]
    telemetry = coordinates["telemetry"]
    exposure = coordinates["exposure"]
    tie_breakers = rng["tie_breakers"]

    raw_scores: list[float] = []
    for index in range(KEY_BITS):
        variable = index + 1
        exact_recall = _phase_recall(
            polyphase["exact_real"], polyphase["exact_imag"], variable
        )
        telemetry_recall = _phase_recall(
            polyphase["telemetry_real"], polyphase["telemetry_imag"], variable
        )
        novelty = 1.0 / math.sqrt(1.0 + exposure[index])
        raw_scores.append(
            2.6 * math.tanh(exact_vault[index] / 3.0)
            + 0.65 * math.tanh(telemetry[index])
            + 0.50 * exact_recall
            + 0.22 * telemetry_recall
            + 0.14 * novelty
        )

    maximum = max(raw_scores)
    exponentials = [
        math.exp((score - maximum) / ATTENTION_TEMPERATURE) for score in raw_scores
    ]
    denominator = sum(exponentials)
    attentions = [
        ATTENTION_EPSILON / KEY_BITS
        + (1.0 - ATTENTION_EPSILON) * exponential / denominator
        for exponential in exponentials
    ]

    best_mask_hex = state.get("best_exact_core_mask_hex")
    active_mask = (
        (1 << KEY_BITS) - 1
        if best_mask_hex is None
        else _mask(best_mask_hex, "best_exact_core_mask")
    )
    records: list[dict[str, Any]] = []
    for index in range(KEY_BITS):
        u = min(max(tie_breakers[index], 1e-15), 1.0 - 1e-15)
        gumbel = -math.log(-math.log(u))
        active = bool(active_mask >> index & 1)
        priority = math.log(attentions[index]) + GUMBEL_SCALE * gumbel
        records.append(
            {
                "variable": index + 1,
                "active": active,
                "score": raw_scores[index],
                "attention": attentions[index],
                "priority": priority,
                "exposure": exposure[index],
                "exact_vault": exact_vault[index],
                "telemetry": telemetry[index],
            }
        )
    records.sort(
        key=lambda item: (
            not item["active"],
            -item["priority"],
            item["variable"],
        )
    )
    order = [int(item["variable"]) for item in records]
    if len(order) != KEY_BITS or set(order) != set(range(1, KEY_BITS + 1)):
        raise SelectorError("selector did not produce a full variable permutation")
    return records, order


def _read_order(path: Path) -> list[int] | None:
    if not path.is_file():
        return None
    try:
        values = [int(line) for line in path.read_text(encoding="ascii").splitlines()]
    except (UnicodeError, ValueError):
        return None
    if len(values) != KEY_BITS or set(values) != set(range(1, KEY_BITS + 1)):
        return None
    return values


def _distance(candidate: Sequence[int], baseline: Sequence[int]) -> dict[str, Any]:
    positions = {variable: index for index, variable in enumerate(baseline)}
    displacements = [abs(index - positions[variable]) for index, variable in enumerate(candidate)]
    inversions = 0
    baseline_positions = [positions[variable] for variable in candidate]
    for left in range(KEY_BITS):
        inversions += sum(
            baseline_positions[left] > baseline_positions[right]
            for right in range(left + 1, KEY_BITS)
        )
    maximum_inversions = KEY_BITS * (KEY_BITS - 1) // 2
    return {
        "moved_positions": sum(displacement != 0 for displacement in displacements),
        "mean_absolute_displacement": sum(displacements) / KEY_BITS,
        "max_absolute_displacement": max(displacements),
        "kendall_inversions": inversions,
        "kendall_fraction": inversions / maximum_inversions,
        "top16_overlap": len(set(candidate[:16]) & set(baseline[:16])),
        "top32_overlap": len(set(candidate[:32]) & set(baseline[:32])),
    }


def _emit(state: dict[str, Any]) -> dict[str, Any]:
    records, order = _attention_and_order(state)
    payload = "".join(f"{variable}\n" for variable in order).encode("ascii")
    order_sha256 = hashlib.sha256(payload).hexdigest()
    natural = list(range(1, KEY_BITS + 1))
    hash_baseline = _read_order(HASH_BASELINE)
    comparisons: dict[str, Any] = {"natural": _distance(order, natural)}
    if hash_baseline is not None:
        comparisons["o1c0126_core_hash"] = {
            **_distance(order, hash_baseline),
            "baseline_sha256": _sha256_file(HASH_BASELINE),
        }
    generation = _int(state.get("generation"), "generation")
    report = {
        "schema": REPORT_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "generated_at": _now(),
        "generation": generation,
        "stream_rows_seen": state["rows_seen"],
        "query_rows_seen": state["query_rows_seen"],
        "status_counts": state["status_counts"],
        "exact_shrink_events": state["exact_shrink_events"],
        "exact_bits_freed_observations": state["exact_bits_freed"],
        "best_exact_core_width": state["best_exact_core_width"],
        "best_exact_core_mask_hex": state["best_exact_core_mask_hex"],
        "best_exact_core_provenance": state["best_exact_core_provenance"],
        "selection": {
            "policy": "active-first tempered softmax + epsilon floor + deterministic gumbel",
            "temperature": ATTENTION_TEMPERATURE,
            "epsilon_floor_total": ATTENTION_EPSILON,
            "per_coordinate_floor": ATTENTION_EPSILON / KEY_BITS,
            "minimum_attention": min(item["attention"] for item in records),
            "maximum_attention": max(item["attention"] for item in records),
            "all_coordinates_nonzero": all(item["attention"] > 0.0 for item in records),
        },
        "order": order,
        "order_head32": order[:32],
        "order_sha256": order_sha256,
        "order_path": str(ORDER.relative_to(ROOT)),
        "consumer_contract": {
            "format": "ASCII, one 1-based key variable per line, full permutation",
            "native_argument": f"--order {ORDER.relative_to(ROOT)}",
            "key_variables": KEY_BITS,
            "target_or_reveal_consumed": False,
        },
        "comparisons": comparisons,
        "ranked_coordinates": records,
        "source_cursors": state["sources"],
    }
    _atomic_bytes(ORDER, payload)
    _atomic_json(CURRENT, report)
    if not FIRST.exists():
        _atomic_json(FIRST, report)
    return report


def _process_available(state: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    processed = 0
    sources = state["sources"]
    for path in _source_paths():
        source_key = str(path.relative_to(ROOT))
        cursor = sources.get(source_key)
        if cursor is not None and not isinstance(cursor, dict):
            raise SelectorError(f"invalid cursor for {source_key}")
        batch = _read_batch(path, cursor)
        processed += _consume_batch(state, batch)
    if processed or not ORDER.exists() or not CURRENT.exists():
        state["generation"] = _int(state.get("generation"), "generation") + 1
        state["updated_at"] = _now()
        _atomic_json(CHECKPOINT, state)
        report = _emit(state)
    else:
        report = dict(_strict_object(CURRENT.read_bytes(), str(CURRENT)))
        if report.get("generation") != state.get("generation"):
            # The checkpoint is authoritative if the process died between the
            # state commit and an output replacement.
            report = _emit(state)
    return processed, report


def _self_test() -> None:
    mask_all = "ff" * 32
    mask_drop_first_byte = "00" + "ff" * 31
    attempted_first_byte = "ff" + "00" * 31
    state = _new_state()
    row = {
        "schema": QUERY_SCHEMA,
        "query_ordinal": 0,
        "phase": "chunk_deletion",
        "block_size": 8,
        "attempted_drop_mask_hex": attempted_first_byte,
        "query_mask_hex": mask_drop_first_byte,
        "query_width": 248,
        "status": 20,
        "result_core_mask_hex": mask_drop_first_byte,
        "result_core_width": 248,
        "active_width_after": 248,
        "accepted": True,
        "delta_conflicts": 12,
        "delta_decisions": 30,
        "delta_propagations": 1000,
        "wall_microseconds": 500,
    }
    _consume_query(state, row, "self-test")
    records, order = _attention_and_order(state)
    if set(order) != set(range(1, KEY_BITS + 1)):
        raise SelectorError("self-test permutation failed")
    if state["best_exact_core_width"] != 248:
        raise SelectorError("self-test exact core failed")
    if not all(item["attention"] > 0.0 for item in records):
        raise SelectorError("self-test epsilon floor failed")
    if _mask(mask_all, "self-test") != (1 << KEY_BITS) - 1:
        raise SelectorError("self-test mask decoding failed")
    print("self-test: PASS")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--follow",
        action="store_true",
        help="tail active exact-core streams indefinitely; there is no wall timeout",
    )
    parser.add_argument(
        "--poll-seconds",
        type=float,
        default=1.0,
        help="poll interval in follow mode (default: 1.0)",
    )
    parser.add_argument("--self-test", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    if arguments.self_test:
        _self_test()
        return 0
    if not math.isfinite(arguments.poll_seconds) or arguments.poll_seconds <= 0.0:
        raise SelectorError("--poll-seconds must be finite and positive")

    WORK.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o644)
    with os.fdopen(descriptor, "w", encoding="ascii") as lock_handle:
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SelectorError("another living selector already holds the lock") from exc
        lock_handle.write(f"{os.getpid()}\n")
        lock_handle.flush()

        started_at = _now()
        _atomic_json(
            PID_RECORD,
            {
                "schema": "o1-256-living-core-selector-process-v1",
                "attempt_id": ATTEMPT_ID,
                "pid": os.getpid(),
                "started_at": started_at,
                "follow": arguments.follow,
                "poll_seconds": arguments.poll_seconds,
                "wall_timeout_seconds": None,
                "status": "running",
            },
        )

        state = _load_state()
        stop = False

        def request_stop(_signum: int, _frame: object) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)
        try:
            while True:
                processed, report = _process_available(state)
                if processed:
                    print(
                        json.dumps(
                            {
                                "at": _now(),
                                "processed_rows": processed,
                                "total_rows": report["stream_rows_seen"],
                                "generation": report["generation"],
                                "best_exact_core_width": report["best_exact_core_width"],
                                "order_sha256": report["order_sha256"],
                                "order_head16": report["order_head32"][:16],
                            },
                            separators=(",", ":"),
                        ),
                        flush=True,
                    )
                if not arguments.follow or stop:
                    break
                time.sleep(arguments.poll_seconds)
        finally:
            _atomic_json(
                PID_RECORD,
                {
                    "schema": "o1-256-living-core-selector-process-v1",
                    "attempt_id": ATTEMPT_ID,
                    "pid": os.getpid(),
                    "started_at": started_at,
                    "stopped_at": _now(),
                    "follow": arguments.follow,
                    "poll_seconds": arguments.poll_seconds,
                    "wall_timeout_seconds": None,
                    "status": "stopped",
                },
            )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SelectorError as error:
        print(f"living-core-selector: {error}", file=sys.stderr)
        raise SystemExit(2) from error
