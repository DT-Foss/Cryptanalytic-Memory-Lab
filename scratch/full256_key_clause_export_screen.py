"""Passive key-only learned-clause export on the frozen registry-P8 streams.

The observer consumes complete CaDiCaL learned clauses and retains a clause only
when every literal already belongs to key variables 1..256.  Mixed clauses are
never projected by deleting internal literals.  The existing C8 and C8+G3426
P8 transcripts must reproduce exactly; otherwise the callback is instrumentation,
not science.  Candidate key implicates freeze before the historical reveal and
remain pending hit-only entailment checking.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import os
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence

from o1_crypto_lab.o1_relational_search import build_native_guided_search

import full256_causal_registry_backbone_screen as backbone
import full256_registry_p8_stream_screen as p8


ATTEMPT_ID = "SCRATCH-FULL256-KEY-CLAUSE-EXPORT-A"
SCHEMA = "o1-256-full256-key-clause-export-screen-v1"
FREEZE_SCHEMA = "o1-256-full256-key-clause-export-freeze-v1"
FOOTER_SCHEMA = "o1-256-cadical-key-clause-export-footer-v1"
SPOOL_HEADER_SCHEMA = "o1-256-key-clause-spool-header-v1"
SPOOL_OCCURRENCE_SCHEMA = "o1-256-key-clause-spool-occurrence-v1"
ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "scratch/cadical_full256_key_clause_export.cpp"
NATIVE_SOURCE_SHA256 = (
    "3aa101cccabe96e41d627f22e63d534bedda00583736e2a65ea4fe3452236c7b"
)
EMBEDDED_P8_SOURCE = ROOT / "scratch/cadical_o1_p8_causal_stream.cpp"
EMBEDDED_P8_SOURCE_SHA256 = p8.NATIVE_SOURCE_SHA256
VERIFY_SOURCE = p8.VERIFY_SOURCE
VERIFY_SOURCE_SHA256 = p8.VERIFY_SOURCE_SHA256
PRIOR_RESULT = (
    ROOT / "research/SCRATCH_FULL256_REGISTRY_P8_STREAM_RESULT_20260721.json"
)
PRIOR_RESULT_SHA256 = (
    "12d2f4abc3134cc05832911c5d405517377f8ab30fff187d2195ab1bc1791ca5"
)
EXPECTED_TRANSCRIPTS: Mapping[str, Mapping[str, object]] = {
    "base_c8": {
        "sha256": "21480e2c14c33b54daebe7ec4c6565c337d5a70c5b2a2276697ec439ac41b8d5",
        "conflicts": 131_239,
        "decisions": 2_705_780,
        "propagations": 524_355_333,
    },
    "conditioned_c8_g3426": {
        "sha256": "4c596e50b6a3d4413b13fa1c8d4ead3139f926255df7ccc74061562b84a55bf7",
        "conflicts": 131_242,
        "decisions": 3_015_287,
        "propagations": 604_013_330,
    },
}
MAXIMUM_NATIVE_STDOUT_BYTES = 8 * 1024 * 1024
MAXIMUM_SPOOL_BYTES = 512 * 1024 * 1024
EXPECTED_NATIVE_LINES = p8.CELL_COUNT + 2
BITMAP_HEX_DIGITS = 128
BITMAP_ENCODING = (
    "512-bit lowercase big-endian integer hex; bit 2*(variable-1) is the "
    "negative literal and bit 2*(variable-1)+1 is the positive literal"
)


class KeyClauseExportError(RuntimeError):
    """A source, passive transcript, clause type, or freeze boundary differs."""


def _canonical_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise KeyClauseExportError("document is not canonical JSON") from exc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def _children_cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime + usage.ru_stime)


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise KeyClauseExportError(f"{name} is not an integer")
    return value


def _histogram(
    value: object,
    name: str,
    *,
    maximum_key: int,
) -> dict[int, int]:
    if not isinstance(value, list):
        raise KeyClauseExportError(f"{name} is not a list")
    result: dict[int, int] = {}
    previous = -1
    for index, raw in enumerate(value):
        if not isinstance(raw, list) or len(raw) != 2:
            raise KeyClauseExportError(f"{name}[{index}] differs")
        key = _integer(raw[0], f"{name}[{index}].key")
        count = _integer(raw[1], f"{name}[{index}].count")
        if key <= previous or key < 0 or key > maximum_key or count <= 0:
            raise KeyClauseExportError(f"{name}[{index}] is invalid")
        previous = key
        result[key] = count
    return result


def _literal_bitmap(clause: Sequence[object]) -> int:
    bitmap = 0
    previous_variable = 0
    for index, raw in enumerate(clause):
        literal = _integer(raw, f"clause[{index}]")
        variable = abs(literal)
        if variable < 1 or variable > 256 or variable <= previous_variable:
            raise KeyClauseExportError("key-only clause is not canonical")
        previous_variable = variable
        bit = 2 * (variable - 1) + int(literal > 0)
        bitmap |= 1 << bit
    return bitmap


def _bitmap_hex(bitmap: int) -> str:
    if bitmap < 0 or bitmap.bit_length() > 512:
        raise KeyClauseExportError("literal bitmap exceeds 512 bits")
    return f"{bitmap:0{BITMAP_HEX_DIGITS}x}"


def _clause_satisfied_by_key(bitmap: int, key: bytes) -> bool:
    if len(key) != 32:
        raise KeyClauseExportError("target key is not 256 bits")
    for variable in range(1, 257):
        negative = 1 << (2 * (variable - 1))
        positive = negative << 1
        if not bitmap & (negative | positive):
            continue
        bit_index = variable - 1
        bit = (key[bit_index // 8] >> (bit_index % 8)) & 1
        if (bitmap & positive and bit == 1) or (bitmap & negative and bit == 0):
            return True
    return False


def _exact_subsumption_antichain(bitmaps: Sequence[int]) -> list[int]:
    """Return a deterministic exact signed-clause subsumption antichain."""

    by_width: dict[int, set[int]] = {}
    retained: list[int] = []
    for bitmap in sorted(set(bitmaps), key=lambda value: (value.bit_count(), value)):
        width = bitmap.bit_count()
        positions = tuple(index for index in range(512) if bitmap >> index & 1)
        subsumed = False
        for smaller_width in sorted(by_width):
            if smaller_width >= width:
                break
            candidates = by_width[smaller_width]
            combination_count = math.comb(width, smaller_width)
            if combination_count <= len(candidates):
                for combination in itertools.combinations(positions, smaller_width):
                    candidate = sum(1 << bit for bit in combination)
                    if candidate in candidates:
                        subsumed = True
                        break
            elif any(candidate & bitmap == candidate for candidate in candidates):
                subsumed = True
            if subsumed:
                break
        if not subsumed:
            by_width.setdefault(width, set()).add(bitmap)
            retained.append(bitmap)
    return retained


def _signed_support(
    occurrences: Mapping[int, Mapping[str, int]],
) -> list[list[int]]:
    unique_negative = [0] * 256
    unique_positive = [0] * 256
    occurrence_negative = [0] * 256
    occurrence_positive = [0] * 256
    for bitmap, metadata in occurrences.items():
        count = metadata["occurrence_count"]
        for variable in range(1, 257):
            negative_bit = 2 * (variable - 1)
            positive_bit = negative_bit + 1
            if bitmap >> negative_bit & 1:
                unique_negative[variable - 1] += 1
                occurrence_negative[variable - 1] += count
            if bitmap >> positive_bit & 1:
                unique_positive[variable - 1] += 1
                occurrence_positive[variable - 1] += count
    return [
        [
            variable,
            unique_negative[variable - 1],
            unique_positive[variable - 1],
            occurrence_negative[variable - 1],
            occurrence_positive[variable - 1],
        ]
        for variable in range(1, 257)
        if unique_negative[variable - 1] or unique_positive[variable - 1]
    ]


def _validate_footer(value: Mapping[str, object], *, spool_bytes: int) -> dict[str, object]:
    if value.get("schema") != FOOTER_SCHEMA:
        raise KeyClauseExportError("native key-clause footer schema differs")
    integer_fields = (
        "learned_clause_callbacks",
        "accepted_clause_count",
        "received_clause_literals",
        "mixed_clause_count",
        "mixed_key_literal_sum",
        "mixed_max_key_literals",
        "key_only_occurrence_count",
        "spool_bytes",
    )
    normalized = dict(value)
    for name in integer_fields:
        if _integer(value.get(name), f"footer.{name}") < 0:
            raise KeyClauseExportError(f"footer.{name} is negative")
    callbacks = _integer(value["learned_clause_callbacks"], "callbacks")
    accepted = _integer(value["accepted_clause_count"], "accepted")
    mixed = _integer(value["mixed_clause_count"], "mixed")
    key_only = _integer(value["key_only_occurrence_count"], "key-only")
    if accepted != callbacks or mixed + key_only != callbacks:
        raise KeyClauseExportError("native callback accounting differs")
    if _integer(value["spool_bytes"], "spool bytes") != spool_bytes:
        raise KeyClauseExportError("native spool byte accounting differs")

    learned_widths = _histogram(
        value.get("learned_width_histogram"),
        "learned_width_histogram",
        maximum_key=backbone.BASE_VARIABLE_COUNT,
    )
    key_counts = _histogram(
        value.get("key_literal_count_histogram"),
        "key_literal_count_histogram",
        maximum_key=256,
    )
    key_widths = _histogram(
        value.get("key_only_width_histogram"),
        "key_only_width_histogram",
        maximum_key=256,
    )
    if sum(learned_widths.values()) != callbacks or sum(key_counts.values()) != callbacks:
        raise KeyClauseExportError("native learned histogram count differs")
    if sum(width * count for width, count in learned_widths.items()) != _integer(
        value["received_clause_literals"], "received literals"
    ):
        raise KeyClauseExportError("native learned literal total differs")
    if sum(key_widths.values()) != key_only:
        raise KeyClauseExportError("native key-only width histogram differs")
    mixed_key_sum = sum(key * count for key, count in key_counts.items()) - sum(
        width * count for width, count in key_widths.items()
    )
    if mixed_key_sum != _integer(value["mixed_key_literal_sum"], "mixed key sum"):
        raise KeyClauseExportError("native mixed key-literal sum differs")
    if mixed:
        if not 0 <= _integer(value["mixed_max_key_literals"], "mixed max") <= 255:
            raise KeyClauseExportError("native mixed maximum differs")
    elif value.get("mixed_max_key_literals") != 0:
        raise KeyClauseExportError("empty mixed population has nonzero maximum")

    first_ordinal = value.get("first_key_only_cell_ordinal")
    first_callback = value.get("first_key_only_callback_index")
    if key_only == 0:
        if first_ordinal is not None or first_callback is not None:
            raise KeyClauseExportError("zero key-only footer has a first hit")
    else:
        ordinal = _integer(first_ordinal, "first key-only ordinal")
        callback = _integer(first_callback, "first key-only callback")
        if not 0 <= ordinal < p8.CELL_COUNT or not 1 <= callback <= callbacks:
            raise KeyClauseExportError("first key-only hit differs")
    normalized["learned_width_histogram"] = [
        [key, learned_widths[key]] for key in sorted(learned_widths)
    ]
    normalized["key_literal_count_histogram"] = [
        [key, key_counts[key]] for key in sorted(key_counts)
    ]
    normalized["key_only_width_histogram"] = [
        [key, key_widths[key]] for key in sorted(key_widths)
    ]
    return normalized


def _read_spool(path: Path, footer: Mapping[str, object]) -> dict[str, object]:
    if not path.is_file() or path.stat().st_size > MAXIMUM_SPOOL_BYTES:
        raise KeyClauseExportError("key-clause spool is absent or oversized")
    occurrences: dict[int, dict[str, int]] = {}
    occurrence_count = 0
    first_ordinal: int | None = None
    first_callback: int | None = None
    previous_callback = 0
    with path.open("rb") as handle:
        header_raw = handle.readline()
        try:
            header = json.loads(header_raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KeyClauseExportError("key-clause spool header is invalid") from exc
        if header != {"schema": SPOOL_HEADER_SCHEMA, "key_bits": 256}:
            raise KeyClauseExportError("key-clause spool header differs")
        for line_index, raw in enumerate(handle, start=1):
            try:
                value = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise KeyClauseExportError(
                    f"key-clause spool row {line_index} is invalid"
                ) from exc
            if not isinstance(value, dict) or value.get("schema") != SPOOL_OCCURRENCE_SCHEMA:
                raise KeyClauseExportError("key-clause spool occurrence schema differs")
            ordinal = _integer(value.get("cell_ordinal"), "spool.cell_ordinal")
            callback = _integer(value.get("callback_index"), "spool.callback_index")
            clause = value.get("clause")
            if (
                not 0 <= ordinal < p8.CELL_COUNT
                or callback <= previous_callback
                or not isinstance(clause, list)
            ):
                raise KeyClauseExportError("key-clause spool occurrence differs")
            previous_callback = callback
            bitmap = _literal_bitmap(clause)
            metadata = occurrences.get(bitmap)
            if metadata is None:
                occurrences[bitmap] = {
                    "occurrence_count": 1,
                    "first_cell_ordinal": ordinal,
                    "first_callback_index": callback,
                }
            else:
                metadata["occurrence_count"] += 1
            occurrence_count += 1
            if first_ordinal is None:
                first_ordinal = ordinal
                first_callback = callback
    expected_occurrences = _integer(
        footer.get("key_only_occurrence_count"), "footer key-only occurrences"
    )
    if occurrence_count != expected_occurrences:
        raise KeyClauseExportError("spool/native key-only occurrence count differs")
    if first_ordinal != footer.get("first_key_only_cell_ordinal") or first_callback != footer.get(
        "first_key_only_callback_index"
    ):
        raise KeyClauseExportError("spool/native first key-only hit differs")

    unique = sorted(occurrences, key=lambda value: (value.bit_count(), value))
    antichain = _exact_subsumption_antichain(unique)
    widths = [value.bit_count() for value in unique]
    antichain_widths = [value.bit_count() for value in antichain]
    return {
        "schema": "o1-256-typed-key-implicate-candidate-sidecar-v1",
        "promotion_status": "pending_hit_only_checked_entailment",
        "literal_bitmap_encoding": BITMAP_ENCODING,
        "spool_sha256": _sha256_file(path),
        "spool_serialized_bytes": path.stat().st_size,
        "occurrence_count": occurrence_count,
        "unique_clause_count": len(unique),
        "duplicate_occurrence_count": occurrence_count - len(unique),
        "minimum_unique_width": min(widths) if widths else None,
        "maximum_unique_width": max(widths) if widths else None,
        "structured_unique_width_le_254_count": sum(width <= 254 for width in widths),
        "dense_unique_width_255_or_256_count": sum(width >= 255 for width in widths),
        "subsumption_antichain_count": len(antichain),
        "minimum_antichain_width": min(antichain_widths) if antichain_widths else None,
        "unique_clause_bitmaps_hex": [_bitmap_hex(value) for value in unique],
        "subsumption_antichain_bitmaps_hex": [
            _bitmap_hex(value) for value in antichain
        ],
        "signed_coordinate_support": _signed_support(occurrences),
        "occurrences": [
            {
                "clause_bitmap_hex": _bitmap_hex(bitmap),
                **occurrences[bitmap],
            }
            for bitmap in unique
        ],
    }


def _run_native_jsonl(
    executable: Path,
    command_tail: Sequence[str],
    *,
    arm_name: str,
) -> list[dict[str, object]]:
    try:
        process = subprocess.Popen(
            [str(executable), *command_tail],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise KeyClauseExportError("native key-clause helper failed to start") from exc
    stop = threading.Event()
    violation: list[str] = []
    watcher = threading.Thread(
        target=p8._watch_native_resources,  # noqa: SLF001
        args=(process.pid, stop, violation),
        daemon=True,
    )
    watcher.start()
    started = time.monotonic()
    rows: list[dict[str, object]] = []
    byte_count = 0
    try:
        for index in range(EXPECTED_NATIVE_LINES):
            deadline = (
                started + p8.NATIVE_SETUP_TIMEOUT_SECONDS
                if index == 0
                else started + p8.ARM_TIMEOUT_SECONDS
            )
            raw = p8._read_native_line(  # noqa: SLF001
                process,
                deadline=deadline,
                violation=violation,
            )
            if not raw:
                return_code = process.wait(timeout=5.0)
                stderr = (
                    process.stderr.read().decode("utf-8", errors="replace").strip()
                    if process.stderr is not None
                    else ""
                )
                detail = stderr or f"exit status {return_code}"
                raise KeyClauseExportError(
                    f"native key-clause JSONL ended at {index}/{EXPECTED_NATIVE_LINES}: {detail}"
                )
            byte_count += len(raw)
            if byte_count > MAXIMUM_NATIVE_STDOUT_BYTES:
                raise KeyClauseExportError("native key-clause stdout cap exceeded")
            try:
                value = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise KeyClauseExportError(
                    f"native key-clause row {index} is not JSON"
                ) from exc
            if not isinstance(value, dict):
                raise KeyClauseExportError("native key-clause row is not an object")
            rows.append(value)
            if 0 < index <= p8.CELL_COUNT and index % 32 == 0:
                print(
                    f"key-clause export: {arm_name} {index}/256 cells",
                    file=sys.stderr,
                    flush=True,
                )
        remaining = max(0.0, started + p8.ARM_TIMEOUT_SECONDS - time.monotonic())
        try:
            return_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise KeyClauseExportError("native key-clause arm timeout expired") from exc
        if process.stdout is None or process.stderr is None:
            raise KeyClauseExportError("native key-clause pipe is absent")
        trailing = process.stdout.read()
        stderr = process.stderr.read().decode("utf-8", errors="replace").strip()
        byte_count += len(trailing)
        if trailing.strip() or byte_count > MAXIMUM_NATIVE_STDOUT_BYTES:
            raise KeyClauseExportError("native key-clause output contains extra rows")
        if violation:
            raise KeyClauseExportError(violation[0])
        if return_code != 0 or stderr:
            detail = stderr or f"exit status {return_code}"
            raise KeyClauseExportError(f"native key-clause helper failed: {detail}")
        return rows
    finally:
        stop.set()
        watcher.join(timeout=3.0)
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def _first_hit_work(
    footer: Mapping[str, object], rows: Sequence[Mapping[str, object]]
) -> dict[str, object] | None:
    ordinal = footer.get("first_key_only_cell_ordinal")
    if ordinal is None:
        return None
    index = _integer(ordinal, "first hit ordinal")
    row = rows[index]
    before = rows[index - 1] if index else None
    return {
        "cell_ordinal": index,
        "callback_index": footer["first_key_only_callback_index"],
        "cell_mask": row["mask"],
        "cell_delta_conflicts": row["delta_conflicts"],
        "cell_delta_decisions": row["delta_decisions"],
        "cell_delta_propagations": row["delta_propagations"],
        "cumulative_conflicts_before_cell": (
            before["cumulative_conflicts"] if before is not None else 0
        ),
        "cumulative_conflicts_after_cell": row["cumulative_conflicts"],
    }


def _run_arm(
    executable: Path,
    cnf: Path,
    spool: Path,
    *,
    name: str,
    public: backbone.PublicTargetView,
) -> dict[str, object]:
    values = _run_native_jsonl(
        executable,
        (
            "--cnf",
            str(cnf),
            "--mode",
            "internal",
            "--coordinates",
            ",".join(str(value) for value in p8.COORDINATES),
            "--conflict-limit",
            str(p8.CONFLICT_LIMIT),
            "--seed",
            str(p8.SEED),
            "--key-clause-spool",
            str(spool),
        ),
        arm_name=name,
    )
    header, rows = p8._validate_native_values(values[:-1], public=public)  # noqa: SLF001
    arm = p8._arm_summary(name, header, rows)  # noqa: SLF001
    expected = EXPECTED_TRANSCRIPTS[name]
    for field, expected_value in (
        ("transcript_sha256", expected["sha256"]),
        ("total_conflicts", expected["conflicts"]),
        ("total_decisions", expected["decisions"]),
        ("total_propagations", expected["propagations"]),
        ("sat_count", 0),
        ("unsat_count", 0),
        ("unknown_count", p8.CELL_COUNT),
    ):
        if arm.get(field) != expected_value:
            raise KeyClauseExportError(f"passive {name} transcript {field} differs")
    if not spool.is_file():
        raise KeyClauseExportError(f"{name} key-clause spool was not written")
    footer = _validate_footer(values[-1], spool_bytes=spool.stat().st_size)
    sidecar = _read_spool(spool, footer)
    summary = {key: value for key, value in arm.items() if key != "rows"}
    summary["passive_observer_reproduces_prior_transcript"] = True
    summary["learner_footer"] = footer
    summary["typed_key_implicate_candidate_sidecar"] = sidecar
    summary["first_key_only_hit_work_bracket"] = _first_hit_work(footer, rows)
    print(f"key-clause export: {name} 256/256 cells", file=sys.stderr, flush=True)
    return summary


def _freeze_document(
    *,
    public_digest: str,
    augmented_sha256: str,
    registry_sha256: str,
    arms: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    return {
        "schema": FREEZE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "truth_or_reveal_read": False,
        "public_view_sha256": public_digest,
        "base_cnf_sha256": backbone.BASE_CNF_SHA256,
        "augmented_cnf_sha256": augmented_sha256,
        "registry_sha256": registry_sha256,
        "native_source_sha256": NATIVE_SOURCE_SHA256,
        "embedded_p8_source_sha256": EMBEDDED_P8_SOURCE_SHA256,
        "prior_p8_result_sha256_reference": PRIOR_RESULT_SHA256,
        "coordinates": list(p8.COORDINATES),
        "schedule": "binary-reflected-gray",
        "seed": p8.SEED,
        "conflict_limit_per_cell": p8.CONFLICT_LIMIT,
        "clause_type_boundary": {
            "base_c8": "public-c8-key-implicate-candidate",
            "conditioned_c8_g3426": (
                "c8-and-score-threshold-registry-key-implicate-candidate"
            ),
            "mixed_internal_literals_deleted": False,
            "threshold_no_good_vault_imported": False,
            "checked_entailment_completed": False,
        },
        "arms": {name: dict(arm) for name, arm in arms.items()},
    }


def _sidecar(arm: Mapping[str, object]) -> Mapping[str, object]:
    value = arm.get("typed_key_implicate_candidate_sidecar")
    if not isinstance(value, Mapping):
        raise KeyClauseExportError("typed key-implicate sidecar is absent")
    return value


def _sidecar_bitmap_set(sidecar: Mapping[str, object], name: str) -> set[int]:
    raw = sidecar.get("unique_clause_bitmaps_hex")
    if not isinstance(raw, list):
        raise KeyClauseExportError(f"{name} unique key-clause bitmap list differs")
    result: set[int] = set()
    for index, value in enumerate(raw):
        if not isinstance(value, str) or len(value) != BITMAP_HEX_DIGITS:
            raise KeyClauseExportError(f"{name} key-clause bitmap {index} differs")
        try:
            bitmap = int(value, 16)
        except ValueError as exc:
            raise KeyClauseExportError(f"{name} key-clause bitmap is not hex") from exc
        if bitmap in result:
            raise KeyClauseExportError(f"{name} key-clause bitmap repeats")
        result.add(bitmap)
    if len(result) != _integer(sidecar.get("unique_clause_count"), f"{name} unique"):
        raise KeyClauseExportError(f"{name} unique key-clause count differs")
    return result


def _target_satisfaction(
    arm: Mapping[str, object], truth_key: bytes
) -> dict[str, object]:
    sidecar = _sidecar(arm)
    raw = sidecar.get("unique_clause_bitmaps_hex")
    if not isinstance(raw, list):
        raise KeyClauseExportError("unique key-clause bitmap list differs")
    satisfied = 0
    for value in raw:
        if not isinstance(value, str) or len(value) != BITMAP_HEX_DIGITS:
            raise KeyClauseExportError("key-clause bitmap encoding differs")
        try:
            bitmap = int(value, 16)
        except ValueError as exc:
            raise KeyClauseExportError("key-clause bitmap is not hex") from exc
        if not _clause_satisfied_by_key(bitmap, truth_key):
            raise KeyClauseExportError("late target falsifies exported key clause")
        satisfied += 1
    return {
        "unique_clause_count": len(raw),
        "target_satisfied_clause_count": satisfied,
        "all_target_satisfied": satisfied == len(raw),
    }


def _self_test() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1-key-clause-self-test-") as temporary:
        spool = Path(temporary) / "clauses.jsonl"
        records = [
            {"schema": SPOOL_HEADER_SCHEMA, "key_bits": 256},
            {
                "schema": SPOOL_OCCURRENCE_SCHEMA,
                "cell_ordinal": 4,
                "callback_index": 1,
                "clause": [-1, 2],
            },
            {
                "schema": SPOOL_OCCURRENCE_SCHEMA,
                "cell_ordinal": 5,
                "callback_index": 2,
                "clause": [-1, 2],
            },
            {
                "schema": SPOOL_OCCURRENCE_SCHEMA,
                "cell_ordinal": 7,
                "callback_index": 3,
                "clause": [3],
            },
        ]
        spool.write_bytes(b"".join(_canonical_bytes(record) + b"\n" for record in records))
        footer = {
            "schema": FOOTER_SCHEMA,
            "learned_clause_callbacks": 5,
            "accepted_clause_count": 5,
            "received_clause_literals": 308,
            "mixed_clause_count": 2,
            "mixed_key_literal_sum": 1,
            "mixed_max_key_literals": 1,
            "key_only_occurrence_count": 3,
            "spool_bytes": spool.stat().st_size,
            "first_key_only_cell_ordinal": 4,
            "first_key_only_callback_index": 1,
            "learned_width_histogram": [[1, 1], [2, 2], [3, 1], [300, 1]],
            "key_literal_count_histogram": [[0, 1], [1, 2], [2, 2]],
            "key_only_width_histogram": [[1, 1], [2, 2]],
        }
        normalized = _validate_footer(footer, spool_bytes=spool.stat().st_size)
        sidecar = _read_spool(spool, normalized)
        if (
            sidecar["occurrence_count"] != 3
            or sidecar["unique_clause_count"] != 2
            or sidecar["duplicate_occurrence_count"] != 1
            or sidecar["subsumption_antichain_count"] != 2
        ):
            raise KeyClauseExportError("key-clause sidecar self-test differs")
    try:
        _literal_bitmap([257])
    except KeyClauseExportError:
        pass
    else:
        raise KeyClauseExportError("internal literal entered key-only sidecar")
    if not _clause_satisfied_by_key(_literal_bitmap([-1, 2]), bytes(32)):
        raise KeyClauseExportError("key-clause satisfaction self-test failed")
    try:
        _canonical_bytes({"bad": float("nan")})
    except KeyClauseExportError:
        pass
    else:
        raise KeyClauseExportError("nonfinite canonical JSON was accepted")
    return {
        "schema": "o1-256-full256-key-clause-export-self-test-v1",
        "passed": True,
        "science_artifacts_read": False,
        "historical_reveal_read": False,
        "checks": [
            "atomic complete-clause spool parsing",
            "canonical deduplication and exact subsumption antichain",
            "mixed/internal literals cannot enter key-only sidecar",
            "signed target-clause satisfaction",
            "canonical JSON rejects nonfinite values",
        ],
        "native_source_sha256": NATIVE_SOURCE_SHA256,
    }


def _science(output: Path) -> dict[str, object]:
    output = backbone._validated_output_path(output)  # noqa: SLF001
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    cpu_started = time.process_time()
    child_cpu_started = _children_cpu_seconds()
    for path, expected, name in (
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "key-clause native source"),
        (EMBEDDED_P8_SOURCE, EMBEDDED_P8_SOURCE_SHA256, "embedded P8 source"),
        (VERIFY_SOURCE, VERIFY_SOURCE_SHA256, "verify source"),
    ):
        if _sha256_file(path) != expected:
            raise KeyClauseExportError(f"{name} differs")
    backbone._assert_file_seal(  # noqa: SLF001
        backbone.BASE_CNF, backbone.BASE_CNF_SHA256, "APPLE8 CNF"
    )
    backbone._assert_file_seal(  # noqa: SLF001
        backbone.POTENTIAL_PATH, backbone.POTENTIAL_SHA256, "potential"
    )
    page23_before = backbone._tree_snapshot(backbone.PAGE23_BUNDLE)  # noqa: SLF001
    publication, public = backbone._load_publication()  # noqa: SLF001
    registry = backbone._reconstruct_registry()  # noqa: SLF001
    field = backbone.CriticalityPotentialField.from_bytes(
        backbone.POTENTIAL_PATH.read_bytes()
    )

    with tempfile.TemporaryDirectory(prefix="o1-full256-key-clause-export-") as temporary:
        workspace = Path(temporary)
        augmented = backbone._write_augmented_cnf(  # noqa: SLF001
            backbone.BASE_CNF,
            workspace / "apple8-plus-o1c110-registry.cnf",
            registry.clauses,
            expected_source_sha256=backbone.BASE_CNF_SHA256,
            expected_variables=backbone.BASE_VARIABLE_COUNT,
            expected_base_clauses=backbone.BASE_CLAUSE_COUNT,
        )
        native_build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-key-clause-export",
        )
        verify_build = build_native_guided_search(
            source=VERIFY_SOURCE,
            output=workspace / "cadical-full256-registry-verify",
        )
        arms: dict[str, dict[str, object]] = {}
        for name, cnf in (
            ("base_c8", backbone.BASE_CNF),
            ("conditioned_c8_g3426", augmented.path),
        ):
            arms[name] = _run_arm(
                native_build.executable,
                cnf,
                workspace / f"{name}-key-clauses.jsonl",
                name=name,
                public=public,
            )

        freeze_document = _freeze_document(
            public_digest=public.digest(),
            augmented_sha256=augmented.sha256,
            registry_sha256=registry.sha256,
            arms=arms,
        )
        freeze_path, freeze_sha, freeze_bytes = backbone._write_freeze(  # noqa: SLF001
            workspace, freeze_document
        )
        _reveal, truth_key = backbone._load_reveal_after_freeze(  # noqa: SLF001
            publication, freeze_path, freeze_sha
        )
        if _sha256_file(PRIOR_RESULT) != PRIOR_RESULT_SHA256:
            raise KeyClauseExportError("prior P8 result seal differs after freeze")
        survival_header, survival_row, survival_footer = (
            backbone._run_target_survival(  # noqa: SLF001
                verify_build.executable,
                augmented.path,
                truth_key,
                public,
                variables=backbone.BASE_VARIABLE_COUNT,
            )
        )
        assignment = backbone._truth_assignment(  # noqa: SLF001
            truth_key, public, registry.observed_variables
        )
        conditioned_truth = backbone._verify_conditioned_truth(  # noqa: SLF001
            registry, field, assignment
        )
        target_satisfaction = {
            name: _target_satisfaction(arm, truth_key) for name, arm in arms.items()
        }

        base_sidecar = _sidecar(arms["base_c8"])
        conditioned_sidecar = _sidecar(arms["conditioned_c8_g3426"])
        base_unique = _integer(base_sidecar.get("unique_clause_count"), "base unique")
        conditioned_unique = _integer(
            conditioned_sidecar.get("unique_clause_count"), "conditioned unique"
        )
        base_bitmaps = _sidecar_bitmap_set(base_sidecar, "base")
        conditioned_bitmaps = _sidecar_bitmap_set(conditioned_sidecar, "conditioned")
        if len(base_bitmaps) != base_unique or len(conditioned_bitmaps) != conditioned_unique:
            raise KeyClauseExportError("per-arm key-clause counts differ")
        combined_bitmaps = base_bitmaps | conditioned_bitmaps
        overlap_count = len(base_bitmaps & conditioned_bitmaps)
        structured = sum(bitmap.bit_count() <= 254 for bitmap in combined_bitmaps)
        total_unique = len(combined_bitmaps)
        if structured:
            classification = (
                "RETROSPECTIVE_STRUCTURED_KEY_CLAUSE_CANDIDATES_PENDING_CHECKED_ENTAILMENT"
            )
        elif total_unique:
            classification = (
                "RETROSPECTIVE_DENSE_KEY_CLAUSE_CANDIDATES_PENDING_CHECKED_ENTAILMENT"
            )
        else:
            classification = "RETROSPECTIVE_NO_KEY_ONLY_LEARNED_CLAUSE_EXPORT"

        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": classification,
            "started_at": started_at,
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "claim_boundary": {
                "retrospective_experiment": True,
                "blind_fresh_recovery_claimed": False,
                "both_observer_streams_frozen_before_historical_reveal_read": True,
                "passive_observer_must_reproduce_prior_solver_transcripts": True,
                "mixed_internal_literals_deleted": False,
                "candidate_clauses_promoted_without_checked_entailment": False,
                "threshold_no_good_vault_imported": False,
                "typed_key_implicate_sidecar_only": True,
                "page23_or_prior_runs_modified": False,
            },
            "mechanism": {
                "coordinates_one_based": list(p8.COORDINATES),
                "schedule": "binary-reflected-gray",
                "cell_count_per_arm": p8.CELL_COUNT,
                "seed": p8.SEED,
                "conflict_limit_per_cell": p8.CONFLICT_LIMIT,
                "learner_callback": "complete-atomic-cadical-learned-clauses",
                "key_only_rule": "retain iff every abs(literal) <= 256",
                "mixed_clause_projection": "forbidden",
                "native_source_sha256": NATIVE_SOURCE_SHA256,
            },
            "sources": {
                "base_cnf_sha256": backbone.BASE_CNF_SHA256,
                "augmented_cnf": augmented.describe(),
                "registry_sha256": registry.sha256,
                "registry_clause_count": registry.clause_count,
                "registry_literal_count": registry.literal_count,
                "public_view_sha256": public.digest(),
                "runner_sha256": _sha256_file(Path(__file__)),
                "native_build": native_build.describe(),
                "embedded_p8_source_sha256": EMBEDDED_P8_SOURCE_SHA256,
                "prior_p8_result_sha256": PRIOR_RESULT_SHA256,
                "verify_native_build": verify_build.describe(),
            },
            "attacker_freeze": {
                "sha256": freeze_sha,
                "serialized_bytes": freeze_bytes,
                "document": freeze_document,
            },
            "arms": arms,
            "science": {
                "base_key_only_unique_candidate_count": base_unique,
                "conditioned_key_only_unique_candidate_count": conditioned_unique,
                "cross_arm_duplicate_clause_count": overlap_count,
                "base_only_unique_candidate_count": len(
                    base_bitmaps - conditioned_bitmaps
                ),
                "conditioned_only_unique_candidate_count": len(
                    conditioned_bitmaps - base_bitmaps
                ),
                "combined_distinct_key_clause_candidate_count": total_unique,
                "combined_distinct_structured_width_le_254_candidate_count": (
                    structured
                ),
                "promoted_checked_key_implicate_count": 0,
                "promoted_attacker_valid_entropy_gain_bits": 0.0,
                "recovered_key_bits": 0,
                "recovered_keys": 0,
            },
            "late_target_survival": {
                "public_8_of_8_verified": True,
                "exported_clause_satisfaction": target_satisfaction,
                "conditioned_domain": conditioned_truth,
                "native_header": survival_header,
                "native_result": survival_row,
                "native_resource_footer": survival_footer,
                "truth_key_sha256": hashlib.sha256(truth_key).hexdigest(),
            },
            "resources": {
                "wall_seconds": time.perf_counter() - started,
                "process_cpu_seconds": time.process_time() - cpu_started,
                "child_cpu_seconds": _children_cpu_seconds() - child_cpu_started,
                "process_peak_rss_bytes": _peak_rss_bytes(),
                "native_process_rss_limit_bytes": p8.MAXIMUM_PROCESS_RSS_BYTES,
                "arm_timeout_seconds": p8.ARM_TIMEOUT_SECONDS,
                "maximum_spool_bytes_per_arm": MAXIMUM_SPOOL_BYTES,
                "mps_or_gpu": False,
                "page_burns": 0,
                "fresh_targets": 0,
                "development_label_reads": 0,
                "sibling_reads": 0,
                "sibling_writes": 0,
            },
        }
        if _peak_rss_bytes() > p8.MAXIMUM_PROCESS_RSS_BYTES:
            raise KeyClauseExportError("Python process RSS boundary exceeded")
        if backbone._tree_snapshot(backbone.PAGE23_BUNDLE) != page23_before:  # noqa: SLF001
            raise KeyClauseExportError("Page-23 bundle changed during key-clause export")
        backbone._assert_file_seal(  # noqa: SLF001
            backbone.BASE_CNF, backbone.BASE_CNF_SHA256, "APPLE8 CNF post-run"
        )
        for path, expected, name in (
            (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "key-clause native source"),
            (EMBEDDED_P8_SOURCE, EMBEDDED_P8_SOURCE_SHA256, "embedded P8 source"),
        ):
            if _sha256_file(path) != expected:
                raise KeyClauseExportError(f"{name} changed during run")
        backbone._atomic_output(output, result)  # noqa: SLF001
        return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Passively export key-only learned clauses from frozen P8 streams."
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    try:
        if arguments.self_test:
            if arguments.output is not None:
                raise KeyClauseExportError("--self-test forbids --output")
            result = _self_test()
        else:
            if arguments.output is None:
                raise KeyClauseExportError("science run requires --output")
            result = _science(arguments.output)
    except (
        KeyClauseExportError,
        p8.RegistryP8StreamError,
        backbone.CausalRegistryBackboneError,
    ) as exc:
        print(f"full256_key_clause_export_screen: {exc}", file=sys.stderr)
        return 1
    print(_canonical_bytes(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
