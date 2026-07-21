"""Exact Full256 key-core export from a public candidate stream.

The screen compares the retained APPLE8/C8 formula with a pure A518B
K4,4-Walsh compilation of the same eight-block public ChaCha20 relation.
Every wrong complete-key candidate is submitted as 256 assumptions to one
persistent CaDiCaL instance per arm.  An UNSAT failed-assumption core is
already an exact key-only implicate: no internal literal is projected away.

All attacker-side candidates, formulas, solver rows and derived one-hop
resolvents freeze before the historical reveal is opened.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence, cast

from o1_crypto_lab.chacha_trace import chacha20_blocks
from o1_crypto_lab.full256_multiblock_cnf import remap_full256_variable
from o1_crypto_lab.living_inverse import PublicTargetView
from o1_crypto_lab.o1_relational_search import build_native_guided_search

import full256_causal_registry_backbone_screen as backbone


ATTEMPT_ID = "SCRATCH-FULL256-K44-ASSUMPTION-CORE-A"
SCHEMA = "o1-256-full256-k44-assumption-core-screen-v1"
FREEZE_SCHEMA = "o1-256-full256-k44-assumption-core-freeze-v1"
SELF_TEST_SCHEMA = "o1-256-full256-k44-assumption-core-self-test-v1"
HEADER_SCHEMA = "o1-256-cadical-assumption-core-header-v1"
CANDIDATE_SCHEMA = "o1-256-cadical-assumption-core-candidate-v1"
FOOTER_SCHEMA = "o1-256-cadical-assumption-core-footer-v1"

ROOT = Path(__file__).resolve().parents[1]
APPLE_HELPER_DIRECTORY = ROOT / "research/apple_view_8"
if str(APPLE_HELPER_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(APPLE_HELPER_DIRECTORY))
import apple_view_8_crossblock_consequences as apple  # noqa: E402  # pyright: ignore[reportMissingImports]

NATIVE_SOURCE = ROOT / "scratch/cadical_full256_assumption_core.cpp"
NATIVE_SOURCE_SHA256 = (
    "60180481eb1c6a12d1bfd048d6b4907783e532fc4a291c0cbf3b844d0e2479ba"
)
APPLE_HELPER = APPLE_HELPER_DIRECTORY / "apple_view_8_crossblock_consequences.py"
APPLE_HELPER_SHA256 = (
    "f81e7ec7c6660e72c6b3c05f3fc4cd9f182b424d223a20c57698af382c6b7732"
)

BASE_CAPSULE = (
    ROOT
    / "runs/20260719_091954_O1C-0061_multiblock-joint-score-sieve-soft-stop-v1"
)
BASE_CNF = BASE_CAPSULE / "artifacts/cnf/full256-eight-block.cnf"
BASE_CNF_SHA256 = (
    "7d99d86b64fe1fdbf377f840260aeace79a35ef9ea703b2fb7fb36d4b5918a11"
)
BASE_VARIABLE_COUNT = 255_232
BASE_CLAUSE_COUNT = 1_504_080

C8_CNF = backbone.BASE_CNF
C8_CNF_SHA256 = backbone.BASE_CNF_SHA256
C8_VARIABLE_COUNT = backbone.BASE_VARIABLE_COUNT
C8_CLAUSE_COUNT = backbone.BASE_CLAUSE_COUNT
SEMANTIC_MAP = backbone.SEMANTIC_MAP_PATH
SEMANTIC_MAP_SHA256 = backbone.SEMANTIC_MAP_SHA256
PUBLICATION = backbone.PUBLICATION_PATH
PUBLICATION_SHA256 = backbone.PUBLICATION_FILE_SHA256
REVEAL = backbone.REVEAL_PATH
REVEAL_SHA256 = backbone.REVEAL_FILE_SHA256

O1C57_CAPSULE = backbone.TARGET_CAPSULE
CANDIDATE_PANEL = O1C57_CAPSULE / "candidate_keys.bin"
CANDIDATE_PANEL_SHA256 = (
    "d5e52a506334c7c0a4d7393eee3b6e9c4683ae67738a8ecf1fcdbb3f327a306f"
)
PRIMARY_SCORES = O1C57_CAPSULE / "scores/prefix-08-primary.f64le"
PRIMARY_SCORES_SHA256 = (
    "8bdcc5a004e002a26d0004e5929a419d5ab3133a8f608227d56860588ad87890"
)
SCORE_FREEZE = O1C57_CAPSULE / "score_freeze.json"
SCORE_FREEZE_SHA256 = (
    "dbedad689271bbcc3758f633800e1040d0da1710fb846a9f9e6ee49a1802c30c"
)

KEY_BITS = 256
KEY_BYTES = 32
PANEL_COUNT = 4_096
FAMILY_COUNT = 16
CANDIDATE_COUNT = 3 * FAMILY_COUNT
CONFLICT_LIMIT = 4_096
SEED = 0
MAXIMUM_NATIVE_OUTPUT_BYTES = 8 * 1024 * 1024
NATIVE_TIMEOUT_SECONDS = 1_800.0
MAXIMUM_NATIVE_RSS_BYTES = 1_610_612_736
MAXIMUM_PROCESS_RSS_BYTES = 805_306_368
MAXIMUM_TEMP_CNF_BYTES = 512 * 1024 * 1024
MINIMUM_TEMP_FREE_BYTES = 1 * 1024 * 1024 * 1024
MAXIMUM_ONE_HOP_RESOLVENTS = 2_048

FULL32_EDGES = (
    (1, 0),
    (2, 1),
    (3, 0),
    (3, 2),
    (4, 1),
    (4, 3),
    (5, 0),
    (5, 2),
    (5, 4),
    (6, 1),
    (6, 3),
    (6, 5),
    (7, 0),
    (7, 2),
    (7, 4),
    (7, 6),
)
DEPTH4_EDGES = (
    (2, 0),
    (3, 1),
    (4, 2),
    (5, 3),
    (6, 0),
    (6, 4),
    (7, 1),
    (7, 5),
)
DEPTH1_EDGES = ((4, 0), (5, 1), (6, 2), (7, 3))
EDGE_BANDS = ((32, FULL32_EDGES), (4, DEPTH4_EDGES), (1, DEPTH1_EDGES))
KEY_LANES = tuple(range(4, 12))


class K44AssumptionCoreError(RuntimeError):
    """A source seal, exact formula, solver core, or lifecycle differs."""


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
        raise K44AssumptionCoreError("document is not canonical JSON") from exc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _assert_seal(path: Path, expected: str, name: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha256_file(path) != expected:
        raise K44AssumptionCoreError(f"{name} seal differs")


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def _children_cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime + usage.ru_stime)


def _strict_json(payload: bytes, name: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise K44AssumptionCoreError(f"duplicate JSON key in {name}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise K44AssumptionCoreError(f"nonfinite JSON value in {name}: {value}")

    try:
        value = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise K44AssumptionCoreError(f"invalid JSON in {name}") from exc
    if not isinstance(value, dict):
        raise K44AssumptionCoreError(f"JSON root differs in {name}")
    return value


def _integer(value: object, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise K44AssumptionCoreError(f"{name} is not a valid integer")
    return value


def _literal(value: object, name: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value == 0
        or abs(value) > KEY_BITS
    ):
        raise K44AssumptionCoreError(f"{name} is not a key literal")
    return value


def _exact_fields(value: Mapping[str, object], fields: set[str], name: str) -> None:
    if set(value) != fields:
        raise K44AssumptionCoreError(f"{name} fields differ")


def _draw_unique_indices(
    *, seed: bytes, modulus: int, count: int, excluded: set[int]
) -> list[int]:
    if modulus <= 0 or count <= 0:
        raise K44AssumptionCoreError("deterministic draw shape differs")
    limit = (1 << 64) - ((1 << 64) % modulus)
    result: list[int] = []
    counter = 0
    while len(result) < count:
        block = hashlib.sha256(seed + struct.pack("<Q", counter)).digest()
        counter += 1
        for offset in range(0, len(block), 8):
            raw = int.from_bytes(block[offset : offset + 8], "little")
            if raw >= limit:
                continue
            candidate = raw % modulus
            if candidate in excluded or candidate in result:
                continue
            result.append(candidate)
            if len(result) == count:
                break
        if counter > 1_000_000:
            raise K44AssumptionCoreError("deterministic draw did not terminate")
    return result


def _load_public() -> tuple[dict[str, object], PublicTargetView]:
    _assert_seal(PUBLICATION, PUBLICATION_SHA256, "publication")
    publication, public = backbone._load_publication()  # noqa: SLF001
    if (
        public.digest() != backbone.PUBLIC_VIEW_SHA256
        or public.block_count != 8
        or public.counter_schedule
        != tuple(
            range(
                public.counter_schedule[0],
                public.counter_schedule[0] + public.block_count,
            )
        )
    ):
        raise K44AssumptionCoreError("public eight-block target differs")
    return publication, public


def _candidate_stream(
    public: PublicTargetView,
) -> tuple[list[dict[str, object]], bytes, list[int]]:
    for path, expected, name in (
        (CANDIDATE_PANEL, CANDIDATE_PANEL_SHA256, "candidate panel"),
        (PRIMARY_SCORES, PRIMARY_SCORES_SHA256, "primary score vector"),
        (SCORE_FREEZE, SCORE_FREEZE_SHA256, "score freeze"),
    ):
        _assert_seal(path, expected, name)
    panel_payload = CANDIDATE_PANEL.read_bytes()
    score_payload = PRIMARY_SCORES.read_bytes()
    if len(panel_payload) != PANEL_COUNT * KEY_BYTES or len(score_payload) != PANEL_COUNT * 8:
        raise K44AssumptionCoreError("candidate panel byte shape differs")
    panel = tuple(
        panel_payload[index * KEY_BYTES : (index + 1) * KEY_BYTES]
        for index in range(PANEL_COUNT)
    )
    scores = struct.unpack(f"<{PANEL_COUNT}d", score_payload)
    if len(set(panel)) != PANEL_COUNT or any(not math.isfinite(value) for value in scores):
        raise K44AssumptionCoreError("candidate panel uniqueness or score differs")

    ranked = sorted(range(PANEL_COUNT), key=lambda index: (-scores[index], panel[index]))
    top_indices = ranked[:FAMILY_COUNT]
    best = panel[top_indices[0]]
    public_seed = bytes.fromhex(public.digest())
    bit_positions = _draw_unique_indices(
        seed=b"O1-256-K44-CONTRAST-BITS-v1\0" + public_seed,
        modulus=KEY_BITS,
        count=FAMILY_COUNT,
        excluded=set(),
    )
    control_indices = _draw_unique_indices(
        seed=b"O1-256-K44-PANEL-CONTROLS-v1\0" + public_seed,
        modulus=PANEL_COUNT,
        count=FAMILY_COUNT,
        excluded=set(top_indices),
    )

    top_rows: list[dict[str, object]] = []
    contrast_rows: list[dict[str, object]] = []
    control_rows: list[dict[str, object]] = []
    for rank, index in enumerate(top_indices):
        top_rows.append(
            {
                "family": "o1_top",
                "family_index": rank,
                "key": panel[index],
                "panel_index": index,
                "o1_score": scores[index],
                "contrast_bit": None,
            }
        )
    for family_index, bit in enumerate(bit_positions):
        key = bytearray(best)
        key[bit // 8] ^= 1 << (bit % 8)
        contrast_rows.append(
            {
                "family": "top1_bitflip",
                "family_index": family_index,
                "key": bytes(key),
                "panel_index": None,
                "o1_score": None,
                "contrast_bit": bit,
            }
        )
    for family_index, index in enumerate(control_indices):
        control_rows.append(
            {
                "family": "panel_control",
                "family_index": family_index,
                "key": panel[index],
                "panel_index": index,
                "o1_score": scores[index],
                "contrast_bit": None,
            }
        )

    rows: list[dict[str, object]] = []
    for family_index in range(FAMILY_COUNT):
        rows.extend(
            (top_rows[family_index], contrast_rows[family_index], control_rows[family_index])
        )
    if len(rows) != CANDIDATE_COUNT or len({row["key"] for row in rows}) != CANDIDATE_COUNT:
        raise K44AssumptionCoreError("public candidate stream is not unique")

    matches: list[int] = []
    rendered: list[dict[str, object]] = []
    tsv = bytearray()
    for ordinal, row in enumerate(rows):
        key = row["key"]
        if not isinstance(key, bytes) or len(key) != KEY_BYTES:
            raise K44AssumptionCoreError("candidate key shape differs")
        if chacha20_blocks(
            key, public.counter_schedule[0], public.nonce, public.block_count
        ) == public.output_blocks:
            matches.append(ordinal)
        family = str(row["family"])
        tsv.extend(f"{family}\t{ordinal}\t{key.hex()}\n".encode("ascii"))
        rendered.append(
            {
                "ordinal": ordinal,
                "family": family,
                "family_index": row["family_index"],
                "key_hex": key.hex(),
                "panel_index": row["panel_index"],
                "o1_score": row["o1_score"],
                "contrast_bit": row["contrast_bit"],
                "public_8_of_8_match": ordinal in matches,
            }
        )
    return rendered, bytes(tsv), matches


def _clause_bytes(clause: Sequence[int]) -> bytes:
    return (" ".join(str(literal) for literal in (*clause, 0)) + "\n").encode("ascii")


def _build_k44_cnf(path: Path, public: PublicTargetView) -> dict[str, object]:
    if shutil.disk_usage(path.parent).free < MINIMUM_TEMP_FREE_BYTES:
        raise K44AssumptionCoreError("temporary disk headroom is too small")
    _assert_seal(BASE_CNF, BASE_CNF_SHA256, "canonical eight-block CNF")
    _assert_seal(SEMANTIC_MAP, SEMANTIC_MAP_SHA256, "semantic map")
    _assert_seal(APPLE_HELPER, APPLE_HELPER_SHA256, "APPLE8 helper")

    plan = apple.compile_crossblock_consequences(
        SEMANTIC_MAP,
        output_blocks=public.output_blocks,
        counters=public.counter_schedule,
        nonce=public.nonce,
        base_variable_count=BASE_VARIABLE_COUNT,
    )
    if len(plan.direct_clauses) != 2_048:
        raise K44AssumptionCoreError("direct public P20 unit inventory differs")
    output_words = tuple(struct.unpack("<16I", block) for block in public.output_blocks)
    added_clauses: list[tuple[int, ...]] = list(plan.direct_clauses)
    relation_rows: list[dict[str, object]] = []
    next_carry = BASE_VARIABLE_COUNT + 1
    band_counts: Counter[int] = Counter()
    band_odd_counts: Counter[int] = Counter()
    for lane in KEY_LANES:
        for width, edges in EDGE_BANDS:
            modulus_mask = (1 << width) - 1
            for high, low in edges:
                delta = (output_words[high][lane] - output_words[low][lane]) & modulus_mask
                left = tuple(
                    remap_full256_variable(variable, low)
                    for variable in plan.final_wires[lane][:width]
                )
                result = tuple(
                    remap_full256_variable(variable, high)
                    for variable in plan.final_wires[lane][:width]
                )
                encoding = apple.encode_constant_addition(
                    left, result, delta, next_carry
                )
                clause_digest = hashlib.sha256()
                for clause in encoding.clauses:
                    clause_digest.update(_clause_bytes(clause))
                relation_rows.append(
                    {
                        "lane": lane,
                        "high_block": high,
                        "low_block": low,
                        "width": width,
                        "delta": delta,
                        "first_carry_variable": next_carry,
                        "last_carry_variable": next_carry + width - 1,
                        "clause_count": len(encoding.clauses),
                        "clause_sha256": clause_digest.hexdigest(),
                    }
                )
                added_clauses.extend(encoding.clauses)
                next_carry += width
                band_counts[width] += 1
                band_odd_counts[width] += delta & 1

    added_variables = next_carry - BASE_VARIABLE_COUNT - 1
    variable_count = next_carry - 1
    if (
        len(relation_rows) != len(KEY_LANES) * 28
        or added_variables != 4_384
        or variable_count != 259_616
        or band_counts != Counter({32: 128, 4: 64, 1: 32})
    ):
        raise K44AssumptionCoreError("A518B K4,4 relation inventory differs")
    clause_count = BASE_CLAUSE_COUNT + len(added_clauses)
    augmentation_digest = hashlib.sha256()
    with BASE_CNF.open("rb") as source:
        header = source.readline()
        if header != b"p cnf 255232 1504080\n":
            raise K44AssumptionCoreError("canonical CNF header differs")
        try:
            with path.open("xb") as destination:
                destination.write(f"p cnf {variable_count} {clause_count}\n".encode("ascii"))
                shutil.copyfileobj(source, destination, length=1 << 20)
                for clause in added_clauses:
                    payload = _clause_bytes(clause)
                    destination.write(payload)
                    augmentation_digest.update(payload)
                destination.flush()
                os.fsync(destination.fileno())
        except OSError as exc:
            raise K44AssumptionCoreError("temporary K4,4 CNF write failed") from exc
    serialized_bytes = path.stat().st_size
    if serialized_bytes <= 0 or serialized_bytes > MAXIMUM_TEMP_CNF_BYTES:
        raise K44AssumptionCoreError("temporary K4,4 CNF size differs")
    _assert_seal(BASE_CNF, BASE_CNF_SHA256, "canonical eight-block CNF post-build")
    return {
        "schema": "o1-256-a518b-k44-cnf-v1",
        "sha256": _sha256_file(path),
        "serialized_bytes": serialized_bytes,
        "base_cnf_sha256": BASE_CNF_SHA256,
        "base_variable_count": BASE_VARIABLE_COUNT,
        "base_clause_count": BASE_CLAUSE_COUNT,
        "variable_count": variable_count,
        "clause_count": clause_count,
        "added_variable_count": added_variables,
        "added_clause_count": len(added_clauses),
        "direct_public_unit_count": len(plan.direct_clauses),
        "relation_count": len(relation_rows),
        "asserted_bit_depth_units_per_lane": 548,
        "asserted_bit_depth_units_total": 4_384,
        "relation_count_by_width": [[width, band_counts[width]] for width in (1, 4, 32)],
        "odd_delta_count_by_width": [
            [width, band_odd_counts[width]] for width in (1, 4, 32)
        ],
        "clause_order": "direct-units-then-lane-major-width32-width4-width1",
        "augmentation_sha256": augmentation_digest.hexdigest(),
        "relations": relation_rows,
        "target_key_included": False,
        "target_trace_included": False,
        "lifecycle": "temporary-copy-only",
    }


HEADER_FIELDS = {
    "schema",
    "cadical_version",
    "variables",
    "key_variables",
    "candidate_count",
    "conflict_limit_per_candidate",
    "seed",
    "state_lifecycle",
    "core_semantics",
    "peak_rss_bytes",
}
CANDIDATE_FIELDS = {
    "schema",
    "ordinal",
    "family",
    "key_hex",
    "status",
    "core_width",
    "core_mask_hex",
    "delta_conflicts",
    "delta_decisions",
    "delta_propagations",
    "cumulative_conflicts",
    "cumulative_decisions",
    "cumulative_propagations",
    "wall_microseconds",
    "peak_rss_bytes",
    "key_model_hex",
}
FOOTER_FIELDS = {
    "schema",
    "sat_count",
    "unsat_count",
    "unknown_count",
    "minimum_core_width",
    "total_conflicts",
    "total_decisions",
    "total_propagations",
    "peak_rss_bytes",
}


def _run_native(
    executable: Path,
    cnf: Path,
    candidate_file: Path,
    candidates: Sequence[Mapping[str, object]],
    *,
    variables: int,
) -> dict[str, object]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            (
                str(executable),
                "--cnf",
                str(cnf),
                "--candidates",
                str(candidate_file),
                "--conflict-limit",
                str(CONFLICT_LIMIT),
                "--seed",
                str(SEED),
            ),
            capture_output=True,
            timeout=NATIVE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise K44AssumptionCoreError("native assumption-core run failed") from exc
    wall_seconds = time.perf_counter() - started
    if completed.returncode:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise K44AssumptionCoreError(f"native assumption-core run failed: {detail}")
    if completed.stderr:
        raise K44AssumptionCoreError("native assumption-core stderr is not empty")
    if not 0 < len(completed.stdout) <= MAXIMUM_NATIVE_OUTPUT_BYTES:
        raise K44AssumptionCoreError("native assumption-core stdout size differs")
    raw_lines = completed.stdout.splitlines()
    if len(raw_lines) != len(candidates) + 2:
        raise K44AssumptionCoreError("native assumption-core row count differs")
    values = [_strict_json(line, f"native row {index}") for index, line in enumerate(raw_lines)]
    header = values[0]
    footer = values[-1]
    rows = values[1:-1]
    _exact_fields(header, HEADER_FIELDS, "native header")
    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != variables
        or header.get("key_variables") != KEY_BITS
        or header.get("candidate_count") != len(candidates)
        or header.get("conflict_limit_per_candidate") != CONFLICT_LIMIT
        or header.get("seed") != SEED
        or header.get("state_lifecycle")
        != "persistent-learned-clauses-across-candidates"
    ):
        raise K44AssumptionCoreError("native header contract differs")
    previous = (0, 0, 0)
    counts = Counter()
    minimum_core = KEY_BITS + 1
    for ordinal, (row, candidate) in enumerate(zip(rows, candidates, strict=True)):
        _exact_fields(row, CANDIDATE_FIELDS, f"native candidate {ordinal}")
        status = _integer(row.get("status"), f"status {ordinal}")
        core_width = _integer(row.get("core_width"), f"core width {ordinal}")
        mask = row.get("core_mask_hex")
        expected_key = candidate.get("key_hex")
        expected_family = candidate.get("family")
        if (
            row.get("schema") != CANDIDATE_SCHEMA
            or row.get("ordinal") != ordinal
            or row.get("family") != expected_family
            or row.get("key_hex") != expected_key
            or status not in (0, 10, 20)
            or not isinstance(mask, str)
            or len(mask) != 64
            or any(character not in "0123456789abcdef" for character in mask)
        ):
            raise K44AssumptionCoreError(f"native candidate {ordinal} identity differs")
        mask_bytes = bytes.fromhex(mask)
        if sum(byte.bit_count() for byte in mask_bytes) != core_width:
            raise K44AssumptionCoreError(f"native candidate {ordinal} mask differs")
        if status == 20:
            if not 1 <= core_width <= KEY_BITS or row.get("key_model_hex") is not None:
                raise K44AssumptionCoreError(f"UNSAT candidate {ordinal} differs")
            minimum_core = min(minimum_core, core_width)
        elif core_width != 0 or any(mask_bytes):
            raise K44AssumptionCoreError(f"non-UNSAT candidate {ordinal} has a core")
        if status == 10 and row.get("key_model_hex") != expected_key:
            raise K44AssumptionCoreError(f"SAT candidate {ordinal} model differs")
        if status != 10 and row.get("key_model_hex") is not None:
            raise K44AssumptionCoreError(f"non-SAT candidate {ordinal} has a model")
        cumulative = tuple(
            _integer(row.get(field), f"{field} {ordinal}")
            for field in (
                "cumulative_conflicts",
                "cumulative_decisions",
                "cumulative_propagations",
            )
        )
        delta = tuple(
            _integer(row.get(field), f"{field} {ordinal}")
            for field in ("delta_conflicts", "delta_decisions", "delta_propagations")
        )
        if tuple(cumulative[index] - previous[index] for index in range(3)) != delta:
            raise K44AssumptionCoreError(f"native candidate {ordinal} statistics differ")
        previous = cumulative
        counts[status] += 1
        if _integer(row.get("peak_rss_bytes"), "native RSS") > MAXIMUM_NATIVE_RSS_BYTES:
            raise K44AssumptionCoreError("native RSS boundary exceeded")
    _exact_fields(footer, FOOTER_FIELDS, "native footer")
    if (
        footer.get("schema") != FOOTER_SCHEMA
        or footer.get("sat_count") != counts[10]
        or footer.get("unsat_count") != counts[20]
        or footer.get("unknown_count") != counts[0]
        or footer.get("minimum_core_width")
        != (minimum_core if minimum_core <= KEY_BITS else None)
        or tuple(footer.get(field) for field in (
            "total_conflicts",
            "total_decisions",
            "total_propagations",
        ))
        != previous
    ):
        raise K44AssumptionCoreError("native footer differs")
    return {
        "header": header,
        "rows": rows,
        "footer": footer,
        "stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
        "stdout_bytes": len(completed.stdout),
        "wall_seconds": wall_seconds,
    }


def _core_clause(row: Mapping[str, object]) -> tuple[int, ...] | None:
    if row.get("status") != 20:
        return None
    key_hex = row.get("key_hex")
    mask_hex = row.get("core_mask_hex")
    if not isinstance(key_hex, str) or not isinstance(mask_hex, str):
        raise K44AssumptionCoreError("core row encoding differs")
    key = bytes.fromhex(key_hex)
    mask = bytes.fromhex(mask_hex)
    clause: list[int] = []
    for bit in range(KEY_BITS):
        if not (mask[bit // 8] >> (bit % 8)) & 1:
            continue
        variable = bit + 1
        assumed_true = bool((key[bit // 8] >> (bit % 8)) & 1)
        clause.append(-variable if assumed_true else variable)
    result = tuple(clause)
    if len(result) != row.get("core_width") or not result:
        raise K44AssumptionCoreError("failed-assumption clause reconstruction differs")
    return result


def _subsumption_antichain(clauses: Sequence[tuple[int, ...]]) -> list[tuple[int, ...]]:
    retained: list[tuple[int, ...]] = []
    retained_sets: list[frozenset[int]] = []
    for clause in sorted(set(clauses), key=lambda value: (len(value), value)):
        literals = frozenset(clause)
        if any(previous.issubset(literals) for previous in retained_sets):
            continue
        retained.append(clause)
        retained_sets.append(literals)
    return retained


def _width_histogram(clauses: Sequence[tuple[int, ...]]) -> list[list[int]]:
    counts = Counter(len(clause) for clause in clauses)
    return [[width, counts[width]] for width in sorted(counts)]


def _summarize_arm(name: str, native: Mapping[str, object]) -> dict[str, object]:
    raw_rows = native.get("rows")
    if not isinstance(raw_rows, list):
        raise K44AssumptionCoreError("native arm rows differ")
    enriched: list[dict[str, object]] = []
    clauses: list[tuple[int, ...]] = []
    family_widths: dict[str, list[int]] = {}
    for raw in raw_rows:
        if not isinstance(raw, Mapping):
            raise K44AssumptionCoreError("native arm row is not an object")
        row = dict(raw)
        clause = _core_clause(row)
        row["core_clause"] = list(clause) if clause is not None else None
        row["excluded_subcube_log2_cardinality"] = (
            KEY_BITS - len(clause) if clause is not None else None
        )
        if clause is not None:
            clauses.append(clause)
            family_widths.setdefault(str(row["family"]), []).append(len(clause))
        enriched.append(row)
    unique = sorted(set(clauses), key=lambda value: (len(value), value))
    antichain = _subsumption_antichain(unique)
    minimum = min((len(clause) for clause in unique), default=None)
    family_summary = {
        family: {
            "core_count": len(widths),
            "minimum_core_width": min(widths),
            "mean_core_width": sum(widths) / len(widths),
        }
        for family, widths in sorted(family_widths.items())
    }
    return {
        "name": name,
        "header": native["header"],
        "rows": enriched,
        "resource_footer": native["footer"],
        "stdout_sha256": native["stdout_sha256"],
        "stdout_bytes": native["stdout_bytes"],
        "wall_seconds": native["wall_seconds"],
        "direct_core_occurrence_count": len(clauses),
        "direct_unique_clause_count": len(unique),
        "direct_subsumption_antichain_count": len(antichain),
        "minimum_direct_core_width": minimum,
        "maximum_single_clause_excluded_subcube_log2_cardinality": (
            KEY_BITS - minimum if minimum is not None else None
        ),
        "direct_width_histogram": _width_histogram(unique),
        "direct_unique_clauses": [list(clause) for clause in unique],
        "direct_subsumption_antichain": [list(clause) for clause in antichain],
        "family_summary": family_summary,
    }


def _one_hop_resolution(arms: Mapping[str, Mapping[str, object]]) -> dict[str, object]:
    direct_by_arm: dict[
        str, dict[tuple[int, ...], list[dict[str, object]]]
    ] = {}
    for arm_name, arm in arms.items():
        direct = direct_by_arm.setdefault(arm_name, {})
        rows = arm.get("rows")
        if not isinstance(rows, list):
            raise K44AssumptionCoreError("resolution arm rows differ")
        for row in rows:
            if not isinstance(row, Mapping) or not isinstance(row.get("core_clause"), list):
                continue
            clause = tuple(int(value) for value in row["core_clause"])
            direct.setdefault(clause, []).append(
                {
                    "arm": arm_name,
                    "ordinal": row["ordinal"],
                    "family": row["family"],
                }
            )
    candidates: dict[tuple[str, tuple[int, ...]], dict[str, object]] = {}
    tested_pairs = 0
    for arm_name, direct in sorted(direct_by_arm.items()):
        clauses = sorted(direct, key=lambda value: (len(value), value))
        for left_index, left in enumerate(clauses):
            left_set = set(left)
            for right in clauses[left_index + 1 :]:
                tested_pairs += 1
                right_set = set(right)
                pivots = sorted(
                    literal for literal in left_set if -literal in right_set
                )
                if len(pivots) != 1:
                    continue
                pivot = pivots[0]
                resolvent_set = (left_set | right_set) - {pivot, -pivot}
                if not resolvent_set or any(
                    -literal in resolvent_set for literal in resolvent_set
                ):
                    continue
                resolvent = tuple(sorted(resolvent_set, key=abs))
                if resolvent in direct:
                    continue
                record = {
                    "arm": arm_name,
                    "clause": list(resolvent),
                    "width": len(resolvent),
                    "pivot_variable": abs(pivot),
                    "left_clause": list(left),
                    "right_clause": list(right),
                    "left_origins": direct[left],
                    "right_origins": direct[right],
                }
                identity = (arm_name, resolvent)
                previous = candidates.get(identity)
                if previous is None or _canonical_bytes(record) < _canonical_bytes(
                    previous
                ):
                    candidates[identity] = record
    ordered = sorted(candidates.values(), key=lambda row: (row["width"], row["clause"]))
    truncated = len(ordered) > MAXIMUM_ONE_HOP_RESOLVENTS
    ordered = ordered[:MAXIMUM_ONE_HOP_RESOLVENTS]
    derived = [
        tuple(
            _literal(value, "derived resolvent")
            for value in cast(list[object], row["clause"])
        )
        for row in ordered
    ]
    return {
        "rule": "same-arm-single-complementary-pivot-binary-resolution-no-projection",
        "tested_direct_clause_pairs": tested_pairs,
        "candidate_resolvent_count_before_cap": len(candidates),
        "retained_resolvent_count": len(ordered),
        "cap": MAXIMUM_ONE_HOP_RESOLVENTS,
        "cap_truncated": truncated,
        "minimum_resolvent_width": min((len(clause) for clause in derived), default=None),
        "width_histogram": _width_histogram(derived),
        "resolvents": ordered,
    }


def _science_summary(
    arms: Mapping[str, Mapping[str, object]], resolution: Mapping[str, object], public_matches: Sequence[int]
) -> dict[str, object]:
    direct = {
        tuple(int(value) for value in clause)
        for arm in arms.values()
        for clause in arm["direct_unique_clauses"]  # type: ignore[index]
    }
    raw_resolvents = resolution.get("resolvents")
    if not isinstance(raw_resolvents, list):
        raise K44AssumptionCoreError("resolution result differs")
    derived = {
        tuple(int(value) for value in row["clause"])
        for row in raw_resolvents
        if isinstance(row, Mapping) and isinstance(row.get("clause"), list)
    }
    combined = direct | derived
    antichain = _subsumption_antichain(tuple(combined))
    units = sorted(
        (clause[0] for clause in antichain if len(clause) == 1), key=abs
    )
    if any(-literal in units for literal in units):
        raise K44AssumptionCoreError("derived unit implications contradict")
    minimum = min((len(clause) for clause in combined), default=None)
    if public_matches:
        classification = "EXACT_FULL256_PUBLIC_PREIMAGE_RECOVERY"
    elif units:
        classification = "EXACT_KEY_BIT_RECOVERY"
    elif minimum is not None and minimum < KEY_BITS:
        classification = "EXACT_STRUCTURED_KEY_DOMAIN_CORE_EXPORT"
    elif minimum == KEY_BITS:
        classification = "EXACT_FULL_KEY_NOGOODS_ONLY"
    else:
        classification = "NO_ASSUMPTION_CORE_ACTIVATION"
    entropy_gain = (
        -math.log1p(-(2.0 ** (-minimum))) / math.log(2.0)
        if minimum is not None
        else 0.0
    )
    return {
        "classification": classification,
        "public_candidate_preimage_ordinals": list(public_matches),
        "direct_distinct_clause_count": len(direct),
        "derived_distinct_clause_count": len(derived),
        "combined_distinct_clause_count": len(combined),
        "combined_subsumption_antichain_count": len(antichain),
        "minimum_key_clause_width": minimum,
        "maximum_single_clause_excluded_subcube_log2_cardinality": (
            KEY_BITS - minimum if minimum is not None else None
        ),
        "best_single_clause_exact_global_entropy_gain_bits": entropy_gain,
        "unit_implications": units,
        "recovered_key_bits": len(units),
        "recovered_keys": len(public_matches),
        "combined_width_histogram": _width_histogram(tuple(combined)),
        "combined_subsumption_antichain": [list(clause) for clause in antichain],
        "overlap_aware_total_domain_reduction_claimed": False,
    }


def _write_freeze(workspace: Path, document: Mapping[str, object]) -> tuple[Path, str, int]:
    payload = _canonical_bytes(document) + b"\n"
    path = workspace / "attacker-status-freeze.json"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(workspace, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as exc:
        raise K44AssumptionCoreError("attacker freeze write failed") from exc
    if path.read_bytes() != payload:
        raise K44AssumptionCoreError("attacker freeze readback differs")
    return path, hashlib.sha256(payload).hexdigest(), len(payload)


def _clause_satisfied(clause: Sequence[int], key: bytes) -> bool:
    return any(
        bool((key[(abs(literal) - 1) // 8] >> ((abs(literal) - 1) % 8)) & 1)
        == (literal > 0)
        for literal in clause
    )


def _validated_output(path: Path) -> Path:
    result = path.resolve()
    research = (ROOT / "research").resolve()
    if result.parent != research or result.suffix != ".json" or result.exists():
        raise K44AssumptionCoreError("output must be a new JSON directly under research")
    return result


def _atomic_output(path: Path, document: Mapping[str, object]) -> None:
    payload = _canonical_bytes(document) + b"\n"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as exc:
        raise K44AssumptionCoreError("immutable result write failed") from exc


def _encoding_assignment(
    width: int, constant: int, left_value: int
) -> tuple[apple.ConstantAdditionEncoding, dict[int, bool]]:
    left = tuple(range(1, width + 1))
    result = tuple(range(101, 101 + width))
    encoding = apple.encode_constant_addition(left, result, constant, 201)
    result_value = (left_value + constant) & ((1 << width) - 1)
    assignment: dict[int, bool] = {}
    carry = False
    for bit in range(width):
        source = bool((left_value >> bit) & 1)
        constant_bit = bool((constant >> bit) & 1)
        assignment[left[bit]] = source
        assignment[result[bit]] = bool((result_value >> bit) & 1)
        carry = (source and constant_bit) or (source and carry) or (constant_bit and carry)
        assignment[encoding.carry_variables[bit]] = carry
    return encoding, assignment


def _check_encoding(width: int, constants: Sequence[int], left_values: Sequence[int]) -> int:
    checks = 0
    for constant in constants:
        for left_value in left_values:
            encoding, assignment = _encoding_assignment(width, constant, left_value)
            if any(
                not any(assignment[abs(literal)] == (literal > 0) for literal in clause)
                for clause in encoding.clauses
            ):
                raise K44AssumptionCoreError("constant-adder semantic self-test failed")
            checks += 1
    return checks


def _self_test() -> dict[str, object]:
    if _sha256_file(NATIVE_SOURCE) != NATIVE_SOURCE_SHA256:
        raise K44AssumptionCoreError("native source differs")
    with tempfile.TemporaryDirectory(prefix="o1-k44-core-self-test-") as temporary:
        workspace = Path(temporary)
        build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-assumption-core",
        )
        cnf = workspace / "tiny.cnf"
        candidates_path = workspace / "candidates.tsv"
        cnf.write_bytes(b"p cnf 256 1\n1 0\n")
        candidates = [
            {"family": "zero", "key_hex": "00" * 32},
            {"family": "one", "key_hex": "ff" * 32},
        ]
        candidates_path.write_bytes(
            b"zero\t0\t" + b"00" * 32 + b"\n" + b"one\t1\t" + b"ff" * 32 + b"\n"
        )
        native = _run_native(
            build.executable, cnf, candidates_path, candidates, variables=256
        )
        rows = native["rows"]
        if (
            not isinstance(rows, list)
            or rows[0].get("status") != 20
            or rows[0].get("core_width") != 1
            or _core_clause(rows[0]) != (1,)
            or rows[1].get("status") != 10
        ):
            raise K44AssumptionCoreError("native failed-core self-test differs")
    exhaustive = _check_encoding(1, range(2), range(2)) + _check_encoding(
        4, range(16), range(16)
    )
    sampled = _check_encoding(
        32,
        (0, 1, 0x80000000, 0xFFFFFFFF),
        (0, 1, 0x12345678, 0xFFFFFFFF),
    )
    if (
        len(FULL32_EDGES) != 16
        or len(DEPTH4_EDGES) != 8
        or len(DEPTH1_EDGES) != 4
        or 16 * 32 + 8 * 4 + 4 != 548
    ):
        raise K44AssumptionCoreError("A518B edge self-test differs")
    synthetic_arms = {
        "a": {
            "rows": [
                {"ordinal": 0, "family": "x", "core_clause": [1, 2]},
                {"ordinal": 1, "family": "y", "core_clause": [-1, 2]},
            ]
        }
    }
    resolution = _one_hop_resolution(synthetic_arms)
    resolvents = cast(list[Mapping[str, object]], resolution["resolvents"])
    if resolution["retained_resolvent_count"] != 1 or resolvents[0]["clause"] != [2]:
        raise K44AssumptionCoreError("one-hop resolution self-test differs")
    return {
        "schema": SELF_TEST_SCHEMA,
        "passed": True,
        "science_artifacts_read": False,
        "historical_reveal_read": False,
        "native_source_sha256": NATIVE_SOURCE_SHA256,
        "native_build": build.describe(),
        "constant_adder_exhaustive_assignments": exhaustive,
        "constant_adder_width32_sample_assignments": sampled,
        "edge_inventory": {"width32": 16, "width4": 8, "width1": 4},
        "asserted_bit_depth_units_per_lane": 548,
        "one_hop_resolution_checked": True,
    }


def _science(output: Path) -> dict[str, object]:
    output = _validated_output(output)
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    cpu_started = time.process_time()
    children_started = _children_cpu_seconds()
    for path, expected, name in (
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "native source"),
        (APPLE_HELPER, APPLE_HELPER_SHA256, "APPLE8 helper"),
        (BASE_CNF, BASE_CNF_SHA256, "canonical eight-block CNF"),
        (C8_CNF, C8_CNF_SHA256, "APPLE8 C8 CNF"),
        (SEMANTIC_MAP, SEMANTIC_MAP_SHA256, "semantic map"),
        (PUBLICATION, PUBLICATION_SHA256, "publication"),
        (CANDIDATE_PANEL, CANDIDATE_PANEL_SHA256, "candidate panel"),
        (PRIMARY_SCORES, PRIMARY_SCORES_SHA256, "primary score vector"),
        (SCORE_FREEZE, SCORE_FREEZE_SHA256, "score freeze"),
    ):
        _assert_seal(path, expected, name)
    publication, public = _load_public()
    candidates, candidate_payload, public_matches = _candidate_stream(public)

    with tempfile.TemporaryDirectory(prefix="o1-full256-k44-assumption-core-") as temporary:
        workspace = Path(temporary)
        candidate_file = workspace / "candidate-stream.tsv"
        candidate_file.write_bytes(candidate_payload)
        k44_cnf = workspace / "full256-eight-block-a518b-k44.cnf"
        k44_formula = _build_k44_cnf(k44_cnf, public)
        build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-assumption-core",
        )
        arms: dict[str, dict[str, object]] = {}
        for name, cnf, variables in (
            ("c8", C8_CNF, C8_VARIABLE_COUNT),
            (
                "a518b_k44",
                k44_cnf,
                _integer(k44_formula["variable_count"], "K4,4 variable count"),
            ),
        ):
            native = _run_native(
                build.executable,
                cnf,
                candidate_file,
                candidates,
                variables=variables,
            )
            arms[name] = _summarize_arm(name, native)
            print(
                f"K44 core screen: {name} {arms[name]['direct_core_occurrence_count']}/{CANDIDATE_COUNT} cores, min width {arms[name]['minimum_direct_core_width']}",
                file=sys.stderr,
                flush=True,
            )
        resolution = _one_hop_resolution(arms)
        science = _science_summary(arms, resolution, public_matches)
        freeze_document = {
            "schema": FREEZE_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "truth_or_reveal_read": False,
            "public_view_sha256": public.digest(),
            "candidate_stream_sha256": hashlib.sha256(candidate_payload).hexdigest(),
            "candidate_stream": candidates,
            "public_candidate_preimage_ordinals": list(public_matches),
            "formulas": {
                "c8": {
                    "sha256": C8_CNF_SHA256,
                    "variable_count": C8_VARIABLE_COUNT,
                    "clause_count": C8_CLAUSE_COUNT,
                },
                "a518b_k44": k44_formula,
            },
            "native_source_sha256": NATIVE_SOURCE_SHA256,
            "seed": SEED,
            "conflict_limit_per_candidate": CONFLICT_LIMIT,
            "arms": arms,
            "one_hop_resolution": resolution,
            "science": science,
            "claim_boundary": {
                "all_256_key_bits_unknown": True,
                "public_inputs_only_before_freeze": True,
                "failed_assumption_core_is_exact_key_only_implicate": True,
                "mixed_clause_projection": False,
                "equivalent_frame_rows_counted_as_entropy": False,
                "overlap_aware_union_size_claimed": False,
            },
        }
        freeze_path, freeze_sha, freeze_bytes = _write_freeze(workspace, freeze_document)
        _reveal, truth_key = backbone._load_reveal_after_freeze(  # noqa: SLF001
            publication, freeze_path, freeze_sha
        )
        if chacha20_blocks(
            truth_key, public.counter_schedule[0], public.nonce, public.block_count
        ) != public.output_blocks:
            raise K44AssumptionCoreError("late target fails public 8-block verification")

        frozen_antichain = cast(
            Sequence[Sequence[object]], science["combined_subsumption_antichain"]
        )
        antichain_clauses = [
            tuple(_literal(literal, "frozen antichain") for literal in clause)
            for clause in frozen_antichain
        ]
        all_exported = {
            tuple(_literal(literal, "direct exported clause") for literal in clause)
            for arm in arms.values()
            for clause in cast(
                Sequence[Sequence[object]], arm["direct_unique_clauses"]
            )
        }
        all_exported.update(
            tuple(
                _literal(literal, "derived exported clause")
                for literal in cast(Sequence[object], row["clause"])
            )
            for row in cast(
                Sequence[Mapping[str, object]], resolution["resolvents"]
            )
        )
        satisfied = sum(
            _clause_satisfied(clause, truth_key) for clause in all_exported
        )
        if satisfied != len(all_exported):
            raise K44AssumptionCoreError("late target falsifies an exact key clause")
        target_candidate = [{"family": "late_target", "key_hex": truth_key.hex()}]
        target_file = workspace / "late-target.tsv"
        target_file.write_bytes(f"late_target\t0\t{truth_key.hex()}\n".encode("ascii"))
        target_native: dict[str, dict[str, object]] = {}
        for name, cnf, variables in (
            ("c8", C8_CNF, C8_VARIABLE_COUNT),
            (
                "a518b_k44",
                k44_cnf,
                _integer(k44_formula["variable_count"], "K4,4 variable count"),
            ),
        ):
            verification = _run_native(
                build.executable,
                cnf,
                target_file,
                target_candidate,
                variables=variables,
            )
            target_rows = verification["rows"]
            if (
                not isinstance(target_rows, list)
                or target_rows[0].get("status") != 10
            ):
                raise K44AssumptionCoreError(f"late target is not SAT in {name}")
            target_native[name] = verification

        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": science["classification"],
            "started_at": started_at,
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "claim_boundary": freeze_document["claim_boundary"],
            "mechanism": {
                "candidate_order": "16 interleaved triples: O1-top, top1-bitflip, deterministic panel control",
                "complete_key_assumptions_per_candidate": KEY_BITS,
                "solver_lifecycle": "one persistent CaDiCaL process per formula arm",
                "core_export": "negate all CaDiCaL failed assumptions",
                "one_hop_resolution": resolution["rule"],
                "native_source_sha256": NATIVE_SOURCE_SHA256,
                "apple_helper_sha256": APPLE_HELPER_SHA256,
            },
            "sources": {
                "public_view_sha256": public.digest(),
                "publication_file_sha256": PUBLICATION_SHA256,
                "semantic_map_sha256": SEMANTIC_MAP_SHA256,
                "candidate_panel_sha256": CANDIDATE_PANEL_SHA256,
                "primary_prefix8_score_sha256": PRIMARY_SCORES_SHA256,
                "score_freeze_sha256": SCORE_FREEZE_SHA256,
                "candidate_stream_sha256": hashlib.sha256(candidate_payload).hexdigest(),
                "candidate_stream": candidates,
                "native_build": build.describe(),
                "runner_sha256": _sha256_file(Path(__file__)),
            },
            "formulas": freeze_document["formulas"],
            "attacker_freeze": {
                "sha256": freeze_sha,
                "serialized_bytes": freeze_bytes,
                "document": freeze_document,
            },
            "arms": arms,
            "one_hop_resolution": resolution,
            "science": science,
            "late_target_verification": {
                "historical_reveal_read_after_attacker_freeze": True,
                "reveal_file_sha256": REVEAL_SHA256,
                "truth_key_sha256": hashlib.sha256(truth_key).hexdigest(),
                "public_8_of_8_verified": True,
                "target_satisfied_exported_clause_count": satisfied,
                "target_exported_clause_count": len(all_exported),
                "target_satisfied_antichain_clause_count": sum(
                    _clause_satisfied(clause, truth_key)
                    for clause in antichain_clauses
                ),
                "target_antichain_clause_count": len(antichain_clauses),
                "target_sat_in_c8": True,
                "target_sat_in_a518b_k44": True,
                "target_native": target_native,
            },
            "resources": {
                "wall_seconds": time.perf_counter() - started,
                "process_cpu_seconds": time.process_time() - cpu_started,
                "child_cpu_seconds": _children_cpu_seconds() - children_started,
                "process_peak_rss_bytes": _peak_rss_bytes(),
                "maximum_native_rss_bytes": MAXIMUM_NATIVE_RSS_BYTES,
                "mps_or_gpu": False,
                "page_burns": 0,
                "fresh_targets": 0,
                "development_label_reads": 0,
                "sibling_reads_during_science": 0,
                "sibling_writes": 0,
            },
        }
        if _peak_rss_bytes() > MAXIMUM_PROCESS_RSS_BYTES:
            raise K44AssumptionCoreError("Python process RSS boundary exceeded")
        for path, expected, name in (
            (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "native source post-run"),
            (BASE_CNF, BASE_CNF_SHA256, "canonical CNF post-run"),
            (C8_CNF, C8_CNF_SHA256, "C8 CNF post-run"),
            (SEMANTIC_MAP, SEMANTIC_MAP_SHA256, "semantic map post-run"),
        ):
            _assert_seal(path, expected, name)
        _atomic_output(output, result)
        return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export exact Full256 assumption cores from C8 and A518B K4,4."
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    try:
        if arguments.self_test:
            if arguments.output is not None:
                raise K44AssumptionCoreError("--self-test forbids --output")
            result = _self_test()
        else:
            if arguments.output is None:
                raise K44AssumptionCoreError("science run requires --output")
            result = _science(arguments.output)
    except (
        K44AssumptionCoreError,
        backbone.CausalRegistryBackboneError,
    ) as exc:
        print(f"full256_k44_assumption_core_screen: {exc}", file=sys.stderr)
        return 1
    print(_canonical_bytes(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
