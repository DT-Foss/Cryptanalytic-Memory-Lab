"""Recursively distill one exact Full256 key-only assumption core.

O1C-0119 exported an exact width-254 clause around the public O1C-0057 top-1
candidate.  This successor submits the negation of that clause as a partial
assignment to one persistent A518B-K4,4 CaDiCaL process.  Every status-20
failed-assumption subset becomes the next live state immediately.  Once that
fixed point is reached, one frozen coarse-to-fine deletion pass tests whether
the exact core can be made smaller still.  UNKNOWN never removes a literal;
SAT is a complete public-relation preimage and is verified before reveal.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence, cast

from o1_crypto_lab.chacha_trace import chacha20_blocks
from o1_crypto_lab.o1_relational_search import build_native_guided_search

import full256_k44_assumption_core_screen as predecessor


ATTEMPT_ID = "O1C-0120"
SCHEMA = "o1-256-full256-recursive-core-distillation-v1"
FREEZE_SCHEMA = "o1-256-full256-recursive-core-distillation-freeze-v1"
SELF_TEST_SCHEMA = "o1-256-full256-recursive-core-distillation-self-test-v1"
HEADER_SCHEMA = "o1-256-cadical-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"

ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "scratch/cadical_full256_core_shrinker.cpp"
NATIVE_SOURCE_SHA256 = (
    "3cbe8e519bd7d6386e38255fd993e14391be421e53cc25866ce3ef6e4a7eb858"
)
PREDECESSOR_RUNNER = ROOT / "scratch/full256_k44_assumption_core_screen.py"
PREDECESSOR_RUNNER_SHA256 = (
    "012e21ab6ffa8907f3501054e36abce16fc117239595958b9e4d1fb450608942"
)
PREDECESSOR_RESULT_SHA256 = (
    "98242739dc5e817087f08363154809a228bf7f87fc0ad1cb4e5ee6296d76a902"
)
PREDECESSOR_ATTACKER_FREEZE_SHA256 = (
    "19212c6dead839e202ea9a0134d9b4be17121f3d9e9ce7eb34c3adc1c8b0a77b"
)
K44_CNF_SHA256 = (
    "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
)

KEY_BITS = 256
KEY_BYTES = 32
SEED = 0
CONFLICT_LIMIT = 4_096
QUERY_LIMIT = 512
BLOCK_SCHEDULE = (128, 64, 32, 16, 8, 4, 2, 1)
SOURCE_PIVOT_VARIABLE = 143
SOURCE_OMITTED_VARIABLE = 256
MAXIMUM_NATIVE_OUTPUT_BYTES = 8 * 1024 * 1024
NATIVE_TIMEOUT_SECONDS = 3_600.0
MAXIMUM_NATIVE_RSS_BYTES = 1_610_612_736
MAXIMUM_PROCESS_RSS_BYTES = 805_306_368


class RecursiveCoreDistillationError(RuntimeError):
    """A source seal, exact-core chain, or freeze boundary differs."""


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
        raise RecursiveCoreDistillationError("document is not canonical JSON") from exc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _assert_seal(path: Path, expected: str, name: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha256_file(path) != expected:
        raise RecursiveCoreDistillationError(f"{name} seal differs")


def _strict_json(payload: bytes, name: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise RecursiveCoreDistillationError(
                    f"duplicate JSON key in {name}"
                )
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise RecursiveCoreDistillationError(
            f"nonfinite JSON value in {name}: {value}"
        )

    try:
        value = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RecursiveCoreDistillationError(f"invalid JSON in {name}") from exc
    if not isinstance(value, dict):
        raise RecursiveCoreDistillationError(f"JSON root differs in {name}")
    return value


def _exact_fields(value: Mapping[str, object], fields: set[str], name: str) -> None:
    if set(value) != fields:
        raise RecursiveCoreDistillationError(f"{name} fields differ")


def _integer(value: object, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise RecursiveCoreDistillationError(f"{name} is not a valid integer")
    return value


def _mask(value: object, name: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 2 * KEY_BYTES
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise RecursiveCoreDistillationError(f"{name} is not a key mask")
    return bytes.fromhex(value)


def _mask_width(value: bytes) -> int:
    return sum(byte.bit_count() for byte in value)


def _mask_subset(left: bytes, right: bytes) -> bool:
    return all((left_byte & ~right_byte) == 0 for left_byte, right_byte in zip(left, right, strict=True))


def _mask_difference(left: bytes, right: bytes) -> bytes:
    return bytes(
        left_byte & ~right_byte
        for left_byte, right_byte in zip(left, right, strict=True)
    )


def _zero_mask() -> bytes:
    return bytes(KEY_BYTES)


def _initial_mask() -> bytes:
    result = bytearray(b"\xff" * KEY_BYTES)
    for variable in (SOURCE_PIVOT_VARIABLE, SOURCE_OMITTED_VARIABLE):
        bit = variable - 1
        result[bit // 8] &= ~(1 << (bit % 8))
    frozen = bytes(result)
    if _mask_width(frozen) != 254:
        raise RecursiveCoreDistillationError("initial width-254 mask differs")
    return frozen


def _natural_order_payload() -> bytes:
    return "".join(f"{variable}\n" for variable in range(1, KEY_BITS + 1)).encode(
        "ascii"
    )


def _key_bit(key: bytes, variable: int) -> bool:
    bit = variable - 1
    return bool((key[bit // 8] >> (bit % 8)) & 1)


def _model_satisfies_mask(model: bytes, candidate: bytes, mask: bytes) -> bool:
    return all(
        not ((mask[(variable - 1) // 8] >> ((variable - 1) % 8)) & 1)
        or _key_bit(model, variable) == _key_bit(candidate, variable)
        for variable in range(1, KEY_BITS + 1)
    )


def _clause_from_mask(candidate: bytes, mask: bytes) -> tuple[int, ...]:
    clause = tuple(
        -variable if _key_bit(candidate, variable) else variable
        for variable in range(1, KEY_BITS + 1)
        if (mask[(variable - 1) // 8] >> ((variable - 1) % 8)) & 1
    )
    if len(clause) != _mask_width(mask) or not clause:
        raise RecursiveCoreDistillationError("final clause reconstruction differs")
    return clause


def _clause_satisfied(clause: Sequence[int], key: bytes) -> bool:
    return any(_key_bit(key, abs(literal)) == (literal > 0) for literal in clause)


HEADER_FIELDS = {
    "schema",
    "cadical_version",
    "variables",
    "key_variables",
    "conflict_limit_per_query",
    "query_limit",
    "seed",
    "candidate_hex",
    "initial_mask_hex",
    "initial_width",
    "order_sha256",
    "state_lifecycle",
    "core_semantics",
    "block_schedule",
    "peak_rss_bytes",
}
QUERY_FIELDS = {
    "schema",
    "query_ordinal",
    "phase",
    "block_size",
    "attempted_drop_mask_hex",
    "query_mask_hex",
    "query_width",
    "status",
    "result_core_mask_hex",
    "result_core_width",
    "active_width_after",
    "accepted",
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
    "initial_width",
    "final_width",
    "free_bits",
    "query_count",
    "sat_count",
    "unsat_count",
    "unknown_count",
    "accepted_shrink_count",
    "terminal_reason",
    "total_conflicts",
    "total_decisions",
    "total_propagations",
    "peak_rss_bytes",
}


def _run_native(
    executable: Path,
    cnf: Path,
    candidate: bytes,
    initial_mask: bytes,
    order_file: Path,
    order_payload: bytes,
    *,
    variables: int,
    timeout_diagnostic: Path | None = None,
) -> dict[str, object]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            (
                str(executable),
                "--cnf",
                str(cnf),
                "--candidate-hex",
                candidate.hex(),
                "--initial-mask-hex",
                initial_mask.hex(),
                "--order",
                str(order_file),
                "--conflict-limit",
                str(CONFLICT_LIMIT),
                "--query-limit",
                str(QUERY_LIMIT),
                "--seed",
                str(SEED),
            ),
            capture_output=True,
            timeout=NATIVE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raw_stdout = exc.stdout or b""
        if isinstance(raw_stdout, str):
            raw_stdout = raw_stdout.encode("utf-8")
        if timeout_diagnostic is not None:
            try:
                descriptor = os.open(
                    timeout_diagnostic,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o444,
                )
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(raw_stdout)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as write_error:
                raise RecursiveCoreDistillationError(
                    "native timeout transcript persistence failed"
                ) from write_error
        raise RecursiveCoreDistillationError(
            "native core distillation exceeded its 3600-second watchdog; "
            f"partial_stdout_bytes={len(raw_stdout)} "
            f"partial_stdout_sha256={hashlib.sha256(raw_stdout).hexdigest()}"
        ) from exc
    except OSError as exc:
        raise RecursiveCoreDistillationError("native core distillation failed") from exc
    wall_seconds = time.perf_counter() - started
    if completed.returncode:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise RecursiveCoreDistillationError(
            f"native core distillation failed: {detail}"
        )
    if completed.stderr:
        raise RecursiveCoreDistillationError("native core distillation stderr differs")
    if not 0 < len(completed.stdout) <= MAXIMUM_NATIVE_OUTPUT_BYTES:
        raise RecursiveCoreDistillationError("native core distillation stdout differs")
    raw_lines = completed.stdout.splitlines()
    if len(raw_lines) < 3:
        raise RecursiveCoreDistillationError("native core distillation row count differs")
    values = [
        _strict_json(line, f"native row {index}")
        for index, line in enumerate(raw_lines)
    ]
    header, footer = values[0], values[-1]
    rows = values[1:-1]
    _exact_fields(header, HEADER_FIELDS, "native header")
    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != variables
        or header.get("key_variables") != KEY_BITS
        or header.get("conflict_limit_per_query") != CONFLICT_LIMIT
        or header.get("query_limit") != QUERY_LIMIT
        or header.get("seed") != SEED
        or header.get("candidate_hex") != candidate.hex()
        or header.get("initial_mask_hex") != initial_mask.hex()
        or header.get("initial_width") != _mask_width(initial_mask)
        or header.get("order_sha256") != hashlib.sha256(order_payload).hexdigest()
        or header.get("state_lifecycle")
        != "persistent-learned-clauses-across-queries"
        or header.get("block_schedule") != list(BLOCK_SCHEDULE)
    ):
        raise RecursiveCoreDistillationError("native header contract differs")
    if _integer(header.get("peak_rss_bytes"), "header RSS") > MAXIMUM_NATIVE_RSS_BYTES:
        raise RecursiveCoreDistillationError("native header RSS boundary exceeded")

    active = initial_mask
    previous = (0, 0, 0)
    counts: Counter[int] = Counter()
    accepted_count = 0
    recovered_models: list[str] = []
    for ordinal, row in enumerate(rows):
        _exact_fields(row, QUERY_FIELDS, f"native query {ordinal}")
        status = _integer(row.get("status"), f"status {ordinal}")
        if status not in (0, 10, 20):
            raise RecursiveCoreDistillationError(f"status {ordinal} differs")
        phase = row.get("phase")
        block_size = row.get("block_size")
        if phase == "core_feed":
            if block_size is not None:
                raise RecursiveCoreDistillationError("core-feed block size differs")
        elif phase == "chunk_deletion":
            if block_size not in BLOCK_SCHEDULE:
                raise RecursiveCoreDistillationError("chunk-deletion block size differs")
        else:
            raise RecursiveCoreDistillationError("query phase differs")
        drop = _mask(row.get("attempted_drop_mask_hex"), "drop mask")
        query = _mask(row.get("query_mask_hex"), "query mask")
        result_core = _mask(row.get("result_core_mask_hex"), "result core mask")
        query_width = _integer(row.get("query_width"), "query width")
        result_width = _integer(row.get("result_core_width"), "result core width")
        active_after_width = _integer(row.get("active_width_after"), "active width")
        if row.get("schema") != QUERY_SCHEMA or row.get("query_ordinal") != ordinal:
            raise RecursiveCoreDistillationError(f"query identity {ordinal} differs")
        if not _mask_subset(drop, active) or query != _mask_difference(active, drop):
            raise RecursiveCoreDistillationError(f"query partition {ordinal} differs")
        if phase == "core_feed" and drop != _zero_mask():
            raise RecursiveCoreDistillationError("core feed attempted a deletion")
        if phase == "chunk_deletion" and drop == _zero_mask():
            raise RecursiveCoreDistillationError("chunk deletion has an empty drop")
        if phase == "chunk_deletion" and _mask_width(drop) > cast(int, block_size):
            raise RecursiveCoreDistillationError(
                "chunk deletion exceeds its scheduled block size"
            )
        if query_width != _mask_width(query):
            raise RecursiveCoreDistillationError(f"query width {ordinal} differs")
        accepted = row.get("accepted")
        if not isinstance(accepted, bool):
            raise RecursiveCoreDistillationError(f"accepted flag {ordinal} differs")
        if status == 20:
            if (
                not result_width
                or result_width != _mask_width(result_core)
                or not _mask_subset(result_core, query)
                or row.get("key_model_hex") is not None
            ):
                raise RecursiveCoreDistillationError(f"UNSAT core {ordinal} differs")
            expected_accepted = result_width < _mask_width(active)
            if accepted != expected_accepted:
                raise RecursiveCoreDistillationError(
                    f"UNSAT acceptance {ordinal} differs"
                )
            if accepted:
                active = result_core
                accepted_count += 1
            elif result_core != active:
                raise RecursiveCoreDistillationError(
                    f"fixed-point core {ordinal} differs"
                )
        else:
            if result_width or result_core != _zero_mask() or accepted:
                raise RecursiveCoreDistillationError(
                    f"non-UNSAT result {ordinal} has a core"
                )
            model_hex = row.get("key_model_hex")
            if status == 10:
                if (
                    not isinstance(model_hex, str)
                    or len(model_hex) != 64
                    or any(character not in "0123456789abcdef" for character in model_hex)
                ):
                    raise RecursiveCoreDistillationError(f"SAT model {ordinal} differs")
                model = bytes.fromhex(model_hex)
                if not _model_satisfies_mask(model, candidate, query):
                    raise RecursiveCoreDistillationError(
                        f"SAT model {ordinal} violates assumptions"
                    )
                recovered_models.append(model_hex)
            elif model_hex is not None:
                raise RecursiveCoreDistillationError(
                    f"UNKNOWN model {ordinal} differs"
                )
        if active_after_width != _mask_width(active):
            raise RecursiveCoreDistillationError(f"active width {ordinal} differs")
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
            raise RecursiveCoreDistillationError(
                f"query statistics {ordinal} differ"
            )
        if status == 0 and delta[0] < CONFLICT_LIMIT:
            raise RecursiveCoreDistillationError(
                f"UNKNOWN query {ordinal} stopped before its limit"
            )
        if _integer(row.get("wall_microseconds"), "query wall") < 0:
            raise RecursiveCoreDistillationError("query wall differs")
        if _integer(row.get("peak_rss_bytes"), "query RSS") > MAXIMUM_NATIVE_RSS_BYTES:
            raise RecursiveCoreDistillationError("native query RSS boundary exceeded")
        previous = cumulative
        counts[status] += 1

    _exact_fields(footer, FOOTER_FIELDS, "native footer")
    terminal_reason = footer.get("terminal_reason")
    if terminal_reason not in {
        "hierarchical_deletion_complete",
        "query_limit_reached",
        "core_feed_unknown",
        "sat_recovery",
    }:
        raise RecursiveCoreDistillationError("terminal reason differs")
    if (
        footer.get("schema") != FOOTER_SCHEMA
        or footer.get("initial_width") != _mask_width(initial_mask)
        or footer.get("final_width") != _mask_width(active)
        or footer.get("free_bits") != KEY_BITS - _mask_width(active)
        or footer.get("query_count") != len(rows)
        or footer.get("sat_count") != counts[10]
        or footer.get("unsat_count") != counts[20]
        or footer.get("unknown_count") != counts[0]
        or footer.get("accepted_shrink_count") != accepted_count
        or tuple(
            footer.get(field)
            for field in ("total_conflicts", "total_decisions", "total_propagations")
        )
        != previous
        or len(rows) > QUERY_LIMIT
        or _integer(footer.get("peak_rss_bytes"), "footer RSS")
        > MAXIMUM_NATIVE_RSS_BYTES
    ):
        raise RecursiveCoreDistillationError("native footer contract differs")
    if terminal_reason == "sat_recovery" and len(recovered_models) != 1:
        raise RecursiveCoreDistillationError("SAT recovery accounting differs")
    if terminal_reason != "sat_recovery" and recovered_models:
        raise RecursiveCoreDistillationError("nonterminal SAT model differs")
    return {
        "header": header,
        "rows": rows,
        "footer": footer,
        "final_mask_hex": active.hex(),
        "recovered_model_hex": recovered_models[0] if recovered_models else None,
        "stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
        "stdout_bytes": len(completed.stdout),
        "wall_seconds": wall_seconds,
    }


def _validated_output(path: Path) -> Path:
    result = path.resolve()
    research = (ROOT / "research").resolve()
    if result.parent != research or result.suffix != ".json" or result.exists():
        raise RecursiveCoreDistillationError(
            "output must be a new JSON directly under research"
        )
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
        raise RecursiveCoreDistillationError("immutable result write failed") from exc


def _self_test() -> dict[str, object]:
    _assert_seal(NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "native source")
    with tempfile.TemporaryDirectory(prefix="o1-core-distill-self-test-") as temporary:
        workspace = Path(temporary)
        build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-core-shrinker",
        )
        cnf = workspace / "tiny.cnf"
        order_file = workspace / "order.txt"
        cnf.write_bytes(b"p cnf 256 1\n1 0\n")
        order_payload = _natural_order_payload()
        order_file.write_bytes(order_payload)
        native = _run_native(
            build.executable,
            cnf,
            bytes(KEY_BYTES),
            b"\xff" * KEY_BYTES,
            order_file,
            order_payload,
            variables=256,
        )
        rows = cast(list[Mapping[str, object]], native["rows"])
        footer = cast(Mapping[str, object], native["footer"])
        model_hex = native["recovered_model_hex"]
        if (
            len(rows) < 3
            or rows[0].get("status") != 20
            or rows[0].get("result_core_width") != 1
            or footer.get("final_width") != 1
            or footer.get("terminal_reason") != "sat_recovery"
            or not isinstance(model_hex, str)
            or not _key_bit(bytes.fromhex(model_hex), 1)
        ):
            raise RecursiveCoreDistillationError("native self-test result differs")
    return {
        "schema": SELF_TEST_SCHEMA,
        "passed": True,
        "science_artifacts_read": False,
        "historical_reveal_read": False,
        "native_source_sha256": NATIVE_SOURCE_SHA256,
        "native_build": build.describe(),
        "toy_initial_width": KEY_BITS,
        "toy_final_width": 1,
        "toy_terminal_reason": "sat_recovery",
        "persistent_core_feed_checked": True,
        "hierarchical_sat_model_checked": True,
    }


def _science(output: Path) -> dict[str, object]:
    output = _validated_output(output)
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    cpu_started = time.process_time()
    children_started = predecessor._children_cpu_seconds()  # noqa: SLF001
    for path, expected, name in (
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "native source"),
        (PREDECESSOR_RUNNER, PREDECESSOR_RUNNER_SHA256, "predecessor runner"),
        (predecessor.BASE_CNF, predecessor.BASE_CNF_SHA256, "canonical CNF"),
        (predecessor.SEMANTIC_MAP, predecessor.SEMANTIC_MAP_SHA256, "semantic map"),
        (predecessor.PUBLICATION, predecessor.PUBLICATION_SHA256, "publication"),
        (predecessor.CANDIDATE_PANEL, predecessor.CANDIDATE_PANEL_SHA256, "candidate panel"),
        (predecessor.PRIMARY_SCORES, predecessor.PRIMARY_SCORES_SHA256, "score vector"),
        (predecessor.SCORE_FREEZE, predecessor.SCORE_FREEZE_SHA256, "score freeze"),
    ):
        _assert_seal(path, expected, name)
    publication, public = predecessor._load_public()  # noqa: SLF001
    candidates, _candidate_payload, public_matches = predecessor._candidate_stream(  # noqa: SLF001
        public
    )
    if public_matches:
        raise RecursiveCoreDistillationError("public candidate unexpectedly recovers")
    anchor = candidates[0]
    if anchor.get("ordinal") != 0 or anchor.get("family") != "o1_top":
        raise RecursiveCoreDistillationError("public top-1 anchor differs")
    anchor_hex = anchor.get("key_hex")
    if not isinstance(anchor_hex, str) or len(anchor_hex) != 64:
        raise RecursiveCoreDistillationError("public top-1 key differs")
    anchor_key = bytes.fromhex(anchor_hex)
    initial_mask = _initial_mask()
    initial_clause = _clause_from_mask(anchor_key, initial_mask)
    order_payload = _natural_order_payload()

    with tempfile.TemporaryDirectory(prefix="o1-full256-core-distill-") as temporary:
        workspace = Path(temporary)
        order_file = workspace / "natural-key-order.txt"
        order_file.write_bytes(order_payload)
        k44_cnf = workspace / "full256-eight-block-a518b-k44.cnf"
        k44_formula = predecessor._build_k44_cnf(k44_cnf, public)  # noqa: SLF001
        if k44_formula.get("sha256") != K44_CNF_SHA256:
            raise RecursiveCoreDistillationError("K4,4 formula hash differs")
        build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-core-shrinker",
        )
        native = _run_native(
            build.executable,
            k44_cnf,
            anchor_key,
            initial_mask,
            order_file,
            order_payload,
            variables=predecessor._integer(  # noqa: SLF001
                k44_formula["variable_count"], "K4,4 variable count"
            ),
            timeout_diagnostic=output.with_name(
                f"{output.stem}_TIMEOUT_PARTIAL.jsonl"
            ),
        )
        rows = cast(list[Mapping[str, object]], native["rows"])
        first_status = rows[0].get("status")
        if first_status not in (10, 20):
            raise RecursiveCoreDistillationError(
                "the exact predecessor seed did not reactivate within budget"
            )
        recovered_hex = native["recovered_model_hex"]
        recovered_key: bytes | None = None
        if recovered_hex is not None:
            if not isinstance(recovered_hex, str):
                raise RecursiveCoreDistillationError("recovered model encoding differs")
            recovered_key = bytes.fromhex(recovered_hex)
            if chacha20_blocks(
                recovered_key,
                public.counter_schedule[0],
                public.nonce,
                public.block_count,
            ) != public.output_blocks:
                raise RecursiveCoreDistillationError(
                    "native SAT model fails public ChaCha20 verification"
                )

        final_mask = bytes.fromhex(cast(str, native["final_mask_hex"]))
        final_clause = _clause_from_mask(anchor_key, final_mask)
        footer = cast(Mapping[str, object], native["footer"])
        final_width = _mask_width(final_mask)
        free_bits = KEY_BITS - final_width
        total_conflicts = _integer(footer.get("total_conflicts"), "total conflicts")
        accepted_rows = [row for row in rows if row.get("accepted") is True]
        feed_accepted = [
            row for row in accepted_rows if row.get("phase") == "core_feed"
        ]
        deletion_accepted = [
            row for row in accepted_rows if row.get("phase") == "chunk_deletion"
        ]
        if recovered_key is not None:
            classification = "EXACT_FULL256_PUBLIC_PREIMAGE_RECOVERY"
        elif final_width < _mask_width(initial_mask):
            classification = "EXACT_RECURSIVE_KEY_CORE_DISTILLATION"
        else:
            classification = "EXACT_WIDTH254_SEED_NO_FURTHER_DISTILLATION"
        efficiency_log2 = free_bits - math.log2(max(1, total_conflicts))
        science = {
            "classification": classification,
            "initial_core_width": _mask_width(initial_mask),
            "final_core_width": final_width,
            "width_reduction": _mask_width(initial_mask) - final_width,
            "exact_excluded_subcube_log2_cardinality": free_bits,
            "exact_excluded_key_count_decimal": str(1 << free_bits),
            "total_conflicts": total_conflicts,
            "excluded_keys_per_conflict_log2": efficiency_log2,
            "query_count": len(rows),
            "accepted_core_feed_count": len(feed_accepted),
            "accepted_hierarchical_deletion_count": len(deletion_accepted),
            "accepted_width_trajectory": [
                _mask_width(initial_mask),
                *[
                    _integer(row.get("active_width_after"), "accepted width")
                    for row in accepted_rows
                ],
            ],
            "terminal_reason": footer["terminal_reason"],
            "recovered_keys": 1 if recovered_key is not None else 0,
            "recovered_key_bits": KEY_BITS if recovered_key is not None else 0,
            "unit_implication": final_clause[0] if final_width == 1 else None,
            "final_clause": list(final_clause),
            "final_mask_hex": final_mask.hex(),
            "overlap_aware_total_domain_reduction_claimed": False,
        }
        freeze_document = {
            "schema": FREEZE_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "truth_or_reveal_read": False,
            "predecessor": {
                "attempt_id": "O1C-0119",
                "result_sha256": PREDECESSOR_RESULT_SHA256,
                "attacker_freeze_sha256": PREDECESSOR_ATTACKER_FREEZE_SHA256,
                "seed_clause_origin": "a518b_k44 top1/first-public-bitflip resolvent",
                "seed_pivot_variable": SOURCE_PIVOT_VARIABLE,
                "seed_omitted_variable": SOURCE_OMITTED_VARIABLE,
                "seed_clause": list(initial_clause),
            },
            "public_view_sha256": public.digest(),
            "anchor": anchor,
            "order": list(range(1, KEY_BITS + 1)),
            "order_sha256": hashlib.sha256(order_payload).hexdigest(),
            "formula": k44_formula,
            "native_source_sha256": NATIVE_SOURCE_SHA256,
            "native": native,
            "science": science,
            "public_verified_recovered_model": recovered_hex,
            "claim_boundary": {
                "all_256_target_key_bits_unknown": True,
                "public_inputs_only_before_freeze": True,
                "initial_core_is_exact_o1c0119_same_arm_resolvent": True,
                "every_accepted_transition_is_status20_failed_subset": True,
                "unknown_never_removes_an_assumption": True,
                "internal_literal_projection": False,
                "single_formula_arm": "a518b_k44",
            },
        }
        freeze_path, freeze_sha, freeze_bytes = predecessor._write_freeze(  # noqa: SLF001
            workspace, freeze_document
        )
        _reveal, truth_key = predecessor.backbone._load_reveal_after_freeze(  # noqa: SLF001
            publication, freeze_path, freeze_sha
        )
        if chacha20_blocks(
            truth_key,
            public.counter_schedule[0],
            public.nonce,
            public.block_count,
        ) != public.output_blocks:
            raise RecursiveCoreDistillationError(
                "late target fails public eight-block verification"
            )
        if not _clause_satisfied(final_clause, truth_key):
            raise RecursiveCoreDistillationError("late target falsifies final clause")

        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": classification,
            "started_at": started_at,
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "mechanism": {
                "source_core": "O1C-0119 exact width-254 same-arm resolvent",
                "solver_lifecycle": "one persistent A518B-K4,4 CaDiCaL process",
                "core_feedback": "replace active assumptions only with status20 failed subset",
                "deletion_schedule": list(BLOCK_SCHEDULE),
                "conflict_limit_per_query": CONFLICT_LIMIT,
                "query_limit": QUERY_LIMIT,
                "seed": SEED,
            },
            "sources": {
                "runner_sha256": _sha256_file(Path(__file__)),
                "native_source_sha256": NATIVE_SOURCE_SHA256,
                "predecessor_runner_sha256": PREDECESSOR_RUNNER_SHA256,
                "predecessor_result_sha256": PREDECESSOR_RESULT_SHA256,
                "public_view_sha256": public.digest(),
                "native_build": build.describe(),
            },
            "formula": k44_formula,
            "attacker_freeze": {
                "sha256": freeze_sha,
                "serialized_bytes": freeze_bytes,
                "document": freeze_document,
            },
            "native": native,
            "science": science,
            "late_target_verification": {
                "historical_reveal_read_after_attacker_freeze": True,
                "reveal_file_sha256": predecessor.REVEAL_SHA256,
                "truth_key_sha256": hashlib.sha256(truth_key).hexdigest(),
                "public_8_of_8_verified": True,
                "truth_satisfies_final_clause": True,
                "recovered_model_equals_historical_truth": (
                    recovered_key == truth_key if recovered_key is not None else None
                ),
            },
            "resources": {
                "wall_seconds": time.perf_counter() - started,
                "process_cpu_seconds": time.process_time() - cpu_started,
                "child_cpu_seconds": (
                    predecessor._children_cpu_seconds() - children_started  # noqa: SLF001
                ),
                "process_peak_rss_bytes": predecessor._peak_rss_bytes(),  # noqa: SLF001
                "maximum_native_rss_bytes": MAXIMUM_NATIVE_RSS_BYTES,
                "mps_or_gpu": False,
                "page_burns": 0,
                "fresh_targets": 0,
                "development_label_reads": 0,
                "sibling_reads_during_science": 0,
                "sibling_writes": 0,
            },
        }
        if predecessor._peak_rss_bytes() > MAXIMUM_PROCESS_RSS_BYTES:  # noqa: SLF001
            raise RecursiveCoreDistillationError("Python RSS boundary exceeded")
        for path, expected, name in (
            (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "native source post-run"),
            (PREDECESSOR_RUNNER, PREDECESSOR_RUNNER_SHA256, "predecessor runner post-run"),
            (predecessor.BASE_CNF, predecessor.BASE_CNF_SHA256, "canonical CNF post-run"),
            (predecessor.SEMANTIC_MAP, predecessor.SEMANTIC_MAP_SHA256, "semantic map post-run"),
        ):
            _assert_seal(path, expected, name)
        _atomic_output(output, result)
        return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recursively distill one exact Full256 A518B assumption core."
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    try:
        if arguments.self_test:
            if arguments.output is not None:
                raise RecursiveCoreDistillationError("--self-test forbids --output")
            result = _self_test()
        else:
            if arguments.output is None:
                raise RecursiveCoreDistillationError("science run requires --output")
            result = _science(arguments.output)
    except (
        RecursiveCoreDistillationError,
        predecessor.K44AssumptionCoreError,
        predecessor.backbone.CausalRegistryBackboneError,
    ) as exc:
        print(f"full256_recursive_core_distillation_screen: {exc}", file=sys.stderr)
        return 1
    print(_canonical_bytes(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
