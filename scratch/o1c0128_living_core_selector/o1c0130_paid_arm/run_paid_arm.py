#!/usr/bin/env python3
"""Run the first exact Full256 arm paid for by O1C-0128 live learning.

Natural order re-establishes the sealed width-246 core.  The separately frozen
O1C-0128 order controls deletion chunks.  Native JSONL is fsynced row by row,
there is no wall-clock timeout, and any SAT model is immediately checked using
only the public eight-block ChaCha20 relation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[3]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
SCRATCH = ROOT / "scratch"
if str(SCRATCH) not in sys.path:
    sys.path.insert(0, str(SCRATCH))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import full256_k44_assumption_core_screen as predecessor  # noqa: E402
from o1_crypto_lab.chacha_trace import chacha20_blocks  # noqa: E402


ATTEMPT_ID = "O1C-0130"
RUN_DATE = "20260722"
KEY_BITS = 256
INITIAL_WIDTH = 246
INITIAL_MASK_HEX = "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f"
INITIAL_FREE_VARIABLES = (*range(1, 9), 143, 256)
ANCHOR_KEY_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
CONFLICT_LIMIT = 4_096
QUERY_LIMIT = 512
SEED = 0

PREDECESSOR_PARTIAL = (
    RESEARCH
    / "O1C0120_FULL256_RECURSIVE_CORE_DISTILLATION_RESULT_20260722_TIMEOUT_PARTIAL.jsonl"
)
PREDECESSOR_PARTIAL_SHA256 = (
    "1cacd7fbde275b19b5b685e2f7898b1841977fa81bcaab2ca28b83451a87eac2"
)
FREEZE = RESEARCH / f"O1C0130_LIVING_ORDER_SELECTION_FREEZE_{RUN_DATE}.json"
FREEZE_SHA256 = "492e012fcb8f2d9165ce8f515b709af7bc36b4c17761571b4c7097f81c6c3cf5"
FROZEN_CHECKPOINT = WORK / "selector_checkpoint_frozen.json"
FROZEN_CHECKPOINT_SHA256 = (
    "38d4865d1611876c0b30509a6a1d392cdcd6cee37a0a26c5845e62e07be78351"
)
FROZEN_CURRENT = WORK / "selector_current_frozen.json"
FROZEN_CURRENT_SHA256 = (
    "a05ffa13c03c0cca2b0d918de2b61f26f193e4f14c2b0fbff15af9850e4cf45a"
)
DELETION_ORDER = WORK / "selector_order_frozen.txt"
DELETION_ORDER_SHA256 = (
    "2d5081aacff1337980dde28f749c759fe77b301413b64d3a8da6151de71e660d"
)
FEED_ORDER = WORK / "feed_order_natural.txt"
FEED_ORDER_SHA256 = (
    "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
)

O1C0127_WORK = ROOT / "scratch/o1c0127_dual_order_width246"
CNF = O1C0127_WORK / "full256-eight-block-a518b-k44.cnf"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
NATIVE_SOURCE = O1C0127_WORK / "cadical_dual_order_core_shrinker.cpp"
NATIVE_SOURCE_SHA256 = (
    "66e8dbca7cf103497b62fe0082c641778556864c4d5d00d3e7bd5050bf4eaf2d"
)
EXECUTABLE = O1C0127_WORK / "cadical-dual-order-core-shrinker"
EXECUTABLE_SHA256 = (
    "2620ac124fdd0c3e6b72e3a5e5bca990493b9fa313fd4abf5f3fb6bed5136a81"
)

RAW = RESEARCH / f"O1C0130_LIVING_ORDER_PAID_ARM_{RUN_DATE}_LIVE.jsonl"
STDERR = RESEARCH / f"O1C0130_LIVING_ORDER_PAID_ARM_{RUN_DATE}_STDERR.log"
CHECKPOINT = RESEARCH / f"O1C0130_LIVING_ORDER_PAID_ARM_{RUN_DATE}_CHECKPOINT.json"
MANIFEST = RESEARCH / f"O1C0130_LIVING_ORDER_PAID_ARM_{RUN_DATE}_MANIFEST.json"
RESULT = RESEARCH / f"O1C0130_LIVING_ORDER_PAID_ARM_{RUN_DATE}_RESULT.json"

HEADER_SCHEMA = "o1-256-cadical-dual-order-core-shrinker-header-v1"
PREDECESSOR_HEADER_SCHEMA = "o1-256-cadical-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"


class PaidArmError(RuntimeError):
    """A frozen source, exact solver row, or public SAT check differs."""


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


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _atomic_json(path: Path, value: object) -> None:
    payload = _canonical(value) + b"\n"
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as handle:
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


def _assert_seal(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha256_file(path) != expected:
        raise PaidArmError(f"{label} seal differs")


def _strict_object(raw: bytes, label: str) -> Mapping[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise PaidArmError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PaidArmError(f"invalid JSON in {label}") from exc
    if not isinstance(value, dict):
        raise PaidArmError(f"non-object JSON in {label}")
    return value


def _integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise PaidArmError(f"invalid integer {label}")
    return value


def _mask_width(value: object, label: str) -> tuple[int, int]:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise PaidArmError(f"invalid mask {label}")
    decoded = 0
    for byte_index, byte in enumerate(bytes.fromhex(value)):
        decoded |= byte << (8 * byte_index)
    return decoded, decoded.bit_count()


def _load_seed() -> None:
    rows = [
        _strict_object(line, f"O1C-0120 row {ordinal}")
        for ordinal, line in enumerate(PREDECESSOR_PARTIAL.read_bytes().splitlines())
    ]
    if not rows or rows[0].get("schema") != PREDECESSOR_HEADER_SCHEMA:
        raise PaidArmError("O1C-0120 header differs")
    if rows[0].get("candidate_hex") != ANCHOR_KEY_HEX:
        raise PaidArmError("O1C-0120 anchor differs")
    queries = {
        row.get("query_ordinal"): row
        for row in rows[1:]
        if row.get("schema") == QUERY_SCHEMA
    }
    accepted = queries.get(31)
    refed = queries.get(32)
    if (
        not isinstance(accepted, dict)
        or accepted.get("phase") != "chunk_deletion"
        or accepted.get("block_size") != 8
        or accepted.get("status") != 20
        or accepted.get("accepted") is not True
        or accepted.get("result_core_width") != INITIAL_WIDTH
        or accepted.get("active_width_after") != INITIAL_WIDTH
        or accepted.get("result_core_mask_hex") != INITIAL_MASK_HEX
        or not isinstance(refed, dict)
        or refed.get("phase") != "core_feed"
        or refed.get("status") != 20
        or refed.get("result_core_width") != INITIAL_WIDTH
        or refed.get("result_core_mask_hex") != INITIAL_MASK_HEX
    ):
        raise PaidArmError("sealed width-246 accepted/refed seed differs")
    mask, width = _mask_width(INITIAL_MASK_HEX, "initial mask")
    free = tuple(
        variable
        for variable in range(1, KEY_BITS + 1)
        if not (mask >> (variable - 1)) & 1
    )
    if width != INITIAL_WIDTH or free != INITIAL_FREE_VARIABLES:
        raise PaidArmError("width-246 free-variable inventory differs")


def _verify_frozen_selection() -> Mapping[str, Any]:
    freeze = _strict_object(FREEZE.read_bytes(), "selection freeze")
    if (
        freeze.get("schema") != "o1-256-living-order-selection-freeze-v1"
        or freeze.get("attempt_id") != ATTEMPT_ID
        or freeze.get("selector_generation") != 19
        or freeze.get("selector_stream_rows_seen") != 170
        or freeze.get("best_exact_core_width") != INITIAL_WIDTH
        or freeze.get("best_exact_core_mask_hex") != INITIAL_MASK_HEX
        or freeze.get("deletion_order_sha256") != DELETION_ORDER_SHA256
        or freeze.get("feed_order_sha256") != FEED_ORDER_SHA256
        or freeze.get("target_or_reveal_consumed") is not False
    ):
        raise PaidArmError("O1C-0130 selection freeze contract differs")
    selection = freeze.get("selection")
    if not isinstance(selection, dict) or selection.get("all_coordinates_nonzero") is not True:
        raise PaidArmError("O1C-0130 epsilon-floor selection differs")
    order = [int(line) for line in DELETION_ORDER.read_text(encoding="ascii").splitlines()]
    feed = [int(line) for line in FEED_ORDER.read_text(encoding="ascii").splitlines()]
    expected = set(range(1, KEY_BITS + 1))
    if len(order) != KEY_BITS or set(order) != expected or feed != list(range(1, 257)):
        raise PaidArmError("frozen feed/deletion permutation differs")
    return freeze


def _verify_public_model(model_hex: object, public: object) -> bool:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise PaidArmError("native SAT model encoding differs")
    model = bytes.fromhex(model_hex)
    return chacha20_blocks(
        model,
        public.counter_schedule[0],  # type: ignore[attr-defined]
        public.nonce,  # type: ignore[attr-defined]
        public.block_count,  # type: ignore[attr-defined]
    ) == public.output_blocks  # type: ignore[attr-defined]


def _sources(freeze: Mapping[str, Any], public: object) -> dict[str, Any]:
    return {
        "predecessor_partial_path": str(PREDECESSOR_PARTIAL.relative_to(ROOT)),
        "predecessor_partial_sha256": PREDECESSOR_PARTIAL_SHA256,
        "predecessor_accepted_query_ordinal": 31,
        "predecessor_refeed_query_ordinal": 32,
        "initial_mask_hex": INITIAL_MASK_HEX,
        "initial_width": INITIAL_WIDTH,
        "initial_free_variables": list(INITIAL_FREE_VARIABLES),
        "anchor_key_hex": ANCHOR_KEY_HEX,
        "selection_freeze_path": str(FREEZE.relative_to(ROOT)),
        "selection_freeze_sha256": FREEZE_SHA256,
        "selector_generation": freeze["selector_generation"],
        "selector_stream_rows_seen": freeze["selector_stream_rows_seen"],
        "selector_checkpoint_sha256": FROZEN_CHECKPOINT_SHA256,
        "selector_current_sha256": FROZEN_CURRENT_SHA256,
        "feed_order_path": str(FEED_ORDER.relative_to(ROOT)),
        "feed_order_sha256": FEED_ORDER_SHA256,
        "deletion_order_path": str(DELETION_ORDER.relative_to(ROOT)),
        "deletion_order_sha256": DELETION_ORDER_SHA256,
        "cnf_path": str(CNF.relative_to(ROOT)),
        "cnf_sha256": CNF_SHA256,
        "native_source_sha256": NATIVE_SOURCE_SHA256,
        "native_executable_sha256": EXECUTABLE_SHA256,
        "public_view_sha256": public.digest(),  # type: ignore[attr-defined]
        "runner_sha256": _sha256_file(Path(__file__)),
        "order_contract": "natural-feed-separate-learned-deletion-order",
    }


def _command() -> tuple[str, ...]:
    return (
        str(EXECUTABLE),
        "--cnf",
        str(CNF),
        "--candidate-hex",
        ANCHOR_KEY_HEX,
        "--initial-mask-hex",
        INITIAL_MASK_HEX,
        "--feed-order",
        str(FEED_ORDER),
        "--order",
        str(DELETION_ORDER),
        "--conflict-limit",
        str(CONFLICT_LIMIT),
        "--query-limit",
        str(QUERY_LIMIT),
        "--seed",
        str(SEED),
    )


def _checkpoint(state: Mapping[str, Any], sources: Mapping[str, Any]) -> None:
    _atomic_json(
        CHECKPOINT,
        {
            "schema": "o1-256-living-order-paid-arm-checkpoint-v1",
            "attempt_id": ATTEMPT_ID,
            "updated_at": _now(),
            "sources": dict(sources),
            "state": dict(state),
            "wall_clock_timeout_seconds": None,
            "historical_reveal_read": False,
            "page_burns": 0,
        },
    )


def _consume_native(
    process: subprocess.Popen[bytes],
    stderr_handle: BinaryIO,
    sources: Mapping[str, Any],
    public: object,
) -> int:
    state: dict[str, Any] = {
        "pid": process.pid,
        "started_at": _now(),
        "header_seen": False,
        "footer_seen": False,
        "query_count": 0,
        "last_status": None,
        "last_active_width": INITIAL_WIDTH,
        "accepted_width_trajectory": [INITIAL_WIDTH],
        "public_verified_sat_models": [],
        "peak_rss_bytes": None,
        "error": None,
    }
    _checkpoint(state, sources)
    footer: Mapping[str, Any] | None = None
    previous_active = INITIAL_WIDTH
    try:
        if process.stdout is None:
            raise PaidArmError("native stdout pipe absent")
        with RAW.open("xb", buffering=0) as raw_handle:
            for line in iter(process.stdout.readline, b""):
                if not line.endswith(b"\n") or len(line) > 32_768:
                    raise PaidArmError("noncanonical native JSONL row")
                row = _strict_object(line, "native JSONL row")
                raw_handle.write(line)
                os.fsync(raw_handle.fileno())
                schema = row.get("schema")
                if schema == HEADER_SCHEMA:
                    if state["header_seen"] or state["query_count"] or footer is not None:
                        raise PaidArmError("duplicate or late native header")
                    if (
                        row.get("candidate_hex") != ANCHOR_KEY_HEX
                        or row.get("initial_mask_hex") != INITIAL_MASK_HEX
                        or row.get("initial_width") != INITIAL_WIDTH
                        or row.get("feed_order_sha256") != FEED_ORDER_SHA256
                        or row.get("deletion_order_sha256") != DELETION_ORDER_SHA256
                        or row.get("order_contract")
                        != "natural-feed-separate-deletion-order"
                        or row.get("conflict_limit_per_query") != CONFLICT_LIMIT
                        or row.get("query_limit") != QUERY_LIMIT
                        or row.get("seed") != SEED
                    ):
                        raise PaidArmError("native header contract differs")
                    state["header_seen"] = True
                elif schema == QUERY_SCHEMA:
                    if not state["header_seen"] or footer is not None:
                        raise PaidArmError("native query position differs")
                    ordinal = _integer(row.get("query_ordinal"), "query ordinal")
                    if ordinal != state["query_count"]:
                        raise PaidArmError("native query ordinal differs")
                    status = _integer(row.get("status"), "query status")
                    if status not in (0, 10, 20):
                        raise PaidArmError("native query status differs")
                    query_mask, query_width = _mask_width(
                        row.get("query_mask_hex"), "query mask"
                    )
                    result_mask, result_width = _mask_width(
                        row.get("result_core_mask_hex"), "result core mask"
                    )
                    if (
                        query_width != row.get("query_width")
                        or result_width != row.get("result_core_width")
                        or status == 20
                        and result_mask & ~query_mask
                    ):
                        raise PaidArmError("native query/core mask semantics differ")
                    active_width = _integer(row.get("active_width_after"), "active width")
                    accepted = row.get("accepted") is True
                    if active_width > previous_active:
                        raise PaidArmError("active width increased")
                    if accepted:
                        if status != 20 or active_width >= previous_active or result_width != active_width:
                            raise PaidArmError("accepted exact shrink contract differs")
                        state["accepted_width_trajectory"].append(active_width)
                    elif active_width != previous_active:
                        raise PaidArmError("unaccepted query changed active width")
                    previous_active = active_width
                    if status == 10:
                        model_hex = row.get("key_model_hex")
                        if not _verify_public_model(model_hex, public):
                            raise PaidArmError("SAT model failed public eight-block verification")
                        state["public_verified_sat_models"].append(
                            {"query_ordinal": ordinal, "key_hex": model_hex}
                        )
                    state["query_count"] = ordinal + 1
                    state["last_status"] = status
                    state["last_active_width"] = active_width
                    state["last_query_at"] = _now()
                    state["peak_rss_bytes"] = _integer(row.get("peak_rss_bytes"), "peak RSS")
                elif schema == FOOTER_SCHEMA:
                    if not state["header_seen"] or footer is not None:
                        raise PaidArmError("native footer position differs")
                    if row.get("query_count") != state["query_count"]:
                        raise PaidArmError("native footer query count differs")
                    footer = row
                    state["footer_seen"] = True
                    state["terminal_reason"] = row.get("terminal_reason")
                    state["final_width"] = row.get("final_width")
                else:
                    raise PaidArmError(f"native row schema differs: {schema!r}")
                _checkpoint(state, sources)

        returncode = process.wait()
        state["returncode"] = returncode
        state["completed_at"] = _now()
        if returncode != 0:
            raise PaidArmError(f"native process exited {returncode}")
        if footer is None:
            raise PaidArmError("native footer missing")
        final_width = _integer(footer.get("final_width"), "final width")
        verified = state["public_verified_sat_models"]
        result = {
            "schema": "o1-256-living-order-paid-arm-result-v1",
            "attempt_id": ATTEMPT_ID,
            "completed_at": state["completed_at"],
            "classification": (
                "EXACT_FULL256_PUBLIC_PREIMAGE_RECOVERY"
                if verified
                else "EXACT_LIVING_ORDER_CORE_DISTILLATION"
                if final_width < INITIAL_WIDTH
                else "EXACT_LIVING_ORDER_NO_FURTHER_DISTILLATION"
            ),
            "sources": dict(sources),
            "science": {
                "initial_core_width": INITIAL_WIDTH,
                "final_core_width": final_width,
                "width_reduction": INITIAL_WIDTH - final_width,
                "free_bits": KEY_BITS - final_width,
                "accepted_width_trajectory": state["accepted_width_trajectory"],
                "query_count": footer.get("query_count"),
                "total_conflicts": footer.get("total_conflicts"),
                "total_decisions": footer.get("total_decisions"),
                "total_propagations": footer.get("total_propagations"),
                "terminal_reason": footer.get("terminal_reason"),
                "public_verified_sat_models": verified,
            },
            "native_footer": footer,
            "raw_jsonl": {
                "path": str(RAW.relative_to(ROOT)),
                "sha256": _sha256_file(RAW),
                "bytes": RAW.stat().st_size,
            },
            "wall_clock_timeout_seconds": None,
            "historical_reveal_read": False,
            "page_burns": 0,
        }
        _atomic_json(RESULT, result)
        state["result_sha256"] = _sha256_file(RESULT)
        _checkpoint(state, sources)
        print(_canonical(result).decode("ascii"), flush=True)
        return 0
    except BaseException as error:
        state["error"] = f"{type(error).__name__}: {error}"
        state["completed_at"] = _now()
        if process.poll() is None:
            process.terminate()
        process.wait()
        _checkpoint(state, sources)
        if isinstance(error, KeyboardInterrupt):
            raise
        raise
    finally:
        stderr_handle.close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-only", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    for path, expected, label in (
        (PREDECESSOR_PARTIAL, PREDECESSOR_PARTIAL_SHA256, "O1C-0120 partial"),
        (FREEZE, FREEZE_SHA256, "O1C-0130 selection freeze"),
        (FROZEN_CHECKPOINT, FROZEN_CHECKPOINT_SHA256, "selector checkpoint snapshot"),
        (FROZEN_CURRENT, FROZEN_CURRENT_SHA256, "selector order report snapshot"),
        (DELETION_ORDER, DELETION_ORDER_SHA256, "learned deletion order"),
        (FEED_ORDER, FEED_ORDER_SHA256, "natural feed order"),
        (CNF, CNF_SHA256, "A518B-K4,4 CNF"),
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "dual-order native source"),
        (EXECUTABLE, EXECUTABLE_SHA256, "dual-order native executable"),
    ):
        _assert_seal(path, expected, label)
    _load_seed()
    freeze = _verify_frozen_selection()
    _publication, public = predecessor._load_public()  # noqa: SLF001
    sources = _sources(freeze, public)
    command = _command()
    prelaunch = {
        "schema": "o1-256-living-order-paid-arm-manifest-v1",
        "attempt_id": ATTEMPT_ID,
        "prepared_at": _now(),
        "sources": sources,
        "command": list(command),
        "conflict_limit_per_query": CONFLICT_LIMIT,
        "query_limit": QUERY_LIMIT,
        "seed": SEED,
        "wall_clock_timeout_seconds": None,
        "stdout_durability": "fsync-every-complete-JSONL-row",
        "sat_verification": "public-eight-block-ChaCha20-recompute",
        "historical_reveal_read": False,
        "page_burns": 0,
    }
    if arguments.validate_only:
        print(_canonical({**prelaunch, "validated": True}).decode("ascii"))
        return 0
    for path in (RAW, STDERR, CHECKPOINT, MANIFEST, RESULT):
        if path.exists():
            raise PaidArmError(f"refusing to overwrite paid-arm artifact: {path.name}")
    _atomic_json(MANIFEST, prelaunch)
    print(_canonical(prelaunch).decode("ascii"), flush=True)
    stderr_handle: BinaryIO = STDERR.open("xb", buffering=0)
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=stderr_handle,
        bufsize=0,
    )
    return _consume_native(process, stderr_handle, sources, public)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PaidArmError, predecessor.K44AssumptionCoreError, OSError, ValueError) as error:
        print(f"o1c0130-living-order-paid-arm: {error}", file=sys.stderr)
        raise SystemExit(2) from error
