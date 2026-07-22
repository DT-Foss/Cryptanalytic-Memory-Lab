#!/usr/bin/env python3
"""Continue width 246 with natural feed and alternate deletion orders.

The assumption stream is pinned to natural order so the sealed status-20 core
reactivates under the same bounded-solver contract. Only deletion chunk
construction uses each arm's alternate deterministic order. Native stdout is
persisted one row at a time. SAT models are checked against the public
eight-block ChaCha20 relation immediately; no historical reveal is read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Mapping


ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / "scratch"
if str(SCRATCH) not in sys.path:
    sys.path.insert(0, str(SCRATCH))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import full256_k44_assumption_core_screen as predecessor  # noqa: E402
from o1_crypto_lab.chacha_trace import chacha20_blocks  # noqa: E402


ATTEMPT_ID = "O1C-0127"
RUN_DATE = "20260722"
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
PREDECESSOR_PARTIAL = RESEARCH / "O1C0120_FULL256_RECURSIVE_CORE_DISTILLATION_RESULT_20260722_TIMEOUT_PARTIAL.jsonl"
CNF = WORK / "full256-eight-block-a518b-k44.cnf"
NATIVE_SOURCE = WORK / "cadical_dual_order_core_shrinker.cpp"
EXECUTABLE = WORK / "cadical-dual-order-core-shrinker"

PREDECESSOR_PARTIAL_SHA256 = "1cacd7fbde275b19b5b685e2f7898b1841977fa81bcaab2ca28b83451a87eac2"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
EXECUTABLE_SHA256 = "2620ac124fdd0c3e6b72e3a5e5bca990493b9fa313fd4abf5f3fb6bed5136a81"
NATIVE_SOURCE_SHA256 = "66e8dbca7cf103497b62fe0082c641778556864c4d5d00d3e7bd5050bf4eaf2d"
ANCHOR_KEY_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
INITIAL_MASK_HEX = "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f"
INITIAL_WIDTH = 246
INITIAL_FREE_VARIABLES = (*range(1, 9), 143, 256)
CONFLICT_LIMIT = 4_096
QUERY_LIMIT = 512
SEED = 0
KEY_BITS = 256

HEADER_SCHEMA = "o1-256-cadical-dual-order-core-shrinker-header-v1"
PREDECESSOR_HEADER_SCHEMA = "o1-256-cadical-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"


@dataclass(frozen=True)
class ArmPlan:
    name: str
    order_kind: str


# Natural feed already runs as O1C-0126. These two arms isolate only the
# alternate deletion partition and add about 0.9-1.2 GiB at observed RSS.
ARM_PLANS = (
    ArmPlan("WORD_BITPLANE", "word_bitplane"),
    ArmPlan("CORE_HASH", "hash"),
)


class EnsembleError(RuntimeError):
    """An input seal, exact core, native row, or public model differs."""


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _atomic_json(path: Path, value: object) -> None:
    payload = _canonical(value) + b"\n"
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with temporary.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _assert_seal(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha256_file(path) != expected:
        raise EnsembleError(f"{label} seal differs")


def _strict_object(raw: bytes, label: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise EnsembleError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    try:
        decoded = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise EnsembleError(f"invalid JSON in {label}") from exc
    if not isinstance(decoded, dict):
        raise EnsembleError(f"non-object JSON in {label}")
    return decoded


def _integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise EnsembleError(f"invalid integer {label}")
    return value


def _load_exact_core() -> tuple[bytes, bytes]:
    _assert_seal(
        PREDECESSOR_PARTIAL,
        PREDECESSOR_PARTIAL_SHA256,
        "O1C-0120 partial transcript",
    )
    rows = [
        _strict_object(line, f"O1C-0120 row {ordinal}")
        for ordinal, line in enumerate(PREDECESSOR_PARTIAL.read_bytes().splitlines())
    ]
    if not rows or rows[0].get("schema") != PREDECESSOR_HEADER_SCHEMA:
        raise EnsembleError("O1C-0120 partial header differs")
    if rows[0].get("candidate_hex") != ANCHOR_KEY_HEX:
        raise EnsembleError("O1C-0120 anchor differs")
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
        or refed.get("accepted") is not False
        or refed.get("result_core_width") != INITIAL_WIDTH
        or refed.get("active_width_after") != INITIAL_WIDTH
        or refed.get("result_core_mask_hex") != INITIAL_MASK_HEX
    ):
        raise EnsembleError("accepted/re-fed O1C-0120 width-246 core differs")
    mask = bytes.fromhex(INITIAL_MASK_HEX)
    free = tuple(
        variable
        for variable in range(1, KEY_BITS + 1)
        if not (mask[(variable - 1) // 8] >> ((variable - 1) % 8)) & 1
    )
    if free != INITIAL_FREE_VARIABLES:
        raise EnsembleError("width-246 free-variable inventory differs")
    return bytes.fromhex(ANCHOR_KEY_HEX), mask


def _order(plan: ArmPlan) -> list[int]:
    natural = list(range(1, KEY_BITS + 1))
    if plan.order_kind == "natural":
        result = natural
    elif plan.order_kind == "word_bitplane":
        # Same bit position across the eight 32-bit ChaCha key words. This
        # exposes a partition orthogonal to contiguous byte deletion.
        result = sorted(
            natural,
            key=lambda variable: ((variable - 1) % 32, (variable - 1) // 32),
        )
    elif plan.order_kind == "hash":
        result = sorted(
            natural,
            key=lambda variable: hashlib.sha256(
                f"O1C0127:{INITIAL_MASK_HEX}:{variable}".encode("ascii")
            ).digest(),
        )
    else:
        raise EnsembleError(f"unknown order kind: {plan.order_kind}")
    if len(result) != KEY_BITS or set(result) != set(natural):
        raise EnsembleError(f"invalid variable order for {plan.name}")
    return result


def _write_or_verify_order(plan: ArmPlan) -> tuple[Path, str]:
    path = WORK / f"order_{plan.name.lower()}.txt"
    payload = "".join(f"{variable}\n" for variable in _order(plan)).encode("ascii")
    if path.exists():
        if path.is_symlink() or path.read_bytes() != payload:
            raise EnsembleError(f"existing order differs for {plan.name}")
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    return path, hashlib.sha256(payload).hexdigest()


def _write_or_verify_feed_order() -> tuple[Path, str]:
    path = WORK / "feed_order_natural.txt"
    payload = "".join(f"{variable}\n" for variable in range(1, KEY_BITS + 1)).encode(
        "ascii"
    )
    if path.exists():
        if path.is_symlink() or path.read_bytes() != payload:
            raise EnsembleError("existing natural feed order differs")
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    return path, hashlib.sha256(payload).hexdigest()


def _paths(plan: ArmPlan) -> dict[str, Path]:
    prefix = f"O1C0127_{plan.name}_{RUN_DATE}"
    return {
        "raw": RESEARCH / f"{prefix}_LIVE.jsonl",
        "stderr": RESEARCH / f"{prefix}_STDERR.log",
        "checkpoint": RESEARCH / f"{prefix}_CHECKPOINT.json",
        "result": RESEARCH / f"{prefix}_RESULT.json",
    }


def _verify_public_model(model_hex: object, public: object) -> bool:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise EnsembleError("native SAT model encoding differs")
    model = bytes.fromhex(model_hex)
    # PublicTargetView is intentionally kept as an opaque runtime object here;
    # this path never loads the historical reveal.
    return chacha20_blocks(
        model,
        public.counter_schedule[0],  # type: ignore[attr-defined]
        public.nonce,  # type: ignore[attr-defined]
        public.block_count,  # type: ignore[attr-defined]
    ) == public.output_blocks  # type: ignore[attr-defined]


def _checkpoint_document(
    plan: ArmPlan,
    state: Mapping[str, object],
    sources: Mapping[str, object],
) -> dict[str, object]:
    return {
        "schema": "o1-256-parallel-core-ensemble-arm-checkpoint-v1",
        "attempt_id": ATTEMPT_ID,
        "updated_at": _now(),
        "arm": {"name": plan.name, "order_kind": plan.order_kind},
        "sources": dict(sources),
        "state": dict(state),
        "wall_clock_timeout_seconds": None,
        "historical_reveal_read": False,
        "page_burns": 0,
    }


def _run_arm(
    plan: ArmPlan,
    process: subprocess.Popen[bytes],
    paths: Mapping[str, Path],
    sources: Mapping[str, object],
    public: object,
    shared: dict[str, dict[str, object]],
    lock: threading.Lock,
) -> None:
    state = shared[plan.name]
    raw_path = paths["raw"]
    checkpoint_path = paths["checkpoint"]
    result_path = paths["result"]
    try:
        if process.stdout is None:
            raise EnsembleError("native stdout pipe is absent")
        with raw_path.open("xb", buffering=0) as raw_handle:
            header_seen = False
            footer: dict[str, object] | None = None
            expected_ordinal = 0
            for line in iter(process.stdout.readline, b""):
                if not line.endswith(b"\n") or len(line) > 32_768:
                    raise EnsembleError(f"noncanonical native line for {plan.name}")
                row = _strict_object(line, f"{plan.name} native row")
                raw_handle.write(line)
                os.fsync(raw_handle.fileno())
                schema = row.get("schema")
                if schema == HEADER_SCHEMA:
                    if header_seen or expected_ordinal or footer is not None:
                        raise EnsembleError(f"duplicate/late header for {plan.name}")
                    if (
                        row.get("candidate_hex") != ANCHOR_KEY_HEX
                        or row.get("initial_mask_hex") != sources["initial_mask_hex"]
                        or row.get("initial_width") != INITIAL_WIDTH
                        or row.get("feed_order_sha256")
                        != sources["feed_order_sha256"]
                        or row.get("deletion_order_sha256")
                        != sources["deletion_order_sha256"]
                        or row.get("order_contract")
                        != "natural-feed-separate-deletion-order"
                        or row.get("conflict_limit_per_query") != CONFLICT_LIMIT
                        or row.get("query_limit") != QUERY_LIMIT
                        or row.get("seed") != SEED
                    ):
                        raise EnsembleError(f"native header contract differs for {plan.name}")
                    header_seen = True
                    state["header_seen"] = True
                elif schema == QUERY_SCHEMA:
                    if not header_seen or footer is not None:
                        raise EnsembleError(f"query position differs for {plan.name}")
                    ordinal = _integer(row.get("query_ordinal"), "query ordinal")
                    if ordinal != expected_ordinal:
                        raise EnsembleError(f"query ordinal differs for {plan.name}")
                    expected_ordinal += 1
                    status = _integer(row.get("status"), "query status")
                    if status not in (0, 10, 20):
                        raise EnsembleError(f"query status differs for {plan.name}")
                    active_width = _integer(row.get("active_width_after"), "active width", 1)
                    if active_width > INITIAL_WIDTH:
                        raise EnsembleError(f"active width increased for {plan.name}")
                    state["query_count"] = expected_ordinal
                    state["last_status"] = status
                    state["last_active_width"] = active_width
                    state["last_query_at"] = _now()
                    state["peak_rss_bytes"] = _integer(row.get("peak_rss_bytes"), "peak RSS")
                    if row.get("accepted") is True:
                        trajectory = state["accepted_width_trajectory"]
                        if not isinstance(trajectory, list):
                            raise EnsembleError("checkpoint trajectory differs")
                        if active_width >= trajectory[-1]:
                            raise EnsembleError(f"accepted width did not shrink for {plan.name}")
                        trajectory.append(active_width)
                    if status == 10:
                        model_hex = row.get("key_model_hex")
                        if not _verify_public_model(model_hex, public):
                            process.terminate()
                            raise EnsembleError(f"SAT model failed public verification for {plan.name}")
                        verified = state["public_verified_sat_models"]
                        if not isinstance(verified, list):
                            raise EnsembleError("SAT checkpoint inventory differs")
                        verified.append({"query_ordinal": ordinal, "key_hex": model_hex})
                elif schema == FOOTER_SCHEMA:
                    if not header_seen or footer is not None:
                        raise EnsembleError(f"footer position differs for {plan.name}")
                    if row.get("query_count") != expected_ordinal:
                        raise EnsembleError(f"footer query count differs for {plan.name}")
                    footer = row
                    state["footer_seen"] = True
                    state["terminal_reason"] = row.get("terminal_reason")
                    state["final_width"] = row.get("final_width")
                else:
                    raise EnsembleError(f"native schema differs for {plan.name}")
                _atomic_json(checkpoint_path, _checkpoint_document(plan, state, sources))

        returncode = process.wait()
        state["returncode"] = returncode
        state["completed_at"] = _now()
        if returncode != 0:
            raise EnsembleError(f"native process exited {returncode} for {plan.name}")
        if footer is None:
            raise EnsembleError(f"native footer missing for {plan.name}")
        final_width = _integer(footer.get("final_width"), "final width", 1)
        result = {
            "schema": "o1-256-parallel-core-ensemble-arm-result-v1",
            "attempt_id": ATTEMPT_ID,
            "completed_at": state["completed_at"],
            "arm": {"name": plan.name, "order_kind": plan.order_kind},
            "classification": (
                "EXACT_FULL256_PUBLIC_PREIMAGE_RECOVERY"
                if state["public_verified_sat_models"]
                else "EXACT_PARALLEL_CORE_DISTILLATION"
                if final_width < INITIAL_WIDTH
                else "EXACT_WIDTH246_SEED_NO_FURTHER_DISTILLATION"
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
                "terminal_reason": footer.get("terminal_reason"),
                "public_verified_sat_models": state["public_verified_sat_models"],
            },
            "native_footer": footer,
            "raw_jsonl": {
                "path": str(raw_path.relative_to(ROOT)),
                "sha256": _sha256_file(raw_path),
                "bytes": raw_path.stat().st_size,
            },
            "wall_clock_timeout_seconds": None,
            "historical_reveal_read": False,
            "page_burns": 0,
        }
        _atomic_json(result_path, result)
        state["result_sha256"] = _sha256_file(result_path)
    except Exception as exc:  # noqa: BLE001 - persist every worker failure
        state["error"] = f"{type(exc).__name__}: {exc}"
        state["completed_at"] = _now()
        if process.poll() is None:
            process.terminate()
        process.wait()
    finally:
        _atomic_json(checkpoint_path, _checkpoint_document(plan, state, sources))
        with lock:
            # The supervisor checkpoint is rewritten only after an arm state is
            # internally consistent; per-arm JSONL remains the primary live log.
            _atomic_json(
                RESEARCH / f"O1C0127_DUAL_ORDER_ENSEMBLE_CHECKPOINT_{RUN_DATE}.json",
                {
                    "schema": "o1-256-parallel-core-ensemble-checkpoint-v1",
                    "attempt_id": ATTEMPT_ID,
                    "updated_at": _now(),
                    "supervisor_pid": os.getpid(),
                    "wall_clock_timeout_seconds": None,
                    "arms": shared,
                },
            )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-only", action="store_true")
    return parser


def main() -> int:
    args = _parser().parse_args()
    for path, expected, label in (
        (CNF, CNF_SHA256, "A518B-K4,4 CNF"),
        (EXECUTABLE, EXECUTABLE_SHA256, "native executable"),
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "dual-order native source"),
    ):
        _assert_seal(path, expected, label)
    candidate, initial_mask = _load_exact_core()
    if candidate.hex() != ANCHOR_KEY_HEX:
        raise EnsembleError("anchor key encoding differs")
    _publication, public = predecessor._load_public()  # noqa: SLF001
    feed_order_path, feed_order_sha = _write_or_verify_feed_order()

    arm_sources: dict[str, dict[str, object]] = {}
    for plan in ARM_PLANS:
        order_path, order_sha = _write_or_verify_order(plan)
        arm_sources[plan.name] = {
            "predecessor_partial_sha256": PREDECESSOR_PARTIAL_SHA256,
            "predecessor_accepted_query_ordinal": 31,
            "predecessor_refeed_query_ordinal": 32,
            "cnf_sha256": CNF_SHA256,
            "native_source_sha256": NATIVE_SOURCE_SHA256,
            "native_executable_sha256": EXECUTABLE_SHA256,
            "public_view_sha256": public.digest(),
            "anchor_key_hex": ANCHOR_KEY_HEX,
            "initial_mask_hex": initial_mask.hex(),
            "initial_width": INITIAL_WIDTH,
            "initial_free_variables": list(INITIAL_FREE_VARIABLES),
            "feed_order_path": str(feed_order_path.relative_to(ROOT)),
            "feed_order_sha256": feed_order_sha,
            "deletion_order_path": str(order_path.relative_to(ROOT)),
            "deletion_order_sha256": order_sha,
            "order_contract": "natural-feed-separate-deletion-order",
            "runner_sha256": _sha256_file(Path(__file__)),
        }
    if args.validate_only:
        print(
            _canonical(
                {
                    "validated": True,
                    "arm_count": len(ARM_PLANS),
                    "orders": [plan.order_kind for plan in ARM_PLANS],
                    "feed_order_sha256": feed_order_sha,
                    "initial_width": INITIAL_WIDTH,
                    "initial_free_variables": list(INITIAL_FREE_VARIABLES),
                    "runner_sha256": _sha256_file(Path(__file__)),
                }
            ).decode("ascii")
        )
        return 0

    all_paths = {plan.name: _paths(plan) for plan in ARM_PLANS}
    for paths in all_paths.values():
        for path in paths.values():
            if path.exists():
                raise EnsembleError(f"refusing to overwrite ensemble artifact: {path.name}")

    started_at = _now()
    shared: dict[str, dict[str, object]] = {}
    processes: dict[str, subprocess.Popen[bytes]] = {}
    lock = threading.Lock()
    for plan in ARM_PLANS:
        paths = all_paths[plan.name]
        stderr_handle: BinaryIO = paths["stderr"].open("xb", buffering=0)
        feed_order_path = ROOT / str(arm_sources[plan.name]["feed_order_path"])
        order_path = ROOT / str(arm_sources[plan.name]["deletion_order_path"])
        command = (
            str(EXECUTABLE),
            "--cnf",
            str(CNF),
            "--candidate-hex",
            ANCHOR_KEY_HEX,
            "--initial-mask-hex",
            str(arm_sources[plan.name]["initial_mask_hex"]),
            "--feed-order",
            str(feed_order_path),
            "--order",
            str(order_path),
            "--conflict-limit",
            str(CONFLICT_LIMIT),
            "--query-limit",
            str(QUERY_LIMIT),
            "--seed",
            str(SEED),
        )
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr_handle,
            bufsize=0,
        )
        stderr_handle.close()
        processes[plan.name] = process
        shared[plan.name] = {
            "pid": process.pid,
            "command": list(command),
            "started_at": started_at,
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

    manifest = {
        "schema": "o1-256-parallel-core-ensemble-manifest-v1",
        "attempt_id": ATTEMPT_ID,
        "started_at": started_at,
        "supervisor_pid": os.getpid(),
        "arm_count": len(ARM_PLANS),
        "expected_peak_native_rss_bytes": len(ARM_PLANS) * 600_000_000,
        "wall_clock_timeout_seconds": None,
        "historical_reveal_read": False,
        "page_burns": 0,
        "arms": {
            plan.name: {
                "plan": {"order_kind": plan.order_kind},
                "sources": arm_sources[plan.name],
                "paths": {key: str(value.relative_to(ROOT)) for key, value in all_paths[plan.name].items()},
                "pid": processes[plan.name].pid,
                "command": shared[plan.name]["command"],
            }
            for plan in ARM_PLANS
        },
    }
    _atomic_json(
        RESEARCH / f"O1C0127_DUAL_ORDER_ENSEMBLE_MANIFEST_{RUN_DATE}.json",
        manifest,
    )
    _atomic_json(
        RESEARCH / f"O1C0127_DUAL_ORDER_ENSEMBLE_CHECKPOINT_{RUN_DATE}.json",
        {
            "schema": "o1-256-parallel-core-ensemble-checkpoint-v1",
            "attempt_id": ATTEMPT_ID,
            "updated_at": _now(),
            "supervisor_pid": os.getpid(),
            "wall_clock_timeout_seconds": None,
            "arms": shared,
        },
    )
    print(_canonical(manifest).decode("ascii"), flush=True)

    threads = [
        threading.Thread(
            target=_run_arm,
            name=plan.name,
            args=(
                plan,
                processes[plan.name],
                all_paths[plan.name],
                arm_sources[plan.name],
                public,
                shared,
                lock,
            ),
        )
        for plan in ARM_PLANS
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    failures = [name for name, state in shared.items() if state.get("error")]
    completed = {
        "schema": "o1-256-parallel-core-ensemble-completion-v1",
        "attempt_id": ATTEMPT_ID,
        "started_at": started_at,
        "completed_at": _now(),
        "supervisor_pid": os.getpid(),
        "failures": failures,
        "arms": shared,
        "wall_clock_timeout_seconds": None,
    }
    completion_path = RESEARCH / f"O1C0127_DUAL_ORDER_ENSEMBLE_COMPLETION_{RUN_DATE}.json"
    _atomic_json(completion_path, completed)
    print(_canonical(completed).decode("ascii"), flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EnsembleError, predecessor.K44AssumptionCoreError) as exc:
        print(f"o1c0127_dual_order_width246: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
