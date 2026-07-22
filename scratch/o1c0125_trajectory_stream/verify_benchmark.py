"""Build, independently validate, and benchmark the O1C-0125 stream."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Sequence

import numpy as np


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from o1_crypto_lab.chacha_trace import chacha20_block_trace
from trajectory_reader import (
    HEADER_BYTES,
    iter_numpy_batches,
    read_header,
    reconstruct_states,
)


SOURCE = HERE / "chacha20_trajectory_stream.cpp"
EXECUTABLE = HERE / "chacha20_trajectory_stream"
READER = HERE / "trajectory_reader.py"
REFERENCE = SOURCE_ROOT / "o1_crypto_lab/chacha_trace.py"
DEFAULT_REPORT = HERE / "REPORT.json"


class VerificationError(RuntimeError):
    """Compilation, reference equivalence, or benchmark output differs."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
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
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(_canonical(value) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _build() -> dict[str, object]:
    command = [
        "c++",
        "-std=c++17",
        "-O3",
        "-DNDEBUG",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        str(SOURCE),
        "-o",
        str(EXECUTABLE),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode or not EXECUTABLE.is_file():
        detail = completed.stderr.strip() or completed.stdout.strip() or "no detail"
        raise VerificationError(f"strict native build failed: {detail}")
    if completed.stdout.strip() or completed.stderr.strip():
        raise VerificationError("strict native build emitted unexpected output")
    return {
        "command": command,
        "source_sha256": _sha256(SOURCE),
        "executable_sha256": _sha256(EXECUTABLE),
    }


def _run_json(arguments: Sequence[str]) -> dict[str, object]:
    completed = subprocess.run(
        [str(EXECUTABLE), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode or completed.stderr.strip():
        raise VerificationError(
            f"generator JSON command failed: {completed.stderr.strip() or completed.returncode}"
        )
    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise VerificationError("generator JSON command is malformed") from exc
    if not isinstance(value, dict):
        raise VerificationError("generator JSON command is not an object")
    return value


def _generate(path: Path, arguments: Sequence[str]) -> None:
    with path.open("wb") as output:
        completed = subprocess.run(
            [str(EXECUTABLE), *arguments, "--quiet"],
            stdout=output,
            stderr=subprocess.PIPE,
            check=False,
        )
    if completed.returncode or completed.stderr:
        raise VerificationError(
            f"trajectory generation failed: {completed.stderr.decode(errors='replace')}"
        )


def _rotl32(value: int, distance: int) -> int:
    return ((value << distance) & 0xFFFFFFFF) | (value >> (32 - distance))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _independent_quarter_states(initial: Sequence[int]) -> tuple[tuple[int, ...], ...]:
    state = list(initial)
    schedule = (
        (0, 4, 8, 12),
        (1, 5, 9, 13),
        (2, 6, 10, 14),
        (3, 7, 11, 15),
        (0, 5, 10, 15),
        (1, 6, 11, 12),
        (2, 7, 8, 13),
        (3, 4, 9, 14),
    )
    states: list[tuple[int, ...]] = []
    for _ in range(10):
        for indices in schedule:
            _quarter_round(state, *indices)
            states.append(tuple(state))
    return tuple(states)


def _validate_stream(path: Path, expected_count: int) -> dict[str, object]:
    checked = 0
    with path.open("rb") as stream:
        header = read_header(stream)
        if header.sample_count != expected_count:
            raise VerificationError("finite stream count differs")
        for batch in iter_numpy_batches(stream, header, batch_records=19):
            absolute = reconstruct_states(batch, header)
            for offset, row in enumerate(batch):
                key = row["key"].tobytes()
                nonce = row["nonce"].tobytes()
                counter = int(row["counter"])
                reference = chacha20_block_trace(key, counter, nonce)
                if tuple(int(value) for value in row["initial"]) != reference.initial_state:
                    raise VerificationError("initial state differs from local reference")
                if header.granularity == 2:
                    expected_states = reference.round_states[2::2]
                else:
                    expected_states = _independent_quarter_states(
                        reference.initial_state
                    )
                if len(expected_states) != header.checkpoint_count:
                    raise VerificationError("reference checkpoint count differs")
                if not np.array_equal(
                    absolute[offset, 1:, :],
                    np.asarray(expected_states, dtype=np.uint32),
                ):
                    raise VerificationError("checkpoint trajectory differs")
                if not np.array_equal(
                    row["feedforward"],
                    np.asarray(reference.output_words, dtype=np.uint32),
                ):
                    raise VerificationError("feedforward differs from local reference")
                checked += 1
        trailing = stream.read(1)
        if trailing:
            raise VerificationError("finite stream contains trailing bytes")
    if checked != expected_count:
        raise VerificationError("validated record count differs")
    return {
        "path_sha256": _sha256(path),
        "records_checked": checked,
        "granularity": header.granularity_name,
        "encoding": header.encoding_name,
        "record_bytes": header.record_bytes,
        "first_index": header.first_index,
        "seed": header.seed,
    }


def _validate_unbounded_pipe() -> dict[str, object]:
    command = [
        str(EXECUTABLE),
        "--count",
        "0",
        "--threads",
        "2",
        "--ring-slots",
        "2",
        "--batch-records",
        "1",
        "--quiet",
    ]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if process.stdout is None or process.stderr is None:
        raise VerificationError("unbounded pipe handles are absent")
    wanted = HEADER_BYTES + 3 * 824
    payload = bytearray()
    while len(payload) < wanted:
        chunk = process.stdout.read(wanted - len(payload))
        if not chunk:
            break
        payload.extend(chunk)
    process.stdout.close()
    stderr = process.stderr.read()
    returncode = process.wait(timeout=10)
    if len(payload) != wanted or returncode != 0 or stderr:
        raise VerificationError("unbounded downstream-close behavior differs")
    return {
        "records_consumed_before_close": 3,
        "bytes_consumed": len(payload),
        "returncode": returncode,
        "clean_broken_pipe": True,
    }


def _validate_memory_guard() -> dict[str, object]:
    completed = subprocess.run(
        [
            str(EXECUTABLE),
            "--count",
            "1",
            "--threads",
            "64",
            "--ring-slots",
            "4096",
            "--batch-records",
            "65536",
            "--granularity",
            "quarter",
            "--quiet",
        ],
        capture_output=True,
        check=False,
    )
    if (
        completed.returncode == 0
        or completed.stdout
        or b"buffers exceed 512 MiB" not in completed.stderr
    ):
        raise VerificationError("pipeline memory-bound guard differs")
    return {
        "configured_limit_bytes": 512 << 20,
        "oversize_configuration_rejected_before_header": True,
        "returncode": completed.returncode,
    }


def _validate() -> dict[str, object]:
    self_test = _run_json(["--self-test"])
    description = _run_json(["--describe"])
    with tempfile.TemporaryDirectory(prefix="o1c0125-validate-") as temporary:
        directory = Path(temporary)
        delta_one = directory / "double-delta-t1.bin"
        delta_many = directory / "double-delta-t4.bin"
        state = directory / "double-state.bin"
        quarter = directory / "quarter-delta.bin"
        common = [
            "--count",
            "128",
            "--first-index",
            "37",
            "--seed",
            "0x123456789abcdef0",
            "--granularity",
            "double",
            "--encoding",
            "delta",
        ]
        _generate(
            delta_one,
            [*common, "--threads", "1", "--ring-slots", "3", "--batch-records", "17"],
        )
        _generate(
            delta_many,
            [*common, "--threads", "4", "--ring-slots", "9", "--batch-records", "31"],
        )
        if delta_one.read_bytes() != delta_many.read_bytes():
            raise VerificationError("stream bytes depend on concurrency/batching")
        double_delta = _validate_stream(delta_one, 128)
        _generate(
            state,
            [
                "--count",
                "16",
                "--first-index",
                "91",
                "--seed",
                "17",
                "--threads",
                "3",
                "--granularity",
                "double",
                "--encoding",
                "state",
            ],
        )
        double_state = _validate_stream(state, 16)
        _generate(
            quarter,
            [
                "--count",
                "8",
                "--first-index",
                "1000",
                "--seed",
                "29",
                "--threads",
                "4",
                "--granularity",
                "quarter",
                "--encoding",
                "delta",
            ],
        )
        quarter_delta = _validate_stream(quarter, 8)
    unbounded = _validate_unbounded_pipe()
    memory_guard = _validate_memory_guard()
    return {
        "official_vectors": {
            "source": "RFC 8439 sections 2.1.1 and 2.3.2",
            "quarter_round": self_test.get("rfc8439_quarter_round"),
            "block": self_test.get("rfc8439_block"),
            "block_hex": self_test.get("official_block_hex"),
        },
        "format_description": description,
        "independent_local_reference": {
            "path": str(REFERENCE.relative_to(ROOT)),
            "sha256": _sha256(REFERENCE),
            "double_delta": double_delta,
            "double_state": double_state,
            "quarter_delta": quarter_delta,
            "total_records_checked": 152,
        },
        "thread_batch_invariance": {
            "passed": True,
            "threads_compared": [1, 4],
            "double_delta_sha256": double_delta["path_sha256"],
        },
        "unbounded_pipe": unbounded,
        "memory_guard": memory_guard,
        "passed": True,
    }


def _benchmark_once(
    *, count: int, threads: int, granularity: str, encoding: str
) -> dict[str, object]:
    command = [
        str(EXECUTABLE),
        "--count",
        str(count),
        "--threads",
        str(threads),
        "--ring-slots",
        str(max(2, threads * 2)),
        "--batch-records",
        "64",
        "--granularity",
        granularity,
        "--encoding",
        encoding,
    ]
    completed = subprocess.run(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode:
        raise VerificationError(f"benchmark failed: {completed.stderr.strip()}")
    try:
        value = json.loads(completed.stderr)
    except json.JSONDecodeError as exc:
        raise VerificationError("benchmark statistics are malformed") from exc
    if not isinstance(value, dict) or value.get("records") != count:
        raise VerificationError("benchmark statistics differ")
    return value


def _benchmark_pipe_once(*, count: int, threads: int) -> dict[str, object]:
    command = [
        str(EXECUTABLE),
        "--count",
        str(count),
        "--threads",
        str(threads),
        "--ring-slots",
        str(max(2, threads * 2)),
        "--batch-records",
        "64",
        "--granularity",
        "double",
        "--encoding",
        "delta",
    ]
    started = time.perf_counter()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if process.stdout is None or process.stderr is None:
        raise VerificationError("pipe benchmark handles are absent")
    delivered = 0
    while chunk := process.stdout.read(1 << 20):
        delivered += len(chunk)
    stderr = process.stderr.read()
    returncode = process.wait()
    elapsed = time.perf_counter() - started
    expected_bytes = HEADER_BYTES + count * 824
    if returncode or delivered != expected_bytes:
        raise VerificationError(
            f"pipe benchmark failed: {stderr.decode(errors='replace')}"
        )
    try:
        native = json.loads(stderr)
    except json.JSONDecodeError as exc:
        raise VerificationError("pipe benchmark native statistics are malformed") from exc
    return {
        "records": count,
        "bytes": delivered,
        "threads": threads,
        "seconds_including_process_start_and_python_pipe_drain": elapsed,
        "records_per_second": count / elapsed,
        "mib_per_second": delivered / elapsed / (1 << 20),
        "native_stats": native,
    }


def _benchmark(
    double_count: int, quarter_count: int, pipe_count: int, repeats: int
) -> dict[str, object]:
    multi_threads = min(8, os.cpu_count() or 1)
    _benchmark_once(
        count=min(10_000, double_count),
        threads=multi_threads,
        granularity="double",
        encoding="delta",
    )
    configurations = (
        ("double_delta_single", double_count, 1, "double", "delta"),
        ("double_delta_multi", double_count, multi_threads, "double", "delta"),
        ("quarter_delta_multi", quarter_count, multi_threads, "quarter", "delta"),
    )
    results: dict[str, object] = {}
    for name, count, threads, granularity, encoding in configurations:
        trials = [
            _benchmark_once(
                count=count,
                threads=threads,
                granularity=granularity,
                encoding=encoding,
            )
            for _ in range(repeats)
        ]
        rates = [float(trial["records_per_second"]) for trial in trials]
        bandwidth = [float(trial["mib_per_second"]) for trial in trials]
        results[name] = {
            "count_per_trial": count,
            "threads": threads,
            "granularity": granularity,
            "encoding": encoding,
            "repeats": repeats,
            "median_records_per_second": statistics.median(rates),
            "median_mib_per_second": statistics.median(bandwidth),
            "trials": trials,
        }
    pipe_trials = [
        _benchmark_pipe_once(count=pipe_count, threads=multi_threads)
        for _ in range(repeats)
    ]
    results["double_delta_python_pipe_multi"] = {
        "count_per_trial": pipe_count,
        "threads": multi_threads,
        "granularity": "double",
        "encoding": "delta",
        "repeats": repeats,
        "consumer": "Python 1 MiB bounded drain",
        "median_records_per_second": statistics.median(
            float(trial["records_per_second"]) for trial in pipe_trials
        ),
        "median_mib_per_second": statistics.median(
            float(trial["mib_per_second"]) for trial in pipe_trials
        ),
        "trials": pipe_trials,
    }
    single = float(results["double_delta_single"]["median_records_per_second"])
    multi = float(results["double_delta_multi"]["median_records_per_second"])
    return {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "logical_cpus": os.cpu_count(),
            "python": platform.python_version(),
        },
        "synthetic_sink": "/dev/null via subprocess.DEVNULL",
        "end_to_end_sink": "bounded Python pipe drain, no retained corpus",
        "results": results,
        "double_round_multicore_speedup": multi / single,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--double-count", type=int, default=5_000_000)
    parser.add_argument("--quarter-count", type=int, default=1_000_000)
    parser.add_argument("--pipe-count", type=int, default=500_000)
    parser.add_argument("--repeats", type=int, default=3)
    arguments = parser.parse_args()
    if (
        arguments.double_count < 1
        or arguments.quarter_count < 1
        or arguments.pipe_count < 1
    ):
        raise VerificationError("benchmark counts must be positive")
    if not 1 <= arguments.repeats <= 10:
        raise VerificationError("repeats must be in [1, 10]")
    build = _build()
    validation = _validate()
    benchmark = _benchmark(
        arguments.double_count,
        arguments.quarter_count,
        arguments.pipe_count,
        arguments.repeats,
    )
    report = {
        "schema": "o1c0125-trajectory-stream-report-v1",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "build": build,
        "validation": validation,
        "benchmark": benchmark,
        "artifacts": {
            "reader_sha256": _sha256(READER),
            "verifier_sha256": _sha256(Path(__file__)),
        },
    }
    report["scientific_payload_sha256"] = hashlib.sha256(
        _canonical(
            {
                "build": build,
                "validation": validation,
                "benchmark_results": benchmark["results"],
            }
        )
    ).hexdigest()
    _atomic_json(arguments.report, report)
    summary = {
        "report": str(arguments.report),
        "report_sha256": _sha256(arguments.report),
        "validation": "PASS",
        "double_multi_records_per_second": benchmark["results"][
            "double_delta_multi"
        ]["median_records_per_second"],
        "quarter_multi_records_per_second": benchmark["results"][
            "quarter_delta_multi"
        ]["median_records_per_second"],
        "python_pipe_records_per_second": benchmark["results"][
            "double_delta_python_pipe_multi"
        ]["median_records_per_second"],
        "multicore_speedup": benchmark["double_round_multicore_speedup"],
    }
    sys.stdout.buffer.write(_canonical(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
