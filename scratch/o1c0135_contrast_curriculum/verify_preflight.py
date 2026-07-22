"""Bounded build, exactness, resume, resource, and throughput preflight."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import statistics
import struct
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

from o1_crypto_lab.chacha_trace import chacha20_block_trace  # noqa: E402
from contrast_curriculum_reader import (  # noqa: E402
    CHECKPOINT_COUNT,
    HEADER_BYTES,
    RECORD_BYTES,
    contrast_masks,
    iter_contrast_groups,
    iter_numpy_batches,
    public_inference_arrays,
    read_header,
    reconstruct_states,
    training_arrays,
)


SOURCE = HERE / "chacha20_contrast_curriculum.cpp"
READER = HERE / "contrast_curriculum_reader.py"
README = HERE / "README.md"
REFERENCE = SOURCE_ROOT / "o1_crypto_lab/chacha_trace.py"
DEFAULT_REPORT = HERE / "PREFLIGHT.json"
UINT32_MASK = (1 << 32) - 1
UINT64_MASK = (1 << 64) - 1


class PreflightError(RuntimeError):
    """The bounded O1C-0135 preflight found a contract mismatch."""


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


def _build(executable: Path) -> dict[str, object]:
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
        str(executable),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode or not executable.is_file():
        detail = completed.stderr.strip() or completed.stdout.strip() or "no detail"
        raise PreflightError(f"strict native build failed: {detail}")
    if completed.stdout.strip() or completed.stderr.strip():
        raise PreflightError("strict native build emitted unexpected output")
    return {
        "command": command,
        "source_sha256": _sha256(SOURCE),
        "temporary_executable_sha256": _sha256(executable),
    }


def _run_json(executable: Path, arguments: Sequence[str]) -> dict[str, object]:
    completed = subprocess.run(
        [str(executable), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode or completed.stderr.strip():
        raise PreflightError(
            f"generator JSON command failed: {completed.stderr.strip() or completed.returncode}"
        )
    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise PreflightError("generator JSON output is malformed") from exc
    if not isinstance(value, dict):
        raise PreflightError("generator JSON output is not an object")
    return value


def _generate(executable: Path, path: Path, arguments: Sequence[str]) -> None:
    with path.open("wb") as output:
        completed = subprocess.run(
            [str(executable), *arguments, "--quiet"],
            stdout=output,
            stderr=subprocess.PIPE,
            check=False,
        )
    if completed.returncode or completed.stderr:
        raise PreflightError(
            f"curriculum generation failed: {completed.stderr.decode(errors='replace')}"
        )


def _splitmix64(value: int) -> int:
    value = (value + 0x9E3779B97F4A7C15) & UINT64_MASK
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & UINT64_MASK
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & UINT64_MASK
    return value ^ (value >> 31)


def _curriculum_word(seed: int, group_id: int, tag: int, lane: int) -> int:
    group = _splitmix64(group_id ^ 0xD1B54A32D192ED03)
    domain = _splitmix64(((tag & UINT32_MASK) << 32) | lane)
    mixed = _splitmix64(seed ^ group ^ domain)
    return (mixed ^ (mixed >> 32)) & UINT32_MASK


def _words_to_bytes(words: Sequence[int]) -> bytes:
    return struct.pack("<8I", *(word & UINT32_MASK for word in words))


def _anchor_words(seed: int, group_id: int) -> tuple[int, ...]:
    return tuple(_curriculum_word(seed, group_id, 1, lane) for lane in range(8))


def _flip(words: Sequence[int], coordinate: int) -> tuple[int, ...]:
    result = list(words)
    result[coordinate // 32] ^= 1 << (coordinate % 32)
    return tuple(result)


def _low_k_words(seed: int, group_id: int, variant: int) -> tuple[int, ...]:
    word = _curriculum_word(seed, group_id, 6, 0)
    if variant == 0:
        return (0,) * 8
    if variant == 1:
        return (UINT32_MASK,) * 8
    if variant == 2:
        return (0xAAAAAAAA,) * 8
    if variant == 3:
        return (0x55555555,) * 8
    if variant == 4:
        return (word,) * 8
    if variant == 5:
        return ((~word) & UINT32_MASK,) * 8
    if variant == 6:
        return (((word & 0xFFFF) * 0x00010001) & UINT32_MASK,) * 8
    if variant == 7:
        return (((word & 0xFF) * 0x01010101) & UINT32_MASK,) * 8
    if variant == 8:
        return tuple((word + lane) & UINT32_MASK for lane in range(8))
    if variant == 9:
        return tuple(((~word) if lane & 1 else word) & UINT32_MASK for lane in range(8))
    if variant == 10:
        return (group_id & UINT32_MASK,) * 8
    if variant == 11:
        return ((group_id >> 32) & UINT32_MASK,) * 8
    if variant == 12:
        return tuple(range(8))
    if variant == 13:
        return tuple(1 << lane for lane in range(8))
    if variant == 14:
        return tuple(
            (0x03020100 + lane * 0x04040404) & UINT32_MASK for lane in range(8)
        )
    if variant == 15:
        return tuple(
            (0x1C1D1E1F - lane * 0x04040404) & UINT32_MASK for lane in range(8)
        )
    raise PreflightError("unexpected low-K variant")


def _rotl32(value: int, distance: int) -> int:
    return ((value << distance) & UINT32_MASK) | (value >> (32 - distance))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & UINT32_MASK
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & UINT32_MASK
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & UINT32_MASK
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & UINT32_MASK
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


def _hamming(left: bytes, right: bytes) -> int:
    return sum((a ^ b).bit_count() for a, b in zip(left, right, strict=True))


def _read_all(path: Path) -> tuple[object, np.ndarray]:
    with path.open("rb") as stream:
        header = read_header(stream)
        batches = list(iter_numpy_batches(stream, header, batch_records=71))
        trailing = stream.read(1)
    if trailing:
        raise PreflightError("finite curriculum contains trailing bytes")
    if not batches:
        raise PreflightError("finite curriculum unexpectedly contains no records")
    return header, np.concatenate(batches)


def _validate_layout(rows: np.ndarray, header: object) -> dict[str, object]:
    if len(rows) != header.group_size:
        raise PreflightError("layout validation requires one complete group")
    group_id = int(rows["group_id"][0])
    seed = int(header.seed)
    anchor_words = _anchor_words(seed, group_id)
    anchor = _words_to_bytes(anchor_words)
    if rows[0]["key"].tobytes() != anchor or rows[0]["anchor_key"].tobytes() != anchor:
        raise PreflightError("anchor derivation differs")
    if any(row["anchor_key"].tobytes() != anchor for row in rows):
        raise PreflightError("group does not carry one stable anchor")
    expected_counter = _curriculum_word(seed, group_id, 7, 0)
    expected_nonce = struct.pack(
        "<3I", *(_curriculum_word(seed, group_id, 8, lane) for lane in range(3))
    )
    if np.any(rows["counter"] != expected_counter) or any(
        row["nonce"].tobytes() != expected_nonce for row in rows
    ):
        raise PreflightError("public group context differs")

    singles = rows[1:257]
    for coordinate, row in enumerate(singles):
        expected = _words_to_bytes(_flip(anchor_words, coordinate))
        if (
            row["key"].tobytes() != expected
            or int(row["primary_coordinate"]) != coordinate
            or int(row["hamming_to_anchor"]) != 1
        ):
            raise PreflightError("single-flip coordinate coverage differs")

    gray_rows = rows[257:289]
    base = _curriculum_word(seed, group_id, 3, 0) & 255
    previous = anchor_words
    for offset, row in enumerate(gray_rows):
        step = offset + 1
        gray = step ^ (step >> 1)
        expected = anchor_words
        for bit in range(32):
            if gray & (1 << bit):
                expected = _flip(expected, (base + bit) & 255)
        if (
            row["key"].tobytes() != _words_to_bytes(expected)
            or _hamming(_words_to_bytes(previous), row["key"].tobytes()) != 1
            or int(row["primary_coordinate"]) != base
            or int(row["secondary_parameter"]) != step
        ):
            raise PreflightError("Gray sequence differs")
        previous = expected

    local_rows = rows[289:321]
    local_offset = _curriculum_word(seed, group_id, 4, 0) & 255
    for variant, row in enumerate(local_rows):
        width = 2 + variant % 7
        start = (local_offset + 37 * variant) & 255
        expected = anchor_words
        for bit in range(width):
            expected = _flip(expected, (start + bit) & 255)
        if (
            row["key"].tobytes() != _words_to_bytes(expected)
            or int(row["hamming_to_anchor"]) != width
            or int(row["primary_coordinate"]) != start
            or int(row["secondary_parameter"]) != width
        ):
            raise PreflightError("local multi-bit curriculum differs")

    low_k_rows = rows[321:337]
    for variant, row in enumerate(low_k_rows):
        if row["key"].tobytes() != _words_to_bytes(
            _low_k_words(seed, group_id, variant)
        ):
            raise PreflightError("low-K curriculum differs")

    uniform_rows = rows[337:]
    for relative, row in enumerate(uniform_rows):
        expected = tuple(
            _curriculum_word(seed, group_id, 0x1000 + relative, lane)
            for lane in range(8)
        )
        if row["key"].tobytes() != _words_to_bytes(expected):
            raise PreflightError("uniform curriculum derivation differs")

    for row in rows:
        if int(row["hamming_to_anchor"]) != _hamming(row["key"].tobytes(), anchor):
            raise PreflightError("hamming-to-anchor metadata differs")
    masks = contrast_masks(rows)
    if not np.array_equal(masks, np.bitwise_xor(rows["key"], rows["anchor_key"])):
        raise PreflightError("contrast mask reader differs")
    return {
        "group_id": group_id,
        "group_size": header.group_size,
        "family_counts": {
            "anchor": 1,
            "single_flip": 256,
            "gray": 32,
            "local": 32,
            "low_k": 16,
            "uniform": header.uniform_count,
        },
        "all_key_and_metadata_rows_checked": len(rows),
        "single_coordinate_coverage": 256,
        "gray_adjacent_hamming_distance": 1,
    }


def _validate_reference(rows: np.ndarray, header: object) -> dict[str, object]:
    absolute = reconstruct_states(rows, header)
    for offset, row in enumerate(rows):
        key = row["key"].tobytes()
        nonce = row["nonce"].tobytes()
        counter = int(row["counter"])
        reference = chacha20_block_trace(key, counter, nonce)
        if not np.array_equal(
            row["initial"], np.asarray(reference.initial_state, dtype=np.uint32)
        ):
            raise PreflightError("initial state differs from local reference")
        quarter_states = _independent_quarter_states(reference.initial_state)
        if len(quarter_states) != CHECKPOINT_COUNT or not np.array_equal(
            absolute[offset, 1:, :], np.asarray(quarter_states, dtype=np.uint32)
        ):
            raise PreflightError("one of 80 quarter stations differs")
        if not np.array_equal(
            row["feedforward"], np.asarray(reference.output_words, dtype=np.uint32)
        ):
            raise PreflightError("full 20-round feedforward output differs")
    return {
        "reference": str(REFERENCE.relative_to(ROOT)),
        "reference_sha256": _sha256(REFERENCE),
        "records_checked": len(rows),
        "quarter_stations_per_record": CHECKPOINT_COUNT,
        "quarter_station_rows_checked": len(rows) * CHECKPOINT_COUNT,
        "full_20_round_outputs_checked": len(rows),
    }


def _validate_files(executable: Path, directory: Path) -> dict[str, object]:
    description = _run_json(executable, ["--describe"])
    self_test = _run_json(executable, ["--self-test"])
    group_size = int(description["group_size"])
    base = 7 * group_size
    common = [
        "--count",
        str(group_size + 137),
        "--first-index",
        str(base),
        "--seed",
        "0x123456789abcdef0",
        "--uniform-fraction",
        "0.10",
        "--encoding",
        "delta",
    ]
    one = directory / "determinism-t1.bin"
    many = directory / "determinism-t4.bin"
    _generate(
        executable,
        one,
        [*common, "--threads", "1", "--ring-slots", "3", "--batch-records", "17"],
    )
    _generate(
        executable,
        many,
        [*common, "--threads", "4", "--ring-slots", "9", "--batch-records", "31"],
    )
    if one.read_bytes() != many.read_bytes():
        raise PreflightError("stream bytes depend on thread/ring/batch scheduling")
    header, rows = _read_all(one)
    layout = _validate_layout(rows[:group_size], header)
    reference = _validate_reference(rows[:group_size], header)

    resume = directory / "resume.bin"
    resume_offset = 73
    resume_count = group_size + 41
    _generate(
        executable,
        resume,
        [
            "--count",
            str(resume_count),
            "--first-index",
            str(base + resume_offset),
            "--seed",
            "0x123456789abcdef0",
            "--uniform-fraction",
            "0.10",
            "--encoding",
            "delta",
            "--threads",
            "3",
            "--ring-slots",
            "5",
            "--batch-records",
            "23",
        ],
    )
    original_payload = one.read_bytes()[
        HEADER_BYTES + resume_offset * RECORD_BYTES : HEADER_BYTES
        + (resume_offset + resume_count) * RECORD_BYTES
    ]
    resumed_payload = resume.read_bytes()[HEADER_BYTES:]
    if original_payload != resumed_payload:
        raise PreflightError("exact-index resume bytes differ")

    state_path = directory / "state.bin"
    _generate(
        executable,
        state_path,
        [
            "--count",
            "11",
            "--first-index",
            str(base + 11),
            "--seed",
            "0x123456789abcdef0",
            "--uniform-fraction",
            "0.10",
            "--encoding",
            "state",
            "--threads",
            "2",
        ],
    )
    state_header, state_rows = _read_all(state_path)
    state_reference = _validate_reference(state_rows, state_header)

    partial_path = directory / "partial-groups.bin"
    _generate(
        executable,
        partial_path,
        [
            "--count",
            str(2 * group_size),
            "--first-index",
            str(base + 17),
            "--seed",
            "0x123456789abcdef0",
            "--uniform-fraction",
            "0.10",
            "--threads",
            "3",
        ],
    )
    with partial_path.open("rb") as stream:
        partial_header = read_header(stream)
        groups = list(iter_contrast_groups(stream, partial_header, batch_records=83))
    observed = [
        {
            "group_id": group.group_id,
            "rows": len(group.rows),
            "first_member": group.first_member,
            "end_member": group.end_member,
            "complete": group.complete,
        }
        for group in groups
    ]
    if len(groups) != 3 or [group.complete for group in groups] != [False, True, False]:
        raise PreflightError("bounded group assembler resume edges differ")
    if max(len(group.rows) for group in groups) > group_size:
        raise PreflightError("group assembler exceeded one group")
    arrays = training_arrays(groups[1].rows[:3], partial_header)
    if set(arrays) != {"public", "bookkeeping", "labels"}:
        raise PreflightError("training/public label split differs")
    public = public_inference_arrays(groups[1].rows[:3])
    if set(public) != {"nonce", "counter", "output"}:
        raise PreflightError("public inference contract differs")

    alternate = directory / "alternate-fraction.bin"
    _generate(
        executable,
        alternate,
        ["--count", "1", "--uniform-fraction", "0.25", "--threads", "1"],
    )
    with alternate.open("rb") as stream:
        alternate_header = read_header(stream)
        list(iter_numpy_batches(stream, alternate_header))
    if alternate_header.uniform_count != 112 or alternate_header.group_size != 449:
        raise PreflightError("configurable uniform fraction layout differs")

    return {
        "official_vectors": self_test,
        "format_description": description,
        "curriculum_layout": layout,
        "independent_reference": reference,
        "state_encoding_reference": state_reference,
        "thread_ring_batch_invariance": {
            "passed": True,
            "sha256": _sha256(one),
            "threads_compared": [1, 4],
            "batch_records_compared": [17, 31],
        },
        "exact_sample_index_resume": {
            "passed": True,
            "first_index": base + resume_offset,
            "records_compared": resume_count,
            "payload_sha256": hashlib.sha256(resumed_payload).hexdigest(),
        },
        "bounded_group_assembly": {
            "groups": observed,
            "maximum_rows_held_per_assembled_group": group_size,
            "maximum_group_record_bytes": group_size * RECORD_BYTES,
        },
        "public_only_inference_contract": {
            "public": ["nonce", "counter", "output"],
            "training_only": [
                "key",
                "anchor_key",
                "initial",
                "80_quarter_stations",
                "contrast_family_and_mask",
            ],
            "passed": True,
        },
        "configurable_uniform_fraction": {
            "requested": 0.25,
            "uniform_members": alternate_header.uniform_count,
            "group_size": alternate_header.group_size,
            "actual_fraction": alternate_header.uniform_count
            / alternate_header.group_size,
        },
    }


def _validate_unbounded_pipe(executable: Path) -> dict[str, object]:
    command = [
        str(executable),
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
        raise PreflightError("unbounded pipe handles are absent")
    wanted = HEADER_BYTES + 3 * RECORD_BYTES
    payload = bytearray()
    while len(payload) < wanted:
        chunk = process.stdout.read(wanted - len(payload))
        if not chunk:
            break
        payload.extend(chunk)
    process.stdout.close()
    stderr = process.stderr.read()
    returncode = process.wait()
    if len(payload) != wanted or returncode != 0 or stderr:
        raise PreflightError("unbounded downstream-close behavior differs")
    return {
        "records_consumed_before_close": 3,
        "bytes_consumed": len(payload),
        "clean_broken_pipe": True,
        "returncode": returncode,
    }


def _validate_memory_guard(executable: Path) -> dict[str, object]:
    completed = subprocess.run(
        [
            str(executable),
            "--count",
            "1",
            "--threads",
            "64",
            "--ring-slots",
            "4096",
            "--batch-records",
            "65536",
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
        raise PreflightError("pipeline memory-bound guard differs")
    return {
        "configured_limit_bytes": 512 << 20,
        "oversize_configuration_rejected_before_header": True,
        "returncode": completed.returncode,
    }


def _benchmark_once(executable: Path, *, count: int, threads: int) -> dict[str, object]:
    command = [
        str(executable),
        "--count",
        str(count),
        "--threads",
        str(threads),
        "--ring-slots",
        str(max(2, 2 * threads)),
        "--batch-records",
        "64",
    ]
    completed = subprocess.run(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode:
        raise PreflightError(
            f"bounded throughput probe failed: {completed.stderr.strip()}"
        )
    try:
        result = json.loads(completed.stderr)
    except json.JSONDecodeError as exc:
        raise PreflightError("throughput statistics are malformed") from exc
    if result.get("records") != count:
        raise PreflightError("throughput record count differs")
    return result


def _pipe_benchmark(executable: Path, *, count: int, threads: int) -> dict[str, object]:
    command = [
        str(executable),
        "--count",
        str(count),
        "--threads",
        str(threads),
        "--ring-slots",
        str(max(2, 2 * threads)),
        "--batch-records",
        "64",
    ]
    started = time.perf_counter()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if process.stdout is None or process.stderr is None:
        raise PreflightError("pipe benchmark handles are absent")
    delivered = 0
    while chunk := process.stdout.read(1 << 20):
        delivered += len(chunk)
    stderr = process.stderr.read()
    returncode = process.wait()
    seconds = time.perf_counter() - started
    expected = HEADER_BYTES + count * RECORD_BYTES
    if returncode or delivered != expected:
        raise PreflightError(
            f"bounded pipe probe failed: {stderr.decode(errors='replace')}"
        )
    native = json.loads(stderr)
    return {
        "records": count,
        "bytes": delivered,
        "seconds_including_process_and_python_drain": seconds,
        "records_per_second": count / seconds,
        "mib_per_second": delivered / seconds / (1 << 20),
        "native_stats": native,
    }


def _rss_probe(executable: Path) -> dict[str, object]:
    time_tool = Path("/usr/bin/time")
    if not time_tool.is_file():
        raise PreflightError("/usr/bin/time is required for the bounded RAM probe")
    command = [
        str(time_tool),
        "-l",
        str(executable),
        "--count",
        "4096",
        "--threads",
        "4",
        "--ring-slots",
        "8",
        "--batch-records",
        "32",
    ]
    completed = subprocess.run(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode:
        raise PreflightError(f"bounded RSS probe failed: {completed.stderr.strip()}")
    json_lines = [
        line for line in completed.stderr.splitlines() if line.startswith("{")
    ]
    match = re.search(
        r"^\s*(\d+)\s+maximum resident set size\s*$", completed.stderr, re.M
    )
    if len(json_lines) != 1 or match is None:
        raise PreflightError("bounded RSS probe output is malformed")
    native = json.loads(json_lines[0])
    maximum_rss_bytes = int(match.group(1))
    if maximum_rss_bytes > 256 << 20:
        raise PreflightError("bounded RSS probe exceeded 256 MiB")
    return {
        "maximum_resident_set_bytes": maximum_rss_bytes,
        "maximum_resident_set_mib": maximum_rss_bytes / (1 << 20),
        "configured_pipeline_buffer_bytes": native["configured_buffer_bytes"],
        "records": native["records"],
        "hard_preflight_ceiling_bytes": 256 << 20,
    }


def _resources(executable: Path, count: int, repeats: int) -> dict[str, object]:
    multi_threads = min(4, os.cpu_count() or 1)
    trials: dict[str, object] = {}
    for name, threads in (("single", 1), ("multi", multi_threads)):
        rows = [
            _benchmark_once(executable, count=count, threads=threads)
            for _ in range(repeats)
        ]
        trials[name] = {
            "threads": threads,
            "count_per_trial": count,
            "repeats": repeats,
            "median_records_per_second": statistics.median(
                float(row["records_per_second"]) for row in rows
            ),
            "median_mib_per_second": statistics.median(
                float(row["mib_per_second"]) for row in rows
            ),
            "trials": rows,
        }
    return {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "logical_cpus": os.cpu_count(),
            "python": platform.python_version(),
        },
        "bounded_dev_null_throughput": trials,
        "bounded_python_pipe": _pipe_benchmark(
            executable, count=max(1000, count // 5), threads=multi_threads
        ),
        "bounded_rss": _rss_probe(executable),
        "memory_guard": _validate_memory_guard(executable),
        "unbounded_stream_close": _validate_unbounded_pipe(executable),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--benchmark-count", type=int, default=50_000)
    parser.add_argument("--repeats", type=int, default=2)
    arguments = parser.parse_args()
    if arguments.benchmark_count < 1000:
        raise PreflightError("benchmark-count must be at least 1000")
    if not 1 <= arguments.repeats <= 5:
        raise PreflightError("repeats must be in [1, 5]")
    with tempfile.TemporaryDirectory(prefix="o1c0135-preflight-") as temporary:
        directory = Path(temporary)
        executable = directory / "chacha20_contrast_curriculum"
        build = _build(executable)
        validation = _validate_files(executable, directory)
        resources = _resources(executable, arguments.benchmark_count, arguments.repeats)
    report = {
        "schema": "o1c0135-contrast-curriculum-preflight-v1",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "status": "PRELAUNCH_PASS",
        "long_run_launched": False,
        "build": build,
        "validation": validation,
        "resources": resources,
        "artifacts": {
            "source_sha256": _sha256(SOURCE),
            "reader_sha256": _sha256(READER),
            "readme_sha256": _sha256(README),
            "verifier_sha256": _sha256(Path(__file__)),
        },
    }
    report["scientific_payload_sha256"] = hashlib.sha256(
        _canonical(
            {
                "build": build,
                "validation": validation,
                "resources": resources,
                "artifacts": report["artifacts"],
            }
        )
    ).hexdigest()
    _atomic_json(arguments.report, report)
    summary = {
        "status": report["status"],
        "report": str(arguments.report),
        "report_sha256": _sha256(arguments.report),
        "group_size": validation["format_description"]["group_size"],
        "exact_quarter_station_rows": validation["independent_reference"][
            "quarter_station_rows_checked"
        ],
        "multi_records_per_second": resources["bounded_dev_null_throughput"]["multi"][
            "median_records_per_second"
        ],
        "maximum_rss_mib": resources["bounded_rss"]["maximum_resident_set_mib"],
        "long_run_launched": False,
    }
    sys.stdout.buffer.write(_canonical(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
