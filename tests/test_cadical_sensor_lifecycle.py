from __future__ import annotations

import io
import json
import signal
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import o1_crypto_lab.cadical_sensor as sensor_module
from o1_crypto_lab.cadical_sensor import (
    PROBE_SCHEMA,
    STREAM_HEADER_SCHEMA,
    ProbeRecord,
    ProbeStreamHeader,
    iter_native_probe_records,
    paired_records,
)


class _FakeProcess:
    pid = 4242

    def __init__(self, stdout: str) -> None:
        self.stdout = io.StringIO(stdout)
        self.stderr = io.StringIO()
        self.returncode = 0
        self.running = True
        self.wait_calls = 0

    def poll(self) -> int | None:
        return None if self.running else self.returncode

    def wait(self) -> int:
        self.wait_calls += 1
        self.running = False
        return self.returncode


class _FakeTimer:
    def __init__(self, interval: float, callback: Callable[[], None]) -> None:
        self.interval = interval
        self.callback = callback
        self.daemon = False
        self.started = False
        self.cancelled = False

    def start(self) -> None:
        self.started = True

    def cancel(self) -> None:
        self.cancelled = True


class _ClosableRecords(Iterator[ProbeStreamHeader | ProbeRecord]):
    def __init__(
        self,
        values: list[ProbeStreamHeader | ProbeRecord],
    ) -> None:
        self._values = iter(values)
        self.next_calls = 0
        self.close_calls = 0

    def __next__(self) -> ProbeStreamHeader | ProbeRecord:
        self.next_calls += 1
        return next(self._values)

    def close(self) -> None:
        self.close_calls += 1


def _snapshot() -> dict[str, int]:
    return {"conflicts": 0, "decisions": 0, "propagations": 0, "ticks": 0}


def _header_payload(cnf: Path) -> dict[str, object]:
    return {
        "schema": STREAM_HEADER_SCHEMA,
        "probe_schema": PROBE_SCHEMA,
        "cadical_version": "3.0.0",
        "cnf_path": str(cnf.resolve()),
        "variables": 1,
        "original_clause_count": 1,
        "original_literal_count": 1,
        "last_original_id": 1,
        "reserved_original_ids": 1,
        "public_propagation_status": 0,
        "baseline_stats": _snapshot(),
        "baseline_events": [
            {
                "id": 2,
                "redundant": True,
                "witness": 0,
                "conclusion_phase": False,
                "snapshot": _snapshot(),
                "clause": [1],
                "antecedents": [1],
            }
        ],
        "first_bit": 0,
        "last_bit": 0,
        "conflict_horizon": 1,
        "seed": 0,
        "branch_isolation": "single-threaded-posix-fork-cow",
    }


def _record_payload(assumed_value: int) -> dict[str, object]:
    literal = 1 if assumed_value else -1
    return {
        "schema": PROBE_SCHEMA,
        "bit_index": 0,
        "assumed_value": assumed_value,
        "assumption_literal": literal,
        "requested_conflict_horizon": 1,
        "status": 10,
        "reported_status": 10,
        "reported_status_clause_id": 0,
        "solve_query_seen": True,
        "assumptions": [literal],
        "original_clause_count": 1,
        "original_literal_count": 1,
        "last_original_id": 1,
        "reserved_original_ids": 1,
        "stats": _snapshot(),
        "final_overshoot_conflicts": 0,
        "proof_counters": {
            "deleted": 0,
            "demoted": 0,
            "weakened": 0,
            "strengthened": 0,
            "equivalences": 0,
            "assumption_resets": 0,
        },
        "conclusion": {
            "type": 0,
            "clause_ids": [],
            "model_size": 1,
            "trail_size": 0,
        },
        "assumption_clauses": [],
        "resources": {
            "solver_cpu_microseconds": 0,
            "solver_wall_microseconds": 0,
            "solver_peak_rss_bytes": 0,
        },
        "events": [],
    }


def _native_paths(tmp_path: Path) -> tuple[Path, Path]:
    executable = tmp_path / "fake-sensor"
    executable.touch()
    cnf = tmp_path / "public.cnf"
    cnf.write_text("p cnf 1 1\n1 0\n", encoding="ascii")
    return executable, cnf


def _install_fakes(
    monkeypatch: pytest.MonkeyPatch,
    process: _FakeProcess,
) -> tuple[list[_FakeTimer], list[tuple[int, int]]]:
    timers: list[_FakeTimer] = []
    killed: list[tuple[int, int]] = []

    def fake_popen(*args: object, **kwargs: object) -> _FakeProcess:
        return process

    def fake_timer(interval: float, callback: Callable[[], None]) -> _FakeTimer:
        timer = _FakeTimer(interval, callback)
        timers.append(timer)
        return timer

    def fake_killpg(pid: int, sig: int) -> None:
        killed.append((pid, sig))
        process.returncode = -sig
        process.running = False

    monkeypatch.setattr(sensor_module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(sensor_module.threading, "Timer", fake_timer)
    monkeypatch.setattr(sensor_module.os, "killpg", fake_killpg)
    return timers, killed


def _native_records(
    executable: Path,
    cnf: Path,
) -> Iterator[ProbeStreamHeader | ProbeRecord]:
    return iter_native_probe_records(
        executable=executable,
        cnf_path=cnf,
        first_bit=0,
        last_bit=0,
        conflict_limit=1,
        seed=0,
        timeout_seconds=10.0,
    )


def test_closing_native_stream_kills_and_waits_for_live_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable, cnf = _native_paths(tmp_path)
    process = _FakeProcess(json.dumps(_header_payload(cnf)) + "\n")
    timers, killed = _install_fakes(monkeypatch, process)

    records = iter_native_probe_records(
        executable=executable,
        cnf_path=cnf,
        first_bit=0,
        last_bit=0,
        conflict_limit=1,
        seed=0,
        timeout_seconds=10.0,
    )
    assert isinstance(next(records), ProbeStreamHeader)

    records.close()

    assert killed == [(process.pid, signal.SIGKILL)]
    assert process.wait_calls == 1
    assert process.stdout.closed
    assert process.stderr.closed
    assert len(timers) == 1
    assert timers[0].started
    assert timers[0].cancelled


def test_closing_unstarted_pair_iterator_forwards_close() -> None:
    header = ProbeStreamHeader.from_mapping(_header_payload(Path("/public.cnf")))
    zero = ProbeRecord.from_mapping(_record_payload(0))
    one = ProbeRecord.from_mapping(_record_payload(1))
    records = _ClosableRecords([header, zero, one])

    returned_header, pairs = paired_records(records)
    assert returned_header == header
    assert records.next_calls == 1

    pairs.close()
    pairs.close()

    assert records.close_calls == 1
    assert records.next_calls == 1
    with pytest.raises(StopIteration):
        next(pairs)


def test_closing_unstarted_pair_iterator_reaps_native_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable, cnf = _native_paths(tmp_path)
    process = _FakeProcess(json.dumps(_header_payload(cnf)) + "\n")
    timers, killed = _install_fakes(monkeypatch, process)
    records = _native_records(executable, cnf)

    _, pairs = paired_records(records)
    pairs.close()

    assert killed == [(process.pid, signal.SIGKILL)]
    assert process.wait_calls == 1
    assert timers[0].cancelled


def test_exhaustive_native_success_keeps_records_and_exit_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable, cnf = _native_paths(tmp_path)
    payloads = [_header_payload(cnf), _record_payload(0), _record_payload(1)]
    process = _FakeProcess("".join(f"{json.dumps(row)}\n" for row in payloads))
    timers, killed = _install_fakes(monkeypatch, process)

    records = list(_native_records(executable, cnf))

    assert records == [
        ProbeStreamHeader.from_mapping(payloads[0]),
        ProbeRecord.from_mapping(payloads[1]),
        ProbeRecord.from_mapping(payloads[2]),
    ]
    assert killed == []
    assert process.wait_calls == 1
    assert process.returncode == 0
    assert process.stdout.closed
    assert process.stderr.closed
    assert timers[0].cancelled


def test_exhaustive_pairing_keeps_order_without_forced_close() -> None:
    header = ProbeStreamHeader.from_mapping(_header_payload(Path("/public.cnf")))
    zero = ProbeRecord.from_mapping(_record_payload(0))
    one = ProbeRecord.from_mapping(_record_payload(1))
    records = _ClosableRecords([header, zero, one])

    returned_header, pairs = paired_records(records)

    assert returned_header == header
    assert list(pairs) == [(zero, one)]
    assert records.close_calls == 0
