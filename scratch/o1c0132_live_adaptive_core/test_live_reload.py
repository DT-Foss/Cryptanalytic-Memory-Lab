#!/usr/bin/env python3
"""Deterministic PID-stable integration test for O1C-0132 live ordering."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO, Sequence


WORK = Path(__file__).resolve().parent
BINARY = WORK / "cadical-live-adaptive-core-shrinker"
RESULT = WORK / "toy_integration_result.json"
TRANSCRIPT = WORK / "toy_integration_transcript.jsonl"
STALE_TRANSCRIPT = WORK / "toy_stale_generation_transcript.jsonl"
COLLISION_TRANSCRIPT = WORK / "toy_generation_collision_transcript.jsonl"
ADVANCED_TRANSCRIPT = WORK / "toy_metadata_advanced_transcript.jsonl"
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"
HEADER_SCHEMA = "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"


class TestFailure(RuntimeError):
    """The native live-reload contract differs."""


def _atomic_bytes(path: Path, payload: bytes) -> None:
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


def _order_payload(order: Sequence[int]) -> bytes:
    if len(order) != 256 or set(order) != set(range(1, 257)):
        raise TestFailure("test order is not a 1-based permutation")
    return "".join(f"{variable}\n" for variable in order).encode("ascii")


def _metadata_payload(generation: int, digest: str) -> bytes:
    metadata = {
        "schema": SELECTOR_SCHEMA,
        "generation": generation,
        "order_sha256": digest,
    }
    return (
        json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("ascii")
        + b"\n"
    )


def _publish(order_path: Path, metadata_path: Path, order: Sequence[int], generation: int) -> str:
    payload = _order_payload(order)
    digest = hashlib.sha256(payload).hexdigest()
    _atomic_bytes(order_path, payload)
    _atomic_bytes(metadata_path, _metadata_payload(generation, digest))
    return digest


def _read_object(
    stream: BinaryIO, label: str, raw_transcript: list[bytes] | None = None
) -> dict[str, object]:
    raw = stream.readline()
    if not raw:
        raise TestFailure(f"native stdout ended before {label}")
    if raw_transcript is not None:
        raw_transcript.append(raw)
    try:
        value = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise TestFailure(f"invalid JSON for {label}: {raw!r}") from exc
    if not isinstance(value, dict):
        raise TestFailure(f"non-object JSON for {label}")
    return value


def _mask_hex(variables: Sequence[int]) -> str:
    mask = bytearray(32)
    for variable in variables:
        bit = variable - 1
        mask[bit // 8] |= 1 << (bit % 8)
    return mask.hex()


def _assert_alive_with_pid(process: subprocess.Popen[bytes], pid: int, label: str) -> None:
    if process.pid != pid or process.poll() is not None:
        raise TestFailure(f"native process/PID changed before {label}")


def _command(
    cnf: Path,
    feed_order: Path,
    live_order: Path,
    metadata: Path,
    boundary_control_fd: int | None = None,
) -> list[str]:
    command = [
        str(BINARY),
        "--cnf",
        str(cnf),
        "--candidate-hex",
        "00" * 32,
        "--initial-mask-hex",
        "ff" * 32,
        "--feed-order",
        str(feed_order),
        "--live-order",
        str(live_order),
        "--order-metadata",
        str(metadata),
        "--conflict-limit",
        "4096",
        "--query-limit",
        "512",
        "--seed",
        "0",
    ]
    if boundary_control_fd is not None:
        command.extend(("--boundary-control-fd", str(boundary_control_fd)))
    return command


def _run_reload_scenario(
    *,
    temporary: Path,
    cnf: Path,
    feed_order: Path,
    name: str,
    initial_order: Sequence[int],
    initial_generation: int,
    update_order: Sequence[int],
    update_generation: int,
    expected_status: str,
    expected_generation: int,
    expected_order_sha256: str,
    transcript_path: Path,
) -> dict[str, object]:
    live_order = temporary / f"{name}_order.txt"
    metadata = temporary / f"{name}_current.json"
    initial_sha = _publish(
        live_order, metadata, initial_order, generation=initial_generation
    )
    control_read, control_write = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    raw_transcript: list[bytes] = []
    try:
        process = subprocess.Popen(
            _command(cnf, feed_order, live_order, metadata, control_read),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(control_read,),
        )
        os.close(control_read)
        control_read = -1
        if process.stdout is None or process.stderr is None:
            raise TestFailure(f"{name} native pipes are unavailable")
        stable_pid = process.pid
        header = _read_object(process.stdout, f"{name} header", raw_transcript)
        query0 = _read_object(process.stdout, f"{name} query 0", raw_transcript)
        _assert_alive_with_pid(process, stable_pid, f"{name} update")
        if (
            header.get("initial_scheduler_order_sha256") != initial_sha
            or query0.get("query_ordinal") != 0
            or query0.get("status") != 20
            or query0.get("result_core_width") != 200
        ):
            raise TestFailure(f"{name} initial exact core differs")
        _publish(live_order, metadata, update_order, generation=update_generation)
        os.write(control_write, b"c")
        query1 = _read_object(process.stdout, f"{name} query 1", raw_transcript)
        _assert_alive_with_pid(process, stable_pid, f"{name} continuation")
        if (
            query1.get("scheduler_reload_status") != expected_status
            or query1.get("scheduler_generation") != expected_generation
            or query1.get("scheduler_order_sha256") != expected_order_sha256
        ):
            raise TestFailure(f"{name} reload fallback differs")
        os.write(control_write, b"c")
        query2 = _read_object(process.stdout, f"{name} query 2", raw_transcript)
        _assert_alive_with_pid(process, stable_pid, f"{name} final query")
        os.write(control_write, b"c")
        footer = _read_object(process.stdout, f"{name} footer", raw_transcript)
        return_code = process.wait()
        stderr = process.stderr.read().decode("utf-8", errors="replace")
        if (
            return_code != 0
            or stderr
            or query2.get("query_ordinal") != 2
            or footer.get("schema") != FOOTER_SCHEMA
        ):
            raise TestFailure(
                f"{name} completion differs: rc={return_code}, stderr={stderr!r}"
            )
        transcript = b"".join(raw_transcript)
        _atomic_bytes(transcript_path, transcript)
        return {
            "passed": True,
            "same_process_pid": True,
            "initial_generation": initial_generation,
            "update_generation": update_generation,
            "observed_status": query1["scheduler_reload_status"],
            "retained_generation": query1["scheduler_generation"],
            "retained_order_sha256": query1["scheduler_order_sha256"],
            "transcript_path": transcript_path.name,
            "transcript_sha256": hashlib.sha256(transcript).hexdigest(),
            "transcript_bytes": len(transcript),
        }
    finally:
        if control_read >= 0:
            os.close(control_read)
        os.close(control_write)
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait()


def _expect_initial_metadata_rejection(
    *,
    temporary: Path,
    cnf: Path,
    feed_order: Path,
    name: str,
    order_payload: bytes,
    metadata_payload: bytes,
) -> dict[str, object]:
    live_order = temporary / f"{name}_order.txt"
    metadata = temporary / f"{name}_current.json"
    _atomic_bytes(live_order, order_payload)
    _atomic_bytes(metadata, metadata_payload)
    process = subprocess.run(
        _command(cnf, feed_order, live_order, metadata),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if (
        process.returncode != 1
        or process.stdout
        or b"cadical_live_adaptive_core_shrinker:" not in process.stderr
    ):
        raise TestFailure(
            f"{name} metadata was not rejected before native header: "
            f"rc={process.returncode}, stdout={process.stdout!r}, stderr={process.stderr!r}"
        )
    return {
        "passed": True,
        "rejected_before_header": True,
        "stderr_sha256": hashlib.sha256(process.stderr).hexdigest(),
    }


def main() -> int:
    if not BINARY.is_file():
        raise TestFailure("native binary is missing; run make first")

    with tempfile.TemporaryDirectory(prefix="o1c0132-toy-") as temporary_name:
        temporary = Path(temporary_name)
        cnf = temporary / "toy.cnf"
        feed_order = temporary / "feed_order.txt"
        live_order = temporary / "live_order.txt"
        metadata = temporary / "selector_current.json"

        # Under the all-zero candidate, this single 200-literal clause has an
        # exact 200-assumption UNSAT core. It yields two core-feed queries and
        # then a deletion query whose selected 128 variables expose the order.
        cnf.write_text(
            "p cnf 256 1\n" + " ".join(str(variable) for variable in range(1, 201)) + " 0\n",
            encoding="ascii",
        )
        natural = list(range(1, 257))
        reverse = list(range(256, 0, -1))
        feed_order.write_bytes(_order_payload(natural))
        natural_sha = _publish(live_order, metadata, natural, generation=1)

        control_read, control_write = os.pipe()
        process: subprocess.Popen[bytes] | None = None
        raw_transcript: list[bytes] = []
        try:
            process = subprocess.Popen(
                _command(cnf, feed_order, live_order, metadata, control_read),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(control_read,),
            )
            os.close(control_read)
            control_read = -1
            if process.stdout is None or process.stderr is None:
                raise TestFailure("native pipes are unavailable")
            stable_pid = process.pid

            header = _read_object(process.stdout, "header", raw_transcript)
            if (
                header.get("schema") != HEADER_SCHEMA
                or header.get("initial_scheduler_order_sha256") != natural_sha
                or header.get("initial_scheduler_generation") != 1
            ):
                raise TestFailure("initial scheduler header differs")

            query0 = _read_object(process.stdout, "query 0", raw_transcript)
            _assert_alive_with_pid(process, stable_pid, "valid update")
            if (
                query0.get("schema") != QUERY_SCHEMA
                or query0.get("query_ordinal") != 0
                or query0.get("status") != 20
                or query0.get("accepted") is not True
                or query0.get("result_core_width") != 200
            ):
                raise TestFailure("first exact toy core differs")

            reverse_sha = _publish(live_order, metadata, reverse, generation=2)
            os.write(control_write, b"c")

            query1 = _read_object(process.stdout, "query 1", raw_transcript)
            _assert_alive_with_pid(process, stable_pid, "invalid update")
            if (
                query1.get("query_ordinal") != 1
                or query1.get("phase") != "core_feed"
                or query1.get("scheduler_generation") != 2
                or query1.get("scheduler_order_sha256") != reverse_sha
                or query1.get("scheduler_reload_status") != "updated"
            ):
                raise TestFailure("valid mid-run update was not activated")

            # Simulate the selector's replacement window or a crashed partial
            # write. Metadata still seals generation 2's full reverse order.
            _atomic_bytes(live_order, b"256\n255\n")
            os.write(control_write, b"c")

            query2 = _read_object(process.stdout, "query 2", raw_transcript)
            _assert_alive_with_pid(process, stable_pid, "final continuation")
            expected_drop = _mask_hex(list(range(200, 72, -1)))
            if (
                query2.get("query_ordinal") != 2
                or query2.get("phase") != "chunk_deletion"
                or query2.get("block_size") != 128
                or query2.get("scheduler_generation") != 2
                or query2.get("scheduler_order_sha256") != reverse_sha
                or query2.get("scheduler_reload_status") != "invalid_update_ignored"
                or query2.get("attempted_drop_mask_hex") != expected_drop
            ):
                raise TestFailure("last-good reverse schedule was not retained")
            os.write(control_write, b"c")

            footer = _read_object(process.stdout, "footer", raw_transcript)
            return_code = process.wait()
            stderr = process.stderr.read().decode("utf-8", errors="replace")
            if return_code != 0 or stderr or footer.get("schema") != FOOTER_SCHEMA:
                raise TestFailure(
                    f"native completion differs: rc={return_code}, stderr={stderr!r}"
                )
            if footer.get("query_count") != 3 or footer.get("final_width") != 200:
                raise TestFailure("toy footer accounting differs")

            native_transcript = b"".join(raw_transcript)
            _atomic_bytes(TRANSCRIPT, native_transcript)

            stale = _run_reload_scenario(
                temporary=temporary,
                cnf=cnf,
                feed_order=feed_order,
                name="stale_generation",
                initial_order=natural,
                initial_generation=2,
                update_order=reverse,
                update_generation=1,
                expected_status="stale_generation_ignored",
                expected_generation=2,
                expected_order_sha256=natural_sha,
                transcript_path=STALE_TRANSCRIPT,
            )
            collision = _run_reload_scenario(
                temporary=temporary,
                cnf=cnf,
                feed_order=feed_order,
                name="generation_collision",
                initial_order=natural,
                initial_generation=2,
                update_order=reverse,
                update_generation=2,
                expected_status="generation_collision_ignored",
                expected_generation=2,
                expected_order_sha256=natural_sha,
                transcript_path=COLLISION_TRANSCRIPT,
            )
            metadata_advanced = _run_reload_scenario(
                temporary=temporary,
                cnf=cnf,
                feed_order=feed_order,
                name="metadata_advanced",
                initial_order=natural,
                initial_generation=1,
                update_order=natural,
                update_generation=2,
                expected_status="metadata_advanced",
                expected_generation=2,
                expected_order_sha256=natural_sha,
                transcript_path=ADVANCED_TRANSCRIPT,
            )

            natural_payload = _order_payload(natural)
            trailing_garbage = _expect_initial_metadata_rejection(
                temporary=temporary,
                cnf=cnf,
                feed_order=feed_order,
                name="trailing_garbage",
                order_payload=natural_payload,
                metadata_payload=_metadata_payload(1, natural_sha)
                + b"TRAILING_GARBAGE",
            )
            malformed_numeric_payload = (
                b'{"generation":1e,"order_sha256":"'
                + natural_sha.encode("ascii")
                + b'","schema":"'
                + SELECTOR_SCHEMA.encode("ascii")
                + b'"}\n'
            )
            malformed_numeric = _expect_initial_metadata_rejection(
                temporary=temporary,
                cnf=cnf,
                feed_order=feed_order,
                name="malformed_numeric",
                order_payload=natural_payload,
                metadata_payload=malformed_numeric_payload,
            )
            metadata_only_corruption = _expect_initial_metadata_rejection(
                temporary=temporary,
                cnf=cnf,
                feed_order=feed_order,
                name="metadata_only_corruption",
                order_payload=natural_payload,
                metadata_payload=_metadata_payload(1, "0" * 64),
            )

            deterministic_events = [
                {
                    key: query[key]
                    for key in (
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
                        "scheduler_generation",
                        "scheduler_local_epoch",
                        "scheduler_order_sha256",
                        "scheduler_reload_status",
                    )
                }
                for query in (query0, query1, query2)
            ]
            result = {
                "schema": "o1-256-live-adaptive-core-toy-integration-v1",
                "attempt_id": "O1C-0132",
                "passed": True,
                "same_process_pid_across_update": True,
                "persistent_solver_queries": 3,
                "valid_update": {
                    "from_generation": 1,
                    "to_generation": 2,
                    "from_order_sha256": natural_sha,
                    "to_order_sha256": reverse_sha,
                    "observed_reload_status": query1["scheduler_reload_status"],
                },
                "invalid_update": {
                    "ignored": True,
                    "last_good_generation": query2["scheduler_generation"],
                    "last_good_order_sha256": query2["scheduler_order_sha256"],
                    "observed_reload_status": query2["scheduler_reload_status"],
                },
                "scheduling_effect": {
                    "block_size": 128,
                    "attempted_drop_mask_hex": query2["attempted_drop_mask_hex"],
                    "reverse_active_prefix_variables": list(range(200, 72, -1)),
                },
                "exactness": {
                    "first_status": 20,
                    "first_core_width": 200,
                    "accepted_core_from_failed_assumptions": True,
                },
                "toy_peak_rss_bytes": footer["peak_rss_bytes"],
                "negative_and_transition_tests": {
                    "stale_generation": stale,
                    "same_generation_different_sha256": collision,
                    "metadata_advanced_same_order": metadata_advanced,
                    "trailing_garbage": trailing_garbage,
                    "malformed_numeric": malformed_numeric,
                    "metadata_only_corruption": metadata_only_corruption,
                },
                "deterministic_schedule_signature_sha256": hashlib.sha256(
                    json.dumps(
                        deterministic_events,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("ascii")
                ).hexdigest(),
                "transcript_path": TRANSCRIPT.name,
                "transcript_bytes": len(native_transcript),
                "transcript_sha256": hashlib.sha256(native_transcript).hexdigest(),
            }
            _atomic_bytes(
                RESULT,
                json.dumps(result, sort_keys=True, indent=2).encode("ascii") + b"\n",
            )
        finally:
            if control_read >= 0:
                os.close(control_read)
            os.close(control_write)
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait()
    print(f"PASS: {RESULT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
