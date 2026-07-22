#!/usr/bin/env python3
"""Focused toy integration and zero-science preflight tests for O1C-0156."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import IO, Mapping

import explicit_mask_controller as controller
import explicit_mask_preflight as preflight


HERE = Path(__file__).resolve().parent
BINARY = HERE / "explicit-mask-resident"
ORDER_SCHEMA = "o1-256-living-core-selector-order-v1"
REJECTION_SCHEMA = "o1c0156-explicit-mask-resident-rejection-v1"


def read_row(stream: IO[bytes], label: str) -> Mapping[str, object]:
    raw = stream.readline((1 << 20) + 1)
    if not raw or len(raw) > 1 << 20 or not raw.endswith(b"\n"):
        raise AssertionError(f"{label} is absent, oversized, or incomplete")
    value = json.loads(raw)
    if not isinstance(value, Mapping):
        raise AssertionError(f"{label} is not an object")
    return value


def atomic_json(path: Path, value: object) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_bytes(controller.canonical(value) + b"\n")
    os.replace(temporary, path)


class ToyResident:
    def __init__(
        self,
        root: Path,
        *,
        active_variables: tuple[int, ...] = (1, 2, 3, 4, 5, 6),
        cnf_clauses: tuple[tuple[int, ...], ...] = (),
    ) -> None:
        self.root = root
        self.cnf = root / "toy.cnf"
        self.feed = root / "feed.txt"
        self.live = root / "live.txt"
        self.metadata = root / "metadata.json"
        self.initial_mask = controller.mask_from_variables(active_variables)
        self.candidate = "00" * 32
        dimacs = [f"p cnf 256 {len(cnf_clauses)}\n"]
        dimacs.extend(" ".join(map(str, clause)) + " 0\n" for clause in cnf_clauses)
        self.cnf.write_text("".join(dimacs), encoding="ascii")
        self.order = "".join(f"{variable}\n" for variable in range(1, 257))
        self.feed.write_text(self.order, encoding="ascii")
        self.live.write_text(self.order, encoding="ascii")
        self.order_sha = hashlib.sha256(self.order.encode("ascii")).hexdigest()
        self.write_metadata(1, self.order_sha)
        clause = ("[" + ",".join(map(str, active_variables)) + "]").encode("ascii")
        self.injection_sha = hashlib.sha256(clause).hexdigest()

    def write_metadata(self, generation: int, order_sha: str) -> None:
        atomic_json(
            self.metadata,
            {
                "schema": ORDER_SCHEMA,
                "generation": generation,
                "order_sha256": order_sha,
            },
        )

    def write_live_order(self, variables: tuple[int, ...]) -> str:
        if len(variables) != 256 or set(variables) != set(range(1, 257)):
            raise AssertionError("toy selector order differs")
        payload = "".join(f"{variable}\n" for variable in variables).encode("ascii")
        temporary = self.live.with_name(f".{self.live.name}.{os.getpid()}.tmp")
        temporary.write_bytes(payload)
        os.replace(temporary, self.live)
        return hashlib.sha256(payload).hexdigest()

    def start(self) -> subprocess.Popen[bytes]:
        process = subprocess.Popen(
            [
                str(BINARY),
                "--cnf",
                str(self.cnf),
                "--candidate-hex",
                self.candidate,
                "--initial-mask-hex",
                self.initial_mask,
                "--inject-proven-clause-sha256",
                self.injection_sha,
                "--feed-order",
                str(self.feed),
                "--live-order",
                str(self.live),
                "--order-metadata",
                str(self.metadata),
                "--conflict-limit",
                "4096",
                "--query-limit",
                "512",
                "--seed",
                "0",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if process.stdin is None or process.stdout is None or process.stderr is None:
            raise AssertionError("toy resident pipes are unavailable")
        return process


def send(process: subprocess.Popen[bytes], payload: bytes) -> None:
    assert process.stdin is not None
    process.stdin.write(payload)
    process.stdin.flush()


def finish(process: subprocess.Popen[bytes]) -> None:
    assert process.stderr is not None
    if process.wait(timeout=10) != 0:
        raise AssertionError("toy resident returned nonzero")
    stderr = process.stderr.read()
    if stderr:
        raise AssertionError(f"toy resident stderr differs: {stderr!r}")


def same_pid_explicit_masks() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1c0156-same-pid-") as temporary:
        toy = ToyResident(Path(temporary))
        process = toy.start()
        assert process.stdout is not None
        header = read_row(process.stdout, "native header")
        machine = controller.ExplicitMaskController(header)
        first_drop = controller.mask_from_variables((1, 2))
        first_command, first_payload = machine.query_command(
            first_drop,
            command_id="toy-mask-a",
            policy_label="toy-explicit",
            context_label="same-pid-a",
            phase="motif",
        )
        send(process, first_payload)
        first = read_row(process.stdout, "first receipt")
        first_event = machine.ingest_receipt(first)
        try:
            machine.query_command(
                controller.mask_from_variables((3, 4)),
                command_id="causality-violation",
                policy_label="toy-explicit",
                context_label="before-ack",
                phase="overlap",
            )
        except controller.ControllerError:
            causality_rejected = True
        else:
            causality_rejected = False
        toy.write_metadata(2, toy.order_sha)
        first_ack = machine.acknowledge_receipt(0, 2, toy.order_sha)
        second_drop = controller.mask_from_variables((3, 4))
        second_command, second_payload = machine.query_command(
            second_drop,
            command_id="toy-mask-b",
            policy_label="toy-explicit",
            context_label="same-pid-b",
            phase="overlap",
        )
        send(process, second_payload)
        second = read_row(process.stdout, "second receipt")
        second_event = machine.ingest_receipt(second)
        reversed_sha = toy.write_live_order(tuple(range(256, 0, -1)))
        toy.write_metadata(3, reversed_sha)
        second_ack = machine.acknowledge_receipt(1, 3, reversed_sha)
        third_drop = controller.mask_from_variables((2, 3))
        third_command, third_payload = machine.query_command(
            third_drop,
            command_id="toy-mask-overlap",
            policy_label="toy-explicit",
            context_label="same-pid-changed-order",
            phase="overlap",
        )
        send(process, third_payload)
        third = read_row(process.stdout, "third receipt")
        third_event = machine.ingest_receipt(third)
        toy.write_metadata(4, reversed_sha)
        third_ack = machine.acknowledge_receipt(2, 4, reversed_sha)
        try:
            machine.query_command(
                first_drop,
                command_id="uncontrolled-duplicate",
                policy_label="toy-explicit",
                context_label="controller-duplicate",
                phase="overlap",
            )
        except controller.ControllerError:
            controller_duplicate_rejected = True
        else:
            controller_duplicate_rejected = False
        send(process, machine.stop_command("toy_complete"))
        footer = read_row(process.stdout, "terminal footer")
        finish(process)
        active = bytes.fromhex(toy.initial_mask)
        expected_first_query = controller.mask_difference(
            active, bytes.fromhex(first_drop)
        ).hex()
        expected_second_query = controller.mask_difference(
            active, bytes.fromhex(second_drop)
        ).hex()
        expected_third_query = controller.mask_difference(
            active, bytes.fromhex(third_drop)
        ).hex()
        if (
            not causality_rejected
            or not controller_duplicate_rejected
            or first.get("native_pid") != header.get("native_pid")
            or second.get("native_pid") != header.get("native_pid")
            or third.get("native_pid") != header.get("native_pid")
            or footer.get("native_pid") != header.get("native_pid")
            or first.get("attempted_drop_mask_hex") != first_drop
            or second.get("attempted_drop_mask_hex") != second_drop
            or third.get("attempted_drop_mask_hex") != third_drop
            or first.get("query_mask_hex") != expected_first_query
            or second.get("query_mask_hex") != expected_second_query
            or third.get("query_mask_hex") != expected_third_query
            or first.get("command_sequence") != first_command.get("sequence")
            or second.get("command_sequence") != second_command.get("sequence")
            or third.get("command_sequence") != third_command.get("sequence")
            or first_event.get("receipt_ingested") is not True
            or first_event.get("order_changed") is not None
            or first_ack.get("receipt_ingested") is not True
            or first_ack.get("order_changed") is not False
            or second_event.get("receipt_ingested") is not True
            or second_ack.get("order_changed") is not True
            or third_event.get("receipt_ingested") is not True
            or third_ack.get("order_changed") is not False
            or third.get("observed_selector_order_sha256") != reversed_sha
            or footer.get("schema") != controller.FOOTER_SCHEMA
            or footer.get("terminal_reason") != "controller_stop"
            or footer.get("query_count") != 3
        ):
            raise AssertionError("same-PID explicit-mask transaction differs")
        return {
            "native_pid": header["native_pid"],
            "receipt_masks": [first_drop, second_drop, third_drop],
            "query_masks": [
                expected_first_query,
                expected_second_query,
                expected_third_query,
            ],
            "statuses": [first["status"], second["status"], third["status"]],
            "causality_rejection": causality_rejected,
            "controller_duplicate_rejection": controller_duplicate_rejected,
            "receipt_ingested": True,
            "order_changed": True,
        }


def exact_status20_adoption() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1c0156-status20-") as temporary:
        toy = ToyResident(
            Path(temporary),
            active_variables=(1, 2, 3),
            cnf_clauses=((-3,),),
        )
        process = toy.start()
        assert process.stdout is not None
        header = read_row(process.stdout, "status20 header")
        machine = controller.ExplicitMaskController(header)
        drop = controller.mask_from_variables((3,))
        _command, payload = machine.query_command(
            drop,
            command_id="toy-exact-core",
            policy_label="toy-status20",
            context_label="exact-adoption",
            phase="motif",
        )
        send(process, payload)
        receipt = read_row(process.stdout, "status20 receipt")
        event = machine.ingest_receipt(receipt)
        toy.write_metadata(2, toy.order_sha)
        machine.acknowledge_receipt(0, 2, toy.order_sha)
        send(process, machine.stop_command("status20_verified"))
        footer = read_row(process.stdout, "status20 footer")
        finish(process)
        expected_core = controller.mask_from_variables((1, 2))
        if (
            receipt.get("status") != 20
            or receipt.get("query_mask_hex") != expected_core
            or receipt.get("result_core_mask_hex") != expected_core
            or receipt.get("active_mask_after_hex") != expected_core
            or receipt.get("active_generation_after") != 1
            or receipt.get("adopted_core") is not True
            or machine.active.hex() != expected_core
            or event.get("receipt_ingested") is not True
            or footer.get("adopted_core_count") != 1
        ):
            raise AssertionError("exact status20 adoption differs")
        return {
            "native_pid": header["native_pid"],
            "attempted_drop_mask_hex": drop,
            "exact_core_mask_hex": expected_core,
            "active_generation_after": 1,
        }


def command_for(
    header: Mapping[str, object],
    drop: str,
    *,
    sequence: int = 0,
    previous: int | None = None,
    attempted_count: int = 0,
    generation: int | None = None,
    order_sha: str | None = None,
    mask_attempt_ordinal: int = 0,
    retry_of_sequence: int | None = None,
) -> dict[str, object]:
    return {
        "schema": controller.COMMAND_SCHEMA,
        "command": "query",
        "sequence": sequence,
        "previous_receipt_sequence": previous,
        "expected_active_generation": 0,
        "expected_active_mask_hex": header["initial_mask_hex"],
        "expected_selector_generation": (
            header["initial_selector_generation"] if generation is None else generation
        ),
        "expected_selector_order_sha256": (
            header["initial_selector_order_sha256"] if order_sha is None else order_sha
        ),
        "attempted_drop_mask_hex": drop,
        "command_id": f"reject-{sequence}",
        "policy_label": "toy-rejection",
        "context_label": "focused-negative",
        "phase": "other",
        "attempted_count": attempted_count,
        "mask_attempt_ordinal": mask_attempt_ordinal,
        "retry_of_sequence": retry_of_sequence,
        "parent_id": None,
        "child_index": None,
        "depth": 0,
    }


def expect_rejection(
    toy: ToyResident,
    first: Mapping[str, object],
    second: Mapping[str, object] | None = None,
) -> str:
    process = toy.start()
    assert process.stdout is not None
    header = read_row(process.stdout, "rejection header")
    payload = dict(first)
    payload.setdefault("expected_active_mask_hex", header["initial_mask_hex"])
    payload.setdefault(
        "expected_selector_generation", header["initial_selector_generation"]
    )
    payload.setdefault(
        "expected_selector_order_sha256", header["initial_selector_order_sha256"]
    )
    send(process, controller.canonical(payload) + b"\n")
    first_row = read_row(process.stdout, "rejection first row")
    if first_row.get("schema") == REJECTION_SCHEMA:
        rejection = first_row
    else:
        if second is None:
            raise AssertionError("expected immediate rejection")
        toy.write_metadata(2, toy.order_sha)
        followup = dict(second)
        followup.setdefault("expected_active_mask_hex", header["initial_mask_hex"])
        followup.setdefault("expected_selector_generation", 2)
        followup.setdefault("expected_selector_order_sha256", toy.order_sha)
        send(process, controller.canonical(followup) + b"\n")
        rejection = read_row(process.stdout, "rejection row")
    footer = read_row(process.stdout, "rejection footer")
    finish(process)
    if (
        rejection.get("schema") != REJECTION_SCHEMA
        or rejection.get("accepted") is not False
        or rejection.get("terminal") is not True
        or footer.get("schema") != controller.FOOTER_SCHEMA
        or footer.get("terminal_reason") != "protocol_rejection"
    ):
        raise AssertionError("protocol rejection/footer differs")
    return str(rejection["reason"])


def rejection_matrix() -> dict[str, str]:
    results: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="o1c0156-reject-generation-") as temporary:
        toy = ToyResident(Path(temporary))
        header = {
            "initial_mask_hex": toy.initial_mask,
            "initial_selector_generation": 1,
            "initial_selector_order_sha256": toy.order_sha,
        }
        drop = controller.mask_from_variables((1, 2))
        stale = command_for(header, drop, generation=0)
        results["stale_generation"] = expect_rejection(toy, stale)
    with tempfile.TemporaryDirectory(prefix="o1c0156-reject-hash-") as temporary:
        toy = ToyResident(Path(temporary))
        header = {
            "initial_mask_hex": toy.initial_mask,
            "initial_selector_generation": 1,
            "initial_selector_order_sha256": toy.order_sha,
        }
        mismatch = command_for(
            header, controller.mask_from_variables((1, 2)), order_sha="0" * 64
        )
        results["hash_mismatch"] = expect_rejection(toy, mismatch)
    with tempfile.TemporaryDirectory(prefix="o1c0156-reject-sequence-") as temporary:
        toy = ToyResident(Path(temporary))
        header = {
            "initial_mask_hex": toy.initial_mask,
            "initial_selector_generation": 1,
            "initial_selector_order_sha256": toy.order_sha,
        }
        first = command_for(header, controller.mask_from_variables((1, 2)))
        duplicate_sequence = command_for(
            header, controller.mask_from_variables((3, 4)), sequence=0
        )
        results["duplicate_sequence"] = expect_rejection(toy, first, duplicate_sequence)
    with tempfile.TemporaryDirectory(prefix="o1c0156-reject-mask-") as temporary:
        toy = ToyResident(Path(temporary))
        header = {
            "initial_mask_hex": toy.initial_mask,
            "initial_selector_generation": 1,
            "initial_selector_order_sha256": toy.order_sha,
        }
        drop = controller.mask_from_variables((1, 2))
        first = command_for(header, drop)
        duplicate_mask = command_for(
            header,
            drop,
            sequence=1,
            previous=0,
            attempted_count=1,
            generation=2,
            order_sha=toy.order_sha,
            mask_attempt_ordinal=0,
            retry_of_sequence=None,
        )
        results["duplicate_mask"] = expect_rejection(toy, first, duplicate_mask)
    expected_fragments = {
        "stale_generation": "selector generation or order SHA-256",
        "hash_mismatch": "selector generation or order SHA-256",
        "duplicate_sequence": "command sequence",
        "duplicate_mask": "duplicate",
    }
    if any(
        fragment not in results[name] for name, fragment in expected_fragments.items()
    ):
        raise AssertionError("negative rejection reason differs")
    return results


def bounded_normalization_and_bisection() -> dict[str, object]:
    normalizer = controller.ConditionalUnknownNormalizer()
    rewards: list[float] = []
    for index, propagations in enumerate((100, 300, 900, 4000)):
        result = normalizer.ingest(
            {
                "status": 0,
                "phase": "motif",
                "attempted_count": 0,
                "query_width": 242,
                "delta_conflicts": 4096,
                "delta_decisions": 10 + index,
                "delta_propagations": propagations,
                "wall_microseconds": 100,
            }
        )
        reward = result["telemetry_reward"]
        if not isinstance(reward, (int, float)):
            raise AssertionError("telemetry reward type differs")
        rewards.append(float(reward))
    state = normalizer.describe()
    parent = {
        "schema": controller.RECEIPT_SCHEMA,
        "status": 0,
        "command_id": "parent-local",
        "depth": 2,
        "attempted_drop_mask_hex": controller.mask_from_variables((1, 2, 3, 4, 5)),
    }
    reverse_order = tuple(range(256, 0, -1))
    left, right = controller.bisect_status0_receipt(parent, reverse_order)
    left_mask = bytes.fromhex(str(left["attempted_drop_mask_hex"]))
    right_mask = bytes.fromhex(str(right["attempted_drop_mask_hex"]))
    parent_mask = bytes.fromhex(str(parent["attempted_drop_mask_hex"]))
    overlap = controller.overlapping_mask((1, 2, 3), (3, 4, 5))
    if (
        rewards[:3] != [0.0, 0.0, 0.0]
        or rewards[3] == 0.0
        or state.get("slot_count") != controller.CONTEXT_SLOT_COUNT
        or state.get("history_entries") != 0
        or controller.object_(state.get("global_moments"), "global moments").get(
            "count"
        )
        != 4
        or any(a & b for a, b in zip(left_mask, right_mask, strict=True))
        or bytes(a | b for a, b in zip(left_mask, right_mask, strict=True))
        != parent_mask
        or left.get("parent_id") != "parent-local"
        or right.get("parent_id") != "parent-local"
        or (left.get("child_index"), right.get("child_index")) != (0, 1)
        or (left.get("depth"), right.get("depth")) != (3, 3)
        or controller.variables_from_mask(left["attempted_drop_mask_hex"]) != (3, 4, 5)
        or controller.variables_from_mask(right["attempted_drop_mask_hex"]) != (1, 2)
        or controller.variables_from_mask(overlap) != (1, 2, 3, 4, 5)
    ):
        raise AssertionError("bounded normalizer or local bisection differs")
    return {
        "context_slots": state["slot_count"],
        "history_entries": state["history_entries"],
        "warmup_rewards": rewards,
        "global_count": 4,
        "children": [left, right],
        "overlap_mask": overlap,
    }


def synthetic_status0_receipt(
    command: Mapping[str, object], native_pid: int, propagation_scale: int
) -> dict[str, object]:
    active_hex = str(command["expected_active_mask_hex"])
    drop_hex = str(command["attempted_drop_mask_hex"])
    query_hex = controller.mask_difference(
        bytes.fromhex(active_hex), bytes.fromhex(drop_hex)
    ).hex()
    return {
        "schema": controller.RECEIPT_SCHEMA,
        "native_pid": native_pid,
        "command_sequence": command["sequence"],
        "command_id": command["command_id"],
        "previous_receipt_sequence": command["previous_receipt_sequence"],
        "policy_label": command["policy_label"],
        "context_label": command["context_label"],
        "phase": command["phase"],
        "attempted_count": command["attempted_count"],
        "mask_attempt_ordinal": command["mask_attempt_ordinal"],
        "retry_of_sequence": command["retry_of_sequence"],
        "parent_id": command["parent_id"],
        "child_index": command["child_index"],
        "depth": command["depth"],
        "expected_selector_generation": command["expected_selector_generation"],
        "expected_selector_order_sha256": command["expected_selector_order_sha256"],
        "observed_selector_generation": command["expected_selector_generation"],
        "observed_selector_order_sha256": command["expected_selector_order_sha256"],
        "active_generation_before": command["expected_active_generation"],
        "active_generation_after": command["expected_active_generation"],
        "active_mask_before_hex": active_hex,
        "attempted_drop_mask_hex": drop_hex,
        "query_mask_hex": query_hex,
        "query_width": controller.mask_width(query_hex, "synthetic query"),
        "status": 0,
        "result_core_mask_hex": controller.ZERO_MASK_HEX,
        "result_core_width": 0,
        "active_mask_after_hex": active_hex,
        "active_width_after": controller.mask_width(active_hex, "synthetic active"),
        "adopted_core": False,
        "delta_conflicts": 4096,
        "delta_decisions": 100,
        "delta_propagations": propagation_scale,
        "cumulative_conflicts": 4096,
        "cumulative_decisions": 100,
        "cumulative_propagations": propagation_scale,
        "wall_microseconds": 1000,
        "key_model_hex": None,
        "public_verification_required": False,
    }


def controlled_m242_status0_reuse() -> dict[str, object]:
    native_pid = 740060156
    order_sha = "a" * 64
    machine = controller.ExplicitMaskController(
        {
            "schema": controller.HEADER_SCHEMA,
            "native_pid": native_pid,
            "initial_mask_hex": preflight.M244_MASK_HEX,
            "active_generation": 0,
            "initial_selector_generation": 100,
            "initial_selector_order_sha256": order_sha,
        }
    )
    commands: list[Mapping[str, object]] = []
    rewards: list[float] = []
    for attempt in range(4):
        command, _payload = machine.query_command(
            preflight.FIRST_DROP_MASK_HEX,
            command_id=f"m242-warmup-{attempt}",
            policy_label="status0-warmup-retry",
            context_label="m242-p009-p010",
            phase="motif",
            retry_prior_status0=attempt > 0,
        )
        commands.append(command)
        event = machine.ingest_receipt(
            synthetic_status0_receipt(command, native_pid, 10_000 * (attempt + 1))
        )
        normalization = controller.object_(event["normalization"], "normalization")
        reward = normalization.get("telemetry_reward")
        if not isinstance(reward, (int, float)):
            raise AssertionError("M242 retry reward differs")
        rewards.append(float(reward))
        machine.acknowledge_receipt(attempt, 101 + attempt, order_sha)
    post_warmup, payload = machine.query_command(
        preflight.FIRST_DROP_MASK_HEX,
        command_id="m242-post-warmup",
        policy_label="status0-warmup-retry",
        context_label="m242-p009-p010",
        phase="motif",
        retry_prior_status0=True,
    )
    decoded = controller.object_(json.loads(payload), "post-warmup command")
    ordinals = [command["mask_attempt_ordinal"] for command in commands]
    retries = [command["retry_of_sequence"] for command in commands]
    if (
        ordinals != [0, 1, 2, 3]
        or retries != [None, 0, 1, 2]
        or post_warmup.get("sequence") != 4
        or post_warmup.get("mask_attempt_ordinal") != 4
        or post_warmup.get("retry_of_sequence") != 3
        or decoded != post_warmup
        or post_warmup.get("attempted_drop_mask_hex") != preflight.FIRST_DROP_MASK_HEX
        or post_warmup.get("expected_active_mask_hex") != preflight.M244_MASK_HEX
    ):
        raise AssertionError("controlled same-PID M242 retry transition differs")
    return {
        "native_pid_context": native_pid,
        "mask": preflight.FIRST_DROP_MASK_HEX,
        "attempt_ordinals": ordinals + [post_warmup["mask_attempt_ordinal"]],
        "retry_receipts": retries + [post_warmup["retry_of_sequence"]],
        "telemetry_rewards": rewards,
        "post_warmup_sequence": 4,
    }


def zero_science_preflight() -> dict[str, object]:
    result = preflight.build_preflight()
    payload = controller.object_(result.get("scientific_payload"), "preflight payload")
    first = controller.object_(
        payload.get("first_supported_real_command"), "first command"
    )
    gates = controller.object_(payload.get("gates"), "preflight gates")
    claim = controller.object_(payload.get("claim_boundary"), "claim boundary")
    implementation = controller.object_(payload.get("implementation"), "implementation")
    if (
        result.get("decision") != "GO"
        or first.get("attempted_drop_mask_hex") != preflight.FIRST_DROP_MASK_HEX
        or first.get("query_mask_hex") != preflight.FIRST_QUERY_MASK_HEX
        or first.get("query_width") != 242
        or first.get("requires_fixed_hierarchy_q123") is not False
        or gates.get("full_round_calls") != 0
        or claim.get("full_round_calls") != 0
        or claim.get("scientific_native_solver_calls") != 0
        or len(implementation) != 9
        or any(
            not isinstance(controller.object_(value, "artifact").get("sha256"), str)
            for value in implementation.values()
        )
    ):
        raise AssertionError("zero-science preflight differs")
    return {
        "payload_sha256": result["scientific_payload_sha256"],
        "first_drop": preflight.FIRST_DROP_MASK_HEX,
        "first_query": preflight.FIRST_QUERY_MASK_HEX,
        "first_query_width": 242,
        "artifact_hashes": len(implementation),
        "full_round_calls": 0,
    }


def main() -> int:
    same_pid = same_pid_explicit_masks()
    status20 = exact_status20_adoption()
    rejections = rejection_matrix()
    bounded = bounded_normalization_and_bisection()
    controlled_retry = controlled_m242_status0_reuse()
    preflight_result = zero_science_preflight()
    print(
        json.dumps(
            {
                "schema": "o1c0156-explicit-mask-resident-test-v1",
                "passed": True,
                "checks": 67,
                "toy_solver_processes": 6,
                "scientific_solver_calls": 0,
                "full_round_calls": 0,
                "same_pid": same_pid,
                "status20_adoption": status20,
                "rejections": rejections,
                "bounded_normalization": bounded,
                "controlled_m242_retry": controlled_retry,
                "preflight": preflight_result,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
