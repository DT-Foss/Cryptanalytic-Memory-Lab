#!/usr/bin/env python3
"""O1C-0137 bounded contrast successor to the O1C-0134 reverse teacher.

The model state dict is form-compatible with O1C-0134. Internal x0..x80
trajectories are dense training labels only. The strict final-only path accepts
exactly fixed constants, public counter/nonce, and the standard final block.
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import hashlib
import importlib.util
import inspect
import io
import json
import math
import os
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import torch
from torch import Tensor, nn
import torch.nn.functional as F


SCRIPT_DIR = Path(__file__).resolve().parent
LAB_ROOT = SCRIPT_DIR.parents[1]
O1C0134_SOURCE = (
    SCRIPT_DIR.parent / "o1c0134_reverse_teacher" / "train_reverse_teacher.py"
)
O1C0134_DEFAULT_CHECKPOINT = (
    SCRIPT_DIR.parent / "o1c0134_reverse_teacher" / "run" / "checkpoints" / "latest.pt"
)
O1C0135_DIR = SCRIPT_DIR.parent / "o1c0135_contrast_curriculum"
CURRICULUM_SOURCE = O1C0135_DIR / "chacha20_contrast_curriculum.cpp"
CURRICULUM_READER_SOURCE = O1C0135_DIR / "contrast_curriculum_reader.py"
SCHEMA_VERSION = 137
TRAIN_SEED = 0x4F31432D30313337
DEV_SEED = 0x44374330313337
CONSTANT_WORDS = np.asarray(
    [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574], dtype=np.uint32
)
QUARTER_LANES = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)
REVERSE_PLAN = tuple(
    (8, 10, tuple(range(16)))
    if target == 80
    else (target % 8, target // 8, QUARTER_LANES[target % 8])
    for target in range(81)
)
REVERSE_ACTIVE_MASK_CPU = torch.zeros(81, 16, 1)
for _target_station in range(80):
    REVERSE_ACTIVE_MASK_CPU[
        _target_station, list(QUARTER_LANES[_target_station % 8]), 0
    ] = 1.0
REVERSE_ACTIVE_MASK_CPU[80, :, 0] = 1.0
_REVERSE_MASK_CACHE: dict[tuple[str, torch.dtype], Tensor] = {}
FAMILY_NAMES = {
    0: "anchor",
    1: "single_flip",
    2: "gray",
    3: "local",
    4: "low_k",
    5: "uniform",
}
STOP_REQUESTED = False


def load_curriculum_reader() -> Any:
    if not CURRICULUM_READER_SOURCE.is_file():
        raise RuntimeError(
            f"O1C-0135 reader is unavailable: {CURRICULUM_READER_SOURCE}"
        )
    name = "_o1c0135_reader_for_o1c0137"
    specification = importlib.util.spec_from_file_location(
        name, CURRICULUM_READER_SOURCE
    )
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot import {CURRICULUM_READER_SOURCE}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


curriculum_reader = load_curriculum_reader()


@dataclass(frozen=True)
class Config:
    train_seed: int = TRAIN_SEED
    dev_seed: int = DEV_SEED
    uniform_fraction: str = "0.10"
    dev_members_per_family: int = 8
    batch_size: int = 16
    slot_size: int = 96
    depth: int = 2
    learning_rate: float = 3e-4
    warmup_steps: int = 100
    weight_decay: float = 1e-2
    teacher_active_state_weight: float = 1.0
    teacher_active_delta_weight: float = 0.5
    teacher_inactive_state_weight: float = 0.05
    teacher_inactive_delta_weight: float = 0.025
    final_active_state_weight: float = 0.5
    final_inactive_state_weight: float = 0.05
    final_key_weight: float = 2.0
    contrast_orientation_weight: float = 0.5
    contrast_consistency_weight: float = 0.1
    anchor_cache_groups: int = 2
    log_interval: int = 20
    eval_interval: int = 20
    checkpoint_interval: int = 50
    keep_checkpoints: int = 3
    producer_threads: int = 8
    producer_ring_slots: int = 16
    producer_batch_records: int = 64


@dataclass
class ContrastBatch:
    indices: np.ndarray
    group_ids: np.ndarray
    member_ids: np.ndarray
    families: np.ndarray
    variants: np.ndarray
    hamming_to_anchor: np.ndarray
    primary_coordinates: np.ndarray
    secondary_parameters: np.ndarray
    trajectory: Tensor
    public: Tensor
    final: Tensor
    key: Tensor
    anchor_key: Tensor
    words: np.ndarray


@dataclass(frozen=True)
class FinalOnlyView:
    public_counter_nonce: Tensor
    feedforward_final: Tensor

    def validate(self) -> None:
        public = self.public_counter_nonce
        final = self.feedforward_final
        if public.ndim != 3 or tuple(public.shape[1:]) != (4, 32):
            raise ValueError("public counter/nonce must be [B,4,32]")
        if final.ndim != 3 or tuple(final.shape[1:]) != (16, 32):
            raise ValueError("feed-forward final must be [B,16,32]")
        if public.shape[0] != final.shape[0]:
            raise ValueError("final-only inputs have different batch sizes")
        if public.device != final.device or public.dtype != final.dtype:
            raise ValueError("final-only inputs must share device and dtype")


@dataclass
class ReverseRollout:
    state_logits: Tensor
    delta_logits: Tensor
    source_trace: tuple[str, ...]
    shared_core_id: int


@dataclass(frozen=True)
class AnchorRecord:
    group_id: int
    sample_index: int
    public: Tensor
    final: Tensor
    key: Tensor

    @classmethod
    def from_batch(cls, batch: ContrastBatch, row: int) -> "AnchorRecord":
        if int(batch.member_ids[row]) != 0 or int(batch.families[row]) != 0:
            raise ValueError("anchor cache accepts only member zero")
        return cls(
            group_id=int(batch.group_ids[row]),
            sample_index=int(batch.indices[row]),
            public=batch.public[row : row + 1].detach().cpu().clone(),
            final=batch.final[row : row + 1].detach().cpu().clone(),
            key=batch.key[row : row + 1].detach().cpu().clone(),
        )

    def state_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "sample_index": self.sample_index,
            "public": self.public,
            "final": self.final,
            "key": self.key,
        }

    @classmethod
    def from_state_dict(cls, state: dict[str, Any]) -> "AnchorRecord":
        record = cls(
            group_id=int(state["group_id"]),
            sample_index=int(state["sample_index"]),
            public=state["public"].detach().cpu().clone(),
            final=state["final"].detach().cpu().clone(),
            key=state["key"].detach().cpu().clone(),
        )
        if tuple(record.public.shape) != (1, 4, 32):
            raise RuntimeError("checkpoint anchor public shape differs")
        if tuple(record.final.shape) != (1, 16, 32):
            raise RuntimeError("checkpoint anchor final shape differs")
        if tuple(record.key.shape) != (1, 8, 32):
            raise RuntimeError("checkpoint anchor key shape differs")
        return record


class GroupAnchorCache:
    """Tiny ordered cache of public anchor views; no trajectory is retained."""

    def __init__(self, maximum_groups: int) -> None:
        if maximum_groups < 1:
            raise ValueError("anchor cache must retain at least one group")
        self.maximum_groups = maximum_groups
        self._records: OrderedDict[int, AnchorRecord] = OrderedDict()

    def put(self, record: AnchorRecord) -> None:
        if record.group_id < 0 or record.sample_index < 0:
            raise ValueError("anchor coordinates must be nonnegative")
        self._records.pop(record.group_id, None)
        self._records[record.group_id] = record
        while len(self._records) > self.maximum_groups:
            self._records.popitem(last=False)

    def observe(self, batch: ContrastBatch) -> None:
        for row in np.flatnonzero(batch.member_ids == 0):
            self.put(AnchorRecord.from_batch(batch, int(row)))

    def get(
        self, group_id: int, source: "ContrastTrajectorySource | None"
    ) -> AnchorRecord:
        record = self._records.get(group_id)
        if record is None:
            if source is None:
                raise RuntimeError(f"anchor group {group_id} is absent")
            record = source.fetch_anchor(group_id)
            self.put(record)
        self._records.move_to_end(group_id)
        return record

    def state_dict(self) -> dict[str, Any]:
        return {
            "maximum_groups": self.maximum_groups,
            "records": [record.state_dict() for record in self._records.values()],
        }

    def load_state_dict(self, state: dict[str, Any]) -> None:
        if int(state.get("maximum_groups", -1)) != self.maximum_groups:
            raise RuntimeError("anchor-cache capacity differs")
        records = [AnchorRecord.from_state_dict(item) for item in state["records"]]
        if len(records) > self.maximum_groups:
            raise RuntimeError("checkpoint anchor cache exceeds its bound")
        self._records.clear()
        for record in records:
            self.put(record)

    def validate_layout(self, group_size: int) -> None:
        if group_size < 1:
            raise ValueError("group size must be positive")
        for group_id, record in self._records.items():
            if record.sample_index != group_id * group_size:
                raise RuntimeError("cached anchor sample index differs from layout")

    @property
    def groups(self) -> tuple[int, ...]:
        return tuple(self._records)

    @property
    def logical_bytes(self) -> int:
        return sum(
            record.public.numel() * record.public.element_size()
            + record.final.numel() * record.final.element_size()
            + record.key.numel() * record.key.element_size()
            for record in self._records.values()
        )


def words_to_bits(words: np.ndarray) -> np.ndarray:
    words = words.astype(np.uint32, copy=False)
    shifts = np.arange(32, dtype=np.uint32)
    return ((words[..., None] >> shifts) & np.uint32(1)).astype(np.float32)


def key_bytes_to_bits(key: np.ndarray) -> np.ndarray:
    bits = np.unpackbits(key, axis=-1, bitorder="little").astype(np.float32)
    return bits.reshape(key.shape[0], 8, 32)


def raw_to_batch(raw: np.ndarray, header: Any) -> ContrastBatch:
    states = curriculum_reader.reconstruct_states(raw, header).astype(
        np.uint32, copy=False
    )
    final = raw["feedforward"].astype(np.uint32, copy=False)
    words = np.concatenate((states, final[:, None, :]), axis=1)
    key = key_bytes_to_bits(raw["key"])
    anchor_key = key_bytes_to_bits(raw["anchor_key"])
    if not np.array_equal(key, words_to_bits(states[:, 0, 4:12])):
        raise AssertionError("curriculum key and x0 key words disagree")
    return ContrastBatch(
        indices=np.array(raw["sample_index"], copy=True),
        group_ids=np.array(raw["group_id"], copy=True),
        member_ids=np.array(raw["member_id"], copy=True),
        families=np.array(raw["family"], copy=True),
        variants=np.array(raw["variant"], copy=True),
        hamming_to_anchor=np.array(raw["hamming_to_anchor"], copy=True),
        primary_coordinates=np.array(raw["primary_coordinate"], copy=True),
        secondary_parameters=np.array(raw["secondary_parameter"], copy=True),
        trajectory=torch.from_numpy(words_to_bits(words)),
        public=torch.from_numpy(words_to_bits(states[:, 0, 12:16])),
        final=torch.from_numpy(words_to_bits(final)),
        key=torch.from_numpy(key),
        anchor_key=torch.from_numpy(anchor_key),
        words=words,
    )


def slice_batch(batch: ContrastBatch, selection: Any) -> ContrastBatch:
    return ContrastBatch(
        indices=np.array(batch.indices[selection], copy=True),
        group_ids=np.array(batch.group_ids[selection], copy=True),
        member_ids=np.array(batch.member_ids[selection], copy=True),
        families=np.array(batch.families[selection], copy=True),
        variants=np.array(batch.variants[selection], copy=True),
        hamming_to_anchor=np.array(batch.hamming_to_anchor[selection], copy=True),
        primary_coordinates=np.array(batch.primary_coordinates[selection], copy=True),
        secondary_parameters=np.array(batch.secondary_parameters[selection], copy=True),
        trajectory=batch.trajectory[selection].clone(),
        public=batch.public[selection].clone(),
        final=batch.final[selection].clone(),
        key=batch.key[selection].clone(),
        anchor_key=batch.anchor_key[selection].clone(),
        words=np.array(batch.words[selection], copy=True),
    )


def concatenate_batches(batches: Sequence[ContrastBatch]) -> ContrastBatch:
    if not batches:
        raise ValueError("cannot concatenate an empty batch list")
    return ContrastBatch(
        indices=np.concatenate([batch.indices for batch in batches]),
        group_ids=np.concatenate([batch.group_ids for batch in batches]),
        member_ids=np.concatenate([batch.member_ids for batch in batches]),
        families=np.concatenate([batch.families for batch in batches]),
        variants=np.concatenate([batch.variants for batch in batches]),
        hamming_to_anchor=np.concatenate(
            [batch.hamming_to_anchor for batch in batches]
        ),
        primary_coordinates=np.concatenate(
            [batch.primary_coordinates for batch in batches]
        ),
        secondary_parameters=np.concatenate(
            [batch.secondary_parameters for batch in batches]
        ),
        trajectory=torch.cat([batch.trajectory for batch in batches]),
        public=torch.cat([batch.public for batch in batches]),
        final=torch.cat([batch.final for batch in batches]),
        key=torch.cat([batch.key for batch in batches]),
        anchor_key=torch.cat([batch.anchor_key for batch in batches]),
        words=np.concatenate([batch.words for batch in batches]),
    )


def verify_batch(batch: ContrastBatch) -> None:
    rows = len(batch.indices)
    if rows < 1 or batch.words.shape != (rows, 82, 16):
        raise AssertionError("contrast trajectory shape differs")
    if tuple(batch.trajectory.shape) != (rows, 82, 16, 32):
        raise AssertionError("contrast bit trajectory shape differs")
    recovered_initial = (batch.words[:, 81] - batch.words[:, 80]).astype(
        np.uint32, copy=False
    )
    if not np.array_equal(recovered_initial, batch.words[:, 0]):
        raise AssertionError("feed-forward/x80 sentinel failed")
    for station in range(80):
        active = set(QUARTER_LANES[station % 8])
        inactive = [word for word in range(16) if word not in active]
        if not np.array_equal(
            batch.words[:, station, inactive],
            batch.words[:, station + 1, inactive],
        ):
            raise AssertionError(f"inactive word changed at station {station}")
    changed = (batch.key != batch.anchor_key).reshape(rows, 256)
    hamming = changed.sum(dim=1).numpy().astype(np.uint16)
    if not np.array_equal(hamming, batch.hamming_to_anchor):
        raise AssertionError("contrast hamming metadata differs")
    single_rows = np.flatnonzero(batch.families == 1)
    for row in single_rows:
        coordinates = torch.nonzero(changed[int(row)], as_tuple=False).flatten()
        if len(coordinates) != 1 or int(coordinates[0]) != int(
            batch.primary_coordinates[row]
        ):
            raise AssertionError("single-flip pivot metadata differs")


def compile_curriculum_binary(destination: Path) -> dict[str, str]:
    if not CURRICULUM_SOURCE.is_file():
        raise RuntimeError(
            f"O1C-0135 native source is unavailable: {CURRICULUM_SOURCE}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.unlink()
    command = [
        "c++",
        "-std=c++17",
        "-O3",
        "-DNDEBUG",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        str(CURRICULUM_SOURCE),
        "-o",
        str(temporary),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode or completed.stdout.strip() or completed.stderr.strip():
        temporary.unlink(missing_ok=True)
        detail = completed.stderr.strip() or completed.stdout.strip() or "no detail"
        raise RuntimeError(f"O1C-0135 strict build failed: {detail}")
    os.replace(temporary, destination)
    destination.chmod(0o755)
    fsync_directory(destination.parent)
    self_test = subprocess.run(
        [str(destination), "--self-test"],
        capture_output=True,
        text=True,
        check=False,
    )
    if self_test.returncode or self_test.stderr.strip():
        raise RuntimeError("built O1C-0135 generator failed its self-test")
    return {
        "source_sha256": sha256_path(CURRICULUM_SOURCE),
        "binary_sha256": sha256_path(destination),
    }


class ContrastTrajectorySource:
    """Bounded consumer for the deterministic O1C-0135 native producer."""

    def __init__(
        self,
        binary: Path,
        *,
        seed: int,
        first_index: int,
        count: int,
        uniform_fraction: str,
        reader_batch_records: int,
        producer_batch_records: int,
        threads: int,
        ring_slots: int,
    ) -> None:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"curriculum binary is unavailable: {binary}")
        self.binary = binary
        self.seed = seed
        self.first_index = first_index
        self.count = count
        self.uniform_fraction = uniform_fraction
        self.batch_records = reader_batch_records
        self.producer_batch_records = producer_batch_records
        self.threads = threads
        self.ring_slots = ring_slots
        command = [
            str(binary),
            "--count",
            str(count),
            "--first-index",
            str(first_index),
            "--seed",
            hex(seed),
            "--uniform-fraction",
            uniform_fraction,
            "--threads",
            str(threads),
            "--ring-slots",
            str(ring_slots),
            "--batch-records",
            str(producer_batch_records),
            "--encoding",
            "delta",
            "--quiet",
        ]
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
        )
        if self.process.stdout is None or self.process.stderr is None:
            raise RuntimeError("curriculum producer pipes were not created")
        self.header = curriculum_reader.read_header(self.process.stdout)
        expected_count = curriculum_reader.UNBOUNDED_COUNT if count == 0 else count
        if (
            self.header.encoding_name != "delta"
            or self.header.first_index != first_index
            or self.header.sample_count != expected_count
            or self.header.seed != seed
        ):
            self.close()
            raise RuntimeError("curriculum header differs from requested stream")
        self.iterator = curriculum_reader.iter_numpy_batches(
            self.process.stdout,
            self.header,
            batch_records=reader_batch_records,
        )

    def next_batch(self) -> ContrastBatch:
        try:
            raw = next(self.iterator)
        except StopIteration as error:
            status = self.process.poll()
            detail = self.process.stderr.read().decode(errors="replace")
            raise RuntimeError(
                f"curriculum stream ended unexpectedly, status={status}: {detail}"
            ) from error
        batch = raw_to_batch(raw, self.header)
        verify_batch(batch)
        return batch

    def fetch_anchor(self, group_id: int) -> AnchorRecord:
        first_index = group_id * self.header.group_size
        source = ContrastTrajectorySource(
            self.binary,
            seed=self.seed,
            first_index=first_index,
            count=1,
            uniform_fraction=self.uniform_fraction,
            reader_batch_records=1,
            producer_batch_records=1,
            threads=1,
            ring_slots=2,
        )
        try:
            batch = source.next_batch()
        finally:
            source.close()
        return AnchorRecord.from_batch(batch, 0)

    def close(self) -> None:
        stdout = getattr(self.process, "stdout", None)
        if stdout is not None and not stdout.closed:
            stdout.close()
        if self.process.poll() is None:
            self.process.wait()
        stderr = getattr(self.process, "stderr", None)
        if stderr is not None and not stderr.closed:
            detail = stderr.read()
            stderr.close()
            if self.process.returncode not in (0, None) and detail:
                raise RuntimeError(
                    f"curriculum producer close failed: {detail.decode(errors='replace')}"
                )


def finite_curriculum(
    binary: Path,
    *,
    seed: int,
    first_index: int,
    count: int,
    uniform_fraction: str,
    batch_records: int = 64,
) -> tuple[ContrastBatch, Any]:
    source = ContrastTrajectorySource(
        binary,
        seed=seed,
        first_index=first_index,
        count=count,
        uniform_fraction=uniform_fraction,
        reader_batch_records=min(batch_records, count),
        producer_batch_records=min(batch_records, count),
        threads=2,
        ring_slots=4,
    )
    batches: list[ContrastBatch] = []
    header = source.header
    try:
        remaining = count
        while remaining:
            batch = source.next_batch()
            batches.append(batch)
            remaining -= len(batch.indices)
    finally:
        source.close()
    dataset = concatenate_batches(batches)
    if len(dataset.indices) != count:
        raise AssertionError("finite curriculum record count differs")
    return dataset, header


def fixed_dev_curriculum(
    binary: Path, config: Config
) -> tuple[ContrastBatch, Any, GroupAnchorCache]:
    full, header = finite_curriculum(
        binary,
        seed=config.dev_seed,
        first_index=0,
        count=_described_group_size(binary, config.uniform_fraction),
        uniform_fraction=config.uniform_fraction,
    )
    selected = [0]
    for family in range(1, 6):
        candidates = np.flatnonzero(full.families == family)
        wanted = min(config.dev_members_per_family, len(candidates))
        positions = np.linspace(0, len(candidates) - 1, wanted, dtype=np.int64)
        selected.extend(int(candidates[position]) for position in positions)
    selected = sorted(set(selected))
    dev = slice_batch(full, selected)
    cache = GroupAnchorCache(config.anchor_cache_groups)
    cache.observe(full)
    return dev, header, cache


def _described_group_size(binary: Path, uniform_fraction: str) -> int:
    completed = subprocess.run(
        [str(binary), "--describe", "--uniform-fraction", uniform_fraction],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode or completed.stderr.strip():
        raise RuntimeError("curriculum description failed")
    return int(json.loads(completed.stdout)["group_size"])


class ComplexPairPolyphaseBinding(nn.Module):
    def __init__(self, slot_size: int) -> None:
        super().__init__()
        if slot_size % 2:
            raise ValueError("slot size must be even")
        self.pairs = slot_size // 2
        self.operation_phase = nn.Parameter(torch.randn(9, self.pairs) * 0.03)
        self.round_phase = nn.Parameter(torch.randn(11, self.pairs) * 0.03)
        self.role_phase = nn.Parameter(torch.randn(9, 4, self.pairs) * 0.02)
        self.context_phase = nn.Linear(slot_size, self.pairs)
        self.lane_mix = nn.Parameter(torch.eye(4).repeat(9, 1, 1))
        self.binding_logit = nn.Parameter(torch.full((9, self.pairs), -1.0))

    def forward(
        self,
        slots: Tensor,
        operation: int,
        round_index: int,
        active_indices: Tensor,
    ) -> Tensor:
        context = slots[:, 4:12].mean(dim=1)
        common_phase = (
            self.operation_phase[operation]
            + self.round_phase[round_index]
            + 0.25 * torch.tanh(self.context_phase(context))
        )
        scale = torch.sigmoid(self.binding_logit[operation]).repeat_interleave(2)
        if operation < 8:
            active = torch.index_select(slots, 1, active_indices)
            weights = torch.softmax(self.lane_mix[operation], dim=-1)
            mixed = torch.matmul(weights.unsqueeze(0), active)
            phase = common_phase[:, None] + self.role_phase[operation][None]
            pairs = mixed.reshape(mixed.shape[0], 4, self.pairs, 2)
            real, imag = pairs[..., 0], pairs[..., 1]
            cosine, sine = torch.cos(phase), torch.sin(phase)
            rotated = torch.stack(
                (real * cosine - imag * sine, real * sine + imag * cosine),
                dim=-1,
            ).reshape_as(mixed)
            return torch.index_copy(
                torch.zeros_like(slots),
                1,
                active_indices,
                rotated * scale[None, None],
            )
        pairs = slots.reshape(slots.shape[0], 16, self.pairs, 2)
        real, imag = pairs[..., 0], pairs[..., 1]
        cosine, sine = (
            torch.cos(common_phase[:, None]),
            torch.sin(common_phase[:, None]),
        )
        rotated = torch.stack(
            (real * cosine - imag * sine, real * sine + imag * cosine),
            dim=-1,
        ).reshape_as(slots)
        return rotated * scale[None, None]


class ReverseOperatorLayer(nn.Module):
    def __init__(self, slot_size: int) -> None:
        super().__init__()
        self.norm = nn.LayerNorm(slot_size)
        self.role_embedding = nn.Embedding(6, slot_size)
        self.binding = ComplexPairPolyphaseBinding(slot_size)
        self.value = nn.Linear(slot_size, slot_size)
        self.gate = nn.Linear(slot_size, slot_size)
        self.output = nn.Linear(slot_size, slot_size)
        self.persistence_logit = nn.Parameter(torch.full((16, slot_size), 1.5))
        active_indices = torch.tensor(QUARTER_LANES, dtype=torch.long)
        role_ids = torch.zeros(9, 16, dtype=torch.long)
        for operation, words in enumerate(QUARTER_LANES):
            for role, word in enumerate(words, start=1):
                role_ids[operation, word] = role
        role_ids[8] = 5
        self.register_buffer("_active_indices", active_indices, persistent=False)
        self.register_buffer("_role_ids", role_ids, persistent=False)

    def step(
        self,
        token: Tensor,
        hidden: Tensor,
        operation: int,
        round_index: int,
        _active_words: tuple[int, ...],
    ) -> tuple[Tensor, Tensor]:
        normalized = self.norm(token)
        indices = self._active_indices[operation if operation < 8 else 0]
        bound = self.binding(normalized + hidden, operation, round_index, indices)
        conditioned = (
            normalized
            + bound
            + self.role_embedding(self._role_ids[operation]).unsqueeze(0)
        )
        value = torch.tanh(self.value(conditioned))
        gate = torch.sigmoid(self.gate(conditioned))
        persistence = torch.sigmoid(self.persistence_logit).unsqueeze(0)
        retain = persistence + (1.0 - persistence) * (1.0 - gate)
        next_hidden = retain * hidden + (1.0 - persistence) * gate * value
        return token + self.output(next_hidden), next_hidden


class SharedReverseOperator(nn.Module):
    def __init__(self, slot_size: int, depth: int) -> None:
        super().__init__()
        self.slot_size = slot_size
        self.layers = nn.ModuleList(
            ReverseOperatorLayer(slot_size) for _ in range(depth)
        )

    def initial_state(self, batch: int, reference: Tensor) -> list[Tensor]:
        return [
            torch.zeros(
                batch,
                16,
                self.slot_size,
                device=reference.device,
                dtype=reference.dtype,
            )
            for _ in self.layers
        ]

    def step(
        self,
        token: Tensor,
        hidden: list[Tensor],
        operation: int,
        round_index: int,
        active_words: tuple[int, ...],
    ) -> tuple[list[Tensor], list[Tensor]]:
        outputs: list[Tensor] = []
        next_hidden: list[Tensor] = []
        layer_input = token
        for layer, layer_hidden in zip(self.layers, hidden, strict=True):
            layer_output, updated = layer.step(
                layer_input,
                layer_hidden,
                operation,
                round_index,
                active_words,
            )
            outputs.append(layer_output)
            next_hidden.append(updated)
            layer_input = layer_output
        return outputs, next_hidden


class ReverseTeacherModel(nn.Module):
    FINAL_SOURCE = 0
    TEACHER_SOURCE = 1
    PREDICTED_SOURCE = 2

    def __init__(self, slot_size: int, depth: int) -> None:
        super().__init__()
        if slot_size % 2:
            raise ValueError("slot size must be even")
        self.slot_size = slot_size
        self.depth = depth
        self.word_encoder = nn.Sequential(
            nn.Linear(64, 2 * slot_size),
            nn.GELU(),
            nn.Linear(2 * slot_size, slot_size),
        )
        self.word_embedding = nn.Parameter(torch.randn(16, slot_size) * 0.02)
        self.station_embedding = nn.Parameter(torch.randn(82, slot_size) * 0.02)
        self.source_embedding = nn.Embedding(3, slot_size)
        self.public_projection = nn.Sequential(
            nn.LayerNorm(slot_size),
            nn.Linear(slot_size, slot_size),
            nn.Tanh(),
        )
        self.reverse_core = SharedReverseOperator(slot_size, depth)
        self.state_head = nn.Sequential(
            nn.LayerNorm(slot_size),
            nn.Linear(slot_size, 2 * slot_size),
            nn.GELU(),
            nn.Linear(2 * slot_size, 32),
        )
        self.delta_head = nn.Sequential(
            nn.LayerNorm(slot_size),
            nn.Linear(slot_size, slot_size),
            nn.GELU(),
            nn.Linear(slot_size, 32),
        )
        self.register_buffer(
            "_constant_bits",
            torch.from_numpy(words_to_bits(CONSTANT_WORDS)),
            persistent=False,
        )
        self.register_buffer(
            "_visible_word_bits",
            torch.ones(1, 16, 32),
            persistent=False,
        )

    def public_context(self, view: FinalOnlyView) -> Tensor:
        view.validate()
        batch = view.public_counter_nonce.shape[0]
        device, dtype = view.feedforward_final.device, view.feedforward_final.dtype
        values = torch.zeros(batch, 16, 32, device=device, dtype=dtype)
        visible = torch.zeros_like(values)
        values[:, 0:4] = self._constant_bits.to(device=device, dtype=dtype)
        values[:, 12:16] = view.public_counter_nonce
        visible[:, 0:4] = 1.0
        visible[:, 12:16] = 1.0
        features = torch.cat(((2.0 * values - 1.0) * visible, visible), dim=-1)
        encoded = self.word_encoder(features) + self.word_embedding[None]
        return self.public_projection(encoded)

    def encode_step(
        self,
        values: Tensor,
        current_station: int,
        source_ids: Tensor,
        public_context: Tensor,
    ) -> Tensor:
        if tuple(values.shape[1:]) != (16, 32):
            raise ValueError("reverse step values must be [B,16,32]")
        visible = self._visible_word_bits.to(
            device=values.device, dtype=values.dtype
        ).expand_as(values)
        features = torch.cat((2.0 * values - 1.0, visible), dim=-1)
        return (
            self.word_encoder(features)
            + self.word_embedding[None]
            + self.station_embedding[current_station][None, None]
            + self.source_embedding(source_ids)[:, None]
            + public_context
        )

    def _rollout(
        self,
        view: FinalOnlyView,
        *,
        teacher_targets: Tensor | None,
        teacher_ratio: float,
        detach_scheduled_predictions: bool,
    ) -> ReverseRollout:
        view.validate()
        if not 0.0 <= teacher_ratio <= 1.0:
            raise ValueError("teacher ratio must be in [0,1]")
        if teacher_targets is not None:
            if tuple(teacher_targets.shape[1:]) != (82, 16, 32):
                raise ValueError("teacher trajectory must be [B,82,16,32]")
            if teacher_targets.shape[0] != view.feedforward_final.shape[0]:
                raise ValueError("teacher trajectory batch mismatch")
        batch = view.feedforward_final.shape[0]
        context = self.public_context(view)
        hidden = self.reverse_core.initial_state(batch, view.feedforward_final)
        current = view.feedforward_final
        final_source = torch.full(
            (batch,), self.FINAL_SOURCE, dtype=torch.long, device=current.device
        )
        teacher_source = torch.full_like(final_source, self.TEACHER_SOURCE)
        predicted_source = torch.full_like(final_source, self.PREDICTED_SOURCE)
        source_ids = final_source
        source_trace = ["public_final"]
        state_descending: list[list[Tensor]] = [[] for _ in range(self.depth)]
        delta_descending: list[list[Tensor]] = [[] for _ in range(self.depth)]
        for target_station in range(80, -1, -1):
            current_station = target_station + 1
            operation, round_index, active_words = REVERSE_PLAN[target_station]
            token = self.encode_step(current, current_station, source_ids, context)
            outputs, hidden = self.reverse_core.step(
                token, hidden, operation, round_index, active_words
            )
            residual = 2.0 * current - 1.0
            depth_state_logits: list[Tensor] = []
            for depth_index, output in enumerate(outputs):
                state_logit = residual + self.state_head(output)
                delta_logit = self.delta_head(output)
                state_descending[depth_index].append(state_logit)
                delta_descending[depth_index].append(delta_logit)
                depth_state_logits.append(state_logit)
            if target_station == 0:
                continue
            predicted = torch.sigmoid(depth_state_logits[-1])
            if detach_scheduled_predictions:
                predicted = predicted.detach()
            if teacher_targets is None:
                current = predicted
                source_ids = predicted_source
                source_trace.append("predicted")
                continue
            truth = teacher_targets[:, target_station]
            choose_teacher = (
                torch.rand(batch, 1, 1, device=current.device) < teacher_ratio
            )
            current = torch.where(choose_teacher, truth, predicted)
            source_ids = torch.where(
                choose_teacher[:, 0, 0], teacher_source, predicted_source
            )
            source_trace.append("scheduled_teacher_or_predicted")
        state = torch.stack(
            [torch.stack(list(reversed(items)), dim=1) for items in state_descending],
            dim=0,
        )
        delta = torch.stack(
            [torch.stack(list(reversed(items)), dim=1) for items in delta_descending],
            dim=0,
        )
        return ReverseRollout(
            state_logits=state,
            delta_logits=delta,
            source_trace=tuple(source_trace),
            shared_core_id=id(self.reverse_core),
        )

    def teacher_rollout(
        self, view: FinalOnlyView, trajectory: Tensor, teacher_ratio: float
    ) -> ReverseRollout:
        return self._rollout(
            view,
            teacher_targets=trajectory,
            teacher_ratio=teacher_ratio,
            detach_scheduled_predictions=True,
        )

    def final_only_rollout(self, view: FinalOnlyView) -> ReverseRollout:
        return self._rollout(
            view,
            teacher_targets=None,
            teacher_ratio=0.0,
            detach_scheduled_predictions=False,
        )


def reverse_active_mask(device: torch.device, dtype: torch.dtype) -> Tensor:
    key = (str(device), dtype)
    mask = _REVERSE_MASK_CACHE.get(key)
    if mask is None:
        mask = REVERSE_ACTIVE_MASK_CPU.to(device=device, dtype=dtype)
        _REVERSE_MASK_CACHE[key] = mask
    return mask


def masked_bce(logits: Tensor, targets: Tensor, mask: Tensor) -> Tensor:
    if logits.ndim != 5 or targets.ndim != 4 or mask.shape != (81, 16, 1):
        raise ValueError("masked reverse BCE received an invalid shape")
    losses = F.binary_cross_entropy_with_logits(
        logits, targets.unsqueeze(0).expand_as(logits), reduction="none"
    )
    expanded = mask[None, None].expand_as(losses)
    return (losses * expanded).sum() / expanded.sum().clamp_min(1.0)


def base_objectives(
    teacher: ReverseRollout,
    final: ReverseRollout,
    trajectory: Tensor,
    key: Tensor,
    config: Config,
) -> tuple[Tensor, dict[str, Tensor]]:
    targets = trajectory[:, :81]
    delta_targets = (trajectory[:, 1:] != trajectory[:, :-1]).to(trajectory.dtype)
    active = reverse_active_mask(trajectory.device, trajectory.dtype)
    inactive = 1.0 - active
    losses = {
        "teacher_reverse_bce": F.binary_cross_entropy_with_logits(
            teacher.state_logits,
            targets.unsqueeze(0).expand_as(teacher.state_logits),
        ),
        "teacher_active_state_bce": masked_bce(teacher.state_logits, targets, active),
        "teacher_inactive_state_bce": masked_bce(
            teacher.state_logits, targets, inactive
        ),
        "teacher_active_delta_bce": masked_bce(
            teacher.delta_logits, delta_targets, active
        ),
        "teacher_inactive_delta_bce": masked_bce(
            teacher.delta_logits, delta_targets, inactive
        ),
        "final_active_state_bce": masked_bce(final.state_logits, targets, active),
        "final_inactive_state_bce": masked_bce(final.state_logits, targets, inactive),
    }
    final_key_logits = final.state_logits[-1, :, 0, 4:12]
    losses["final_key_bce_256"] = F.binary_cross_entropy_with_logits(
        final_key_logits, key
    )
    total = (
        config.teacher_active_state_weight * losses["teacher_active_state_bce"]
        + config.teacher_active_delta_weight * losses["teacher_active_delta_bce"]
        + config.teacher_inactive_state_weight * losses["teacher_inactive_state_bce"]
        + config.teacher_inactive_delta_weight * losses["teacher_inactive_delta_bce"]
        + config.final_active_state_weight * losses["final_active_state_bce"]
        + config.final_inactive_state_weight * losses["final_inactive_state_bce"]
        + config.final_key_weight * losses["final_key_bce_256"]
    )
    return total, losses


def anchors_for_batch(
    batch: ContrastBatch,
    cache: GroupAnchorCache,
    source: ContrastTrajectorySource | None,
    device: torch.device,
) -> tuple[FinalOnlyView, Tensor]:
    unique_groups = list(dict.fromkeys(int(group) for group in batch.group_ids))
    records = [cache.get(group, source) for group in unique_groups]
    group_to_position = {
        group: position for position, group in enumerate(unique_groups)
    }
    row_positions_cpu = torch.tensor(
        [group_to_position[int(group)] for group in batch.group_ids],
        dtype=torch.long,
    )
    public_cpu = torch.cat([record.public for record in records])
    final_cpu = torch.cat([record.final for record in records])
    keys_cpu = torch.cat([record.key for record in records])
    cached_row_keys = torch.index_select(keys_cpu, 0, row_positions_cpu)
    if not torch.equal(cached_row_keys, batch.anchor_key):
        raise RuntimeError("cached anchor keys differ from authoritative row labels")

    # These concatenations are temporary CPU tensors. A non-blocking MPS copy can
    # outlive their storage and silently yield zero/corrupt anchors, so this tiny
    # bounded transfer is deliberately synchronous.
    view = FinalOnlyView(
        public_counter_nonce=public_cpu.to(device),
        feedforward_final=final_cpu.to(device),
    )
    return view, row_positions_cpu.to(device)


def contrast_objectives(
    member_logits: Tensor,
    anchor_logits: Tensor,
    member_key: Tensor,
    anchor_key: Tensor,
    families: Tensor,
) -> tuple[Tensor, Tensor, dict[str, Tensor]]:
    if member_logits.shape != anchor_logits.shape or member_logits.ndim != 2:
        raise ValueError("contrast logits must both be [B,256]")
    member_bits = member_key.reshape(-1, 256)
    anchor_bits = anchor_key.reshape(-1, 256)
    changed = member_bits != anchor_bits
    unchanged = ~changed
    delta = member_logits - anchor_logits
    desired_sign = 2.0 * member_bits - 1.0
    orientation_element = F.softplus(-desired_sign * delta)
    consistency_element = F.smooth_l1_loss(
        delta, torch.zeros_like(delta), reduction="none"
    )
    losses: dict[str, Tensor] = {}
    orientations: list[Tensor] = []
    consistencies: list[Tensor] = []
    orientation_present: list[Tensor] = []
    consistency_present: list[Tensor] = []
    for family_id in range(1, 6):
        name = FAMILY_NAMES[family_id]
        rows = families == family_id
        changed_mask = changed & rows[:, None]
        unchanged_mask = unchanged & rows[:, None]
        changed_count = changed_mask.sum()
        unchanged_count = unchanged_mask.sum()
        orientation = (
            orientation_element * changed_mask
        ).sum() / changed_count.clamp_min(1)
        consistency = (
            consistency_element * unchanged_mask
        ).sum() / unchanged_count.clamp_min(1)
        losses[f"contrast_{name}_orientation"] = orientation
        losses[f"contrast_{name}_consistency"] = consistency
        orientations.append(orientation)
        consistencies.append(consistency)
        orientation_present.append((changed_count > 0).to(delta.dtype))
        consistency_present.append((unchanged_count > 0).to(delta.dtype))
    orientation_stack = torch.stack(orientations)
    consistency_stack = torch.stack(consistencies)
    orientation_presence = torch.stack(orientation_present)
    consistency_presence = torch.stack(consistency_present)
    orientation_total = (
        orientation_stack * orientation_presence
    ).sum() / orientation_presence.sum().clamp_min(1.0)
    consistency_total = (
        consistency_stack * consistency_presence
    ).sum() / consistency_presence.sum().clamp_min(1.0)
    losses["contrast_orientation"] = orientation_total
    losses["contrast_consistency"] = consistency_total
    return orientation_total, consistency_total, losses


def contrast_diagnostics(
    member_logits: Tensor,
    anchor_logits: Tensor,
    member_key: Tensor,
    anchor_key: Tensor,
    families: Tensor,
    primary_coordinates: Tensor,
) -> dict[str, dict[str, float]]:
    member_bits = member_key.reshape(-1, 256)
    anchor_bits = anchor_key.reshape(-1, 256)
    changed = member_bits != anchor_bits
    delta = member_logits - anchor_logits
    desired_sign = 2.0 * member_bits - 1.0
    orientation = F.softplus(-desired_sign * delta)
    consistency = F.smooth_l1_loss(delta, torch.zeros_like(delta), reduction="none")
    result: dict[str, dict[str, float]] = {}
    for family_id in range(1, 6):
        name = FAMILY_NAMES[family_id]
        rows = families == family_id
        changed_mask = changed & rows[:, None]
        unchanged_mask = (~changed) & rows[:, None]
        result[name] = {
            "rows": float(rows.sum().detach().cpu()),
            "changed_coordinates": float(changed_mask.sum().detach().cpu()),
            "orientation_correct": float(
                ((desired_sign * delta > 0) & changed_mask).sum().detach().cpu()
            ),
            "orientation_loss_sum": float(
                (orientation * changed_mask).sum().detach().cpu()
            ),
            "unchanged_coordinates": float(unchanged_mask.sum().detach().cpu()),
            "consistency_loss_sum": float(
                (consistency * unchanged_mask).sum().detach().cpu()
            ),
        }
    single_rows = families == 1
    single_count = int(single_rows.sum().detach().cpu())
    if single_count:
        single_delta = delta[single_rows]
        coordinates = primary_coordinates[single_rows].long()
        pivot = single_delta.gather(1, coordinates[:, None]).squeeze(1)
        absolute = single_delta.abs()
        ranks = 1 + (absolute > pivot.abs()[:, None]).sum(dim=1)
        signs = desired_sign[single_rows].gather(1, coordinates[:, None]).squeeze(1)
        result["single_flip"]["pivot_rank_sum"] = float(ranks.sum().detach().cpu())
        result["single_flip"]["pivot_sign_correct"] = float(
            ((signs * pivot) > 0).sum().detach().cpu()
        )
        result["single_flip"]["pivot_count"] = float(single_count)
    else:
        result["single_flip"].update(
            {"pivot_rank_sum": 0.0, "pivot_sign_correct": 0.0, "pivot_count": 0.0}
        )
    return result


def merge_diagnostics(
    destination: dict[str, dict[str, float]],
    source: dict[str, dict[str, float]],
) -> None:
    for family, values in source.items():
        current = destination.setdefault(family, {})
        for name, value in values.items():
            current[name] = current.get(name, 0.0) + value


def flatten_diagnostics(
    diagnostics: dict[str, dict[str, float]], prefix: str
) -> dict[str, float]:
    result: dict[str, float] = {}
    for family_id in range(1, 6):
        family = FAMILY_NAMES[family_id]
        values = diagnostics.get(family, {})
        rows = values.get("rows", 0.0)
        changed = values.get("changed_coordinates", 0.0)
        unchanged = values.get("unchanged_coordinates", 0.0)
        result[f"{prefix}_{family}_rows"] = rows
        result[f"{prefix}_{family}_sign_accuracy"] = (
            values.get("orientation_correct", 0.0) / changed if changed else 0.0
        )
        result[f"{prefix}_{family}_orientation_loss"] = (
            values.get("orientation_loss_sum", 0.0) / changed if changed else 0.0
        )
        result[f"{prefix}_{family}_consistency_loss"] = (
            values.get("consistency_loss_sum", 0.0) / unchanged if unchanged else 0.0
        )
    single = diagnostics.get("single_flip", {})
    pivots = single.get("pivot_count", 0.0)
    result[f"{prefix}_one_bit_pivot_count"] = pivots
    result[f"{prefix}_one_bit_pivot_mean_rank"] = (
        single.get("pivot_rank_sum", 0.0) / pivots if pivots else 0.0
    )
    result[f"{prefix}_one_bit_pivot_sign_accuracy"] = (
        single.get("pivot_sign_correct", 0.0) / pivots if pivots else 0.0
    )
    return result


def teacher_forcing_ratio(processed_examples: int, group_size: int) -> float:
    if processed_examples < 0 or group_size < 1:
        raise ValueError("teacher schedule coordinates are invalid")
    groups = processed_examples / group_size
    stages = ((0.0, 1.0), (2.0, 1.0), (8.0, 0.5), (24.0, 0.15), (48.0, 0.05))
    for (left_group, left_ratio), (right_group, right_ratio) in zip(
        stages, stages[1:], strict=True
    ):
        if groups <= right_group:
            if right_group == left_group:
                return right_ratio
            progress = (groups - left_group) / (right_group - left_group)
            progress = min(max(progress, 0.0), 1.0)
            cosine = 0.5 * (1.0 - math.cos(math.pi * progress))
            return left_ratio + (right_ratio - left_ratio) * cosine
    return stages[-1][1]


def schedule_summary(
    group_size: int,
    examples_per_second: float | None,
    processed_examples: int = 0,
) -> dict[str, Any]:
    end_examples = 48 * group_size
    remaining_examples = max(0, end_examples - processed_examples)
    result: dict[str, Any] = {
        "coordinate": "processed_curriculum_examples/group_size",
        "stages": [
            {"group": 0, "ratio": 1.0},
            {"group": 2, "ratio": 1.0},
            {"group": 8, "ratio": 0.5},
            {"group": 24, "ratio": 0.15},
            {"group": 48, "ratio": 0.05},
        ],
        "examples_to_end": end_examples,
        "processed_examples": processed_examples,
        "remaining_examples": remaining_examples,
        "hours_remaining_at_legacy_3_examples_per_second": remaining_examples
        / 3
        / 3600,
    }
    if examples_per_second is not None and examples_per_second > 0:
        result["hours_remaining_at_observed_rate"] = (
            remaining_examples / examples_per_second / 3600
        )
    return result


def train_step(
    model: ReverseTeacherModel,
    optimizer: torch.optim.Optimizer,
    batch: ContrastBatch,
    cache: GroupAnchorCache,
    source: ContrastTrajectorySource | None,
    device: torch.device,
    config: Config,
    processed_examples: int,
    group_size: int,
) -> dict[str, float]:
    model.train()
    cache.observe(batch)
    trajectory = batch.trajectory.to(device, non_blocking=True)
    key = batch.key.to(device, non_blocking=True)
    view = FinalOnlyView(
        public_counter_nonce=batch.public.to(device, non_blocking=True),
        feedforward_final=batch.final.to(device, non_blocking=True),
    )
    anchor_view, row_positions = anchors_for_batch(batch, cache, source, device)
    ratio = teacher_forcing_ratio(processed_examples, group_size)
    teacher = model.teacher_rollout(view, trajectory, ratio)
    final = model.final_only_rollout(view)
    anchor_final = model.final_only_rollout(anchor_view)
    member_logits = final.state_logits[-1, :, 0, 4:12].reshape(-1, 256)
    anchor_logits = torch.index_select(
        anchor_final.state_logits[-1, :, 0, 4:12].reshape(-1, 256),
        0,
        row_positions,
    )
    anchor_keys = batch.anchor_key.to(device, non_blocking=True)
    families = torch.from_numpy(batch.families.astype(np.int64)).to(device)
    primary = torch.from_numpy(batch.primary_coordinates.astype(np.int64)).to(device)
    base_total, losses = base_objectives(teacher, final, trajectory, key, config)
    orientation, consistency, contrast_losses = contrast_objectives(
        member_logits, anchor_logits, key, anchor_keys, families
    )
    total = (
        base_total
        + config.contrast_orientation_weight * orientation
        + config.contrast_consistency_weight * consistency
    )
    optimizer.zero_grad(set_to_none=True)
    total.backward()
    grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
    optimizer.step()
    diagnostics = contrast_diagnostics(
        member_logits.detach(),
        anchor_logits.detach(),
        key,
        anchor_keys,
        families,
        primary,
    )
    return {
        "loss": float(total.detach().cpu()),
        "teacher_forcing_ratio": ratio,
        "processed_groups": processed_examples / group_size,
        "grad_norm": float(grad_norm.detach().cpu()),
        **{name: float(loss.detach().cpu()) for name, loss in losses.items()},
        **{name: float(loss.detach().cpu()) for name, loss in contrast_losses.items()},
        **flatten_diagnostics(diagnostics, "train_contrast"),
    }


@torch.inference_mode()
def evaluate(
    model: ReverseTeacherModel,
    dev: ContrastBatch,
    cache: GroupAnchorCache,
    device: torch.device,
    chunk_size: int = 16,
) -> dict[str, Any]:
    model.eval()
    key_loss = 0.0
    correct_bits = 0
    exact_keys = 0
    exact_bytes = 0
    diagnostics: dict[str, dict[str, float]] = {}
    teacher_bce_sum = 0.0
    final_bce_sum = 0.0
    rows = 0
    for start in range(0, len(dev.indices), chunk_size):
        stop = min(start + chunk_size, len(dev.indices))
        batch = slice_batch(dev, slice(start, stop))
        trajectory = batch.trajectory.to(device)
        key = batch.key.to(device)
        view = FinalOnlyView(batch.public.to(device), batch.final.to(device))
        anchor_view, row_positions = anchors_for_batch(batch, cache, None, device)
        teacher = model.teacher_rollout(view, trajectory, teacher_ratio=1.0)
        final = model.final_only_rollout(view)
        anchor_final = model.final_only_rollout(anchor_view)
        targets = trajectory[:, :81]
        expanded = targets.unsqueeze(0).expand_as(final.state_logits)
        batch_rows = stop - start
        teacher_bce_sum += (
            float(
                F.binary_cross_entropy_with_logits(teacher.state_logits, expanded).cpu()
            )
            * batch_rows
        )
        final_bce_sum += (
            float(
                F.binary_cross_entropy_with_logits(final.state_logits, expanded).cpu()
            )
            * batch_rows
        )
        member_logits = final.state_logits[-1, :, 0, 4:12].reshape(-1, 256)
        anchor_logits = torch.index_select(
            anchor_final.state_logits[-1, :, 0, 4:12].reshape(-1, 256),
            0,
            row_positions,
        )
        anchor_keys = batch.anchor_key.to(device)
        element = F.binary_cross_entropy_with_logits(
            member_logits, key.reshape(-1, 256), reduction="none"
        )
        predicted = member_logits >= 0
        truth = key.reshape(-1, 256) >= 0.5
        correct = predicted == truth
        key_loss += float(element.sum().cpu())
        correct_bits += int(correct.sum().cpu())
        exact_keys += int(correct.all(dim=1).sum().cpu())
        exact_bytes += int(correct.reshape(-1, 32, 8).all(dim=2).sum().cpu())
        families = torch.from_numpy(batch.families.astype(np.int64)).to(device)
        primary = torch.from_numpy(batch.primary_coordinates.astype(np.int64)).to(
            device
        )
        merge_diagnostics(
            diagnostics,
            contrast_diagnostics(
                member_logits,
                anchor_logits,
                key,
                anchor_keys,
                families,
                primary,
            ),
        )
        rows += batch_rows
    return {
        "dev_teacher_reverse_bce": teacher_bce_sum / rows,
        "dev_final_reverse_bce": final_bce_sum / rows,
        "dev_final_key_bce_256": key_loss / (rows * 256),
        "dev_final_key_bit_accuracy": correct_bits / (rows * 256),
        "dev_final_exact_keys": exact_keys,
        "dev_final_exact_rate": exact_keys / rows,
        "dev_final_byte_accuracy": exact_bytes / (rows * 32),
        "dev_keys": rows,
        "final_only_visible_bits": 768,
        "final_only_internal_visible_bits": 0,
        **flatten_diagnostics(diagnostics, "dev_contrast"),
    }


def manifest_hash(batch: ContrastBatch, header: Any) -> str:
    digest = hashlib.sha256()
    digest.update(batch.indices.tobytes(order="C"))
    digest.update(batch.group_ids.tobytes(order="C"))
    digest.update(batch.member_ids.tobytes(order="C"))
    digest.update(batch.families.tobytes(order="C"))
    digest.update(batch.words.tobytes(order="C"))
    digest.update(str(header.seed).encode("ascii"))
    digest.update(str(header.group_size).encode("ascii"))
    digest.update(b"O1C0137-fixed-contrast-dev-v1")
    return digest.hexdigest()


class DurableJSONL:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = path.open("a", encoding="utf-8", buffering=1)

    def write(self, record: dict[str, Any]) -> None:
        self.handle.write(
            json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            + "\n"
        )
        self.handle.flush()
        os.fsync(self.handle.fileno())

    def close(self) -> None:
        self.handle.flush()
        os.fsync(self.handle.fileno())
        self.handle.close()


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_torch_save(payload: dict[str, Any], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            torch.save(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        fsync_directory(destination.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def source_hashes() -> dict[str, str]:
    return {
        "source_sha256": sha256_path(Path(__file__)),
        "o1c0134_source_sha256": sha256_path(O1C0134_SOURCE),
        "o1c0135_generator_sha256": sha256_path(CURRICULUM_SOURCE),
        "o1c0135_reader_sha256": sha256_path(CURRICULUM_READER_SOURCE),
    }


def save_checkpoint(
    output_dir: Path,
    *,
    step: int,
    next_sample_index: int,
    processed_examples: int,
    group_size: int,
    model: ReverseTeacherModel,
    optimizer: torch.optim.Optimizer,
    cache: GroupAnchorCache,
    config: Config,
    dev_hash: str,
    metrics: dict[str, Any],
    warm_origin: dict[str, Any] | None,
) -> Path:
    checkpoint_dir = output_dir / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "step": step,
        "next_sample_index": next_sample_index,
        "processed_examples": processed_examples,
        "group_size": group_size,
        "model": model.state_dict(),
        "optimizer": optimizer.state_dict(),
        "anchor_cache": cache.state_dict(),
        "torch_cpu_rng": torch.get_rng_state(),
        "torch_mps_rng": (
            torch.mps.get_rng_state() if torch.backends.mps.is_available() else None
        ),
        "config": dataclasses.asdict(config),
        "dev_manifest_sha256": dev_hash,
        "metrics": metrics,
        "warm_origin": warm_origin,
        **source_hashes(),
    }
    numbered = checkpoint_dir / f"step_{step:09d}.pt"
    atomic_torch_save(payload, numbered)
    atomic_torch_save(payload, checkpoint_dir / "latest.pt")
    first = checkpoint_dir / "first_trained.pt"
    if not first.exists():
        atomic_torch_save(payload, first)
    old_checkpoints = sorted(checkpoint_dir.glob("step_*.pt"))
    for old in old_checkpoints[
        : max(0, len(old_checkpoints) - config.keep_checkpoints)
    ]:
        old.unlink()
    fsync_directory(checkpoint_dir)
    return numbered


def load_checkpoint(
    checkpoint: Path,
    *,
    model: ReverseTeacherModel,
    optimizer: torch.optim.Optimizer,
    cache: GroupAnchorCache,
    config: Config,
    dev_hash: str,
    group_size: int,
) -> tuple[int, int, int, dict[str, Any], dict[str, Any] | None]:
    payload = torch.load(
        io.BytesIO(checkpoint.read_bytes()), map_location="cpu", weights_only=False
    )
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("O1C-0137 checkpoint schema mismatch")
    if payload.get("config") != dataclasses.asdict(config):
        raise RuntimeError("O1C-0137 checkpoint config mismatch")
    if payload.get("dev_manifest_sha256") != dev_hash:
        raise RuntimeError("O1C-0137 fixed-dev manifest mismatch")
    if int(payload.get("group_size", -1)) != group_size:
        raise RuntimeError("O1C-0137 group layout mismatch")
    for name, value in source_hashes().items():
        if payload.get(name) != value:
            raise RuntimeError(f"O1C-0137 checkpoint provenance mismatch: {name}")
    model.load_state_dict(payload["model"], strict=True)
    optimizer.load_state_dict(payload["optimizer"])
    cache.load_state_dict(payload["anchor_cache"])
    cache.validate_layout(group_size)
    torch.set_rng_state(payload["torch_cpu_rng"])
    if payload.get("torch_mps_rng") is not None and torch.backends.mps.is_available():
        torch.mps.set_rng_state(payload["torch_mps_rng"])
    return (
        int(payload["step"]),
        int(payload["next_sample_index"]),
        int(payload["processed_examples"]),
        dict(payload.get("metrics", {})),
        payload.get("warm_origin"),
    )


def warm_load_o1c0134(
    checkpoint: Path,
    model: ReverseTeacherModel,
    optimizer: torch.optim.Optimizer,
    config: Config,
) -> dict[str, Any]:
    payload_bytes = checkpoint.read_bytes()
    payload = torch.load(
        io.BytesIO(payload_bytes), map_location="cpu", weights_only=False
    )
    if payload.get("schema_version") != 134:
        raise RuntimeError("warm checkpoint is not O1C-0134 schema 134")
    base_config = payload.get("config", {})
    if (
        int(base_config.get("slot_size", -1)) != config.slot_size
        or int(base_config.get("depth", -1)) != config.depth
    ):
        raise RuntimeError("O1C-0134 warm checkpoint model shape differs")
    expected_source = sha256_path(O1C0134_SOURCE)
    if payload.get("source_sha256") != expected_source:
        raise RuntimeError("O1C-0134 warm checkpoint source provenance differs")
    incompatible = model.load_state_dict(payload["model"], strict=True)
    if incompatible.missing_keys or incompatible.unexpected_keys:
        raise RuntimeError("O1C-0134 model state is not form-compatible")
    optimizer.load_state_dict(payload["optimizer"])
    torch.set_rng_state(payload["torch_cpu_rng"])
    if payload.get("torch_mps_rng") is not None and torch.backends.mps.is_available():
        torch.mps.set_rng_state(payload["torch_mps_rng"])
    return {
        "schema": 134,
        "checkpoint": str(checkpoint.resolve()),
        "checkpoint_sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "step": int(payload["step"]),
        "next_o1c0125_sample_index": int(payload["next_sample_index"]),
        "model_tensors_loaded_exactly": len(payload["model"]),
        "optimizer_loaded": True,
        "source_sha256": expected_source,
    }


def move_optimizer(optimizer: torch.optim.Optimizer, device: torch.device) -> None:
    for state in optimizer.state.values():
        for key, value in state.items():
            if isinstance(value, Tensor):
                state[key] = value.to(device)


def learning_rate(optimizer: torch.optim.Optimizer, config: Config, step: int) -> float:
    warmup = min(1.0, step / max(config.warmup_steps, 1))
    decay = math.sqrt(5000.0 / max(step, 5000))
    value = config.learning_rate * warmup * decay
    for group in optimizer.param_groups:
        group["lr"] = value
    return value


def acquire_lock(output_dir: Path) -> Any:
    output_dir.mkdir(parents=True, exist_ok=True)
    handle = (output_dir / "trainer.lock").open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise RuntimeError("another O1C-0137 trainer owns this directory") from error
    handle.seek(0)
    handle.truncate()
    handle.write(f"{os.getpid()}\n")
    handle.flush()
    os.fsync(handle.fileno())
    return handle


def install_signals() -> None:
    def request_stop(signum: int, _frame: Any) -> None:
        global STOP_REQUESTED
        STOP_REQUESTED = True
        sys.stderr.write(
            f"received signal {signum}; checkpointing after current minibatch\n"
        )
        sys.stderr.flush()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)


def resource_estimate(
    model: nn.Module, config: Config, group_size: int
) -> dict[str, Any]:
    parameters = sum(parameter.numel() for parameter in model.parameters())
    parameter_adam_mib = parameters * 16 / (1024 * 1024)
    one_sequence_mib = (
        config.batch_size * 81 * 16 * config.slot_size * 4 / (1024 * 1024)
    )
    logits_mib = (
        2 * 2 * config.depth * config.batch_size * 81 * 16 * 32 * 4 / (1024 * 1024)
    )
    anchor_rollout_mib = (
        config.anchor_cache_groups * 81 * 16 * config.slot_size * 4 / (1024 * 1024)
    )
    return {
        "trainable_parameters": parameters,
        "o1c0134_state_dict_form_compatible": True,
        "persistent_state_scalars_per_layer": 16 * config.slot_size,
        "persistent_state_independent_of_stream_length": True,
        "group_size": group_size,
        "member_minibatch_size": config.batch_size,
        "anchor_cache_groups": config.anchor_cache_groups,
        "anchor_cache_public_tensor_bytes_max": config.anchor_cache_groups
        * (4 * 32 + 16 * 32 + 8 * 32)
        * 4,
        "parameter_plus_adam_estimate_mib": parameter_adam_mib,
        "one_slot_sequence_mib": one_sequence_mib,
        "stored_teacher_plus_final_logits_mib": logits_mib,
        "anchor_rollout_activation_proxy_mib": anchor_rollout_mib,
        "conservative_peak_training_mib": parameter_adam_mib
        + one_sequence_mib * (18 + 8 * config.depth)
        + logits_mib
        + anchor_rollout_mib * (9 + 4 * config.depth),
    }


def modeled_mps_index_contract() -> dict[str, Any]:
    return {
        "stations_per_rollout": 81,
        "o1c0134_dynamic_role_tensor_allocations": 81,
        "o1c0137_dynamic_role_tensor_allocations": 0,
        "o1c0134_python_role_setitem_operations": 321,
        "o1c0137_python_role_setitem_operations": 0,
        "o1c0134_dynamic_active_word_list_constructions": 160,
        "o1c0137_dynamic_active_word_list_constructions": 0,
        "o1c0134_python_bound_setitem_operations": 80,
        "o1c0137_python_bound_setitem_operations": 0,
        "o1c0134_dynamic_objective_mask_setitem_operations": 81,
        "o1c0137_dynamic_objective_mask_setitem_operations": 0,
        "replacement": "nonpersistent device role/index buffers plus index_select/index_copy",
        "model_state_dict_keys_changed": False,
        "actual_mps_probe_executed": False,
        "reason": "preflight does not contend with the live O1C-0134 MPS job",
    }


def exact_feedback_hook_schema() -> dict[str, Any]:
    """Frozen future event boundary; O1C-0137 does not ingest solver events."""
    return {
        "schema": "o1c0137-exact-contrast-operator-feedback-hook-v1",
        "fields": [
            "event_id",
            "source_experiment",
            "exact_relation_id",
            "operator_or_pivot",
            "width_before",
            "width_after",
            "newly_excluded_keys",
            "derived_square",
            "contrast_pair_ids",
            "artifact_sha256",
        ],
        "runtime_ingestion_enabled": False,
        "reward_primitive_enabled": False,
        "planned_successor": "O1C-0139",
    }


def load_legacy_module() -> Any:
    name = "_o1c0134_for_o1c0137_parity"
    specification = importlib.util.spec_from_file_location(name, O1C0134_SOURCE)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot import {O1C0134_SOURCE}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


def nonzero_gradients(
    loss: Tensor, named_parameters: list[tuple[str, nn.Parameter]]
) -> set[str]:
    gradients = torch.autograd.grad(
        loss,
        [parameter for _, parameter in named_parameters],
        allow_unused=True,
    )
    return {
        name
        for (name, _), gradient in zip(named_parameters, gradients, strict=True)
        if gradient is not None
        and bool(torch.isfinite(gradient).all())
        and float(gradient.abs().sum()) > 0.0
    }


def cpu_self_test(
    binary: Path,
    warm_checkpoint: Path | None,
    temporary_root: Path,
) -> dict[str, Any]:
    torch.manual_seed(0x137)
    batch, header = finite_curriculum(
        binary,
        seed=0x137,
        first_index=0,
        count=2,
        uniform_fraction="0.10",
        batch_records=2,
    )
    verify_batch(batch)
    model = ReverseTeacherModel(slot_size=16, depth=1)
    view = FinalOnlyView(batch.public.clone(), batch.final.clone())
    started = time.perf_counter()
    final = model.final_only_rollout(view)
    fast_seconds = time.perf_counter() - started
    expected_shape = (1, 2, 81, 16, 32)
    if tuple(final.state_logits.shape) != expected_shape:
        raise AssertionError("fast reverse rollout shape differs")
    signature = tuple(inspect.signature(model.final_only_rollout).parameters)
    if signature != ("view",):
        raise AssertionError("final-only API accepts a forbidden argument")
    poisoned_trajectory = 1.0 - batch.trajectory
    poisoned_key = (1.0 - batch.key).detach().clone().requires_grad_(True)
    final_after_poison = model.final_only_rollout(
        FinalOnlyView(batch.public.clone(), batch.final.clone())
    )
    if not torch.equal(final.state_logits, final_after_poison.state_logits):
        raise AssertionError("forbidden labels changed final-only output")
    forbidden = poisoned_trajectory.detach().clone().requires_grad_(True)
    public = batch.public.detach().clone().requires_grad_(True)
    feedforward = batch.final.detach().clone().requires_grad_(True)
    strict = model.final_only_rollout(FinalOnlyView(public, feedforward))
    strict.state_logits[-1, :, 0, 4:12].sum().backward()
    if forbidden.grad is not None or poisoned_key.grad is not None:
        raise AssertionError("final-only path is connected to forbidden labels")
    if public.grad is None or feedforward.grad is None:
        raise AssertionError("final-only public tensors are disconnected")

    cache = GroupAnchorCache(2)
    cache.observe(batch)
    anchor_view, row_positions = anchors_for_batch(
        batch, cache, None, torch.device("cpu")
    )
    member_final = model.final_only_rollout(view)
    anchor_final = model.final_only_rollout(anchor_view)
    member_logits = member_final.state_logits[-1, :, 0, 4:12].reshape(-1, 256)
    anchor_logits = torch.index_select(
        anchor_final.state_logits[-1, :, 0, 4:12].reshape(-1, 256),
        0,
        row_positions,
    )
    families = torch.from_numpy(batch.families.astype(np.int64))
    orientation, consistency, component = contrast_objectives(
        member_logits,
        anchor_logits,
        batch.key,
        batch.anchor_key,
        families,
    )
    shared = [
        (name, parameter)
        for name, parameter in model.named_parameters()
        if name.startswith("reverse_core.")
    ]
    contrast_gradients = nonzero_gradients(orientation + consistency, shared)
    if not contrast_gradients:
        raise AssertionError("contrast objective has no shared-core gradient")
    diagnostics = contrast_diagnostics(
        member_logits,
        anchor_logits,
        batch.key,
        batch.anchor_key,
        families,
        torch.from_numpy(batch.primary_coordinates.astype(np.int64)),
    )
    if diagnostics["single_flip"]["pivot_count"] != 1:
        raise AssertionError("one-bit pivot diagnostics differ")

    family_source, _ = finite_curriculum(
        binary,
        seed=0x137,
        first_index=0,
        count=338,
        uniform_fraction="0.10",
        batch_records=64,
    )
    representatives = slice_batch(family_source, np.asarray([0, 1, 257, 289, 321, 337]))
    representative_cache = GroupAnchorCache(2)
    representative_cache.observe(representatives)
    representative_view = FinalOnlyView(representatives.public, representatives.final)
    representative_anchor_view, representative_rows = anchors_for_batch(
        representatives,
        representative_cache,
        None,
        torch.device("cpu"),
    )
    representative_final = model.final_only_rollout(representative_view)
    representative_anchor = model.final_only_rollout(representative_anchor_view)
    representative_logits = representative_final.state_logits[-1, :, 0, 4:12].reshape(
        -1, 256
    )
    representative_anchor_logits = torch.index_select(
        representative_anchor.state_logits[-1, :, 0, 4:12].reshape(-1, 256),
        0,
        representative_rows,
    )
    representative_diagnostics = contrast_diagnostics(
        representative_logits,
        representative_anchor_logits,
        representatives.key,
        representatives.anchor_key,
        torch.from_numpy(representatives.families.astype(np.int64)),
        torch.from_numpy(representatives.primary_coordinates.astype(np.int64)),
    )
    if any(
        representative_diagnostics[FAMILY_NAMES[family]]["rows"] != 1
        for family in range(1, 6)
    ):
        raise AssertionError("family-separated diagnostics differ")

    training_model = ReverseTeacherModel(slot_size=16, depth=1)
    training_optimizer = torch.optim.AdamW(training_model.parameters(), lr=3e-4)
    training_cache = GroupAnchorCache(2)
    training_metrics = train_step(
        training_model,
        training_optimizer,
        batch,
        training_cache,
        None,
        torch.device("cpu"),
        dataclasses.replace(Config(), slot_size=16, depth=1, batch_size=2),
        processed_examples=0,
        group_size=header.group_size,
    )
    if not all(math.isfinite(value) for value in training_metrics.values()):
        raise AssertionError("complete dense-plus-contrast CPU step is non-finite")

    legacy = load_legacy_module()
    torch.manual_seed(0x134137)
    legacy_model = legacy.ReverseTeacherModel(slot_size=16, depth=1)
    fast_model = ReverseTeacherModel(slot_size=16, depth=1)
    incompatible = fast_model.load_state_dict(legacy_model.state_dict(), strict=True)
    if incompatible.missing_keys or incompatible.unexpected_keys:
        raise AssertionError("legacy/fast state dictionaries differ")
    legacy_view = legacy.FinalOnlyView(batch.public.clone(), batch.final.clone())
    with torch.inference_mode():
        legacy_final = legacy_model.final_only_rollout(legacy_view)
        fast_final = fast_model.final_only_rollout(view)
    maximum_error = float(
        (legacy_final.state_logits - fast_final.state_logits).abs().max().detach()
    )
    if maximum_error > 1e-6:
        raise AssertionError(f"optimized CPU rollout parity error {maximum_error}")
    if tuple(legacy_model.state_dict()) != tuple(fast_model.state_dict()):
        raise AssertionError("optimized model state-dict key order differs")

    def benchmark_rollout(callable_rollout: Any, repeats: int = 5) -> float:
        with torch.inference_mode():
            callable_rollout()
            samples: list[float] = []
            for _ in range(repeats):
                benchmark_started = time.perf_counter()
                callable_rollout()
                samples.append(time.perf_counter() - benchmark_started)
        return statistics.median(samples)

    legacy_seconds = benchmark_rollout(
        lambda: legacy_model.final_only_rollout(legacy_view)
    )
    fast_seconds = benchmark_rollout(lambda: fast_model.final_only_rollout(view))

    warm_result: dict[str, Any] | None = None
    if warm_checkpoint is not None:
        warm_payload = torch.load(
            io.BytesIO(warm_checkpoint.read_bytes()),
            map_location="cpu",
            weights_only=False,
        )
        warm_config = Config(
            slot_size=int(warm_payload["config"]["slot_size"]),
            depth=int(warm_payload["config"]["depth"]),
            batch_size=int(warm_payload["config"]["batch_size"]),
        )
        warm_model = ReverseTeacherModel(warm_config.slot_size, warm_config.depth)
        warm_optimizer = torch.optim.AdamW(
            warm_model.parameters(),
            lr=warm_config.learning_rate,
            betas=(0.9, 0.95),
            weight_decay=warm_config.weight_decay,
            foreach=False,
            fused=False,
        )
        warm_result = warm_load_o1c0134(
            warm_checkpoint, warm_model, warm_optimizer, warm_config
        )
        for name, tensor in warm_payload["model"].items():
            if not torch.equal(warm_model.state_dict()[name], tensor):
                raise AssertionError(f"warm-loaded model tensor differs: {name}")

    resume_config = dataclasses.replace(
        Config(),
        slot_size=16,
        depth=1,
        batch_size=2,
        dev_members_per_family=1,
        keep_checkpoints=1,
    )
    resume_model = ReverseTeacherModel(16, 1)
    resume_optimizer = torch.optim.AdamW(
        resume_model.parameters(), lr=resume_config.learning_rate
    )
    resume_cache = GroupAnchorCache(2)
    resume_cache.observe(batch)
    dev_hash = "self-test-dev"
    output = temporary_root / "resume"
    checkpoint = save_checkpoint(
        output,
        step=7,
        next_sample_index=17,
        processed_examples=17,
        group_size=header.group_size,
        model=resume_model,
        optimizer=resume_optimizer,
        cache=resume_cache,
        config=resume_config,
        dev_hash=dev_hash,
        metrics={"self_test": True},
        warm_origin=warm_result,
    )
    restored_model = ReverseTeacherModel(16, 1)
    restored_optimizer = torch.optim.AdamW(
        restored_model.parameters(), lr=resume_config.learning_rate
    )
    restored_cache = GroupAnchorCache(2)
    loaded = load_checkpoint(
        checkpoint,
        model=restored_model,
        optimizer=restored_optimizer,
        cache=restored_cache,
        config=resume_config,
        dev_hash=dev_hash,
        group_size=header.group_size,
    )
    if loaded[:3] != (7, 17, 17) or restored_cache.groups != (0,):
        raise AssertionError("mid-group checkpoint coordinates differ")
    next_a, _ = finite_curriculum(
        binary,
        seed=0x137,
        first_index=17,
        count=4,
        uniform_fraction="0.10",
        batch_records=4,
    )
    next_b, _ = finite_curriculum(
        binary,
        seed=0x137,
        first_index=17,
        count=4,
        uniform_fraction="0.10",
        batch_records=2,
    )
    if not np.array_equal(next_a.words, next_b.words):
        raise AssertionError("mid-group resumed source bytes differ")
    boundary, _ = finite_curriculum(
        binary,
        seed=0x137,
        first_index=header.group_size - 2,
        count=4,
        uniform_fraction="0.10",
        batch_records=4,
    )
    boundary_cache = GroupAnchorCache(2)
    boundary_cache.observe(boundary)
    boundary_source = ContrastTrajectorySource(
        binary,
        seed=0x137,
        first_index=header.group_size - 2,
        count=4,
        uniform_fraction="0.10",
        reader_batch_records=4,
        producer_batch_records=4,
        threads=1,
        ring_slots=2,
    )
    try:
        anchors_for_batch(
            boundary,
            boundary_cache,
            boundary_source,
            torch.device("cpu"),
        )
        boundary_cache.get(2, boundary_source)
    finally:
        boundary_source.close()
    if len(boundary_cache.groups) != 2 or boundary_cache.groups[-1] != 2:
        raise AssertionError("anchor cache boundary eviction differs")

    schedule_points = {
        group: teacher_forcing_ratio(group * header.group_size, header.group_size)
        for group in (0, 2, 8, 24, 48)
    }
    expected_schedule = {0: 1.0, 2: 1.0, 8: 0.5, 24: 0.15, 48: 0.05}
    if any(
        not math.isclose(schedule_points[group], ratio, abs_tol=1e-12)
        for group, ratio in expected_schedule.items()
    ):
        raise AssertionError("group-indexed teacher schedule differs")
    sampled_schedule = [
        teacher_forcing_ratio(group * header.group_size, header.group_size)
        for group in range(49)
    ]
    if any(left < right for left, right in zip(sampled_schedule, sampled_schedule[1:])):
        raise AssertionError("teacher schedule is not monotone")

    return {
        "cpu_self_test": "passed",
        "final_only_api_parameters": list(signature),
        "final_only_visible_bits": 768,
        "final_only_internal_visible_bits": 0,
        "final_only_poison_invariance": True,
        "final_only_forbidden_gradient_path": False,
        "contrast_shared_core_nonzero_gradient_parameters": len(contrast_gradients),
        "contrast_component_losses": sorted(component),
        "complete_dense_contrast_train_step": "passed",
        "complete_train_step_metrics": sorted(training_metrics),
        "one_bit_pivot_diagnostics": flatten_diagnostics(diagnostics, "cpu"),
        "family_separated_diagnostics": flatten_diagnostics(
            representative_diagnostics, "cpu_family"
        ),
        "legacy_fast_cpu_max_abs_error": maximum_error,
        "legacy_cpu_final_rollout_seconds": legacy_seconds,
        "fast_cpu_final_rollout_seconds": fast_seconds,
        "cpu_timing_ratio_fast_over_legacy": fast_seconds / legacy_seconds,
        "state_dict_keys_exact": True,
        "state_dict_tensors": len(fast_model.state_dict()),
        "warm_load": warm_result,
        "mid_group_resume": {
            "next_sample_index": loaded[1],
            "processed_examples": loaded[2],
            "anchor_cache_groups": list(restored_cache.groups),
            "next_four_records_exact": True,
        },
        "group_boundary_cache": {
            "maximum_groups": boundary_cache.maximum_groups,
            "retained_groups": list(boundary_cache.groups),
            "logical_bytes": boundary_cache.logical_bytes,
            "eviction_passed": True,
        },
        "modeled_mps_index_contract": modeled_mps_index_contract(),
        "exact_feedback_hook": exact_feedback_hook_schema(),
        "teacher_schedule_points": schedule_points,
        "teacher_schedule_monotone": True,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=SCRIPT_DIR / "run")
    parser.add_argument("--max-steps", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=Config.batch_size)
    parser.add_argument("--slot-size", type=int, default=Config.slot_size)
    parser.add_argument("--depth", type=int, default=Config.depth)
    parser.add_argument("--uniform-fraction", type=str, default=Config.uniform_fraction)
    parser.add_argument("--warm-start", type=Path, default=O1C0134_DEFAULT_CHECKPOINT)
    parser.add_argument("--no-warm-start", action="store_true")
    parser.add_argument("--cpu", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = dataclasses.replace(
        Config(),
        batch_size=args.batch_size,
        slot_size=args.slot_size,
        depth=args.depth,
        uniform_fraction=args.uniform_fraction,
    )
    if args.max_steps < 0:
        raise ValueError("max-steps must be nonnegative")
    if not args.cpu and not torch.backends.mps.is_available():
        raise RuntimeError("Apple MPS is unavailable; --cpu is diagnostic only")
    device = torch.device("cpu" if args.cpu else "mps")
    install_signals()
    output_dir = args.output_dir.resolve()
    lock = acquire_lock(output_dir)
    source_digest = sha256_path(CURRICULUM_SOURCE)[:16]
    binary = output_dir / "native" / f"chacha20-contrast-{source_digest}"
    if not binary.is_file():
        compile_curriculum_binary(binary)
    dev, header, dev_cache = fixed_dev_curriculum(binary, config)
    verify_batch(dev)
    dev_hash = manifest_hash(dev, header)
    torch.manual_seed(config.train_seed)
    if device.type == "mps":
        torch.mps.manual_seed(config.train_seed)
    model = ReverseTeacherModel(config.slot_size, config.depth)
    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=config.learning_rate,
        betas=(0.9, 0.95),
        weight_decay=config.weight_decay,
        foreach=False,
        fused=False,
    )
    cache = GroupAnchorCache(config.anchor_cache_groups)
    latest = output_dir / "checkpoints" / "latest.pt"
    step = 0
    next_sample_index = 0
    processed_examples = 0
    latest_metrics: dict[str, Any] = {}
    warm_origin: dict[str, Any] | None = None
    if latest.exists():
        (
            step,
            next_sample_index,
            processed_examples,
            latest_metrics,
            warm_origin,
        ) = load_checkpoint(
            latest,
            model=model,
            optimizer=optimizer,
            cache=cache,
            config=config,
            dev_hash=dev_hash,
            group_size=header.group_size,
        )
    elif not args.no_warm_start:
        warm_origin = warm_load_o1c0134(
            args.warm_start.resolve(), model, optimizer, config
        )
        step = int(warm_origin["step"])
    model.to(device)
    move_optimizer(optimizer, device)
    source = ContrastTrajectorySource(
        binary,
        seed=config.train_seed,
        first_index=next_sample_index,
        count=0,
        uniform_fraction=config.uniform_fraction,
        reader_batch_records=config.batch_size,
        producer_batch_records=config.producer_batch_records,
        threads=config.producer_threads,
        ring_slots=config.producer_ring_slots,
    )
    logger = DurableJSONL(output_dir / "metrics.jsonl")
    baseline = evaluate(model, dev, dev_cache, device)
    logger.write(
        {
            "event": "baseline" if next_sample_index == 0 else "resume_baseline",
            "timestamp": time.time(),
            "pid": os.getpid(),
            "step": step,
            "device": str(device),
            "next_sample_index": next_sample_index,
            "processed_examples": processed_examples,
            "processed_groups": processed_examples / header.group_size,
            "dev_manifest_sha256": dev_hash,
            "group_size": header.group_size,
            "uniform_members": header.uniform_count,
            "warm_origin": warm_origin,
            "inverse_schema": [
                "fixed_constants",
                "counter_nonce",
                "feedforward_final",
            ],
            "key_visible": False,
            "internal_x1_to_x80_visible": False,
            "teacher_schedule": schedule_summary(
                header.group_size, None, processed_examples
            ),
            "resource_estimate": resource_estimate(model, config, header.group_size),
            "modeled_mps_index_contract": modeled_mps_index_contract(),
            "exact_feedback_hook": exact_feedback_hook_schema(),
            **source_hashes(),
            **baseline,
        }
    )
    started = time.perf_counter()
    interval_started = started
    interval_examples = 0
    starting_step = step
    batches_run = 0
    try:
        while not STOP_REQUESTED and (
            args.max_steps == 0 or batches_run < args.max_steps
        ):
            batch = source.next_batch()
            step += 1
            batches_run += 1
            lr = learning_rate(optimizer, config, step)
            latest_metrics = train_step(
                model,
                optimizer,
                batch,
                cache,
                source,
                device,
                config,
                processed_examples,
                header.group_size,
            )
            next_sample_index = int(batch.indices[-1]) + 1
            processed_examples += len(batch.indices)
            interval_examples += len(batch.indices)
            should_eval = step % config.eval_interval == 0
            should_log = step % config.log_interval == 0
            should_checkpoint = step % config.checkpoint_interval == 0
            dev_metrics: dict[str, Any] = {}
            if should_eval:
                dev_metrics = evaluate(model, dev, dev_cache, device)
            if should_log or should_eval:
                now = time.perf_counter()
                rate = interval_examples / max(now - interval_started, 1e-9)
                logger.write(
                    {
                        "event": "train",
                        "timestamp": time.time(),
                        "pid": os.getpid(),
                        "step": step,
                        "device": str(device),
                        "learning_rate": lr,
                        "next_sample_index": next_sample_index,
                        "processed_examples": processed_examples,
                        "processed_groups": processed_examples / header.group_size,
                        "elapsed_seconds": now - started,
                        "examples_per_second": rate,
                        "teacher_schedule_wall": schedule_summary(
                            header.group_size, rate, processed_examples
                        ),
                        "anchor_cache_groups": list(cache.groups),
                        "anchor_cache_logical_bytes": cache.logical_bytes,
                        **latest_metrics,
                        **dev_metrics,
                    }
                )
                interval_started = now
                interval_examples = 0
            if should_checkpoint:
                checkpoint = save_checkpoint(
                    output_dir,
                    step=step,
                    next_sample_index=next_sample_index,
                    processed_examples=processed_examples,
                    group_size=header.group_size,
                    model=model,
                    optimizer=optimizer,
                    cache=cache,
                    config=config,
                    dev_hash=dev_hash,
                    metrics={**latest_metrics, **dev_metrics},
                    warm_origin=warm_origin,
                )
                logger.write(
                    {
                        "event": "checkpoint",
                        "timestamp": time.time(),
                        "pid": os.getpid(),
                        "step": step,
                        "path": str(checkpoint),
                        "next_sample_index": next_sample_index,
                        "processed_examples": processed_examples,
                    }
                )
    finally:
        source.close()
        if batches_run > 0:
            final_dev = evaluate(model, dev, dev_cache, device)
            checkpoint = save_checkpoint(
                output_dir,
                step=step,
                next_sample_index=next_sample_index,
                processed_examples=processed_examples,
                group_size=header.group_size,
                model=model,
                optimizer=optimizer,
                cache=cache,
                config=config,
                dev_hash=dev_hash,
                metrics={**latest_metrics, **final_dev},
                warm_origin=warm_origin,
            )
            logger.write(
                {
                    "event": "shutdown",
                    "timestamp": time.time(),
                    "pid": os.getpid(),
                    "step": step,
                    "path": str(checkpoint),
                    "next_sample_index": next_sample_index,
                    "processed_examples": processed_examples,
                    **final_dev,
                }
            )
        logger.close()
        lock.close()
    if args.max_steps and step != starting_step + args.max_steps:
        raise RuntimeError("bounded run ended before its requested minibatches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
