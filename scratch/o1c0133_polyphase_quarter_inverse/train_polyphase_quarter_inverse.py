#!/usr/bin/env python3
"""O1C0133 structured 80-station ChaCha20 inverse conveyor.

Exact trajectories come from the validated O1C0125 quarter-round stream.  The
model preserves sixteen word slots across all 80 quarter-round operators and
uses float real/imaginary channel pairs for key-, operator-, and phase-
conditioned binding.  Its inverse schema contains only fixed constants, public
counter/nonce, and the standard feed-forward output.
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import hashlib
import importlib.util
import io
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import torch
from torch import Tensor, nn
import torch.nn.functional as F


SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[1]
STREAM_DIR = SCRIPT_DIR.parent / "o1c0125_trajectory_stream"
STREAM_BINARY = STREAM_DIR / "chacha20_trajectory_stream"
READER_SOURCE = STREAM_DIR / "trajectory_reader.py"
SCHEMA_VERSION = 133
TRAIN_SEED = 0x4F31432D30313333
DEV_SEED = 0x44334330313333
STOP_REQUESTED = False
CONSTANT_WORDS = np.array(
    [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574], dtype=np.uint32
)
QUARTER_LANES: tuple[tuple[int, int, int, int], ...] = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)


def load_reader() -> Any:
    if not STREAM_BINARY.is_file() or not os.access(STREAM_BINARY, os.X_OK):
        raise RuntimeError(f"validated O1C0125 binary is unavailable: {STREAM_BINARY}")
    if not READER_SOURCE.is_file():
        raise RuntimeError(f"validated O1C0125 reader is unavailable: {READER_SOURCE}")
    name = "_o1c0125_reader_for_o1c0133"
    specification = importlib.util.spec_from_file_location(name, READER_SOURCE)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot import {READER_SOURCE}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


reader = load_reader()


@dataclass(frozen=True)
class Config:
    train_seed: int = TRAIN_SEED
    dev_seed: int = DEV_SEED
    dev_size: int = 256
    batch_size: int = 32
    slot_size: int = 96
    depth: int = 2
    learning_rate: float = 3e-4
    warmup_steps: int = 100
    weight_decay: float = 1e-2
    active_word_boost: float = 3.0
    next_weight: float = 1.0
    delta_weight: float = 0.5
    inverse_weight: float = 2.0
    log_interval: int = 20
    eval_interval: int = 20
    checkpoint_interval: int = 50
    keep_checkpoints: int = 3
    producer_threads: int = 8
    producer_ring_slots: int = 16
    producer_batch_records: int = 64


@dataclass
class QuarterBatch:
    indices: np.ndarray       # [B] uint64
    trajectory: Tensor        # [B,82,16,32], x0..x80 plus feed-forward
    public: Tensor            # [B,4,32], counter and nonce words
    final: Tensor             # [B,16,32], standard feed-forward block
    key: Tensor               # [B,8,32]
    words: np.ndarray         # [B,82,16] uint32, diagnostics only


@dataclass(frozen=True)
class FinalOnlyView:
    public_counter_nonce: Tensor  # [B,4,32]
    feedforward_final: Tensor     # [B,16,32]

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


def words_to_bits(words: np.ndarray) -> np.ndarray:
    words = words.astype(np.uint32, copy=False)
    shifts = np.arange(32, dtype=np.uint32)
    return ((words[..., None] >> shifts) & np.uint32(1)).astype(np.float32)


def key_bytes_to_bits(key: np.ndarray) -> np.ndarray:
    bits = np.unpackbits(key, axis=-1, bitorder="little").astype(np.float32)
    return bits.reshape(key.shape[0], 8, 32)


def raw_to_batch(raw: np.ndarray, header: Any) -> QuarterBatch:
    arrays = reader.learner_arrays(raw, header)
    states = arrays["states"].astype(np.uint32, copy=False)
    final = arrays["feedforward"].astype(np.uint32, copy=False)
    words = np.concatenate((states, final[:, None, :]), axis=1)
    key_bits = key_bytes_to_bits(arrays["key"])
    state_key_bits = words_to_bits(states[:, 0, 4:12])
    if not np.array_equal(key_bits, state_key_bits):
        raise AssertionError("O1C0125 key bytes and x0 key words disagree")
    return QuarterBatch(
        indices=np.array(arrays["sample_index"], copy=True),
        trajectory=torch.from_numpy(words_to_bits(words)),
        public=torch.from_numpy(words_to_bits(states[:, 0, 12:16])),
        final=torch.from_numpy(words_to_bits(final)),
        key=torch.from_numpy(key_bits),
        words=words,
    )


def concatenate_batches(batches: list[QuarterBatch]) -> QuarterBatch:
    return QuarterBatch(
        indices=np.concatenate([batch.indices for batch in batches]),
        trajectory=torch.cat([batch.trajectory for batch in batches], dim=0),
        public=torch.cat([batch.public for batch in batches], dim=0),
        final=torch.cat([batch.final for batch in batches], dim=0),
        key=torch.cat([batch.key for batch in batches], dim=0),
        words=np.concatenate([batch.words for batch in batches], axis=0),
    )


class QuarterTrajectorySource:
    """Bounded-pipe consumer for the deterministic O1C0125 producer."""

    def __init__(
        self,
        *,
        seed: int,
        first_index: int,
        count: int,
        reader_batch_records: int,
        producer_batch_records: int,
        threads: int,
        ring_slots: int,
    ) -> None:
        self.seed = seed
        self.first_index = first_index
        self.count = count
        self.batch_records = reader_batch_records
        command = [
            str(STREAM_BINARY),
            "--count",
            str(count),
            "--first-index",
            str(first_index),
            "--seed",
            hex(seed),
            "--threads",
            str(threads),
            "--ring-slots",
            str(ring_slots),
            "--batch-records",
            str(producer_batch_records),
            "--granularity",
            "quarter",
            "--encoding",
            "delta",
            "--quiet",
        ]
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            bufsize=0,
            start_new_session=True,
        )
        if self.process.stdout is None:
            raise RuntimeError("O1C0125 producer stdout pipe was not created")
        self.header = reader.read_header(self.process.stdout)
        expected_count = reader.UNBOUNDED_COUNT if count == 0 else count
        if (
            self.header.granularity_name != "quarter"
            or self.header.encoding_name != "delta"
            or self.header.checkpoint_count != 80
            or self.header.record_bytes != 5304
            or self.header.first_index != first_index
            or self.header.sample_count != expected_count
            or self.header.seed != seed
        ):
            self.close()
            raise RuntimeError("O1C0125 producer header does not match O1C0133 contract")
        self.iterator = reader.iter_numpy_batches(
            self.process.stdout, self.header, batch_records=reader_batch_records
        )

    def next_batch(self) -> QuarterBatch:
        try:
            raw = next(self.iterator)
        except StopIteration as error:
            status = self.process.poll()
            raise RuntimeError(f"O1C0125 stream ended unexpectedly, status={status}") from error
        return raw_to_batch(raw, self.header)

    def close(self) -> None:
        stdout = getattr(self.process, "stdout", None)
        if stdout is not None and not stdout.closed:
            stdout.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2.0)


def finite_dataset(seed: int, count: int, batch_records: int = 64) -> QuarterBatch:
    source = QuarterTrajectorySource(
        seed=seed,
        first_index=0,
        count=count,
        reader_batch_records=min(batch_records, count),
        producer_batch_records=min(batch_records, count),
        threads=2,
        ring_slots=4,
    )
    batches: list[QuarterBatch] = []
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
        raise AssertionError("finite O1C0125 dataset has the wrong row count")
    return dataset


def verify_batch(batch: QuarterBatch) -> None:
    words = batch.words
    if words.shape[1:] != (82, 16):
        raise AssertionError("quarter trajectory is not x0..x80 plus feed-forward")
    recovered_initial = (words[:, 81] - words[:, 80]).astype(np.uint32, copy=False)
    if not np.array_equal(recovered_initial, words[:, 0]):
        raise AssertionError("feed-forward/x80 sentinel failed")
    for station in range(80):
        active = set(QUARTER_LANES[station % 8])
        inactive = [word for word in range(16) if word not in active]
        if not np.array_equal(
            words[:, station, inactive], words[:, station + 1, inactive]
        ):
            raise AssertionError(f"inactive word changed at quarter station {station}")


def inverse_visibility_template() -> Tensor:
    visible = torch.zeros(82, 16, 32, dtype=torch.float32)
    visible[0, 0:4, :] = 1.0
    visible[0, 12:16, :] = 1.0
    visible[81, :, :] = 1.0
    if int(visible[0, 4:12].sum()) != 0:
        raise AssertionError("inverse schema exposes x0 key")
    if int(visible[1:81].sum()) != 0:
        raise AssertionError("inverse schema exposes internal x1..x80 stations")
    if int(visible[80].sum()) != 0:
        raise AssertionError("inverse schema exposes forbidden x80")
    if int(visible.sum()) != 768:
        raise AssertionError("inverse visibility must contain exactly 768 bits")
    return visible


def operation_metadata(direction: str) -> tuple[list[int], list[int], list[tuple[int, ...]], Tensor]:
    operations: list[int] = []
    rounds: list[int] = []
    active: list[tuple[int, ...]] = []
    roles = torch.zeros(82, 16, dtype=torch.long)
    for station in range(82):
        if direction == "forward":
            if station < 80:
                operation = station % 8
                round_index = station // 8
                lanes = QUARTER_LANES[operation]
            elif station == 80:
                operation = 8
                round_index = 10
                lanes = tuple(range(16))
            else:
                operation = 9
                round_index = 10
                lanes = ()
        elif direction == "reverse":
            if station == 0:
                operation = 9
                round_index = 0
                lanes = ()
            elif station <= 80:
                operation = (station - 1) % 8
                round_index = (station - 1) // 8
                lanes = QUARTER_LANES[operation]
            else:
                operation = 8
                round_index = 10
                lanes = tuple(range(16))
        else:
            raise ValueError(direction)
        operations.append(operation)
        rounds.append(round_index)
        active.append(tuple(lanes))
        if len(lanes) == 4:
            for role, word in enumerate(lanes, start=1):
                roles[station, word] = role
        elif len(lanes) == 16:
            roles[station, :] = 5
    return operations, rounds, active, roles


class ComplexPairPolyphaseBinding(nn.Module):
    """MPS-safe real-valued implementation of complex phase binding."""

    def __init__(self, slot_size: int) -> None:
        super().__init__()
        if slot_size % 2:
            raise ValueError("slot size must be even for complex-pair binding")
        pairs = slot_size // 2
        self.slot_size = slot_size
        self.pairs = pairs
        self.operation_phase = nn.Parameter(torch.randn(10, pairs) * 0.03)
        self.round_phase = nn.Parameter(torch.randn(11, pairs) * 0.03)
        self.role_phase = nn.Parameter(torch.randn(10, 4, pairs) * 0.02)
        self.key_phase = nn.Linear(slot_size, pairs)
        self.lane_mix = nn.Parameter(torch.eye(4).repeat(10, 1, 1))
        self.binding_logit = nn.Parameter(torch.full((10, pairs), -1.0))

    def forward(
        self,
        slots: Tensor,
        operation: int,
        round_index: int,
        active_words: tuple[int, ...],
    ) -> Tensor:
        bound = torch.zeros_like(slots)
        if operation == 9 or not active_words:
            return bound
        key_context = slots[:, 4:12].mean(dim=1)
        context_phase = 0.25 * torch.tanh(self.key_phase(key_context))
        common_phase = (
            self.operation_phase[operation]
            + self.round_phase[round_index]
            + context_phase
        )
        scale = torch.sigmoid(self.binding_logit[operation])

        if len(active_words) == 4:
            active = slots[:, list(active_words)]
            weights = torch.softmax(self.lane_mix[operation], dim=-1)
            mixed = torch.matmul(weights.unsqueeze(0), active)
            phase = common_phase[:, None, :] + self.role_phase[operation][None, :, :]
            paired = mixed.reshape(mixed.shape[0], 4, self.pairs, 2)
            real, imag = paired[..., 0], paired[..., 1]
            cosine, sine = torch.cos(phase), torch.sin(phase)
            rotated = torch.stack(
                (real * cosine - imag * sine, real * sine + imag * cosine), dim=-1
            ).reshape_as(mixed)
            bound[:, list(active_words)] = rotated * scale.repeat_interleave(2)[None, None, :]
            return bound

        # Feed-forward is word-parallel; phase-bind each word to its own slot.
        paired = slots.reshape(slots.shape[0], 16, self.pairs, 2)
        phase = common_phase[:, None, :]
        real, imag = paired[..., 0], paired[..., 1]
        cosine, sine = torch.cos(phase), torch.sin(phase)
        rotated = torch.stack(
            (real * cosine - imag * sine, real * sine + imag * cosine), dim=-1
        ).reshape_as(slots)
        return rotated * scale.repeat_interleave(2)[None, None, :]


class StructuredGSSMLayer(nn.Module):
    def __init__(self, slot_size: int) -> None:
        super().__init__()
        self.slot_size = slot_size
        self.norm = nn.LayerNorm(slot_size)
        self.role_embedding = nn.Embedding(6, slot_size)
        self.binding = ComplexPairPolyphaseBinding(slot_size)
        self.value = nn.Linear(slot_size, slot_size)
        self.gate = nn.Linear(slot_size, slot_size)
        self.output = nn.Linear(slot_size, slot_size)
        self.persistence_logit = nn.Parameter(torch.full((16, slot_size), 1.5))

    def forward(
        self,
        sequence: Tensor,
        *,
        reverse: bool,
        operations: list[int],
        rounds: list[int],
        active_words: list[tuple[int, ...]],
        roles: Tensor,
    ) -> Tensor:
        length = sequence.shape[1]
        order: Iterable[int] = range(length - 1, -1, -1) if reverse else range(length)
        hidden = torch.zeros(
            sequence.shape[0], 16, self.slot_size,
            device=sequence.device, dtype=sequence.dtype,
        )
        persistence = torch.sigmoid(self.persistence_logit).unsqueeze(0)
        outputs: list[Tensor | None] = [None] * length
        for station in order:
            token = self.norm(sequence[:, station])
            binding = self.binding(
                token + hidden,
                operations[station],
                rounds[station],
                active_words[station],
            )
            role = self.role_embedding(roles[station].to(sequence.device)).unsqueeze(0)
            conditioned = token + binding + role
            value = torch.tanh(self.value(conditioned))
            gate = torch.sigmoid(self.gate(conditioned))
            retain = persistence + (1.0 - persistence) * (1.0 - gate)
            hidden = retain * hidden + (1.0 - persistence) * gate * value
            outputs[station] = sequence[:, station] + self.output(hidden)
        return torch.stack([item for item in outputs if item is not None], dim=1)


class StructuredGSSM(nn.Module):
    def __init__(self, slot_size: int, depth: int, direction: str) -> None:
        super().__init__()
        self.direction = direction
        self.layers = nn.ModuleList(
            StructuredGSSMLayer(slot_size) for _ in range(depth)
        )
        operations, rounds, active, roles = operation_metadata(direction)
        self.operations = operations
        self.rounds = rounds
        self.active_words = active
        self.register_buffer("roles", roles, persistent=False)

    def forward(self, sequence: Tensor) -> Tensor:
        reverse = self.direction == "reverse"
        output = sequence
        for layer in self.layers:
            output = layer(
                output,
                reverse=reverse,
                operations=self.operations,
                rounds=self.rounds,
                active_words=self.active_words,
                roles=self.roles,
            )
        return output


class PolyphaseQuarterInverse(nn.Module):
    def __init__(self, slot_size: int, depth: int) -> None:
        super().__init__()
        if slot_size % 2:
            raise ValueError("slot size must be even")
        self.slot_size = slot_size
        self.word_encoder = nn.Sequential(
            nn.Linear(64, 2 * slot_size),
            nn.GELU(),
            nn.Linear(2 * slot_size, slot_size),
        )
        self.word_embedding = nn.Parameter(torch.randn(16, slot_size) * 0.02)
        self.station_embedding = nn.Parameter(torch.randn(82, slot_size) * 0.02)
        self.forward_gssm = StructuredGSSM(slot_size, depth, "forward")
        self.reverse_gssm = StructuredGSSM(slot_size, depth, "reverse")
        self.next_head = nn.Sequential(
            nn.LayerNorm(slot_size), nn.Linear(slot_size, 2 * slot_size),
            nn.GELU(), nn.Linear(2 * slot_size, 32),
        )
        self.delta_head = nn.Sequential(
            nn.LayerNorm(slot_size), nn.Linear(slot_size, 2 * slot_size),
            nn.GELU(), nn.Linear(2 * slot_size, 32),
        )
        self.inverse_head = nn.Sequential(
            nn.LayerNorm(slot_size), nn.Linear(slot_size, 2 * slot_size),
            nn.GELU(), nn.Linear(2 * slot_size, 32),
        )
        self.register_buffer(
            "_constant_bits",
            torch.from_numpy(words_to_bits(CONSTANT_WORDS)),
            persistent=False,
        )
        self.register_buffer(
            "_inverse_visible", inverse_visibility_template(), persistent=False
        )

    def encode(self, values: Tensor, visible: Tensor) -> Tensor:
        if values.shape != visible.shape or tuple(values.shape[1:]) != (82, 16, 32):
            raise ValueError("structured trajectory must be [B,82,16,32]")
        observed = (2.0 * values - 1.0) * visible
        features = torch.cat((observed, visible), dim=-1)
        encoded = self.word_encoder(features)
        return (
            encoded
            + self.word_embedding[None, None, :, :]
            + self.station_embedding[None, :, None, :]
        )

    def forward_logits(self, trajectory: Tensor) -> tuple[Tensor, Tensor]:
        visible = torch.ones_like(trajectory)
        states = self.forward_gssm(self.encode(trajectory, visible))
        current_logit = (2.0 * trajectory[:, :-1] - 1.0) * 2.0
        next_logits = current_logit + self.next_head(states[:, :-1])
        delta_logits = self.delta_head(states[:, :-1])
        return next_logits, delta_logits

    def build_inverse_sequence(self, view: FinalOnlyView) -> tuple[Tensor, Tensor]:
        view.validate()
        batch = view.public_counter_nonce.shape[0]
        device = view.feedforward_final.device
        dtype = view.feedforward_final.dtype
        values = torch.zeros(batch, 82, 16, 32, device=device, dtype=dtype)
        values[:, 0, 0:4] = self._constant_bits.to(device=device, dtype=dtype)
        values[:, 0, 12:16] = view.public_counter_nonce
        values[:, 81] = view.feedforward_final
        visible = self._inverse_visible.to(device=device, dtype=dtype)
        return values, visible.unsqueeze(0).expand(batch, -1, -1, -1)

    def inverse_key_logits(self, view: FinalOnlyView) -> Tensor:
        values, visible = self.build_inverse_sequence(view)
        reverse_states = self.reverse_gssm(self.encode(values, visible))
        return self.inverse_head(reverse_states[:, 0, 4:12])


def active_transition_mask(device: torch.device, dtype: torch.dtype) -> Tensor:
    mask = torch.zeros(81, 16, 1, device=device, dtype=dtype)
    for station in range(80):
        mask[station, list(QUARTER_LANES[station % 8]), 0] = 1.0
    mask[80, :, 0] = 1.0
    return mask


def weighted_bce(logits: Tensor, target: Tensor, weights: Tensor) -> Tensor:
    loss = F.binary_cross_entropy_with_logits(logits, target, reduction="none")
    expanded = weights.expand_as(loss)
    return (loss * expanded).sum() / expanded.sum()


def train_step(
    model: PolyphaseQuarterInverse,
    optimizer: torch.optim.Optimizer,
    batch: QuarterBatch,
    device: torch.device,
    config: Config,
) -> dict[str, float]:
    model.train()
    trajectory = batch.trajectory.to(device, non_blocking=True)
    public = batch.public.to(device, non_blocking=True)
    final = batch.final.to(device, non_blocking=True)
    key = batch.key.to(device, non_blocking=True)
    next_logits, delta_logits = model.forward_logits(trajectory)
    inverse_logits = model.inverse_key_logits(
        FinalOnlyView(public_counter_nonce=public, feedforward_final=final)
    )
    next_target = trajectory[:, 1:]
    delta_target = (trajectory[:, 1:] != trajectory[:, :-1]).to(trajectory.dtype)
    active = active_transition_mask(device, trajectory.dtype)
    weights = 1.0 + config.active_word_boost * active
    next_loss = weighted_bce(next_logits, next_target, weights)
    delta_loss = weighted_bce(delta_logits, delta_target, weights)
    active_next_loss = weighted_bce(next_logits, next_target, active)
    active_delta_loss = weighted_bce(delta_logits, delta_target, active)
    inverse_loss = F.binary_cross_entropy_with_logits(inverse_logits, key)
    total = (
        config.next_weight * next_loss
        + config.delta_weight * delta_loss
        + config.inverse_weight * inverse_loss
    )
    optimizer.zero_grad(set_to_none=True)
    total.backward()
    grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
    optimizer.step()
    return {
        "loss": float(total.detach().cpu()),
        "next_bce_weighted": float(next_loss.detach().cpu()),
        "delta_bce_weighted": float(delta_loss.detach().cpu()),
        "active_next_bce": float(active_next_loss.detach().cpu()),
        "active_delta_bce": float(active_delta_loss.detach().cpu()),
        "inverse_key_bce_256": float(inverse_loss.detach().cpu()),
        "grad_norm": float(grad_norm.detach().cpu()),
    }


@torch.inference_mode()
def evaluate(
    model: PolyphaseQuarterInverse,
    dev: QuarterBatch,
    device: torch.device,
    chunk_size: int = 32,
) -> dict[str, float | int]:
    model.eval()
    totals = {
        "inverse_loss": 0.0, "key_bits": 0, "correct_bits": 0,
        "exact_keys": 0, "exact_bytes": 0, "keys": 0,
        "next_loss": 0.0, "delta_loss": 0.0, "weighted_bits": 0.0,
        "active_next_loss": 0.0, "active_delta_loss": 0.0, "active_bits": 0.0,
    }
    for start in range(0, len(dev.indices), chunk_size):
        stop = min(start + chunk_size, len(dev.indices))
        trajectory = dev.trajectory[start:stop].to(device)
        public = dev.public[start:stop].to(device)
        final = dev.final[start:stop].to(device)
        key = dev.key[start:stop].to(device)
        inverse_logits = model.inverse_key_logits(
            FinalOnlyView(public_counter_nonce=public, feedforward_final=final)
        )
        element_inverse = F.binary_cross_entropy_with_logits(
            inverse_logits, key, reduction="none"
        )
        predicted = inverse_logits >= 0.0
        truth = key >= 0.5
        correct = predicted == truth
        totals["inverse_loss"] += float(element_inverse.sum().cpu())
        totals["key_bits"] += key.numel()
        totals["correct_bits"] += int(correct.sum().cpu())
        totals["exact_keys"] += int(correct.reshape(-1, 256).all(dim=1).sum().cpu())
        totals["exact_bytes"] += int(correct.reshape(-1, 32, 8).all(dim=2).sum().cpu())
        totals["keys"] += key.shape[0]

        next_logits, delta_logits = model.forward_logits(trajectory)
        next_target = trajectory[:, 1:]
        delta_target = (trajectory[:, 1:] != trajectory[:, :-1]).to(trajectory.dtype)
        active = active_transition_mask(device, trajectory.dtype)
        weights = 1.0 + 3.0 * active
        next_element = F.binary_cross_entropy_with_logits(
            next_logits, next_target, reduction="none"
        )
        delta_element = F.binary_cross_entropy_with_logits(
            delta_logits, delta_target, reduction="none"
        )
        expanded_weight = weights.expand_as(next_element)
        expanded_active = active.expand_as(next_element)
        totals["next_loss"] += float((next_element * expanded_weight).sum().cpu())
        totals["delta_loss"] += float((delta_element * expanded_weight).sum().cpu())
        totals["weighted_bits"] += float(expanded_weight.sum().cpu())
        totals["active_next_loss"] += float((next_element * expanded_active).sum().cpu())
        totals["active_delta_loss"] += float((delta_element * expanded_active).sum().cpu())
        totals["active_bits"] += float(expanded_active.sum().cpu())
    return {
        "dev_inverse_bce_256": totals["inverse_loss"] / totals["key_bits"],
        "dev_inverse_bit_accuracy": totals["correct_bits"] / totals["key_bits"],
        "dev_inverse_exact_keys": totals["exact_keys"],
        "dev_inverse_exact_rate": totals["exact_keys"] / totals["keys"],
        "dev_inverse_byte_accuracy": totals["exact_bytes"] / (totals["keys"] * 32),
        "dev_keys": totals["keys"],
        "dev_next_bce_weighted": totals["next_loss"] / totals["weighted_bits"],
        "dev_delta_bce_weighted": totals["delta_loss"] / totals["weighted_bits"],
        "dev_active_next_bce": totals["active_next_loss"] / totals["active_bits"],
        "dev_active_delta_bce": totals["active_delta_loss"] / totals["active_bits"],
        "inverse_visible_bits": 768,
        "inverse_internal_visible_bits": 0,
        "forbidden_x80_subtraction_exact_rate": 1.0,
    }


def manifest_hash(batch: QuarterBatch) -> str:
    digest = hashlib.sha256()
    digest.update(batch.indices.tobytes(order="C"))
    digest.update(batch.words.tobytes(order="C"))
    digest.update(batch.key.numpy().tobytes(order="C"))
    digest.update(b"O1C0133-fixed-dev-quarter-v1")
    return digest.hexdigest()


class DurableJSONL:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = path.open("a", encoding="utf-8", buffering=1)

    def write(self, record: dict[str, Any]) -> None:
        self.handle.write(
            json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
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
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            torch.save(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        fsync_directory(destination.parent)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def save_checkpoint(
    output_dir: Path,
    step: int,
    next_sample_index: int,
    model: nn.Module,
    optimizer: torch.optim.Optimizer,
    config: Config,
    dev_hash: str,
    metrics: dict[str, Any],
) -> Path:
    checkpoint_dir = output_dir / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "step": step,
        "next_sample_index": next_sample_index,
        "model": model.state_dict(),
        "optimizer": optimizer.state_dict(),
        "torch_cpu_rng": torch.get_rng_state(),
        "torch_mps_rng": torch.mps.get_rng_state()
        if torch.backends.mps.is_available()
        else None,
        "config": dataclasses.asdict(config),
        "dev_manifest_sha256": dev_hash,
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "stream_binary_sha256": hashlib.sha256(STREAM_BINARY.read_bytes()).hexdigest(),
        "reader_sha256": hashlib.sha256(READER_SOURCE.read_bytes()).hexdigest(),
        "metrics": metrics,
    }
    numbered = checkpoint_dir / f"step_{step:09d}.pt"
    atomic_torch_save(payload, numbered)
    atomic_torch_save(payload, checkpoint_dir / "latest.pt")
    first = checkpoint_dir / "first_trained.pt"
    if not first.exists():
        atomic_torch_save(payload, first)
    numbered_files = sorted(checkpoint_dir.glob("step_*.pt"))
    for old in numbered_files[: -config.keep_checkpoints]:
        old.unlink()
    fsync_directory(checkpoint_dir)
    return numbered


def load_checkpoint(
    checkpoint: Path,
    model: nn.Module,
    optimizer: torch.optim.Optimizer,
    config: Config,
    dev_hash: str,
) -> tuple[int, int, dict[str, Any]]:
    checkpoint_bytes = checkpoint.read_bytes()
    payload = torch.load(io.BytesIO(checkpoint_bytes), map_location="cpu", weights_only=False)
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("O1C0133 checkpoint schema mismatch")
    if payload.get("config") != dataclasses.asdict(config):
        raise RuntimeError("O1C0133 checkpoint config mismatch")
    if payload.get("dev_manifest_sha256") != dev_hash:
        raise RuntimeError("O1C0133 fixed-dev manifest mismatch")
    model.load_state_dict(payload["model"], strict=True)
    optimizer.load_state_dict(payload["optimizer"])
    torch.set_rng_state(payload["torch_cpu_rng"])
    if payload.get("torch_mps_rng") is not None and torch.backends.mps.is_available():
        torch.mps.set_rng_state(payload["torch_mps_rng"])
    return (
        int(payload["step"]),
        int(payload["next_sample_index"]),
        dict(payload.get("metrics", {})),
    )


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
        raise RuntimeError("another O1C0133 trainer owns this output directory") from error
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
        sys.stderr.write(f"received signal {signum}; checkpointing after current step\n")
        sys.stderr.flush()
    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)


def resource_estimate(model: nn.Module, config: Config) -> dict[str, Any]:
    parameters = sum(parameter.numel() for parameter in model.parameters())
    parameter_optimizer_mib = parameters * 16 / (1024 * 1024)
    one_sequence_mib = (
        config.batch_size * 82 * 16 * config.slot_size * 4 / (1024 * 1024)
    )
    conservative_activation_mib = one_sequence_mib * (8 + 5 * config.depth)
    return {
        "trainable_parameters": parameters,
        "persistent_state_scalars_per_layer": 16 * config.slot_size,
        "flat_o1c0129_state_scalars": 160,
        "state_capacity_multiple_vs_o1c0129": (16 * config.slot_size) / 160,
        "parameter_plus_adam_estimate_mib": parameter_optimizer_mib,
        "one_sequence_tensor_mib": one_sequence_mib,
        "conservative_peak_training_mib": parameter_optimizer_mib
        + conservative_activation_mib,
        "recommended_batch_size": config.batch_size,
    }


def self_test() -> dict[str, Any]:
    batch = finite_dataset(seed=0x133, count=4, batch_records=4)
    verify_batch(batch)
    model = PolyphaseQuarterInverse(slot_size=32, depth=1)
    next_logits, delta_logits = model.forward_logits(batch.trajectory)
    inverse_values, inverse_visible = model.build_inverse_sequence(
        FinalOnlyView(
            public_counter_nonce=batch.public,
            feedforward_final=batch.final,
        )
    )
    inverse_logits = model.inverse_key_logits(
        FinalOnlyView(
            public_counter_nonce=batch.public,
            feedforward_final=batch.final,
        )
    )
    if next_logits.shape != (4, 81, 16, 32) or delta_logits.shape != next_logits.shape:
        raise AssertionError("forward/delta self-test shape failed")
    if inverse_logits.shape != (4, 8, 32):
        raise AssertionError("inverse self-test shape failed")
    if int(inverse_visible[:, 0, 4:12].sum()) != 0:
        raise AssertionError("inverse self-test exposes key")
    if int(inverse_visible[:, 1:81].sum()) != 0:
        raise AssertionError("inverse self-test exposes internal stations")
    if not torch.equal(
        inverse_values[:, 1:81], torch.zeros_like(inverse_values[:, 1:81])
    ):
        raise AssertionError("internal values entered inverse path")
    loss = (
        F.binary_cross_entropy_with_logits(next_logits, batch.trajectory[:, 1:])
        + F.binary_cross_entropy_with_logits(
            delta_logits,
            (batch.trajectory[:, 1:] != batch.trajectory[:, :-1]).float(),
        )
        + F.binary_cross_entropy_with_logits(inverse_logits, batch.key)
    )
    loss.backward()
    if not all(
        parameter.grad is None or bool(torch.isfinite(parameter.grad).all())
        for parameter in model.parameters()
    ):
        raise AssertionError("non-finite gradient in CPU self-test")
    default_model = PolyphaseQuarterInverse(Config.slot_size, Config.depth)
    estimate = resource_estimate(default_model, Config())
    return {
        "self_test": "passed",
        "device": "cpu",
        "stream_header": {
            "granularity": "quarter", "encoding": "delta",
            "checkpoints": 80, "record_bytes": 5304,
        },
        "trajectory_shape": list(batch.trajectory.shape),
        "forward_logits_shape": list(next_logits.shape),
        "inverse_logits_shape": list(inverse_logits.shape),
        "inverse_visible_bits_per_sample": int(inverse_visible[0].sum()),
        "inverse_internal_visible_bits": int(inverse_visible[0, 1:81].sum()),
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "stream_binary_sha256": hashlib.sha256(STREAM_BINARY.read_bytes()).hexdigest(),
        "reader_sha256": hashlib.sha256(READER_SOURCE.read_bytes()).hexdigest(),
        "resource_estimate": estimate,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=SCRIPT_DIR / "run")
    parser.add_argument("--max-steps", type=int, default=0, help="0 runs continuously")
    parser.add_argument("--batch-size", type=int, default=Config.batch_size)
    parser.add_argument("--dev-size", type=int, default=Config.dev_size)
    parser.add_argument("--slot-size", type=int, default=Config.slot_size)
    parser.add_argument("--depth", type=int, default=Config.depth)
    parser.add_argument("--log-interval", type=int, default=Config.log_interval)
    parser.add_argument("--eval-interval", type=int, default=Config.eval_interval)
    parser.add_argument("--checkpoint-interval", type=int, default=Config.checkpoint_interval)
    parser.add_argument("--cpu", action="store_true", help="diagnostic only")
    parser.add_argument("--self-test-only", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = dataclasses.replace(
        Config(), batch_size=args.batch_size, dev_size=args.dev_size,
        slot_size=args.slot_size, depth=args.depth,
        log_interval=args.log_interval, eval_interval=args.eval_interval,
        checkpoint_interval=args.checkpoint_interval,
    )
    if max(config.log_interval, config.eval_interval, config.checkpoint_interval) > 100:
        raise ValueError("logging/eval/checkpoint intervals must each be <=100")
    if args.self_test_only:
        print(json.dumps(self_test(), sort_keys=True, indent=2))
        return 0
    if not args.cpu and not torch.backends.mps.is_available():
        raise RuntimeError("Apple MPS is unavailable; --cpu is diagnostic only")
    device = torch.device("cpu" if args.cpu else "mps")
    install_signals()
    output_dir = args.output_dir.resolve()
    lock = acquire_lock(output_dir)
    dev = finite_dataset(config.dev_seed, config.dev_size)
    verify_batch(dev)
    dev_hash = manifest_hash(dev)

    torch.manual_seed(config.train_seed)
    if device.type == "mps":
        torch.mps.manual_seed(config.train_seed)
    model = PolyphaseQuarterInverse(config.slot_size, config.depth)
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=config.learning_rate, betas=(0.9, 0.95),
        weight_decay=config.weight_decay, foreach=False, fused=False,
    )
    latest = output_dir / "checkpoints" / "latest.pt"
    step = 0
    next_sample_index = 0
    latest_metrics: dict[str, Any] = {}
    if latest.exists():
        step, next_sample_index, latest_metrics = load_checkpoint(
            latest, model, optimizer, config, dev_hash
        )
    model.to(device)
    move_optimizer(optimizer, device)
    source = QuarterTrajectorySource(
        seed=config.train_seed, first_index=next_sample_index, count=0,
        reader_batch_records=config.batch_size,
        producer_batch_records=config.producer_batch_records,
        threads=config.producer_threads,
        ring_slots=config.producer_ring_slots,
    )
    logger = DurableJSONL(output_dir / "metrics.jsonl")
    baseline = evaluate(model, dev, device)
    logger.write({
        "event": "baseline" if step == 0 else "resume_baseline",
        "timestamp": time.time(), "pid": os.getpid(), "step": step,
        "device": str(device), "dev_manifest_sha256": dev_hash,
        "next_sample_index": next_sample_index,
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "stream_binary_sha256": hashlib.sha256(STREAM_BINARY.read_bytes()).hexdigest(),
        "inverse_schema": ["fixed_constants", "counter_nonce", "feedforward_final"],
        "key_visible": False, "internal_x1_to_x80_visible": False,
        "resource_estimate": resource_estimate(model, config), **baseline,
    })
    started = time.perf_counter()
    interval_started = started
    interval_examples = 0
    try:
        while not STOP_REQUESTED and (args.max_steps <= 0 or step < args.max_steps):
            batch = source.next_batch()
            verify_batch(batch)
            step += 1
            next_sample_index = int(batch.indices[-1]) + 1
            lr = learning_rate(optimizer, config, step)
            latest_metrics = train_step(model, optimizer, batch, device, config)
            interval_examples += len(batch.indices)
            should_eval = step % config.eval_interval == 0
            should_log = step % config.log_interval == 0
            should_checkpoint = step % config.checkpoint_interval == 0
            dev_metrics: dict[str, Any] = {}
            if should_eval:
                dev_metrics = evaluate(model, dev, device)
            if should_log or should_eval:
                now = time.perf_counter()
                logger.write({
                    "event": "train", "timestamp": time.time(), "pid": os.getpid(),
                    "step": step, "device": str(device), "learning_rate": lr,
                    "next_sample_index": next_sample_index,
                    "elapsed_seconds": now - started,
                    "examples_per_second": interval_examples / max(now - interval_started, 1e-9),
                    **latest_metrics, **dev_metrics,
                })
                interval_started = now
                interval_examples = 0
            if should_checkpoint:
                checkpoint = save_checkpoint(
                    output_dir, step, next_sample_index, model, optimizer, config,
                    dev_hash, {**latest_metrics, **dev_metrics},
                )
                logger.write({
                    "event": "checkpoint", "timestamp": time.time(), "pid": os.getpid(),
                    "step": step, "path": str(checkpoint),
                    "next_sample_index": next_sample_index, **dev_metrics,
                })
    finally:
        source.close()
        if step > 0:
            final_dev = evaluate(model, dev, device)
            checkpoint = save_checkpoint(
                output_dir, step, next_sample_index, model, optimizer, config,
                dev_hash, {**latest_metrics, **final_dev},
            )
            logger.write({
                "event": "shutdown", "timestamp": time.time(), "pid": os.getpid(),
                "step": step, "path": str(checkpoint),
                "next_sample_index": next_sample_index, **final_dev,
            })
        logger.close()
        lock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
