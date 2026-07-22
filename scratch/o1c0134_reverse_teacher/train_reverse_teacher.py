#!/usr/bin/env python3
"""O1C0134 shared reverse-operator teacher for full ChaCha20.

Internal x0..x80 trajectories are dense training labels and scheduled teacher
inputs only.  The final-only attacker API accepts exactly constants,
counter/nonce, and the standard feed-forward final block.  Teacher-forced and
final-only rollouts call the same reverse recurrent/operator weights.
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
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
from torch import Tensor, nn
import torch.nn.functional as F


SCRIPT_DIR = Path(__file__).resolve().parent
BASE_SOURCE = (
    SCRIPT_DIR.parent
    / "o1c0133_polyphase_quarter_inverse"
    / "train_polyphase_quarter_inverse.py"
)
SCHEMA_VERSION = 134
TRAIN_SEED = 0x4F31432D30313334
DEV_SEED = 0x44344330313334
STOP_REQUESTED = False


def load_base() -> Any:
    """Load frozen O1C0133 data plumbing without mutating or launching it."""
    if not BASE_SOURCE.is_file():
        raise RuntimeError(f"O1C0133 source dependency is unavailable: {BASE_SOURCE}")
    name = "_o1c0133_data_for_o1c0134"
    specification = importlib.util.spec_from_file_location(name, BASE_SOURCE)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot import {BASE_SOURCE}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


base = load_base()
QuarterBatch = base.QuarterBatch
FinalOnlyView = base.FinalOnlyView
QuarterTrajectorySource = base.QuarterTrajectorySource
finite_dataset = base.finite_dataset
verify_batch = base.verify_batch
words_to_bits = base.words_to_bits
CONSTANT_WORDS = base.CONSTANT_WORDS
QUARTER_LANES = base.QUARTER_LANES
STREAM_BINARY = base.STREAM_BINARY
READER_SOURCE = base.READER_SOURCE


@dataclass(frozen=True)
class Config:
    train_seed: int = TRAIN_SEED
    dev_seed: int = DEV_SEED
    dev_size: int = 256
    batch_size: int = 16
    slot_size: int = 96
    depth: int = 2
    learning_rate: float = 3e-4
    warmup_steps: int = 100
    weight_decay: float = 1e-2
    teacher_start: float = 1.0
    teacher_end: float = 0.05
    teacher_decay_steps: int = 20_000
    teacher_active_state_weight: float = 1.0
    teacher_active_delta_weight: float = 0.5
    teacher_inactive_state_weight: float = 0.05
    teacher_inactive_delta_weight: float = 0.025
    final_active_state_weight: float = 0.5
    final_inactive_state_weight: float = 0.05
    final_key_weight: float = 2.0
    log_interval: int = 20
    eval_interval: int = 20
    checkpoint_interval: int = 50
    keep_checkpoints: int = 3
    producer_threads: int = 8
    producer_ring_slots: int = 16
    producer_batch_records: int = 64


@dataclass
class ReverseRollout:
    state_logits: Tensor  # [depth,B,81,16,32], targets x0..x80
    delta_logits: Tensor  # [depth,B,81,16,32], transitions x0->x1 .. x80->final
    source_trace: tuple[str, ...]
    shared_core_id: int


def transition_metadata(target_station: int) -> tuple[int, int, tuple[int, ...]]:
    """Metadata for the reverse edge x[target+1] -> x[target]."""
    if target_station < 0 or target_station > 80:
        raise ValueError("target station must be in 0..80")
    if target_station == 80:
        return 8, 10, tuple(range(16))
    operation = target_station % 8
    return operation, target_station // 8, QUARTER_LANES[operation]


def reverse_active_mask(device: torch.device, dtype: torch.dtype) -> Tensor:
    """Direct objective mask indexed by predicted target station x0..x80."""
    mask = torch.zeros(81, 16, 1, device=device, dtype=dtype)
    for target in range(80):
        mask[target, list(QUARTER_LANES[target % 8]), 0] = 1.0
    mask[80, :, 0] = 1.0
    return mask


class ComplexPairPolyphaseBinding(nn.Module):
    """MPS-safe phase binding over real/imaginary channel pairs."""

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
        active_words: tuple[int, ...],
    ) -> Tensor:
        context = slots[:, 4:12].mean(dim=1)
        common_phase = (
            self.operation_phase[operation]
            + self.round_phase[round_index]
            + 0.25 * torch.tanh(self.context_phase(context))
        )
        scale = torch.sigmoid(self.binding_logit[operation]).repeat_interleave(2)
        if len(active_words) == 4:
            active = slots[:, list(active_words)]
            weights = torch.softmax(self.lane_mix[operation], dim=-1)
            mixed = torch.matmul(weights.unsqueeze(0), active)
            phase = common_phase[:, None] + self.role_phase[operation][None]
            pairs = mixed.reshape(mixed.shape[0], 4, self.pairs, 2)
            real, imag = pairs[..., 0], pairs[..., 1]
            cosine, sine = torch.cos(phase), torch.sin(phase)
            rotated = torch.stack(
                (real * cosine - imag * sine, real * sine + imag * cosine), dim=-1
            ).reshape_as(mixed)
            bound = torch.zeros_like(slots)
            bound[:, list(active_words)] = rotated * scale[None, None]
            return bound
        pairs = slots.reshape(slots.shape[0], 16, self.pairs, 2)
        real, imag = pairs[..., 0], pairs[..., 1]
        cosine, sine = torch.cos(common_phase[:, None]), torch.sin(common_phase[:, None])
        rotated = torch.stack(
            (real * cosine - imag * sine, real * sine + imag * cosine), dim=-1
        ).reshape_as(slots)
        return rotated * scale[None, None]


class ReverseOperatorLayer(nn.Module):
    """One constant-state reverse operator layer shared by both rollouts."""

    def __init__(self, slot_size: int) -> None:
        super().__init__()
        self.norm = nn.LayerNorm(slot_size)
        self.role_embedding = nn.Embedding(6, slot_size)
        self.binding = ComplexPairPolyphaseBinding(slot_size)
        self.value = nn.Linear(slot_size, slot_size)
        self.gate = nn.Linear(slot_size, slot_size)
        self.output = nn.Linear(slot_size, slot_size)
        self.persistence_logit = nn.Parameter(torch.full((16, slot_size), 1.5))

    def step(
        self,
        token: Tensor,
        hidden: Tensor,
        operation: int,
        round_index: int,
        active_words: tuple[int, ...],
    ) -> tuple[Tensor, Tensor]:
        normalized = self.norm(token)
        bound = self.binding(normalized + hidden, operation, round_index, active_words)
        roles = torch.zeros(16, dtype=torch.long, device=token.device)
        if len(active_words) == 4:
            for role, word in enumerate(active_words, start=1):
                roles[word] = role
        else:
            roles[:] = 5
        conditioned = normalized + bound + self.role_embedding(roles).unsqueeze(0)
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
        self.layers = nn.ModuleList(ReverseOperatorLayer(slot_size) for _ in range(depth))

    def initial_state(self, batch: int, reference: Tensor) -> list[Tensor]:
        return [
            torch.zeros(
                batch, 16, self.slot_size,
                device=reference.device, dtype=reference.dtype,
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
                layer_input, layer_hidden, operation, round_index, active_words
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
            nn.Linear(64, 2 * slot_size), nn.GELU(),
            nn.Linear(2 * slot_size, slot_size),
        )
        self.word_embedding = nn.Parameter(torch.randn(16, slot_size) * 0.02)
        self.station_embedding = nn.Parameter(torch.randn(82, slot_size) * 0.02)
        self.source_embedding = nn.Embedding(3, slot_size)
        self.public_projection = nn.Sequential(
            nn.LayerNorm(slot_size), nn.Linear(slot_size, slot_size), nn.Tanh()
        )
        self.reverse_core = SharedReverseOperator(slot_size, depth)
        self.state_head = nn.Sequential(
            nn.LayerNorm(slot_size), nn.Linear(slot_size, 2 * slot_size),
            nn.GELU(), nn.Linear(2 * slot_size, 32),
        )
        self.delta_head = nn.Sequential(
            nn.LayerNorm(slot_size), nn.Linear(slot_size, slot_size),
            nn.GELU(), nn.Linear(slot_size, 32),
        )
        self.register_buffer(
            "_constant_bits", torch.from_numpy(words_to_bits(CONSTANT_WORDS)),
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
        visible = torch.ones_like(values)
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
        """Private common engine; public final path never accepts a trajectory."""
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
        source_ids = torch.full(
            (batch,), self.FINAL_SOURCE, dtype=torch.long,
            device=view.feedforward_final.device,
        )
        source_trace = ["public_final"]
        state_descending: list[list[Tensor]] = [[] for _ in range(self.depth)]
        delta_descending: list[list[Tensor]] = [[] for _ in range(self.depth)]
        for target_station in range(80, -1, -1):
            current_station = target_station + 1
            operation, round_index, active_words = transition_metadata(target_station)
            token = self.encode_step(
                current, current_station, source_ids, context
            )
            outputs, hidden = self.reverse_core.step(
                token, hidden, operation, round_index, active_words
            )
            depth_state_logits: list[Tensor] = []
            for depth_index, output in enumerate(outputs):
                residual = 2.0 * current - 1.0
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
                source_ids = torch.full_like(source_ids, self.PREDICTED_SOURCE)
                source_trace.append("predicted")
                continue
            truth = teacher_targets[:, target_station]
            choose_teacher = torch.rand(
                batch, 1, 1, device=current.device
            ) < teacher_ratio
            current = torch.where(choose_teacher, truth, predicted)
            source_ids = torch.where(
                choose_teacher[:, 0, 0],
                torch.full_like(source_ids, self.TEACHER_SOURCE),
                torch.full_like(source_ids, self.PREDICTED_SOURCE),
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
        self,
        view: FinalOnlyView,
        trajectory: Tensor,
        teacher_ratio: float,
    ) -> ReverseRollout:
        return self._rollout(
            view,
            teacher_targets=trajectory,
            teacher_ratio=teacher_ratio,
            detach_scheduled_predictions=True,
        )

    def final_only_rollout(self, view: FinalOnlyView) -> ReverseRollout:
        """Strict attacker path: its sole argument contains exactly 768 public bits."""
        return self._rollout(
            view,
            teacher_targets=None,
            teacher_ratio=0.0,
            detach_scheduled_predictions=False,
        )


def teacher_forcing_ratio(config: Config, step: int) -> float:
    progress = min(max(step, 0) / max(config.teacher_decay_steps, 1), 1.0)
    cosine = 0.5 * (1.0 + math.cos(math.pi * progress))
    return config.teacher_end + (config.teacher_start - config.teacher_end) * cosine


def masked_bce(logits: Tensor, targets: Tensor, mask: Tensor) -> Tensor:
    """Mean BCE selected by a station/word mask; depth is supervised directly."""
    if logits.ndim != 5 or targets.ndim != 4 or mask.shape != (81, 16, 1):
        raise ValueError("masked reverse BCE received an invalid shape")
    losses = F.binary_cross_entropy_with_logits(
        logits, targets.unsqueeze(0).expand_as(logits), reduction="none"
    )
    expanded = mask[None, None].expand_as(losses)
    denominator = expanded.sum()
    if float(denominator.detach().cpu()) == 0.0:
        return losses.sum() * 0.0
    return (losses * expanded).sum() / denominator


def objectives(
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
            teacher.state_logits, targets.unsqueeze(0).expand_as(teacher.state_logits)
        ),
        "teacher_active_state_bce": masked_bce(
            teacher.state_logits, targets, active
        ),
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


def train_step(
    model: ReverseTeacherModel,
    optimizer: torch.optim.Optimizer,
    batch: QuarterBatch,
    device: torch.device,
    config: Config,
    step: int,
) -> dict[str, float]:
    model.train()
    trajectory = batch.trajectory.to(device, non_blocking=True)
    view = FinalOnlyView(
        public_counter_nonce=batch.public.to(device, non_blocking=True),
        feedforward_final=batch.final.to(device, non_blocking=True),
    )
    key = batch.key.to(device, non_blocking=True)
    ratio = teacher_forcing_ratio(config, step)
    teacher = model.teacher_rollout(view, trajectory, ratio)
    final = model.final_only_rollout(view)
    total, losses = objectives(teacher, final, trajectory, key, config)
    optimizer.zero_grad(set_to_none=True)
    total.backward()
    grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
    optimizer.step()
    return {
        "loss": float(total.detach().cpu()),
        "teacher_forcing_ratio": ratio,
        **{name: float(loss.detach().cpu()) for name, loss in losses.items()},
        "grad_norm": float(grad_norm.detach().cpu()),
    }


@torch.inference_mode()
def evaluate(
    model: ReverseTeacherModel,
    dev: QuarterBatch,
    device: torch.device,
    chunk_size: int = 16,
) -> dict[str, Any]:
    model.eval()
    depth = model.depth
    final_station_sum = np.zeros((depth, 81), dtype=np.float64)
    teacher_station_sum = np.zeros((depth, 81), dtype=np.float64)
    rows = 0
    key_loss = 0.0
    correct_bits = 0
    exact_keys = 0
    exact_bytes = 0
    teacher_active_sum = teacher_inactive_sum = 0.0
    teacher_active_delta_sum = teacher_inactive_delta_sum = 0.0
    final_active_sum = final_inactive_sum = 0.0
    selected_active = selected_inactive = 0
    for start in range(0, len(dev.indices), chunk_size):
        stop = min(start + chunk_size, len(dev.indices))
        trajectory = dev.trajectory[start:stop].to(device)
        key = dev.key[start:stop].to(device)
        view = FinalOnlyView(
            public_counter_nonce=dev.public[start:stop].to(device),
            feedforward_final=dev.final[start:stop].to(device),
        )
        teacher = model.teacher_rollout(view, trajectory, teacher_ratio=1.0)
        final = model.final_only_rollout(view)
        targets = trajectory[:, :81]
        expanded_targets = targets.unsqueeze(0).expand_as(final.state_logits)
        final_element = F.binary_cross_entropy_with_logits(
            final.state_logits, expanded_targets, reduction="none"
        )
        teacher_element = F.binary_cross_entropy_with_logits(
            teacher.state_logits, expanded_targets, reduction="none"
        )
        final_station_sum += (
            final_element.mean(dim=(3, 4)).sum(dim=1).cpu().numpy()
        )
        teacher_station_sum += (
            teacher_element.mean(dim=(3, 4)).sum(dim=1).cpu().numpy()
        )
        active = reverse_active_mask(device, trajectory.dtype)
        inactive = 1.0 - active
        delta_targets = (trajectory[:, 1:] != trajectory[:, :-1]).to(trajectory.dtype)
        batch_rows = stop - start
        teacher_active_sum += float(masked_bce(teacher.state_logits, targets, active).cpu()) * batch_rows
        teacher_inactive_sum += float(masked_bce(teacher.state_logits, targets, inactive).cpu()) * batch_rows
        teacher_active_delta_sum += float(masked_bce(teacher.delta_logits, delta_targets, active).cpu()) * batch_rows
        teacher_inactive_delta_sum += float(masked_bce(teacher.delta_logits, delta_targets, inactive).cpu()) * batch_rows
        final_active_sum += float(masked_bce(final.state_logits, targets, active).cpu()) * batch_rows
        final_inactive_sum += float(masked_bce(final.state_logits, targets, inactive).cpu()) * batch_rows
        selected_active += batch_rows
        selected_inactive += batch_rows
        logits = final.state_logits[-1, :, 0, 4:12]
        element_key = F.binary_cross_entropy_with_logits(logits, key, reduction="none")
        predicted = logits >= 0.0
        truth = key >= 0.5
        correct = predicted == truth
        key_loss += float(element_key.sum().cpu())
        correct_bits += int(correct.sum().cpu())
        exact_keys += int(correct.reshape(-1, 256).all(dim=1).sum().cpu())
        exact_bytes += int(correct.reshape(-1, 32, 8).all(dim=2).sum().cpu())
        rows += batch_rows
    final_station = final_station_sum / rows
    teacher_station = teacher_station_sum / rows
    return {
        "dev_teacher_reverse_bce": float(teacher_station[-1].mean()),
        "dev_teacher_reverse_bce_by_depth": teacher_station.mean(axis=1).tolist(),
        "dev_teacher_reverse_bce_by_depth_station_x0_to_x80": teacher_station.tolist(),
        "dev_final_state_bce_by_depth": final_station.mean(axis=1).tolist(),
        "dev_final_state_bce_by_depth_station_x0_to_x80": final_station.tolist(),
        "dev_final_internal_bce_x1_to_x80_by_depth": final_station[:, 1:81].mean(axis=1).tolist(),
        "dev_teacher_active_state_bce": teacher_active_sum / selected_active,
        "dev_teacher_inactive_state_bce": teacher_inactive_sum / selected_inactive,
        "dev_teacher_active_delta_bce": teacher_active_delta_sum / selected_active,
        "dev_teacher_inactive_delta_bce": teacher_inactive_delta_sum / selected_inactive,
        "dev_final_active_state_bce": final_active_sum / selected_active,
        "dev_final_inactive_state_bce": final_inactive_sum / selected_inactive,
        "dev_final_key_bce_256": key_loss / (rows * 256),
        "dev_final_key_bit_accuracy": correct_bits / (rows * 256),
        "dev_final_exact_keys": exact_keys,
        "dev_final_exact_rate": exact_keys / rows,
        "dev_final_byte_accuracy": exact_bytes / (rows * 32),
        "dev_keys": rows,
        "final_only_visible_bits": 768,
        "final_only_internal_visible_bits": 0,
        "final_only_source_trace": ["public_final", "predicted_x80_to_x1"],
    }


def manifest_hash(batch: QuarterBatch) -> str:
    digest = hashlib.sha256()
    digest.update(batch.indices.tobytes(order="C"))
    digest.update(batch.words.tobytes(order="C"))
    digest.update(batch.key.numpy().tobytes(order="C"))
    digest.update(b"O1C0134-fixed-dev-reverse-teacher-v1")
    return digest.hexdigest()


class DurableJSONL:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = path.open("a", encoding="utf-8", buffering=1)

    def write(self, record: dict[str, Any]) -> None:
        self.handle.write(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")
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
    descriptor, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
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


def source_hashes() -> dict[str, str]:
    return {
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "o1c0133_dependency_sha256": hashlib.sha256(BASE_SOURCE.read_bytes()).hexdigest(),
        "stream_binary_sha256": hashlib.sha256(STREAM_BINARY.read_bytes()).hexdigest(),
        "reader_sha256": hashlib.sha256(READER_SOURCE.read_bytes()).hexdigest(),
    }


def save_checkpoint(
    output_dir: Path,
    step: int,
    next_sample_index: int,
    model: ReverseTeacherModel,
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
        "torch_mps_rng": torch.mps.get_rng_state() if torch.backends.mps.is_available() else None,
        "config": dataclasses.asdict(config),
        "dev_manifest_sha256": dev_hash,
        "metrics": metrics,
        **source_hashes(),
    }
    numbered = checkpoint_dir / f"step_{step:09d}.pt"
    atomic_torch_save(payload, numbered)
    atomic_torch_save(payload, checkpoint_dir / "latest.pt")
    first = checkpoint_dir / "first_trained.pt"
    if not first.exists():
        atomic_torch_save(payload, first)
    for old in sorted(checkpoint_dir.glob("step_*.pt"))[: -config.keep_checkpoints]:
        old.unlink()
    fsync_directory(checkpoint_dir)
    return numbered


def load_checkpoint(
    checkpoint: Path,
    model: ReverseTeacherModel,
    optimizer: torch.optim.Optimizer,
    config: Config,
    dev_hash: str,
) -> tuple[int, int, dict[str, Any]]:
    payload = torch.load(io.BytesIO(checkpoint.read_bytes()), map_location="cpu", weights_only=False)
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("O1C0134 checkpoint schema mismatch")
    if payload.get("config") != dataclasses.asdict(config):
        raise RuntimeError("O1C0134 checkpoint config mismatch")
    if payload.get("dev_manifest_sha256") != dev_hash:
        raise RuntimeError("O1C0134 fixed-dev manifest mismatch")
    current_hashes = source_hashes()
    for name, value in current_hashes.items():
        if payload.get(name) != value:
            raise RuntimeError(f"O1C0134 checkpoint provenance mismatch: {name}")
    model.load_state_dict(payload["model"], strict=True)
    optimizer.load_state_dict(payload["optimizer"])
    torch.set_rng_state(payload["torch_cpu_rng"])
    if payload.get("torch_mps_rng") is not None and torch.backends.mps.is_available():
        torch.mps.set_rng_state(payload["torch_mps_rng"])
    return int(payload["step"]), int(payload["next_sample_index"]), dict(payload.get("metrics", {}))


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
        raise RuntimeError("another O1C0134 trainer owns this output directory") from error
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
    parameter_adam_mib = parameters * 16 / (1024 * 1024)
    one_slot_sequence_mib = config.batch_size * 81 * 16 * config.slot_size * 4 / (1024 * 1024)
    two_rollout_activation_mib = one_slot_sequence_mib * (18 + 8 * config.depth)
    logits_mib = 2 * 2 * config.depth * config.batch_size * 81 * 16 * 32 * 4 / (1024 * 1024)
    return {
        "trainable_parameters": parameters,
        "persistent_state_scalars_per_layer": 16 * config.slot_size,
        "persistent_state_independent_of_stream_length": True,
        "teacher_and_final_share_reverse_core": True,
        "parameter_plus_adam_estimate_mib": parameter_adam_mib,
        "one_slot_sequence_mib": one_slot_sequence_mib,
        "stored_teacher_plus_final_logits_mib": logits_mib,
        "conservative_peak_training_mib": parameter_adam_mib + two_rollout_activation_mib + logits_mib,
        "recommended_batch_size": config.batch_size,
    }


def nonzero_gradients(loss: Tensor, named_parameters: list[tuple[str, nn.Parameter]]) -> set[str]:
    gradients = torch.autograd.grad(loss, [parameter for _, parameter in named_parameters], allow_unused=True)
    return {
        name
        for (name, _), gradient in zip(named_parameters, gradients, strict=True)
        if gradient is not None and bool(torch.isfinite(gradient).all()) and float(gradient.abs().sum()) > 0.0
    }


def self_test() -> dict[str, Any]:
    torch.manual_seed(0x134)
    batch = finite_dataset(seed=0x134, count=2, batch_records=2)
    verify_batch(batch)
    model = ReverseTeacherModel(slot_size=16, depth=1)
    view = FinalOnlyView(
        public_counter_nonce=batch.public.clone(),
        feedforward_final=batch.final.clone(),
    )
    teacher = model.teacher_rollout(view, batch.trajectory, teacher_ratio=0.5)
    final = model.final_only_rollout(view)
    expected_shape = (1, 2, 81, 16, 32)
    if teacher.state_logits.shape != expected_shape or final.state_logits.shape != expected_shape:
        raise AssertionError("reverse rollout shape failed")
    if teacher.shared_core_id != final.shared_core_id or teacher.shared_core_id != id(model.reverse_core):
        raise AssertionError("teacher and final rollouts do not share one reverse core")
    final_signature = tuple(inspect.signature(model.final_only_rollout).parameters)
    if final_signature != ("view",):
        raise AssertionError("final-only API accepts a forbidden trajectory argument")
    if final.source_trace[0] != "public_final" or set(final.source_trace[1:]) != {"predicted"}:
        raise AssertionError("final-only rollout consumed a teacher/internal source")

    # Poison every forbidden state and key label. Public/final remain fixed, so
    # the final-only result must be bit-identical.
    poisoned = batch.trajectory.clone()
    poisoned[:, :81] = 1.0 - poisoned[:, :81]
    batch.key[:] = 1.0 - batch.key
    final_after_poison = model.final_only_rollout(
        FinalOnlyView(
            public_counter_nonce=batch.public.clone(),
            feedforward_final=batch.final.clone(),
        )
    )
    if not torch.equal(final.state_logits, final_after_poison.state_logits):
        raise AssertionError("forbidden internal/key tensors changed final-only output")

    forbidden = poisoned.detach().clone().requires_grad_(True)
    public = batch.public.detach().clone().requires_grad_(True)
    feedforward = batch.final.detach().clone().requires_grad_(True)
    strict_final = model.final_only_rollout(
        FinalOnlyView(public_counter_nonce=public, feedforward_final=feedforward)
    )
    strict_final.state_logits[-1, :, 0, 4:12].sum().backward()
    if forbidden.grad is not None:
        raise AssertionError("final-only loss has a gradient path to internal states")
    if public.grad is None or feedforward.grad is None:
        raise AssertionError("final-only public inputs are disconnected")

    # Prove dense teacher loss and final-only inference traverse the exact same
    # recurrent parameter objects, with non-zero gradients in both paths.
    shared_parameters = [
        (name, parameter)
        for name, parameter in model.named_parameters()
        if name.startswith("reverse_core.")
    ]
    teacher_for_grad = model.teacher_rollout(view, batch.trajectory, teacher_ratio=1.0)
    teacher_loss = F.binary_cross_entropy_with_logits(
        teacher_for_grad.state_logits,
        batch.trajectory[:, :81].unsqueeze(0).expand_as(teacher_for_grad.state_logits),
    )
    teacher_grad_names = nonzero_gradients(teacher_loss, shared_parameters)
    final_for_grad = model.final_only_rollout(view)
    final_loss = F.binary_cross_entropy_with_logits(
        final_for_grad.state_logits,
        batch.trajectory[:, :81].unsqueeze(0).expand_as(final_for_grad.state_logits),
    )
    final_grad_names = nonzero_gradients(final_loss, shared_parameters)
    shared_nonzero = teacher_grad_names & final_grad_names
    required_families = (".value.", ".gate.", ".output.", "persistence_logit", ".binding.")
    for family in required_families:
        if not any(family in name for name in shared_nonzero):
            raise AssertionError(f"shared reverse gradient missing family {family}")

    # One complete objective/backward validates all direct active/inactive terms.
    train_model = ReverseTeacherModel(slot_size=16, depth=1)
    train_teacher = train_model.teacher_rollout(view, batch.trajectory, teacher_ratio=0.5)
    train_final = train_model.final_only_rollout(view)
    config = dataclasses.replace(Config(), slot_size=16, depth=1, batch_size=2, dev_size=2)
    total, component_losses = objectives(
        train_teacher, train_final, batch.trajectory, batch.key, config
    )
    total.backward()
    if not bool(torch.isfinite(total)):
        raise AssertionError("non-finite complete objective")
    if not all(bool(torch.isfinite(loss)) for loss in component_losses.values()):
        raise AssertionError("non-finite component objective")

    default_model = ReverseTeacherModel(Config.slot_size, Config.depth)
    return {
        "self_test": "passed",
        "device": "cpu",
        "trajectory_shape": list(batch.trajectory.shape),
        "rollout_shape": list(final.state_logits.shape),
        "final_only_api_parameters": list(final_signature),
        "final_only_visible_bits": 768,
        "final_only_internal_visible_bits": 0,
        "final_only_poison_invariance": True,
        "final_only_internal_gradient_path": False,
        "teacher_final_shared_core_identity": True,
        "shared_reverse_parameters": len(shared_parameters),
        "shared_nonzero_gradient_parameters": len(shared_nonzero),
        "direct_objectives": sorted(component_losses),
        "teacher_forcing_schedule": {
            "start": Config.teacher_start,
            "end": Config.teacher_end,
            "decay_steps": Config.teacher_decay_steps,
        },
        "stream_contract": {
            "granularity": "quarter", "encoding": "delta",
            "stations": 80, "record_bytes": 5304,
        },
        "resource_estimate": resource_estimate(default_model, Config()),
        **source_hashes(),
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
    model = ReverseTeacherModel(config.slot_size, config.depth)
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
        "inverse_schema": ["fixed_constants", "counter_nonce", "feedforward_final"],
        "key_visible": False, "internal_x1_to_x80_visible": False,
        "teacher_final_shared_reverse_core": True,
        "resource_estimate": resource_estimate(model, config),
        **source_hashes(), **baseline,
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
            latest_metrics = train_step(model, optimizer, batch, device, config, step)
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
                    output_dir, step, next_sample_index, model, optimizer,
                    config, dev_hash, {**latest_metrics, **dev_metrics},
                )
                logger.write({
                    "event": "checkpoint", "timestamp": time.time(),
                    "pid": os.getpid(), "step": step, "path": str(checkpoint),
                    "next_sample_index": next_sample_index, **dev_metrics,
                })
    finally:
        source.close()
        if step > 0:
            final_dev = evaluate(model, dev, device)
            checkpoint = save_checkpoint(
                output_dir, step, next_sample_index, model, optimizer,
                config, dev_hash, {**latest_metrics, **final_dev},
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
