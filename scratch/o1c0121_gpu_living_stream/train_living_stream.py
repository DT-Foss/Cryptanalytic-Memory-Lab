#!/usr/bin/env python3
"""Continuous exact-ChaCha20 trajectory training on Apple MPS.

Data generation is deliberately CPU/uint32 only.  The trajectory learner sees
training-only internal states x0,x2,...,x20 and the feed-forward block.  The
strict attacker head has a separate API and receives *only* the public
counter/nonce and the standard 64-byte feed-forward block.
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import hashlib
import json
import math
import os
import signal
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import torch
from torch import Tensor, nn
import torch.nn.functional as F


SCHEMA_VERSION = 1
ROUND_LABELS = tuple(range(0, 21, 2)) + (21,)  # 21 denotes feed-forward output.
KEY_SLICE = slice(4 * 32, 12 * 32)
CONSTANTS = np.frombuffer(b"expand 32-byte k", dtype="<u4").copy()
STOP_REQUESTED = False


@dataclasses.dataclass(frozen=True)
class Config:
    seed: int = 0x01C0121
    dev_seed: int = 0xD3C01C0121
    dev_size: int = 256
    batch_size: int = 64
    hidden_size: int = 160
    depth: int = 2
    learning_rate: float = 5e-4
    warmup_steps: int = 25
    weight_decay: float = 1e-2
    log_interval: int = 20
    eval_interval: int = 20
    checkpoint_interval: int = 50
    keep_checkpoints: int = 3


@dataclasses.dataclass
class Batch:
    states: Tensor       # [B, 12, 512], x0..x20 plus feed-forward block
    public: Tensor       # [B, 128], counter then nonce, LSB-first per word
    final: Tensor        # [B, 512], standard ChaCha20 block only
    key: Tensor          # [B, 256]
    words: np.ndarray    # [B, 12, 16], CPU uint32; diagnostics only


@dataclasses.dataclass(frozen=True)
class AttackerView:
    """Schema firewall: internal round states cannot be represented here."""

    public: Tensor
    final: Tensor

    def validate(self) -> None:
        if self.public.ndim != 2 or self.public.shape[1] != 128:
            raise ValueError("attacker public view must have shape [B, 128]")
        if self.final.ndim != 2 or self.final.shape[1] != 512:
            raise ValueError("attacker final view must have shape [B, 512]")
        if self.public.shape[0] != self.final.shape[0]:
            raise ValueError("attacker view batch dimensions differ")


def _rotl32(x: np.ndarray, n: int) -> np.ndarray:
    return ((x << np.uint32(n)) | (x >> np.uint32(32 - n))).astype(np.uint32, copy=False)


def _quarter_round(x: np.ndarray, a: int, b: int, c: int, d: int) -> None:
    x[:, a] = x[:, a] + x[:, b]
    x[:, d] = _rotl32(x[:, d] ^ x[:, a], 16)
    x[:, c] = x[:, c] + x[:, d]
    x[:, b] = _rotl32(x[:, b] ^ x[:, c], 12)
    x[:, a] = x[:, a] + x[:, b]
    x[:, d] = _rotl32(x[:, d] ^ x[:, a], 8)
    x[:, c] = x[:, c] + x[:, d]
    x[:, b] = _rotl32(x[:, b] ^ x[:, c], 7)


def _double_round(x: np.ndarray) -> None:
    _quarter_round(x, 0, 4, 8, 12)
    _quarter_round(x, 1, 5, 9, 13)
    _quarter_round(x, 2, 6, 10, 14)
    _quarter_round(x, 3, 7, 11, 15)
    _quarter_round(x, 0, 5, 10, 15)
    _quarter_round(x, 1, 6, 11, 12)
    _quarter_round(x, 2, 7, 8, 13)
    _quarter_round(x, 3, 4, 9, 14)


def words_to_bits(words: np.ndarray) -> np.ndarray:
    """Encode uint32 words as float32 bits in word-major, LSB-first order."""
    if words.dtype != np.uint32:
        words = words.astype(np.uint32, copy=False)
    shifts = np.arange(32, dtype=np.uint32)
    bits = ((words[..., None] >> shifts) & np.uint32(1)).astype(np.float32)
    return bits.reshape(*words.shape[:-1], words.shape[-1] * 32)


def generate_batch(rng: np.random.Generator, batch_size: int) -> Batch:
    key = rng.integers(0, 1 << 32, size=(batch_size, 8), dtype=np.uint32)
    public_words = rng.integers(0, 1 << 32, size=(batch_size, 4), dtype=np.uint32)
    initial = np.empty((batch_size, 16), dtype=np.uint32)
    initial[:, :4] = CONSTANTS
    initial[:, 4:12] = key
    initial[:, 12:] = public_words

    working = initial.copy()
    snapshots = [working.copy()]
    for _ in range(10):
        _double_round(working)
        snapshots.append(working.copy())
    final = (working + initial).astype(np.uint32, copy=False)
    snapshots.append(final.copy())
    words = np.stack(snapshots, axis=1)

    # This assertion is a leakage sentinel, not an attacker feature.  It proves
    # why x20 must never enter AttackerView: final-x20 reveals the initial state.
    forbidden_recovered = (final - working).astype(np.uint32, copy=False)
    if not np.array_equal(forbidden_recovered[:, 4:12], key):
        raise AssertionError("feed-forward leakage sentinel failed")

    return Batch(
        states=torch.from_numpy(words_to_bits(words)),
        public=torch.from_numpy(words_to_bits(public_words)),
        final=torch.from_numpy(words_to_bits(final)),
        key=torch.from_numpy(words_to_bits(key)),
        words=words,
    )


def chacha_self_test() -> None:
    """RFC-compatible all-zero ChaCha20 block vector plus shape/label tests."""
    initial = np.empty((1, 16), dtype=np.uint32)
    initial[:, :4] = CONSTANTS
    initial[:, 4:] = 0
    working = initial.copy()
    for _ in range(10):
        _double_round(working)
    final = (working + initial).astype(np.uint32, copy=False)
    got = final.astype("<u4", copy=False).tobytes().hex()
    expected = (
        "76b8e0ada0f13d90405d6ae55386bd28"
        "bdd219b8a08ded1aa836efcc8b770dc7"
        "da41597c5157488d7724e03fb8d84a37"
        "6a43b8f41518a11cc387b669b2ee6586"
    )
    if got != expected:
        raise AssertionError(f"ChaCha20 self-test failed: {got}")
    if len(ROUND_LABELS) != 12 or ROUND_LABELS[-2:] != (20, 21):
        raise AssertionError("trajectory labels are malformed")


class GatedDiagonalRecurrence(nn.Module):
    """Short-sequence gated diagonal state-space recurrence using float ops."""

    def __init__(self, hidden_size: int, depth: int) -> None:
        super().__init__()
        self.hidden_size = hidden_size
        self.depth = depth
        self.norms = nn.ModuleList(nn.LayerNorm(hidden_size) for _ in range(depth))
        self.values = nn.ModuleList(nn.Linear(hidden_size, hidden_size) for _ in range(depth))
        self.gates = nn.ModuleList(nn.Linear(hidden_size, hidden_size) for _ in range(depth))
        self.outputs = nn.ModuleList(nn.Linear(hidden_size, hidden_size) for _ in range(depth))
        self.a_logits = nn.ParameterList(
            nn.Parameter(torch.full((hidden_size,), 1.5)) for _ in range(depth)
        )

    def forward(self, sequence: Tensor, reverse: bool = False) -> Tensor:
        x = sequence
        length = x.shape[1]
        order: Iterable[int] = range(length - 1, -1, -1) if reverse else range(length)
        for layer in range(self.depth):
            h = torch.zeros(
                x.shape[0], self.hidden_size, device=x.device, dtype=x.dtype
            )
            a = torch.sigmoid(self.a_logits[layer])
            outputs: list[Tensor | None] = [None] * length
            for t in order:
                u = self.norms[layer](x[:, t])
                value = torch.tanh(self.values[layer](u))
                gate = torch.sigmoid(self.gates[layer](u))
                retain = a + (1.0 - a) * (1.0 - gate)
                h = retain * h + (1.0 - a) * gate * value
                outputs[t] = x[:, t] + self.outputs[layer](h)
            x = torch.stack([item for item in outputs if item is not None], dim=1)
        return x


class LivingStreamModel(nn.Module):
    def __init__(self, hidden_size: int, depth: int) -> None:
        super().__init__()
        self.state_encoder = nn.Linear(1024, hidden_size)
        self.time_embedding = nn.Parameter(torch.randn(12, hidden_size) * 0.02)
        self.forward_ssm = GatedDiagonalRecurrence(hidden_size, depth)
        self.backward_ssm = GatedDiagonalRecurrence(hidden_size, depth)
        self.next_head = nn.Linear(hidden_size, 512)
        self.delta_head = nn.Linear(hidden_size, 512)
        self.reconstruction_head = nn.Sequential(
            nn.Linear(2 * hidden_size, hidden_size),
            nn.GELU(),
            nn.Linear(hidden_size, 512),
        )

        # This is deliberately independent of the trajectory recurrence.  The
        # only shared component is the stateless per-final-block encoder.
        self.public_encoder = nn.Sequential(
            nn.Linear(128, hidden_size), nn.GELU(), nn.LayerNorm(hidden_size)
        )
        self.attacker_head = nn.Sequential(
            nn.Linear(2 * hidden_size, 2 * hidden_size),
            nn.GELU(),
            nn.LayerNorm(2 * hidden_size),
            nn.Linear(2 * hidden_size, 256),
        )

    def _encode(self, values: Tensor, visible: Tensor) -> Tensor:
        if values.shape != visible.shape or values.shape[-2:] != (12, 512):
            raise ValueError("trajectory tensors must have shape [B, 12, 512]")
        centered_observed = (values * 2.0 - 1.0) * visible
        features = torch.cat((centered_observed, visible), dim=-1)
        return self.state_encoder(features) + self.time_embedding.unsqueeze(0)

    def transition_logits(self, states: Tensor) -> tuple[Tensor, Tensor]:
        visible = torch.ones_like(states)
        causal = self.forward_ssm(self._encode(states, visible))
        return self.next_head(causal[:, :-1]), self.delta_head(causal[:, :-1])

    def reconstruction_logits(self, states: Tensor, visible: Tensor) -> Tensor:
        encoded = self._encode(states, visible)
        forward = self.forward_ssm(encoded)
        backward = self.backward_ssm(encoded, reverse=True)
        return self.reconstruction_head(torch.cat((forward, backward), dim=-1))

    def attacker_logits(self, view: AttackerView) -> Tensor:
        """Predict key from exactly public counter/nonce + standard final block."""
        view.validate()
        final_visible = torch.ones_like(view.final)
        final_features = torch.cat((view.final * 2.0 - 1.0, final_visible), dim=-1)
        final_hidden = self.state_encoder(final_features)
        public_hidden = self.public_encoder(view.public * 2.0 - 1.0)
        return self.attacker_head(torch.cat((final_hidden, public_hidden), dim=-1))


def make_training_mask(states: Tensor) -> Tensor:
    """Randomly mask key bits and bits/spans in early training-only states."""
    batch = states.shape[0]
    visible = torch.ones_like(states)
    key_visible = (torch.rand(batch, 256, device=states.device) > 0.60).to(states.dtype)
    visible[:, 0, KEY_SLICE] = key_visible
    early_visible = (torch.rand(batch, 3, 512, device=states.device) > 0.20).to(states.dtype)
    visible[:, 1:4] = early_visible
    # Mask one complete early state in half the examples.
    chosen = torch.randint(1, 5, (batch,), device=states.device)
    full_mask = torch.rand(batch, device=states.device) < 0.5
    for t in range(1, 5):
        selected = full_mask & (chosen == t)
        visible[:, t] = torch.where(
            selected[:, None], torch.zeros_like(visible[:, t]), visible[:, t]
        )
    return visible


def make_fixed_dev_mask(states: Tensor, seed: int) -> Tensor:
    generator = torch.Generator(device="cpu")
    generator.manual_seed(seed)
    visible = torch.ones_like(states, device="cpu")
    visible[:, 0, KEY_SLICE] = (
        torch.rand(states.shape[0], 256, generator=generator) > 0.60
    ).float()
    visible[:, 1:4] = (
        torch.rand(states.shape[0], 3, 512, generator=generator) > 0.20
    ).float()
    chosen = torch.randint(1, 5, (states.shape[0],), generator=generator)
    full_mask = torch.rand(states.shape[0], generator=generator) < 0.5
    for t in range(1, 5):
        selected = full_mask & (chosen == t)
        visible[selected, t] = 0.0
    return visible


def masked_bce(logits: Tensor, targets: Tensor, mask: Tensor) -> Tensor:
    losses = F.binary_cross_entropy_with_logits(logits, targets, reduction="none")
    return (losses * mask).sum() / mask.sum().clamp_min(1.0)


def train_step(
    model: LivingStreamModel,
    optimizer: torch.optim.Optimizer,
    batch: Batch,
    device: torch.device,
) -> dict[str, float]:
    model.train()
    states = batch.states.to(device, non_blocking=True)
    public = batch.public.to(device, non_blocking=True)
    final = batch.final.to(device, non_blocking=True)
    key = batch.key.to(device, non_blocking=True)
    visible = make_training_mask(states)

    next_logits, delta_logits = model.transition_logits(states)
    recon_logits = model.reconstruction_logits(states, visible)
    attacker_logits = model.attacker_logits(AttackerView(public=public, final=final))

    next_targets = states[:, 1:]
    delta_targets = (states[:, 1:] != states[:, :-1]).to(states.dtype)
    hidden = 1.0 - visible
    key_hidden = hidden[:, 0, KEY_SLICE]
    next_loss = F.binary_cross_entropy_with_logits(next_logits, next_targets)
    delta_loss = F.binary_cross_entropy_with_logits(delta_logits, delta_targets)
    recon_loss = masked_bce(recon_logits, states, hidden)
    key_recon_loss = masked_bce(
        recon_logits[:, 0, KEY_SLICE], states[:, 0, KEY_SLICE], key_hidden
    )
    attacker_loss = F.binary_cross_entropy_with_logits(attacker_logits, key)
    total = next_loss + 0.5 * delta_loss + recon_loss + 0.5 * key_recon_loss + attacker_loss

    optimizer.zero_grad(set_to_none=True)
    total.backward()
    grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
    optimizer.step()
    return {
        "loss": float(total.detach().cpu()),
        "next_bce": float(next_loss.detach().cpu()),
        "delta_bce": float(delta_loss.detach().cpu()),
        "reconstruction_bce": float(recon_loss.detach().cpu()),
        "key_reconstruction_bce": float(key_recon_loss.detach().cpu()),
        "attacker_bce": float(attacker_loss.detach().cpu()),
        "grad_norm": float(grad_norm.detach().cpu()),
    }


@torch.inference_mode()
def evaluate(
    model: LivingStreamModel,
    dev: Batch,
    dev_visible: Tensor,
    device: torch.device,
    chunk_size: int = 64,
) -> dict[str, float | int]:
    model.eval()
    totals = {
        "attacker_loss": 0.0,
        "attacker_bits": 0,
        "correct_bits": 0,
        "exact_keys": 0,
        "keys": 0,
        "next_loss": 0.0,
        "delta_loss": 0.0,
        "transition_bits": 0,
        "recon_loss": 0.0,
        "recon_bits": 0,
        "key_recon_loss": 0.0,
        "key_recon_bits": 0,
    }
    for start in range(0, dev.states.shape[0], chunk_size):
        stop = min(start + chunk_size, dev.states.shape[0])
        states = dev.states[start:stop].to(device)
        public = dev.public[start:stop].to(device)
        final = dev.final[start:stop].to(device)
        key = dev.key[start:stop].to(device)
        visible = dev_visible[start:stop].to(device)

        # The strict view is rebuilt here and has no field for x20 or any early state.
        logits = model.attacker_logits(AttackerView(public=public, final=final))
        attacker_loss = F.binary_cross_entropy_with_logits(logits, key, reduction="sum")
        prediction = logits >= 0.0
        truth = key >= 0.5
        totals["attacker_loss"] += float(attacker_loss.cpu())
        totals["attacker_bits"] += key.numel()
        totals["correct_bits"] += int((prediction == truth).sum().cpu())
        totals["exact_keys"] += int((prediction == truth).all(dim=1).sum().cpu())
        totals["keys"] += key.shape[0]

        next_logits, delta_logits = model.transition_logits(states)
        next_targets = states[:, 1:]
        delta_targets = (states[:, 1:] != states[:, :-1]).to(states.dtype)
        totals["next_loss"] += float(
            F.binary_cross_entropy_with_logits(next_logits, next_targets, reduction="sum").cpu()
        )
        totals["delta_loss"] += float(
            F.binary_cross_entropy_with_logits(delta_logits, delta_targets, reduction="sum").cpu()
        )
        totals["transition_bits"] += next_targets.numel()

        reconstruction = model.reconstruction_logits(states, visible)
        hidden = 1.0 - visible
        element_loss = F.binary_cross_entropy_with_logits(reconstruction, states, reduction="none")
        totals["recon_loss"] += float((element_loss * hidden).sum().cpu())
        totals["recon_bits"] += int(hidden.sum().cpu())
        key_hidden = hidden[:, 0, KEY_SLICE]
        totals["key_recon_loss"] += float(
            (element_loss[:, 0, KEY_SLICE] * key_hidden).sum().cpu()
        )
        totals["key_recon_bits"] += int(key_hidden.sum().cpu())

    return {
        "dev_attacker_bce_256": totals["attacker_loss"] / totals["attacker_bits"],
        "dev_attacker_bit_accuracy": totals["correct_bits"] / totals["attacker_bits"],
        "dev_attacker_exact_keys": totals["exact_keys"],
        "dev_attacker_exact_rate": totals["exact_keys"] / totals["keys"],
        "dev_keys": totals["keys"],
        "dev_next_bce": totals["next_loss"] / totals["transition_bits"],
        "dev_delta_bce": totals["delta_loss"] / totals["transition_bits"],
        "dev_reconstruction_bce": totals["recon_loss"] / max(totals["recon_bits"], 1),
        "dev_key_reconstruction_bce": totals["key_recon_loss"]
        / max(totals["key_recon_bits"], 1),
        "forbidden_x20_subtraction_exact_rate": 1.0,
    }


def batch_manifest_hash(batch: Batch) -> str:
    digest = hashlib.sha256()
    digest.update(batch.words.tobytes(order="C"))
    digest.update(batch.public.numpy().tobytes(order="C"))
    digest.update(batch.key.numpy().tobytes(order="C"))
    return digest.hexdigest()


def source_hash() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class DurableJSONL:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.file = path.open("a", encoding="utf-8", buffering=1)

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        self.file.write(line + "\n")
        self.file.flush()
        os.fsync(self.file.fileno())

    def close(self) -> None:
        self.file.flush()
        os.fsync(self.file.fileno())
        self.file.close()


def fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_torch_save(payload: dict[str, Any], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            torch.save(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, destination)
        fsync_directory(destination.parent)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def save_checkpoint(
    output_dir: Path,
    step: int,
    model: nn.Module,
    optimizer: torch.optim.Optimizer,
    train_rng: np.random.Generator,
    config: Config,
    dev_hash: str,
    code_hash: str,
    metrics: dict[str, Any],
) -> Path:
    checkpoint_dir = output_dir / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "step": step,
        "model": model.state_dict(),
        "optimizer": optimizer.state_dict(),
        "numpy_rng": train_rng.bit_generator.state,
        "torch_cpu_rng": torch.get_rng_state(),
        "torch_mps_rng": torch.mps.get_rng_state() if torch.backends.mps.is_available() else None,
        "config": dataclasses.asdict(config),
        "dev_hash": dev_hash,
        "source_hash": code_hash,
        "metrics": metrics,
    }
    numbered = checkpoint_dir / f"step_{step:09d}.pt"
    atomic_torch_save(payload, numbered)
    atomic_torch_save(payload, checkpoint_dir / "latest.pt")
    first_trained = checkpoint_dir / "first_trained.pt"
    if not first_trained.exists():
        atomic_torch_save(payload, first_trained)
    numbered_files = sorted(checkpoint_dir.glob("step_*.pt"))
    for old in numbered_files[: -config.keep_checkpoints]:
        old.unlink()
    fsync_directory(checkpoint_dir)
    return numbered


def load_checkpoint(
    path: Path,
    model: nn.Module,
    optimizer: torch.optim.Optimizer,
    train_rng: np.random.Generator,
    config: Config,
    dev_hash: str,
) -> tuple[int, dict[str, Any]]:
    payload = torch.load(path, map_location="cpu", weights_only=False)
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("checkpoint schema version mismatch")
    if payload.get("config") != dataclasses.asdict(config):
        raise RuntimeError("checkpoint configuration mismatch")
    if payload.get("dev_hash") != dev_hash:
        raise RuntimeError("checkpoint fixed-dev manifest mismatch")
    model.load_state_dict(payload["model"])
    optimizer.load_state_dict(payload["optimizer"])
    train_rng.bit_generator.state = payload["numpy_rng"]
    torch.set_rng_state(payload["torch_cpu_rng"])
    if payload.get("torch_mps_rng") is not None and torch.backends.mps.is_available():
        torch.mps.set_rng_state(payload["torch_mps_rng"])
    return int(payload["step"]), dict(payload.get("metrics", {}))


def set_learning_rate(optimizer: torch.optim.Optimizer, config: Config, step: int) -> float:
    warmup = min(1.0, step / max(config.warmup_steps, 1))
    # Infinite-horizon inverse-root decay begins gently after 2k steps.
    decay = math.sqrt(2000.0 / max(step, 2000))
    learning_rate = config.learning_rate * warmup * decay
    for group in optimizer.param_groups:
        group["lr"] = learning_rate
    return learning_rate


def install_signal_handlers() -> None:
    def request_stop(signum: int, _frame: Any) -> None:
        global STOP_REQUESTED
        STOP_REQUESTED = True
        sys.stderr.write(f"received signal {signum}; checkpointing after current step\n")
        sys.stderr.flush()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)


def acquire_run_lock(output_dir: Path) -> Any:
    output_dir.mkdir(parents=True, exist_ok=True)
    lock = (output_dir / "trainer.lock").open("a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise RuntimeError(f"another trainer holds {output_dir / 'trainer.lock'}") from error
    lock.seek(0)
    lock.truncate()
    lock.write(f"{os.getpid()}\n")
    lock.flush()
    os.fsync(lock.fileno())
    return lock


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=script_dir / "run")
    parser.add_argument("--max-steps", type=int, default=0, help="0 trains continuously")
    parser.add_argument("--batch-size", type=int, default=Config.batch_size)
    parser.add_argument("--dev-size", type=int, default=Config.dev_size)
    parser.add_argument("--hidden-size", type=int, default=Config.hidden_size)
    parser.add_argument("--depth", type=int, default=Config.depth)
    parser.add_argument("--log-interval", type=int, default=Config.log_interval)
    parser.add_argument("--eval-interval", type=int, default=Config.eval_interval)
    parser.add_argument("--checkpoint-interval", type=int, default=Config.checkpoint_interval)
    parser.add_argument("--cpu", action="store_true", help="diagnostic fallback only")
    parser.add_argument("--fresh", action="store_true", help="ignore an existing latest checkpoint")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = dataclasses.replace(
        Config(),
        batch_size=args.batch_size,
        dev_size=args.dev_size,
        hidden_size=args.hidden_size,
        depth=args.depth,
        log_interval=args.log_interval,
        eval_interval=args.eval_interval,
        checkpoint_interval=args.checkpoint_interval,
    )
    if max(config.log_interval, config.eval_interval, config.checkpoint_interval) > 100:
        raise ValueError("durability/evaluation intervals must each be <=100 steps")
    if not args.cpu and not torch.backends.mps.is_available():
        raise RuntimeError("Apple MPS is unavailable; use --cpu only for diagnostics")
    device = torch.device("cpu" if args.cpu else "mps")
    chacha_self_test()
    install_signal_handlers()
    args.output_dir = args.output_dir.resolve()
    lock_handle = acquire_run_lock(args.output_dir)

    code_hash = source_hash()
    train_rng = np.random.default_rng(config.seed)
    dev_rng = np.random.default_rng(config.dev_seed)
    dev = generate_batch(dev_rng, config.dev_size)
    dev_hash = batch_manifest_hash(dev)
    dev_visible = make_fixed_dev_mask(dev.states, config.dev_seed ^ 0x5A5A)

    torch.manual_seed(config.seed)
    if device.type == "mps":
        torch.mps.manual_seed(config.seed)
    model = LivingStreamModel(config.hidden_size, config.depth).to(device)
    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=config.learning_rate,
        betas=(0.9, 0.95),
        weight_decay=config.weight_decay,
        foreach=False,
        fused=False,
    )
    logger = DurableJSONL(args.output_dir / "metrics.jsonl")
    latest = args.output_dir / "checkpoints" / "latest.pt"
    step = 0
    last_metrics: dict[str, Any] = {}
    if latest.exists() and not args.fresh:
        step, last_metrics = load_checkpoint(
            latest, model, optimizer, train_rng, config, dev_hash
        )
        model.to(device)
        for state in optimizer.state.values():
            for key, value in state.items():
                if isinstance(value, Tensor):
                    state[key] = value.to(device)

    baseline = evaluate(model, dev, dev_visible, device)
    logger.write(
        {
            "event": "baseline" if step == 0 else "resume_baseline",
            "timestamp": time.time(),
            "pid": os.getpid(),
            "step": step,
            "device": str(device),
            "source_hash": code_hash,
            "dev_manifest_sha256": dev_hash,
            "attacker_schema": ["counter_nonce_128_bits", "feedforward_final_512_bits"],
            "internal_x20_allowed": False,
            **baseline,
        }
    )
    started = time.perf_counter()
    interval_started = started
    interval_examples = 0
    try:
        while not STOP_REQUESTED and (args.max_steps <= 0 or step < args.max_steps):
            batch = generate_batch(train_rng, config.batch_size)
            step += 1
            learning_rate = set_learning_rate(optimizer, config, step)
            last_metrics = train_step(model, optimizer, batch, device)
            interval_examples += config.batch_size

            should_eval = step % config.eval_interval == 0
            should_log = step % config.log_interval == 0
            should_checkpoint = step % config.checkpoint_interval == 0
            dev_metrics: dict[str, Any] = {}
            if should_eval:
                dev_metrics = evaluate(model, dev, dev_visible, device)
            if should_log or should_eval:
                now = time.perf_counter()
                elapsed = max(now - interval_started, 1e-9)
                logger.write(
                    {
                        "event": "train",
                        "timestamp": time.time(),
                        "pid": os.getpid(),
                        "step": step,
                        "device": str(device),
                        "learning_rate": learning_rate,
                        "examples_per_second": interval_examples / elapsed,
                        "elapsed_seconds": now - started,
                        **last_metrics,
                        **dev_metrics,
                    }
                )
                interval_started = now
                interval_examples = 0
            if should_checkpoint:
                checkpoint = save_checkpoint(
                    args.output_dir,
                    step,
                    model,
                    optimizer,
                    train_rng,
                    config,
                    dev_hash,
                    code_hash,
                    {**last_metrics, **dev_metrics},
                )
                logger.write(
                    {
                        "event": "checkpoint",
                        "timestamp": time.time(),
                        "pid": os.getpid(),
                        "step": step,
                        "path": str(checkpoint),
                        "source_hash": code_hash,
                        **dev_metrics,
                    }
                )
    finally:
        if step > 0:
            final_dev = evaluate(model, dev, dev_visible, device)
            checkpoint = save_checkpoint(
                args.output_dir,
                step,
                model,
                optimizer,
                train_rng,
                config,
                dev_hash,
                code_hash,
                {**last_metrics, **final_dev},
            )
            logger.write(
                {
                    "event": "shutdown",
                    "timestamp": time.time(),
                    "pid": os.getpid(),
                    "step": step,
                    "path": str(checkpoint),
                    **final_dev,
                }
            )
        logger.close()
        lock_handle.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
