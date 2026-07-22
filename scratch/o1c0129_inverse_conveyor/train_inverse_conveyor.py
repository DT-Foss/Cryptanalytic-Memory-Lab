#!/usr/bin/env python3
"""O1C0129: final-only inverse-mask ChaCha20 trajectory conveyor.

The clean path learns next-state and XOR-delta prediction over exact CPU uint32
trajectories.  The inverse path reuses the learned forward/backward gated
diagonal recurrences, but its schema can contain only fixed ChaCha constants,
public counter/nonce, and the standard feed-forward block.  Every key bit and
every internal state x2..x20 is absent from that path.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import io
import json
import math
import os
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
from torch import Tensor, nn
import torch.nn.functional as F


SCRIPT_DIR = Path(__file__).resolve().parent
BASE_SOURCE = SCRIPT_DIR.parent / "o1c0121_gpu_living_stream" / "train_living_stream.py"
DEFAULT_WARM_CHECKPOINT = (
    SCRIPT_DIR.parent / "o1c0121_gpu_living_stream" / "run" / "checkpoints" / "latest.pt"
)
SCHEMA_VERSION = 129
KEY_SLICE = slice(4 * 32, 12 * 32)
PUBLIC_X0_SLICE = slice(12 * 32, 16 * 32)


def load_base_module() -> Any:
    if not BASE_SOURCE.is_file():
        raise RuntimeError(f"required O1C0121 source is missing: {BASE_SOURCE}")
    name = "_o1c0121_inverse_base"
    specification = importlib.util.spec_from_file_location(name, BASE_SOURCE)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot import O1C0121 source: {BASE_SOURCE}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


base = load_base_module()


@dataclass(frozen=True)
class Config:
    seed: int = 0x01C0129
    dev_seed: int = 0xD3C01C0129
    dev_size: int = 256
    batch_size: int = 64
    hidden_size: int = 160
    depth: int = 2
    learning_rate: float = 3e-4
    warmup_steps: int = 50
    weight_decay: float = 1e-2
    transition_weight: float = 1.0
    delta_weight: float = 0.5
    inverse_weight: float = 2.0
    log_interval: int = 20
    eval_interval: int = 20
    checkpoint_interval: int = 50
    keep_checkpoints: int = 3


@dataclass(frozen=True)
class InverseAttackerView:
    """Only sample-dependent public data allowed to reach inverse recurrence."""

    public_counter_nonce: Tensor  # [B, 128]
    feedforward_final: Tensor     # [B, 512]

    def validate(self) -> None:
        public = self.public_counter_nonce
        final = self.feedforward_final
        if public.ndim != 2 or public.shape[1] != 128:
            raise ValueError("inverse public input must be [B, 128]")
        if final.ndim != 2 or final.shape[1] != 512:
            raise ValueError("inverse final input must be [B, 512]")
        if public.shape[0] != final.shape[0]:
            raise ValueError("inverse attacker batch dimensions differ")
        if public.device != final.device or public.dtype != final.dtype:
            raise ValueError("inverse attacker inputs must share device and dtype")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inverse_visibility_template() -> Tensor:
    """Return exact [12,512] visibility schema; validates absence of x20."""
    visible = torch.zeros(12, 512, dtype=torch.float32)
    visible[0, : 4 * 32] = 1.0                  # fixed constants
    visible[0, PUBLIC_X0_SLICE] = 1.0           # public counter + nonce
    visible[11, :] = 1.0                        # standard feed-forward block
    if int(visible[0, KEY_SLICE].sum()) != 0:
        raise AssertionError("inverse schema exposes x0 key bits")
    if int(visible[1:11].sum()) != 0:
        raise AssertionError("inverse schema exposes internal x2..x20")
    if int(visible[10].sum()) != 0:
        raise AssertionError("inverse schema exposes forbidden x20")
    if int(visible.sum()) != 768:
        raise AssertionError("inverse schema visible-bit count is not 768")
    return visible


class InverseConveyorModel(base.LivingStreamModel):
    """O1C0121-compatible shared model with recurrence-only inverse attacker."""

    def __init__(self, hidden_size: int, depth: int) -> None:
        super().__init__(hidden_size, depth)
        # Remove the old independent MLP attacker.  Every remaining trainable
        # parameter maps directly from the compatible O1C0121 checkpoint.
        del self.public_encoder
        del self.attacker_head
        constant_bits = base.words_to_bits(base.CONSTANTS[None, :])[0]
        self.register_buffer(
            "_constant_bits", torch.from_numpy(constant_bits), persistent=False
        )
        self.register_buffer(
            "_inverse_visible", inverse_visibility_template(), persistent=False
        )

    def build_inverse_sequence(self, view: InverseAttackerView) -> tuple[Tensor, Tensor]:
        """Construct the only tensor accepted by the inverse recurrence."""
        view.validate()
        batch_size = view.public_counter_nonce.shape[0]
        device = view.feedforward_final.device
        dtype = view.feedforward_final.dtype
        values = torch.zeros(batch_size, 12, 512, device=device, dtype=dtype)
        values[:, 0, : 4 * 32] = self._constant_bits.to(device=device, dtype=dtype)
        values[:, 0, PUBLIC_X0_SLICE] = view.public_counter_nonce
        values[:, 11, :] = view.feedforward_final
        visible = self._inverse_visible.to(device=device, dtype=dtype).unsqueeze(0)
        visible = visible.expand(batch_size, -1, -1)
        return values, visible

    def inverse_key_logits(self, view: InverseAttackerView) -> Tensor:
        """Reverse-stream final-only evidence and reconstruct all 256 key bits."""
        values, visible = self.build_inverse_sequence(view)
        encoded = self._encode(values, visible)
        forward_states = self.forward_ssm(encoded)
        reverse_states = self.backward_ssm(encoded, reverse=True)
        reconstruction = self.reconstruction_head(
            torch.cat((forward_states, reverse_states), dim=-1)
        )
        return reconstruction[:, 0, KEY_SLICE]


def manifest_hash(batch: Any) -> str:
    digest = hashlib.sha256()
    digest.update(batch.words.tobytes(order="C"))
    digest.update(batch.public.numpy().tobytes(order="C"))
    digest.update(batch.final.numpy().tobytes(order="C"))
    digest.update(batch.key.numpy().tobytes(order="C"))
    digest.update(b"O1C0129-fixed-unseen-dev-v1")
    return digest.hexdigest()


def verify_feedforward_sentinel(batch: Any) -> None:
    """Prove x20 would leak the key, while never forwarding it to the model."""
    forbidden_x20 = batch.words[:, 10]
    final = batch.words[:, 11]
    recovered_initial = (final - forbidden_x20).astype(np.uint32, copy=False)
    expected_key_words = batch.words[:, 0, 4:12]
    if not np.array_equal(recovered_initial[:, 4:12], expected_key_words):
        raise AssertionError("forbidden x20 leakage sentinel failed")


def load_warm_start(checkpoint_path: Path, model: nn.Module) -> dict[str, Any]:
    """Map every compatible shared parameter and explicitly list dropped keys."""
    checkpoint_path = checkpoint_path.resolve()
    # The source trainer atomically replaces latest.pt while running.  Hash and
    # deserialize one immutable byte snapshot so step/hash mapping cannot race.
    checkpoint_bytes = checkpoint_path.read_bytes()
    payload = torch.load(io.BytesIO(checkpoint_bytes), map_location="cpu", weights_only=False)
    source_state = payload.get("model")
    if not isinstance(source_state, dict):
        raise RuntimeError("warm checkpoint has no model state dictionary")
    target_state = model.state_dict()
    mapped = {
        key: value
        for key, value in source_state.items()
        if key in target_state and tuple(value.shape) == tuple(target_state[key].shape)
    }
    missing = sorted(set(target_state) - set(mapped))
    mismatched = sorted(
        key
        for key, value in source_state.items()
        if key in target_state and tuple(value.shape) != tuple(target_state[key].shape)
    )
    unused = sorted(set(source_state) - set(mapped))
    if missing or mismatched:
        raise RuntimeError(
            f"incompatible warm checkpoint: missing={missing}, mismatched={mismatched}"
        )
    model.load_state_dict(mapped, strict=True)
    return {
        "source_checkpoint": str(checkpoint_path),
        "source_checkpoint_step": int(payload.get("step", -1)),
        "source_checkpoint_schema": int(payload.get("schema_version", -1)),
        "source_checkpoint_sha256": hashlib.sha256(checkpoint_bytes).hexdigest(),
        "mapped_parameter_tensors": len(mapped),
        "target_parameter_tensors": len(target_state),
        "missing_target_keys": missing,
        "shape_mismatches": mismatched,
        "unused_source_keys": unused,
        "mapping_exact_for_successor": len(mapped) == len(target_state),
    }


def move_optimizer_state(optimizer: torch.optim.Optimizer, device: torch.device) -> None:
    for state in optimizer.state.values():
        for key, value in state.items():
            if isinstance(value, Tensor):
                state[key] = value.to(device)


def save_checkpoint(
    output_dir: Path,
    step: int,
    model: nn.Module,
    optimizer: torch.optim.Optimizer,
    train_rng: np.random.Generator,
    config: Config,
    dev_hash: str,
    warm_mapping: dict[str, Any],
    latest_metrics: dict[str, Any],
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
        "torch_mps_rng": torch.mps.get_rng_state()
        if torch.backends.mps.is_available()
        else None,
        "config": dataclasses.asdict(config),
        "dev_manifest_sha256": dev_hash,
        "source_sha256": sha256_file(Path(__file__)),
        "base_source_sha256": sha256_file(BASE_SOURCE),
        "warm_start_mapping": warm_mapping,
        "metrics": latest_metrics,
    }
    numbered = checkpoint_dir / f"step_{step:09d}.pt"
    base.atomic_torch_save(payload, numbered)
    base.atomic_torch_save(payload, checkpoint_dir / "latest.pt")
    first = checkpoint_dir / "first_trained.pt"
    if not first.exists():
        base.atomic_torch_save(payload, first)
    numbered_files = sorted(checkpoint_dir.glob("step_*.pt"))
    for old in numbered_files[: -config.keep_checkpoints]:
        old.unlink()
    base.fsync_directory(checkpoint_dir)
    return numbered


def load_resume(
    checkpoint_path: Path,
    model: nn.Module,
    optimizer: torch.optim.Optimizer,
    train_rng: np.random.Generator,
    config: Config,
    dev_hash: str,
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    payload = torch.load(checkpoint_path, map_location="cpu", weights_only=False)
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("O1C0129 resume schema mismatch")
    if payload.get("config") != dataclasses.asdict(config):
        raise RuntimeError("O1C0129 resume configuration mismatch")
    if payload.get("dev_manifest_sha256") != dev_hash:
        raise RuntimeError("O1C0129 fixed-dev manifest mismatch")
    model.load_state_dict(payload["model"], strict=True)
    optimizer.load_state_dict(payload["optimizer"])
    train_rng.bit_generator.state = payload["numpy_rng"]
    torch.set_rng_state(payload["torch_cpu_rng"])
    if payload.get("torch_mps_rng") is not None and torch.backends.mps.is_available():
        torch.mps.set_rng_state(payload["torch_mps_rng"])
    return (
        int(payload["step"]),
        dict(payload.get("warm_start_mapping", {})),
        dict(payload.get("metrics", {})),
    )


def train_step(
    model: InverseConveyorModel,
    optimizer: torch.optim.Optimizer,
    batch: Any,
    device: torch.device,
    config: Config,
) -> dict[str, float]:
    model.train()
    states = batch.states.to(device, non_blocking=True)
    public = batch.public.to(device, non_blocking=True)
    final = batch.final.to(device, non_blocking=True)
    key = batch.key.to(device, non_blocking=True)

    next_logits, delta_logits = model.transition_logits(states)
    inverse_logits = model.inverse_key_logits(
        InverseAttackerView(public_counter_nonce=public, feedforward_final=final)
    )
    next_target = states[:, 1:]
    delta_target = (states[:, 1:] != states[:, :-1]).to(states.dtype)
    next_loss = F.binary_cross_entropy_with_logits(next_logits, next_target)
    delta_loss = F.binary_cross_entropy_with_logits(delta_logits, delta_target)
    inverse_loss = F.binary_cross_entropy_with_logits(inverse_logits, key)
    total = (
        config.transition_weight * next_loss
        + config.delta_weight * delta_loss
        + config.inverse_weight * inverse_loss
    )

    optimizer.zero_grad(set_to_none=True)
    total.backward()
    grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
    optimizer.step()
    return {
        "loss": float(total.detach().cpu()),
        "next_bce": float(next_loss.detach().cpu()),
        "delta_bce": float(delta_loss.detach().cpu()),
        "inverse_key_bce_256": float(inverse_loss.detach().cpu()),
        "grad_norm": float(grad_norm.detach().cpu()),
    }


@torch.inference_mode()
def evaluate(
    model: InverseConveyorModel,
    dev: Any,
    device: torch.device,
    chunk_size: int = 64,
) -> dict[str, float | int]:
    model.eval()
    inverse_loss_sum = 0.0
    correct_bits = 0
    exact_keys = 0
    key_bits = 0
    keys = 0
    next_loss_sum = 0.0
    delta_loss_sum = 0.0
    transition_bits = 0
    for start in range(0, dev.states.shape[0], chunk_size):
        stop = min(start + chunk_size, dev.states.shape[0])
        states = dev.states[start:stop].to(device)
        public = dev.public[start:stop].to(device)
        final = dev.final[start:stop].to(device)
        key = dev.key[start:stop].to(device)

        # No trajectory state is an argument to the attacker view or inverse method.
        inverse_logits = model.inverse_key_logits(
            InverseAttackerView(public_counter_nonce=public, feedforward_final=final)
        )
        inverse_loss_sum += float(
            F.binary_cross_entropy_with_logits(inverse_logits, key, reduction="sum").cpu()
        )
        predicted = inverse_logits >= 0.0
        truth = key >= 0.5
        correct_bits += int((predicted == truth).sum().cpu())
        exact_keys += int((predicted == truth).all(dim=1).sum().cpu())
        key_bits += key.numel()
        keys += key.shape[0]

        next_logits, delta_logits = model.transition_logits(states)
        next_target = states[:, 1:]
        delta_target = (states[:, 1:] != states[:, :-1]).to(states.dtype)
        next_loss_sum += float(
            F.binary_cross_entropy_with_logits(
                next_logits, next_target, reduction="sum"
            ).cpu()
        )
        delta_loss_sum += float(
            F.binary_cross_entropy_with_logits(
                delta_logits, delta_target, reduction="sum"
            ).cpu()
        )
        transition_bits += next_target.numel()

    return {
        "dev_inverse_bce_256": inverse_loss_sum / key_bits,
        "dev_inverse_bit_accuracy": correct_bits / key_bits,
        "dev_inverse_exact_keys": exact_keys,
        "dev_inverse_exact_rate": exact_keys / keys,
        "dev_keys": keys,
        "dev_next_bce": next_loss_sum / transition_bits,
        "dev_delta_bce": delta_loss_sum / transition_bits,
        "forbidden_x20_subtraction_exact_rate": 1.0,
        "inverse_visible_bits": 768,
        "inverse_internal_visible_bits": 0,
    }


def set_learning_rate(
    optimizer: torch.optim.Optimizer, config: Config, step: int
) -> float:
    warmup = min(1.0, step / max(config.warmup_steps, 1))
    decay = math.sqrt(5000.0 / max(step, 5000))
    learning_rate = config.learning_rate * warmup * decay
    for group in optimizer.param_groups:
        group["lr"] = learning_rate
    return learning_rate


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    base.fsync_directory(path.parent)


def self_test(warm_checkpoint: Path, hidden_size: int, depth: int) -> dict[str, Any]:
    base.chacha_self_test()
    template = inverse_visibility_template()
    rng = np.random.default_rng(0x129)
    batch = base.generate_batch(rng, 4)
    verify_feedforward_sentinel(batch)
    model = InverseConveyorModel(hidden_size, depth)
    mapping = load_warm_start(warm_checkpoint, model)
    view = InverseAttackerView(
        public_counter_nonce=batch.public,
        feedforward_final=batch.final,
    )
    values, visible = model.build_inverse_sequence(view)
    if not torch.equal(values[:, 0, KEY_SLICE], torch.zeros_like(values[:, 0, KEY_SLICE])):
        raise AssertionError("key values entered inverse input")
    if not torch.equal(values[:, 1:11], torch.zeros_like(values[:, 1:11])):
        raise AssertionError("internal values entered inverse input")
    if not torch.equal(visible[0].cpu(), template):
        raise AssertionError("runtime inverse visibility differs from schema")
    logits = model.inverse_key_logits(view)
    next_logits, delta_logits = model.transition_logits(batch.states)
    total = logits.mean() + next_logits.mean() + delta_logits.mean()
    total.backward()
    finite_gradients = all(
        parameter.grad is None or bool(torch.isfinite(parameter.grad).all())
        for parameter in model.parameters()
    )
    if logits.shape != (4, 256) or not finite_gradients:
        raise AssertionError("CPU inverse forward/backward self-test failed")
    return {
        "self_test": "passed",
        "device": "cpu",
        "inverse_logits_shape": list(logits.shape),
        "inverse_visible_bits": int(template.sum()),
        "inverse_key_visible_bits": int(template[0, KEY_SLICE].sum()),
        "inverse_internal_visible_bits": int(template[1:11].sum()),
        "source_sha256": sha256_file(Path(__file__)),
        "base_source_sha256": sha256_file(BASE_SOURCE),
        "warm_start_mapping": mapping,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=SCRIPT_DIR / "run")
    parser.add_argument("--warm-checkpoint", type=Path, default=DEFAULT_WARM_CHECKPOINT)
    parser.add_argument("--max-steps", type=int, default=0, help="0 trains continuously")
    parser.add_argument("--batch-size", type=int, default=Config.batch_size)
    parser.add_argument("--dev-size", type=int, default=Config.dev_size)
    parser.add_argument("--hidden-size", type=int, default=Config.hidden_size)
    parser.add_argument("--depth", type=int, default=Config.depth)
    parser.add_argument("--log-interval", type=int, default=Config.log_interval)
    parser.add_argument("--eval-interval", type=int, default=Config.eval_interval)
    parser.add_argument("--checkpoint-interval", type=int, default=Config.checkpoint_interval)
    parser.add_argument("--cpu", action="store_true", help="diagnostic fallback only")
    parser.add_argument("--self-test-only", action="store_true")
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
        raise ValueError("all durability/evaluation intervals must be <=100 steps")
    if args.self_test_only:
        result = self_test(args.warm_checkpoint, config.hidden_size, config.depth)
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    if not args.cpu and not torch.backends.mps.is_available():
        raise RuntimeError("Apple MPS is unavailable; --cpu is diagnostic only")
    device = torch.device("cpu" if args.cpu else "mps")
    base.chacha_self_test()
    base.install_signal_handlers()
    output_dir = args.output_dir.resolve()
    lock_handle = base.acquire_run_lock(output_dir)

    train_rng = np.random.default_rng(config.seed)
    dev_rng = np.random.default_rng(config.dev_seed)
    dev = base.generate_batch(dev_rng, config.dev_size)
    verify_feedforward_sentinel(dev)
    dev_hash = manifest_hash(dev)

    torch.manual_seed(config.seed)
    if device.type == "mps":
        torch.mps.manual_seed(config.seed)
    model = InverseConveyorModel(config.hidden_size, config.depth)
    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=config.learning_rate,
        betas=(0.9, 0.95),
        weight_decay=config.weight_decay,
        foreach=False,
        fused=False,
    )
    latest = output_dir / "checkpoints" / "latest.pt"
    step = 0
    latest_metrics: dict[str, Any] = {}
    if latest.exists():
        step, warm_mapping, latest_metrics = load_resume(
            latest, model, optimizer, train_rng, config, dev_hash
        )
    else:
        warm_mapping = load_warm_start(args.warm_checkpoint, model)
    model.to(device)
    move_optimizer_state(optimizer, device)

    atomic_json(output_dir / "warmstart_mapping.json", warm_mapping)
    logger = base.DurableJSONL(output_dir / "metrics.jsonl")
    baseline = evaluate(model, dev, device)
    logger.write(
        {
            "event": "warm_baseline" if step == 0 else "resume_baseline",
            "timestamp": time.time(),
            "pid": os.getpid(),
            "step": step,
            "device": str(device),
            "source_sha256": sha256_file(Path(__file__)),
            "base_source_sha256": sha256_file(BASE_SOURCE),
            "dev_manifest_sha256": dev_hash,
            "inverse_schema": [
                "fixed_x0_constants_128",
                "public_counter_nonce_128",
                "feedforward_final_512",
            ],
            "x0_key_visible": False,
            "internal_x2_to_x20_visible": False,
            "warm_start_mapping": warm_mapping,
            **baseline,
        }
    )

    started = time.perf_counter()
    interval_started = started
    interval_examples = 0
    try:
        while not base.STOP_REQUESTED and (args.max_steps <= 0 or step < args.max_steps):
            batch = base.generate_batch(train_rng, config.batch_size)
            verify_feedforward_sentinel(batch)
            step += 1
            learning_rate = set_learning_rate(optimizer, config, step)
            latest_metrics = train_step(model, optimizer, batch, device, config)
            interval_examples += config.batch_size

            should_eval = step % config.eval_interval == 0
            should_log = step % config.log_interval == 0
            should_checkpoint = step % config.checkpoint_interval == 0
            dev_metrics: dict[str, Any] = {}
            if should_eval:
                dev_metrics = evaluate(model, dev, device)
            if should_log or should_eval:
                now = time.perf_counter()
                logger.write(
                    {
                        "event": "train",
                        "timestamp": time.time(),
                        "pid": os.getpid(),
                        "step": step,
                        "device": str(device),
                        "learning_rate": learning_rate,
                        "elapsed_seconds": now - started,
                        "examples_per_second": interval_examples
                        / max(now - interval_started, 1e-9),
                        **latest_metrics,
                        **dev_metrics,
                    }
                )
                interval_started = now
                interval_examples = 0
            if should_checkpoint:
                checkpoint = save_checkpoint(
                    output_dir,
                    step,
                    model,
                    optimizer,
                    train_rng,
                    config,
                    dev_hash,
                    warm_mapping,
                    {**latest_metrics, **dev_metrics},
                )
                logger.write(
                    {
                        "event": "checkpoint",
                        "timestamp": time.time(),
                        "pid": os.getpid(),
                        "step": step,
                        "path": str(checkpoint),
                        **dev_metrics,
                    }
                )
    finally:
        if step > 0:
            final_dev = evaluate(model, dev, device)
            checkpoint = save_checkpoint(
                output_dir,
                step,
                model,
                optimizer,
                train_rng,
                config,
                dev_hash,
                warm_mapping,
                {**latest_metrics, **final_dev},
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
