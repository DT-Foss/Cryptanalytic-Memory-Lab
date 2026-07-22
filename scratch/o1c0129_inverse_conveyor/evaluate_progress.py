#!/usr/bin/env python3
"""Read-only progress and one-shot transfer evaluator for live O1C0129.

Checkpoint selection and per-coordinate ranking use only the trainer's fixed
development set.  On the first invocation, the selected coordinate shortlist
and checkpoint are frozen before a disjoint deterministic holdout is generated.
That holdout result is persisted and never recomputed on later progress runs.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import math
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
from torch import Tensor
import torch.nn.functional as F


SCRIPT_DIR = Path(__file__).resolve().parent
TRAINER_SOURCE = SCRIPT_DIR / "train_inverse_conveyor.py"
WORKSPACE = SCRIPT_DIR.parents[1]
DEFAULT_CHECKPOINT_DIR = SCRIPT_DIR / "run" / "checkpoints"
DEFAULT_RESEARCH_DIR = WORKSPACE / "research"
FROZEN_NAME = "O1C0129_FROZEN_SHORTLIST.json"
HOLDOUT_NAME = "O1C0129_HOLDOUT_ONESHOT.json"
HOLDOUT_SEED = 0x484F4C440129
CHANCE_BCE = math.log(2.0)


def load_trainer_module() -> Any:
    name = "_o1c0129_progress_target"
    specification = importlib.util.spec_from_file_location(name, TRAINER_SOURCE)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot import trainer source: {TRAINER_SOURCE}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


trainer = load_trainer_module()


@dataclass(frozen=True)
class CheckpointSnapshot:
    step: int
    sha256: str
    source_path: str
    payload: dict[str, Any]


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True, indent=2, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    trainer.base.fsync_directory(path.parent)


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise RuntimeError(f"expected JSON object in {path}")
    return value


def observed_trainer_pid(checkpoint_dir: Path) -> int | None:
    lock_path = checkpoint_dir.parent / "trainer.lock"
    try:
        return int(lock_path.read_text(encoding="utf-8").strip())
    except (FileNotFoundError, ValueError):
        return None


def snapshot_checkpoint(path: Path) -> CheckpointSnapshot:
    checkpoint_bytes = path.read_bytes()
    digest = hashlib.sha256(checkpoint_bytes).hexdigest()
    payload = torch.load(io.BytesIO(checkpoint_bytes), map_location="cpu", weights_only=False)
    if payload.get("schema_version") != trainer.SCHEMA_VERSION:
        raise RuntimeError(f"not an O1C0129 checkpoint: {path}")
    return CheckpointSnapshot(
        step=int(payload["step"]),
        sha256=digest,
        source_path=str(path.resolve()),
        payload=payload,
    )


def retained_snapshots(checkpoint_dir: Path) -> list[CheckpointSnapshot]:
    """Take immutable byte snapshots without locking or modifying the trainer."""
    candidates = [checkpoint_dir / "first_trained.pt"]
    candidates.extend(sorted(checkpoint_dir.glob("step_*.pt")))
    candidates.append(checkpoint_dir / "latest.pt")
    by_step: dict[int, CheckpointSnapshot] = {}
    for path in candidates:
        if not path.is_file():
            continue
        try:
            snapshot = snapshot_checkpoint(path)
        except FileNotFoundError:
            # A retained numbered checkpoint can rotate between glob and read.
            continue
        existing = by_step.get(snapshot.step)
        if existing is None or "step_" in Path(snapshot.source_path).name:
            by_step[snapshot.step] = snapshot
    snapshots = sorted(by_step.values(), key=lambda item: item.step)
    if not snapshots:
        raise RuntimeError(f"no readable O1C0129 checkpoints in {checkpoint_dir}")
    configs = {json.dumps(item.payload["config"], sort_keys=True) for item in snapshots}
    dev_hashes = {item.payload["dev_manifest_sha256"] for item in snapshots}
    if len(configs) != 1 or len(dev_hashes) != 1:
        raise RuntimeError("retained checkpoints do not share one config/dev manifest")
    return snapshots


def rebuild_fixed_dev(snapshot: CheckpointSnapshot) -> tuple[Any, str]:
    config = trainer.Config(**snapshot.payload["config"])
    dev_rng = np.random.default_rng(config.dev_seed)
    dev = trainer.base.generate_batch(dev_rng, config.dev_size)
    trainer.verify_feedforward_sentinel(dev)
    dev_hash = trainer.manifest_hash(dev)
    expected = snapshot.payload["dev_manifest_sha256"]
    if dev_hash != expected:
        raise RuntimeError(
            f"fixed-dev reconstruction mismatch: rebuilt={dev_hash}, checkpoint={expected}"
        )
    return dev, dev_hash


def build_model(snapshot: CheckpointSnapshot) -> Any:
    config = trainer.Config(**snapshot.payload["config"])
    model = trainer.InverseConveyorModel(config.hidden_size, config.depth)
    model.load_state_dict(snapshot.payload["model"], strict=True)
    model.eval()
    return model


@torch.inference_mode()
def score_dataset(model: Any, dataset: Any, chunk_size: int) -> dict[str, Any]:
    coordinate_loss = torch.zeros(256, dtype=torch.float64)
    coordinate_correct = torch.zeros(256, dtype=torch.float64)
    coordinate_margin = torch.zeros(256, dtype=torch.float64)
    full_nll_sum = 0.0
    exact_keys = 0
    exact_bytes = 0
    samples = int(dataset.key.shape[0])
    for start in range(0, samples, chunk_size):
        stop = min(start + chunk_size, samples)
        public = dataset.public[start:stop]
        final = dataset.final[start:stop]
        key = dataset.key[start:stop]
        logits = model.inverse_key_logits(
            trainer.InverseAttackerView(
                public_counter_nonce=public,
                feedforward_final=final,
            )
        )
        element_loss = F.binary_cross_entropy_with_logits(logits, key, reduction="none")
        prediction = logits >= 0.0
        truth = key >= 0.5
        correct = prediction == truth
        signed_margin = (2.0 * key - 1.0) * logits
        coordinate_loss += element_loss.double().sum(dim=0)
        coordinate_correct += correct.double().sum(dim=0)
        coordinate_margin += signed_margin.double().sum(dim=0)
        full_nll_sum += float(element_loss.double().sum())
        exact_keys += int(correct.all(dim=1).sum())
        exact_bytes += int(correct.reshape(-1, 32, 8).all(dim=2).sum())

    coordinate_bce = coordinate_loss / samples
    coordinate_accuracy = coordinate_correct / samples
    coordinate_mean_margin = coordinate_margin / samples
    mean_full_key_nll = full_nll_sum / samples
    chance_full_key_nll = 256.0 * CHANCE_BCE
    return {
        "samples": samples,
        "coordinate_bce": coordinate_bce.tolist(),
        "coordinate_accuracy": coordinate_accuracy.tolist(),
        "coordinate_mean_signed_logit_margin": coordinate_mean_margin.tolist(),
        "mean_bit_bce": mean_full_key_nll / 256.0,
        "bit_accuracy": float(coordinate_correct.sum() / (samples * 256)),
        "mean_full_key_nll_nats": mean_full_key_nll,
        "mean_full_key_nll_bits": mean_full_key_nll / CHANCE_BCE,
        "chance_full_key_nll_nats": chance_full_key_nll,
        "full_key_nll_gain_vs_chance_nats": chance_full_key_nll - mean_full_key_nll,
        "exact_keys": exact_keys,
        "exact_key_rate": exact_keys / samples,
        "chance_exact_key_rate": math.ldexp(1.0, -256),
        "exact_bytes": exact_bytes,
        "byte_accuracy": exact_bytes / (samples * 32),
        "mean_exact_bytes_per_key": exact_bytes / samples,
        "chance_byte_accuracy": 1.0 / 256.0,
    }


def coordinate_label(coordinate: int) -> dict[str, int]:
    return {
        "coordinate": coordinate,
        "key_word": coordinate // 32,
        "state_word": 4 + coordinate // 32,
        "word_bit_lsb0": coordinate % 32,
        "key_byte": coordinate // 8,
        "byte_bit_lsb0": coordinate % 8,
    }


def select_shortlist(
    progress: list[dict[str, Any]], shortlist_size: int
) -> tuple[list[int], list[dict[str, Any]], list[int]]:
    """Rank only on fixed dev, using the last three retained checkpoint steps."""
    selection_window = progress[-min(3, len(progress)) :]
    window_steps = [int(item["step"]) for item in selection_window]
    ranked: list[tuple[tuple[float, float, float, float], int, dict[str, Any]]] = []
    for coordinate in range(256):
        gains = [
            CHANCE_BCE - item["fixed_dev"]["coordinate_bce"][coordinate]
            for item in selection_window
        ]
        accuracy_edges = [
            item["fixed_dev"]["coordinate_accuracy"][coordinate] - 0.5
            for item in selection_window
        ]
        margins = [
            item["fixed_dev"]["coordinate_mean_signed_logit_margin"][coordinate]
            for item in selection_window
        ]
        summary = {
            **coordinate_label(coordinate),
            "selection_window_steps": window_steps,
            "minimum_dev_bce_gain_nats": min(gains),
            "mean_dev_bce_gain_nats": sum(gains) / len(gains),
            "minimum_dev_accuracy_edge": min(accuracy_edges),
            "mean_dev_accuracy_edge": sum(accuracy_edges) / len(accuracy_edges),
            "minimum_dev_margin": min(margins),
            "mean_dev_margin": sum(margins) / len(margins),
            "latest_dev_bce": selection_window[-1]["fixed_dev"]["coordinate_bce"][coordinate],
            "latest_dev_accuracy": selection_window[-1]["fixed_dev"]["coordinate_accuracy"][coordinate],
            "latest_dev_margin": selection_window[-1]["fixed_dev"]
            ["coordinate_mean_signed_logit_margin"][coordinate],
        }
        rank_key = (
            summary["minimum_dev_bce_gain_nats"],
            summary["mean_dev_bce_gain_nats"],
            summary["minimum_dev_accuracy_edge"],
            summary["mean_dev_margin"],
        )
        ranked.append((rank_key, coordinate, summary))
    ranked.sort(reverse=True)
    chosen = ranked[:shortlist_size]
    return [item[1] for item in chosen], [item[2] for item in chosen], window_steps


def log_binomial_upper_tail(successes: int, trials: int) -> float:
    """Exact one-sided Binomial(n, 0.5) upper-tail probability in log space."""
    if successes <= 0:
        return 0.0
    if successes > trials:
        return -math.inf
    logs = []
    for value in range(successes, trials + 1):
        logs.append(
            math.lgamma(trials + 1)
            - math.lgamma(value + 1)
            - math.lgamma(trials - value + 1)
            - trials * CHANCE_BCE
        )
    maximum = max(logs)
    return maximum + math.log(sum(math.exp(value - maximum) for value in logs))


def wilson_interval(successes: int, trials: int, z: float = 1.959963984540054) -> list[float]:
    proportion = successes / trials
    denominator = 1.0 + z * z / trials
    center = (proportion + z * z / (2.0 * trials)) / denominator
    radius = (
        z
        * math.sqrt(
            proportion * (1.0 - proportion) / trials + z * z / (4.0 * trials * trials)
        )
        / denominator
    )
    return [center - radius, center + radius]


def freeze_shortlist(
    path: Path,
    selection_snapshot: CheckpointSnapshot,
    dev_hash: str,
    coordinates: list[int],
    selection_details: list[dict[str, Any]],
    selection_window_steps: list[int],
    holdout_size: int,
) -> dict[str, Any]:
    value = {
        "schema": "O1C0129-frozen-shortlist-v1",
        "created_timestamp": time.time(),
        "selection_data": "fixed_dev_only",
        "selection_checkpoint_step": selection_snapshot.step,
        "selection_checkpoint_sha256": selection_snapshot.sha256,
        "selection_checkpoint_source": selection_snapshot.source_path,
        "fixed_dev_manifest_sha256": dev_hash,
        "selection_window_steps": selection_window_steps,
        "coordinates": coordinates,
        "coordinate_details": selection_details,
        "holdout_seed": HOLDOUT_SEED,
        "holdout_size": holdout_size,
        "holdout_examined_at_selection": False,
        "trainer_source_sha256": hashlib.sha256(TRAINER_SOURCE.read_bytes()).hexdigest(),
        "evaluator_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    atomic_json(path, value)
    return value


def evaluate_holdout_once(
    frozen: dict[str, Any],
    selection_snapshot: CheckpointSnapshot,
    holdout_path: Path,
    chunk_size: int,
) -> dict[str, Any]:
    if holdout_path.exists():
        return read_json(holdout_path)
    if selection_snapshot.step != int(frozen["selection_checkpoint_step"]):
        raise RuntimeError("frozen selection checkpoint step is unavailable")
    if selection_snapshot.sha256 != frozen["selection_checkpoint_sha256"]:
        raise RuntimeError("frozen selection checkpoint hash is unavailable")

    # Holdout generation happens only after shortlist/checkpoint are durably frozen.
    holdout_rng = np.random.default_rng(int(frozen["holdout_seed"]))
    holdout = trainer.base.generate_batch(holdout_rng, int(frozen["holdout_size"]))
    trainer.verify_feedforward_sentinel(holdout)
    holdout_manifest = hashlib.sha256()
    holdout_manifest.update(holdout.words.tobytes(order="C"))
    holdout_manifest.update(holdout.public.numpy().tobytes(order="C"))
    holdout_manifest.update(holdout.final.numpy().tobytes(order="C"))
    holdout_manifest.update(holdout.key.numpy().tobytes(order="C"))
    holdout_manifest.update(b"O1C0129-one-shot-holdout-v1")

    model = build_model(selection_snapshot)
    scored = score_dataset(model, holdout, chunk_size)
    coordinates = [int(value) for value in frozen["coordinates"]]
    coordinate_results = []
    stable_transferable = []
    tests = len(coordinates)
    for coordinate in coordinates:
        accuracy = float(scored["coordinate_accuracy"][coordinate])
        successes = int(round(accuracy * scored["samples"]))
        log_p = log_binomial_upper_tail(successes, scored["samples"])
        p_value = math.exp(log_p) if log_p > math.log(sys.float_info.min) else 0.0
        corrected = min(1.0, p_value * tests)
        bce = float(scored["coordinate_bce"][coordinate])
        margin = float(scored["coordinate_mean_signed_logit_margin"][coordinate])
        transferable = (
            corrected < 0.05
            and accuracy > 0.5
            and bce < CHANCE_BCE
            and margin > 0.0
        )
        result = {
            **coordinate_label(coordinate),
            "holdout_bce": bce,
            "holdout_bce_gain_nats": CHANCE_BCE - bce,
            "holdout_accuracy": accuracy,
            "holdout_accuracy_wilson_95": wilson_interval(successes, scored["samples"]),
            "holdout_mean_signed_logit_margin": margin,
            "one_sided_binomial_p": p_value,
            "bonferroni_p_for_frozen_shortlist": corrected,
            "stable_transferable": transferable,
        }
        coordinate_results.append(result)
        if transferable:
            stable_transferable.append(coordinate)

    value = {
        "schema": "O1C0129-one-shot-holdout-v1",
        "created_timestamp": time.time(),
        "selection_checkpoint_step": selection_snapshot.step,
        "selection_checkpoint_sha256": selection_snapshot.sha256,
        "frozen_shortlist_path": str((holdout_path.parent / FROZEN_NAME).resolve()),
        "holdout_seed": int(frozen["holdout_seed"]),
        "holdout_size": int(frozen["holdout_size"]),
        "holdout_manifest_sha256": holdout_manifest.hexdigest(),
        "multiple_testing": f"Bonferroni over {tests} frozen coordinates",
        "coordinate_results": coordinate_results,
        "stable_transferable_coordinates": stable_transferable,
        "stable_transferable_count": len(stable_transferable),
        "full_key_metrics": {
            key: value
            for key, value in scored.items()
            if not key.startswith("coordinate_")
        },
        "interpretation_guard": (
            "Only the frozen shortlist was tested. Selection-set extremes alone are not evidence."
        ),
    }
    atomic_json(holdout_path, value)
    return value


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint-dir", type=Path, default=DEFAULT_CHECKPOINT_DIR)
    parser.add_argument("--research-dir", type=Path, default=DEFAULT_RESEARCH_DIR)
    parser.add_argument("--shortlist-size", type=int, default=8)
    parser.add_argument("--holdout-size", type=int, default=4096)
    parser.add_argument("--chunk-size", type=int, default=128)
    parser.add_argument("--torch-threads", type=int, default=2)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not 1 <= args.shortlist_size <= 32:
        raise ValueError("shortlist size must be between 1 and 32")
    if args.holdout_size < 1024:
        raise ValueError("holdout size must be at least 1024")
    torch.set_num_threads(max(1, args.torch_threads))
    trainer.base.chacha_self_test()

    snapshots = retained_snapshots(args.checkpoint_dir.resolve())
    dev, dev_hash = rebuild_fixed_dev(snapshots[-1])
    progress = []
    for snapshot in snapshots:
        model = build_model(snapshot)
        fixed_dev = score_dataset(model, dev, args.chunk_size)
        progress.append(
            {
                "step": snapshot.step,
                "checkpoint_sha256": snapshot.sha256,
                "checkpoint_source": snapshot.source_path,
                "fixed_dev": fixed_dev,
            }
        )

    frozen_path = args.research_dir.resolve() / FROZEN_NAME
    holdout_path = args.research_dir.resolve() / HOLDOUT_NAME
    if frozen_path.exists():
        frozen = read_json(frozen_path)
        selection_snapshot = next(
            (
                item
                for item in snapshots
                if item.step == int(frozen["selection_checkpoint_step"])
                and item.sha256 == frozen["selection_checkpoint_sha256"]
            ),
            snapshots[-1],
        )
        if not holdout_path.exists() and (
            selection_snapshot.step != int(frozen["selection_checkpoint_step"])
            or selection_snapshot.sha256 != frozen["selection_checkpoint_sha256"]
        ):
            raise RuntimeError("frozen checkpoint rotated before one-shot holdout evaluation")
    else:
        coordinates, details, window_steps = select_shortlist(
            progress, args.shortlist_size
        )
        selection_snapshot = snapshots[-1]
        frozen = freeze_shortlist(
            frozen_path,
            selection_snapshot,
            dev_hash,
            coordinates,
            details,
            window_steps,
            args.holdout_size,
        )

    holdout_preexisting = holdout_path.exists()
    holdout = evaluate_holdout_once(
        frozen, selection_snapshot, holdout_path, args.chunk_size
    )
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    progress_path = args.research_dir.resolve() / (
        f"O1C0129_PROGRESS_step{snapshots[-1].step:09d}_{timestamp}.json"
    )
    report = {
        "schema": "O1C0129-progress-v1",
        "created_timestamp": time.time(),
        "trainer_pid_observed_only": observed_trainer_pid(args.checkpoint_dir.resolve()),
        "checkpoint_steps": [item.step for item in snapshots],
        "fixed_dev_manifest_sha256": dev_hash,
        "fixed_dev_size": int(dev.key.shape[0]),
        "chance_bit_bce": CHANCE_BCE,
        "per_checkpoint_coordinate_progress": progress,
        "frozen_shortlist": frozen,
        "one_shot_holdout": holdout,
        "holdout_reused_from_disk": holdout_preexisting,
        "trainer_files_modified": False,
    }
    atomic_json(progress_path, report)

    latest = progress[-1]
    concise = {
        "progress_path": str(progress_path),
        "checkpoint_steps": report["checkpoint_steps"],
        "latest_step": latest["step"],
        "latest_full_key_metrics": {
            key: value
            for key, value in latest["fixed_dev"].items()
            if not key.startswith("coordinate_")
        },
        "frozen_coordinates": frozen["coordinates"],
        "selection_window_steps": frozen["selection_window_steps"],
        "holdout_size": holdout["holdout_size"],
        "holdout_stable_transferable_coordinates": holdout[
            "stable_transferable_coordinates"
        ],
        "holdout_coordinate_results": holdout["coordinate_results"],
        "holdout_full_key_metrics": holdout["full_key_metrics"],
        "holdout_path": str(holdout_path),
    }
    print(json.dumps(concise, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
