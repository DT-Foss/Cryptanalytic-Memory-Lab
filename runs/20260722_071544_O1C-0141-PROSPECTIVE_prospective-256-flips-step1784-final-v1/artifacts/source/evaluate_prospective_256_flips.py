#!/usr/bin/env python3
"""Prospective output-only 256-flip evaluator for the O1C-0141 boundary.

The scientific path accepts only the frozen step-1784 checkpoint and the sealed
O1C-0134 parent checkpoint.  It regenerates fresh deterministic synthetic
anchors, scores every one-bit flip, and never passes internal ChaCha states to
the model's final-only inference API.
"""

from __future__ import annotations

import argparse
import dataclasses
from datetime import datetime
import hashlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import platform
import resource
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any, Callable, cast
from zoneinfo import ZoneInfo

import numpy as np
import torch
from torch import Tensor
import torch.nn.functional as F


HERE = Path(__file__).resolve().parent
LAB_ROOT = HERE.parents[1]
DEFAULT_TRAINER_SOURCE = (
    HERE.parent
    / "o1c0137_contrast_reverse_teacher"
    / "train_contrast_reverse_teacher.py"
)
DEFAULT_FIX_RESULT = (
    LAB_ROOT / "research/O1C0141_MPS_ANCHOR_TRANSFER_FIX_RESULT_20260722.json"
)
EXPECTED_FIX_RESULT_SHA256 = (
    "39c6d2dacdd3727e80ce9131a4a731c07f0e8edfbc98b06ac094fbebf60989ae"
)
BOUNDARY_STEP = 1784
BOUNDARY_EXAMPLES = 17_968
BOUNDARY_TEACHER_RATIO = 0.05
EXPECTED_BOUNDARY_CHECKPOINT_SHA256 = (
    "c4f3215fdac51412f433dcb24e1b158387fe54c1f42551f91b3e798ce544038c"
)
EXPECTED_BASELINE_CHECKPOINT_SHA256 = (
    "8d150f32996b7149336992c0ca137970739b8500c4a26985e63f5fdbda212cba"
)
PROSPECTIVE_SEED = 0x50323536464C4950
DEFAULT_ANCHOR_START = 1_000_000
BERLIN = ZoneInfo("Europe/Berlin")
UNIFORM_RANK_MEAN = 128.5


class EvaluationError(RuntimeError):
    """The frozen prospective evaluation contract was not satisfied."""


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def load_module(path: Path) -> ModuleType:
    name = f"o1c0141_prospective_trainer_{sha256_path(path)[:16]}"
    specification = importlib.util.spec_from_file_location(name, path)
    if specification is None or specification.loader is None:
        raise EvaluationError(f"cannot import trainer source: {path}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


def load_checkpoint_bytes(path: Path) -> tuple[dict[str, Any], bytes, str]:
    resolved = path.resolve()
    if resolved.name == "latest.pt":
        raise EvaluationError(
            "latest.pt is live/mutable; pass a frozen numbered checkpoint"
        )
    if not resolved.is_file():
        raise EvaluationError(f"checkpoint is unavailable: {resolved}")
    payload_bytes = resolved.read_bytes()
    digest = sha256_bytes(payload_bytes)
    payload = torch.load(
        io.BytesIO(payload_bytes), map_location="cpu", weights_only=False
    )
    if not isinstance(payload, dict):
        raise EvaluationError("checkpoint payload is not a mapping")
    return payload, payload_bytes, digest


def build_model(
    trainer: ModuleType,
    payload: dict[str, Any],
    device: torch.device,
    *,
    expected_schema: int,
) -> torch.nn.Module:
    if int(payload.get("schema_version", -1)) != expected_schema:
        raise EvaluationError(
            f"checkpoint schema differs: expected {expected_schema}, "
            f"got {payload.get('schema_version')}"
        )
    config = payload.get("config")
    if not isinstance(config, dict):
        raise EvaluationError("checkpoint config is absent")
    model = trainer.ReverseTeacherModel(int(config["slot_size"]), int(config["depth"]))
    model.load_state_dict(payload["model"], strict=True)
    model.to(device)
    model.eval()
    return model


def config_from_checkpoint(trainer: ModuleType, payload: dict[str, Any]) -> Any:
    values = payload["config"]
    names = {field.name for field in dataclasses.fields(trainer.Config)}
    selected = {name: values[name] for name in names if name in values}
    return trainer.Config(**selected)


def describe_binary(binary: Path, uniform_fraction: str) -> dict[str, Any]:
    process = subprocess.run(
        [str(binary), "--describe", "--uniform-fraction", uniform_fraction],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode or process.stderr.strip():
        detail = process.stderr.strip() or process.stdout.strip()
        raise EvaluationError(f"curriculum description failed: {detail}")
    description = json.loads(process.stdout)
    if int(description.get("group_size", -1)) != 374:
        raise EvaluationError("curriculum group size differs from 374")
    if int(description.get("single_flip_members", -1)) != 256:
        raise EvaluationError("curriculum does not contain all 256 single flips")
    return description


def tensor_bytes(tensor: Tensor) -> bytes:
    return tensor.detach().cpu().contiguous().numpy().tobytes(order="C")


def row_fingerprint(*tensors: Tensor) -> str:
    digest = hashlib.sha256()
    for tensor in tensors:
        value = tensor.detach().cpu().contiguous()
        digest.update(str(tuple(value.shape)).encode("ascii"))
        digest.update(str(value.dtype).encode("ascii"))
        digest.update(tensor_bytes(value))
    return digest.hexdigest()


def fixed_dev_fingerprints(
    trainer: ModuleType,
    binary: Path,
    config: Any,
    expected_manifest: str,
) -> tuple[set[str], set[str], set[str], str]:
    dev, header, _ = trainer.fixed_dev_curriculum(binary, config)
    manifest = trainer.manifest_hash(dev, header)
    if expected_manifest and manifest != expected_manifest:
        raise EvaluationError(
            f"regenerated fixed-dev manifest differs: {manifest} != {expected_manifest}"
        )
    key_fingerprints = {
        row_fingerprint(dev.key[row]) for row in range(len(dev.indices))
    }
    public_fingerprints = {
        row_fingerprint(dev.public[row]) for row in range(len(dev.indices))
    }
    identity_fingerprints = {
        row_fingerprint(dev.public[row], dev.final[row], dev.key[row])
        for row in range(len(dev.indices))
    }
    if len(dev.indices) != 41:
        raise EvaluationError(
            f"fixed dev population differs from 41: {len(dev.indices)}"
        )
    return key_fingerprints, public_fingerprints, identity_fingerprints, manifest


def panel_manifest_update(
    digest: Any,
    *,
    seed: int,
    group_id: int,
    indices: np.ndarray,
    member_ids: np.ndarray,
    coordinates: np.ndarray,
    public: Tensor,
    final: Tensor,
    key: Tensor,
    anchor_key: Tensor,
) -> None:
    digest.update(b"o1c0141-prospective-public-panel-v1")
    digest.update(seed.to_bytes(8, "little", signed=False))
    digest.update(group_id.to_bytes(8, "little", signed=False))
    digest.update(indices.astype("<u8", copy=False).tobytes(order="C"))
    digest.update(member_ids.astype("<u2", copy=False).tobytes(order="C"))
    digest.update(coordinates.astype("<u2", copy=False).tobytes(order="C"))
    for tensor in (public, final, key, anchor_key):
        digest.update(tensor_bytes(tensor))


def infer_logits(
    trainer: ModuleType,
    model: torch.nn.Module,
    public: Tensor,
    final: Tensor,
    *,
    device: torch.device,
    batch_size: int,
) -> Tensor:
    outputs: list[Tensor] = []
    with torch.inference_mode():
        for start in range(0, len(public), batch_size):
            stop = min(start + batch_size, len(public))
            view = trainer.FinalOnlyView(
                public_counter_nonce=public[start:stop].to(device),
                feedforward_final=final[start:stop].to(device),
            )
            view.validate()
            rollout_fn = cast(
                Callable[[object], Any], getattr(model, "final_only_rollout")
            )
            rollout = rollout_fn(view)
            expected_trace = ("public_final",) + ("predicted",) * 80
            if tuple(rollout.source_trace) != expected_trace:
                raise EvaluationError("final-only rollout source trace differs")
            logits = rollout.state_logits[-1, :, 0, 4:12].reshape(-1, 256)
            outputs.append(logits.detach().cpu())
    return torch.cat(outputs)


def key_metrics(logits: Tensor, key: Tensor) -> dict[str, Any]:
    truth = key.reshape(-1, 256) >= 0.5
    prediction = logits >= 0
    correct = prediction == truth
    rows = len(logits)
    return {
        "rows": rows,
        "bce_256": float(
            F.binary_cross_entropy_with_logits(
                logits, key.reshape(-1, 256), reduction="mean"
            )
        ),
        "bit_accuracy": float(correct.float().mean()),
        "byte_accuracy": float(correct.reshape(rows, 32, 8).all(dim=2).float().mean()),
        "exact_keys": int(correct.all(dim=1).sum()),
        "exact_rate": float(correct.all(dim=1).float().mean()),
    }


def logsumexp(values: list[float]) -> float:
    if not values:
        return -math.inf
    maximum = max(values)
    return maximum + math.log(sum(math.exp(value - maximum) for value in values))


def log_binomial_pmf(n: int, k: int, probability: float) -> float:
    if k < 0 or k > n:
        return -math.inf
    if probability <= 0.0:
        return 0.0 if k == 0 else -math.inf
    if probability >= 1.0:
        return 0.0 if k == n else -math.inf
    return (
        math.lgamma(n + 1)
        - math.lgamma(k + 1)
        - math.lgamma(n - k + 1)
        + k * math.log(probability)
        + (n - k) * math.log1p(-probability)
    )


def binomial_range_probability(
    n: int, lower: int, upper: int, probability: float
) -> float:
    if lower > upper:
        return 0.0
    logs = [log_binomial_pmf(n, k, probability) for k in range(lower, upper + 1)]
    value = math.exp(logsumexp(logs))
    return min(max(value, 0.0), 1.0)


def clopper_pearson(successes: int, trials: int, alpha: float = 0.05) -> list[float]:
    if trials < 1 or not 0 <= successes <= trials:
        raise ValueError("invalid binomial observation")
    if successes == 0:
        lower = 0.0
    else:
        low, high = 0.0, 1.0
        for _ in range(70):
            middle = (low + high) / 2
            upper_tail = binomial_range_probability(trials, successes, trials, middle)
            if upper_tail < alpha / 2:
                low = middle
            else:
                high = middle
        lower = (low + high) / 2
    if successes == trials:
        upper = 1.0
    else:
        low, high = 0.0, 1.0
        for _ in range(70):
            middle = (low + high) / 2
            lower_tail = binomial_range_probability(trials, 0, successes, middle)
            if lower_tail > alpha / 2:
                low = middle
            else:
                high = middle
        upper = (low + high) / 2
    return [lower, upper]


def exact_binomial_evidence(successes: int, trials: int) -> dict[str, Any]:
    if trials < 1:
        raise EvaluationError("binomial evidence has zero trials")
    observed_log = log_binomial_pmf(trials, successes, 0.5)
    two_sided_logs = [
        log_binomial_pmf(trials, k, 0.5)
        for k in range(trials + 1)
        if log_binomial_pmf(trials, k, 0.5) <= observed_log + 1e-12
    ]
    return {
        "successes": successes,
        "trials": trials,
        "accuracy": successes / trials,
        "null_probability": 0.5,
        "one_sided_p_greater": binomial_range_probability(
            trials, successes, trials, 0.5
        ),
        "two_sided_p": min(1.0, math.exp(logsumexp(two_sided_logs))),
        "clopper_pearson_95": clopper_pearson(successes, trials),
        "method": "finite exact binomial distribution; Clopper-Pearson inversion",
    }


def rank_summary(ranks: np.ndarray) -> dict[str, Any]:
    if ranks.size == 0:
        raise EvaluationError("pivot-rank population is empty")
    quantiles = np.quantile(ranks, [0.05, 0.25, 0.5, 0.75, 0.95])
    mean = float(ranks.mean())
    return {
        "count": int(ranks.size),
        "minimum": int(ranks.min()),
        "p05": float(quantiles[0]),
        "p25": float(quantiles[1]),
        "median": float(quantiles[2]),
        "p75": float(quantiles[3]),
        "p95": float(quantiles[4]),
        "maximum": int(ranks.max()),
        "mean": mean,
        "uniform_null_mean": UNIFORM_RANK_MEAN,
        "improvement_uniform_minus_observed": UNIFORM_RANK_MEAN - mean,
        "rank_1_fraction": float(np.mean(ranks <= 1)),
        "rank_le_8_fraction": float(np.mean(ranks <= 8)),
        "rank_le_16_fraction": float(np.mean(ranks <= 16)),
        "rank_le_32_fraction": float(np.mean(ranks <= 32)),
        "rank_definition": "1 + number of non-pivot absolute logit deltas greater than the pivot",
    }


class ScoreAccumulator:
    def __init__(self, flip_count: int) -> None:
        self.flip_count = flip_count
        self.all_logits: list[Tensor] = []
        self.all_keys: list[Tensor] = []
        self.flip_logits: list[Tensor] = []
        self.flip_keys: list[Tensor] = []
        self.signs: list[np.ndarray] = []
        self.ranks: list[np.ndarray] = []
        self.coordinate_successes = np.zeros(flip_count, dtype=np.int64)
        self.coordinate_rank_sums = np.zeros(flip_count, dtype=np.float64)
        self.coordinate_counts = np.zeros(flip_count, dtype=np.int64)
        self.per_anchor: list[dict[str, Any]] = []

    def add(
        self,
        *,
        anchor_id: int,
        logits: Tensor,
        keys: Tensor,
        coordinates: np.ndarray,
    ) -> None:
        if len(logits) != self.flip_count + 1:
            raise EvaluationError(
                "panel logits do not include anchor plus all requested flips"
            )
        anchor_logits = logits[0]
        member_logits = logits[1:]
        member_keys = keys[1:].reshape(-1, 256)
        coordinate_tensor = torch.from_numpy(coordinates.astype(np.int64, copy=False))
        delta = member_logits - anchor_logits[None]
        pivots = delta.gather(1, coordinate_tensor[:, None]).squeeze(1)
        desired = (
            (2.0 * member_keys - 1.0).gather(1, coordinate_tensor[:, None]).squeeze(1)
        )
        signs = (desired * pivots > 0).numpy()
        ranks = (
            (1 + (delta.abs() > pivots.abs()[:, None]).sum(dim=1))
            .numpy()
            .astype(np.int64)
        )
        if len(np.unique(coordinates)) != len(coordinates):
            raise EvaluationError("panel contains duplicate flip coordinates")
        for coordinate, correct, rank in zip(coordinates, signs, ranks, strict=True):
            position = int(coordinate)
            self.coordinate_successes[position] += int(correct)
            self.coordinate_rank_sums[position] += int(rank)
            self.coordinate_counts[position] += 1
        self.all_logits.append(logits)
        self.all_keys.append(keys)
        self.flip_logits.append(member_logits)
        self.flip_keys.append(keys[1:])
        self.signs.append(signs)
        self.ranks.append(ranks)
        self.per_anchor.append(
            {
                "anchor_id": anchor_id,
                "sign_successes": int(signs.sum()),
                "sign_trials": len(signs),
                "sign_accuracy": float(signs.mean()),
                "pivot_rank_mean": float(ranks.mean()),
                "pivot_rank_median": float(np.median(ranks)),
                "flip_key_metrics": key_metrics(member_logits, keys[1:]),
            }
        )

    def result(self) -> dict[str, Any]:
        signs = np.concatenate(self.signs)
        ranks = np.concatenate(self.ranks)
        if np.any(self.coordinate_counts == 0):
            raise EvaluationError("at least one requested coordinate was not scored")
        coordinate_means = self.coordinate_rank_sums / self.coordinate_counts
        return {
            "all_rows_key_metrics": key_metrics(
                torch.cat(self.all_logits), torch.cat(self.all_keys)
            ),
            "flip_rows_key_metrics": key_metrics(
                torch.cat(self.flip_logits), torch.cat(self.flip_keys)
            ),
            "sign": exact_binomial_evidence(int(signs.sum()), len(signs)),
            "pivot_rank": rank_summary(ranks),
            "coordinate_successes": self.coordinate_successes.tolist(),
            "coordinate_trials": self.coordinate_counts.tolist(),
            "coordinate_mean_pivot_rank": coordinate_means.tolist(),
            "per_anchor": self.per_anchor,
            "_sign_vector": signs,
            "_rank_vector": ranks,
        }


def public_result(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if not key.startswith("_")}


def paired_comparison(
    target: dict[str, Any], baseline: dict[str, Any]
) -> dict[str, Any]:
    target_sign = target["_sign_vector"]
    baseline_sign = baseline["_sign_vector"]
    target_rank = target["_rank_vector"]
    baseline_rank = baseline["_rank_vector"]
    if (
        target_sign.shape != baseline_sign.shape
        or target_rank.shape != baseline_rank.shape
    ):
        raise EvaluationError("target and baseline paired populations differ")
    target_only = int(np.sum(target_sign & ~baseline_sign))
    baseline_only = int(np.sum(~target_sign & baseline_sign))
    discordant = target_only + baseline_only
    if discordant:
        mcnemar = exact_binomial_evidence(target_only, discordant)
    else:
        mcnemar = {
            "successes": 0,
            "trials": 0,
            "accuracy": None,
            "null_probability": 0.5,
            "one_sided_p_greater": 1.0,
            "two_sided_p": 1.0,
            "clopper_pearson_95": [0.0, 1.0],
            "method": "no discordant pairs",
        }
    target_key = target["flip_rows_key_metrics"]
    baseline_key = baseline["flip_rows_key_metrics"]
    return {
        "sign_pairs": {
            "both_correct": int(np.sum(target_sign & baseline_sign)),
            "target_only_correct": target_only,
            "baseline_only_correct": baseline_only,
            "neither_correct": int(np.sum(~target_sign & ~baseline_sign)),
            "exact_mcnemar_target_greater": mcnemar,
        },
        "pivot_rank_mean_target_minus_baseline": float(
            target_rank.mean() - baseline_rank.mean()
        ),
        "pivot_rank_pairwise_target_better_fraction": float(
            np.mean(target_rank < baseline_rank)
        ),
        "flip_key_bce_target_minus_baseline": (
            target_key["bce_256"] - baseline_key["bce_256"]
        ),
        "flip_bit_accuracy_target_minus_baseline": (
            target_key["bit_accuracy"] - baseline_key["bit_accuracy"]
        ),
    }


def atomic_create_json(path: Path, value: object) -> None:
    resolved = path.resolve()
    if not resolved.parent.is_dir():
        raise EvaluationError(f"output parent does not exist: {resolved.parent}")
    descriptor, temporary_name = tempfile.mkstemp(
        dir=resolved.parent, prefix=f".{resolved.name}.", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(
                json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode()
            )
            handle.write(b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, resolved)
        except FileExistsError as error:
            raise EvaluationError(
                f"refusing to overwrite output: {resolved}"
            ) from error
        directory = os.open(
            resolved.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def current_peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if platform.system() == "Darwin" else value * 1024


def parse_int(value: str) -> int:
    return int(value, 0)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--baseline-checkpoint", type=Path)
    parser.add_argument("--trainer-source", type=Path, default=DEFAULT_TRAINER_SOURCE)
    parser.add_argument("--fix-result", type=Path, default=DEFAULT_FIX_RESULT)
    parser.add_argument("--native-binary", type=Path)
    parser.add_argument("--device", choices=("cpu", "mps"), default="mps")
    parser.add_argument("--anchors", type=int, default=4)
    parser.add_argument("--anchor-start", type=int, default=DEFAULT_ANCHOR_START)
    parser.add_argument("--seed", type=parse_int, default=PROSPECTIVE_SEED)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument(
        "--smoke-flips",
        type=int,
        default=0,
        help="CPU-only partial panel; nonzero output is diagnostic and scientifically gated off",
    )
    parser.add_argument("--output", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    smoke = args.smoke_flips > 0
    flip_count = args.smoke_flips if smoke else 256
    if smoke:
        if args.device != "cpu" or not 1 <= flip_count <= 16:
            raise EvaluationError(
                "smoke-flips requires CPU and a value from 1 through 16"
            )
        if args.anchors != 1:
            raise EvaluationError("smoke mode requires exactly one anchor")
    else:
        if not 2 <= args.anchors <= 16:
            raise EvaluationError(
                "prospective mode requires 2 through 16 fresh anchors"
            )
        if args.baseline_checkpoint is None:
            raise EvaluationError(
                "prospective mode requires the sealed baseline checkpoint"
            )
    if not 1 <= args.batch_size <= 64:
        raise EvaluationError("batch-size must be from 1 through 64")
    if args.anchor_start < 1:
        raise EvaluationError("anchor-start must exclude fixed-dev group zero")
    if not 0 <= args.seed < 1 << 64:
        raise EvaluationError("seed must be an unsigned 64-bit integer")
    if args.seed in {0x4F31432D30313337, 0x44374330313337}:
        raise EvaluationError("prospective seed collides with train or fixed-dev seed")
    if args.device == "mps" and not torch.backends.mps.is_available():
        raise EvaluationError("Apple MPS is unavailable")

    started = time.perf_counter()
    trainer_source = args.trainer_source.resolve()
    trainer_source_sha256 = sha256_path(trainer_source)
    trainer = load_module(trainer_source)
    target_payload, _, target_checkpoint_sha256 = load_checkpoint_bytes(args.checkpoint)
    if int(target_payload.get("schema_version", -1)) != 137:
        raise EvaluationError("target checkpoint is not schema 137")
    if target_payload.get("source_sha256") != trainer_source_sha256:
        raise EvaluationError(
            "target checkpoint does not pin the supplied trainer source"
        )
    checkpoint_config = target_payload.get("config")
    if not isinstance(checkpoint_config, dict):
        raise EvaluationError("target checkpoint config is absent")
    train_seed = int(checkpoint_config["train_seed"])
    dev_seed = int(checkpoint_config["dev_seed"])
    if args.seed in {train_seed, dev_seed}:
        raise EvaluationError(
            "prospective seed collides with checkpoint train or dev seed"
        )

    if smoke:
        boundary_exact = False
    else:
        if target_checkpoint_sha256 != EXPECTED_BOUNDARY_CHECKPOINT_SHA256:
            raise EvaluationError("target is not the pre-registered frozen checkpoint")
        if int(target_payload.get("step", -1)) != BOUNDARY_STEP:
            raise EvaluationError(
                f"target is not boundary step {BOUNDARY_STEP}: {target_payload.get('step')}"
            )
        if int(target_payload.get("processed_examples", -1)) != BOUNDARY_EXAMPLES:
            raise EvaluationError(
                "target processed-example coordinate differs from 17968"
            )
        if int(target_payload.get("next_sample_index", -1)) != BOUNDARY_EXAMPLES:
            raise EvaluationError("target next-sample coordinate differs from 17968")
        boundary_exact = True

    fix_result = args.fix_result.resolve()
    fix_result_sha256 = sha256_path(fix_result)
    if fix_result_sha256 != EXPECTED_FIX_RESULT_SHA256:
        raise EvaluationError("O1C-0141 fix receipt hash differs")
    fix_document = json.loads(fix_result.read_text())
    if fix_document.get("status") != "PASS":
        raise EvaluationError("O1C-0141 MPS anchor fix receipt is not PASS")

    device = torch.device(args.device)
    target_model = build_model(trainer, target_payload, device, expected_schema=137)
    baseline_payload: dict[str, Any] | None = None
    baseline_model: torch.nn.Module | None = None
    baseline_checkpoint_sha256: str | None = None
    baseline_path: str | None = None
    if args.baseline_checkpoint is not None:
        baseline_payload, _, baseline_checkpoint_sha256 = load_checkpoint_bytes(
            args.baseline_checkpoint
        )
        warm_origin = target_payload.get("warm_origin")
        if not smoke and not isinstance(warm_origin, dict):
            raise EvaluationError("target does not pin a sealed warm-origin parent")
        expected_baseline = (
            warm_origin.get("checkpoint_sha256") if warm_origin else None
        )
        if not smoke and not expected_baseline:
            raise EvaluationError("target warm origin lacks a parent checkpoint hash")
        if (
            expected_baseline is not None
            and baseline_checkpoint_sha256 != expected_baseline
        ):
            raise EvaluationError("baseline checkpoint differs from target warm origin")
        if (
            not smoke
            and baseline_checkpoint_sha256 != EXPECTED_BASELINE_CHECKPOINT_SHA256
        ):
            raise EvaluationError("baseline is not the pre-registered sealed parent")
        baseline_model = build_model(
            trainer, baseline_payload, device, expected_schema=134
        )
        baseline_path = str(args.baseline_checkpoint.resolve())

    config = config_from_checkpoint(trainer, target_payload)
    expected_dev_manifest = str(target_payload.get("dev_manifest_sha256", ""))
    with tempfile.TemporaryDirectory(prefix="o1c0141-prospective-") as temporary:
        if args.native_binary is None:
            binary = Path(temporary) / "chacha20_contrast_curriculum"
            native_build = trainer.compile_curriculum_binary(binary)
        else:
            binary = args.native_binary.resolve()
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise EvaluationError(f"native binary is unavailable: {binary}")
            native_build = {
                "source_sha256": sha256_path(trainer.CURRICULUM_SOURCE),
                "binary_sha256": sha256_path(binary),
            }
        description = describe_binary(binary, config.uniform_fraction)
        group_size = int(description["group_size"])
        processed_examples = int(target_payload.get("processed_examples", 0))
        if processed_examples >= 48 * group_size:
            # The frozen boundary can contain the final partial batch beyond
            # group 48.  The training schedule is constant at its 0.05 floor
            # there; avoid invoking the historical helper's strict-zip edge.
            ratio = BOUNDARY_TEACHER_RATIO
            ratio_readout = "explicit_post_group48_floor"
        else:
            ratio = trainer.teacher_forcing_ratio(processed_examples, group_size)
            ratio_readout = "sealed_trainer_helper"
        if not smoke and not math.isclose(ratio, BOUNDARY_TEACHER_RATIO, abs_tol=1e-12):
            raise EvaluationError(f"boundary teacher ratio differs: {ratio}")
        (
            dev_key_fingerprints,
            dev_public_fingerprints,
            dev_identity_fingerprints,
            regenerated_dev_manifest,
        ) = fixed_dev_fingerprints(trainer, binary, config, expected_dev_manifest)

        target_scores = ScoreAccumulator(flip_count)
        baseline_scores = ScoreAccumulator(flip_count) if baseline_model else None
        data_digest = hashlib.sha256()
        anchor_receipts: list[dict[str, Any]] = []
        prospective_keys: set[str] = set()
        prospective_public: set[str] = set()
        prospective_identities: set[str] = set()
        for offset in range(args.anchors):
            group_id = args.anchor_start + offset
            first_index = group_id * group_size
            dataset, header = trainer.finite_curriculum(
                binary,
                seed=args.seed,
                first_index=first_index,
                count=flip_count + 1,
                uniform_fraction=config.uniform_fraction,
                batch_records=min(64, flip_count + 1),
            )
            expected_members = np.arange(flip_count + 1, dtype=dataset.member_ids.dtype)
            if not np.array_equal(dataset.member_ids, expected_members):
                raise EvaluationError("anchor/single-flip member order differs")
            if int(dataset.families[0]) != 0 or np.any(dataset.families[1:] != 1):
                raise EvaluationError(
                    "prospective segment includes a non-single-flip member"
                )
            coordinates = np.array(dataset.primary_coordinates[1:], copy=True)
            if not np.array_equal(coordinates, np.arange(flip_count)):
                raise EvaluationError("single-flip coordinate order differs")
            if int(dataset.hamming_to_anchor[0]) != 0 or np.any(
                dataset.hamming_to_anchor[1:] != 1
            ):
                raise EvaluationError("prospective Hamming contract differs")

            public = dataset.public.detach().cpu().clone()
            final = dataset.final.detach().cpu().clone()
            key = dataset.key.detach().cpu().clone()
            anchor_key = dataset.anchor_key.detach().cpu().clone()
            indices = np.array(dataset.indices, copy=True)
            member_ids = np.array(dataset.member_ids, copy=True)
            del dataset
            if not torch.equal(anchor_key, anchor_key[0:1].expand_as(anchor_key)):
                raise EvaluationError("panel anchor labels differ within a group")
            if not torch.equal(anchor_key[0], key[0]):
                raise EvaluationError("panel anchor label differs from member-zero key")
            key_differences = key[1:].reshape(-1, 256) != key[0].reshape(1, 256)
            if not torch.equal(
                key_differences.sum(dim=1),
                torch.ones(flip_count, dtype=torch.int64),
            ):
                raise EvaluationError("a purported single flip changes other key bits")
            if not np.array_equal(
                key_differences.to(torch.int64).argmax(dim=1).numpy(), coordinates
            ):
                raise EvaluationError(
                    "single-flip key coordinate differs from metadata"
                )
            anchor_key_fingerprint = row_fingerprint(key[0])
            anchor_public_fingerprint = row_fingerprint(public[0])
            anchor_identity_fingerprint = row_fingerprint(public[0], final[0], key[0])
            if anchor_key_fingerprint in dev_key_fingerprints:
                raise EvaluationError("prospective anchor key overlaps fixed dev")
            if anchor_public_fingerprint in dev_public_fingerprints:
                raise EvaluationError(
                    "prospective anchor public input overlaps fixed dev"
                )
            if anchor_identity_fingerprint in dev_identity_fingerprints:
                raise EvaluationError("prospective anchor identity overlaps fixed dev")
            if (
                anchor_key_fingerprint in prospective_keys
                or anchor_public_fingerprint in prospective_public
                or anchor_identity_fingerprint in prospective_identities
            ):
                raise EvaluationError("prospective anchors are not mutually distinct")
            prospective_keys.add(anchor_key_fingerprint)
            prospective_public.add(anchor_public_fingerprint)
            prospective_identities.add(anchor_identity_fingerprint)
            panel_manifest_update(
                data_digest,
                seed=args.seed,
                group_id=group_id,
                indices=indices,
                member_ids=member_ids,
                coordinates=coordinates,
                public=public,
                final=final,
                key=key,
                anchor_key=anchor_key,
            )
            target_logits = infer_logits(
                trainer,
                target_model,
                public,
                final,
                device=device,
                batch_size=args.batch_size,
            )
            target_scores.add(
                anchor_id=group_id,
                logits=target_logits,
                keys=key,
                coordinates=coordinates,
            )
            if baseline_model is not None and baseline_scores is not None:
                baseline_logits = infer_logits(
                    trainer,
                    baseline_model,
                    public,
                    final,
                    device=device,
                    batch_size=args.batch_size,
                )
                baseline_scores.add(
                    anchor_id=group_id,
                    logits=baseline_logits,
                    keys=key,
                    coordinates=coordinates,
                )
            anchor_receipts.append(
                {
                    "group_id": group_id,
                    "anchor_sample_index": int(indices[0]),
                    "anchor_key_label_sha256": anchor_key_fingerprint,
                    "anchor_public_sha256": anchor_public_fingerprint,
                    "anchor_identity_sha256": anchor_identity_fingerprint,
                    "fixed_dev_key_overlap": False,
                    "fixed_dev_public_overlap": False,
                    "fixed_dev_identity_overlap": False,
                }
            )

    target_internal = target_scores.result()
    target_result = public_result(target_internal)
    if baseline_scores is not None:
        baseline_internal = baseline_scores.result()
        baseline_result: dict[str, Any] | None = public_result(baseline_internal)
        comparison: dict[str, Any] | None = paired_comparison(
            target_internal, baseline_internal
        )
    else:
        baseline_result = None
        comparison = None

    evaluator_sha256 = sha256_path(Path(__file__))
    report: dict[str, Any] = {
        "schema": "o1c0141-prospective-256-flip-evaluation-v1",
        "recorded_at": datetime.now(BERLIN).isoformat(timespec="seconds"),
        "status": "SMOKE_ONLY" if smoke else "PROSPECTIVE_COMPLETE",
        "scientific_gate": {
            "enabled": not smoke,
            "boundary_exact": boundary_exact,
            "complete_256_flip_panel_per_anchor": not smoke,
            "fresh_anchors_disjoint_from_fixed_41_key_dev": True,
            "minimum_fresh_anchors_met": args.anchors >= 2,
            "sealed_parent_baseline_present": baseline_model is not None,
            "public_only_inference": True,
        },
        "boundary": {
            "checkpoint_step": int(target_payload.get("step", -1)),
            "processed_examples": int(target_payload.get("processed_examples", -1)),
            "next_sample_index": int(target_payload.get("next_sample_index", -1)),
            "group_size": group_size,
            "processed_groups": int(target_payload.get("processed_examples", 0))
            / group_size,
            "teacher_forcing_ratio": ratio,
            "teacher_forcing_ratio_readout": ratio_readout,
            "encoded_target_step": BOUNDARY_STEP,
            "encoded_target_examples": BOUNDARY_EXAMPLES,
            "encoded_target_teacher_ratio": BOUNDARY_TEACHER_RATIO,
        },
        "provenance": {
            "evaluator_path": str(Path(__file__).resolve()),
            "evaluator_sha256": evaluator_sha256,
            "trainer_source": str(trainer_source),
            "trainer_source_sha256": trainer_source_sha256,
            "target_checkpoint": str(args.checkpoint.resolve()),
            "target_checkpoint_sha256": target_checkpoint_sha256,
            "target_checkpoint_source_sha256": target_payload.get("source_sha256"),
            "target_dev_manifest_sha256": expected_dev_manifest,
            "baseline_checkpoint": baseline_path,
            "baseline_checkpoint_sha256": baseline_checkpoint_sha256,
            "baseline_checkpoint_source_sha256": (
                baseline_payload.get("source_sha256") if baseline_payload else None
            ),
            "baseline_checkpoint_step": (
                int(baseline_payload.get("step", -1)) if baseline_payload else None
            ),
            "baseline_dev_manifest_sha256": (
                baseline_payload.get("dev_manifest_sha256")
                if baseline_payload
                else None
            ),
            "fix_result": str(fix_result),
            "fix_result_sha256": fix_result_sha256,
            "fix_commit": "6b0b8cbdb1b8a8cc75fd138fa966dcaab6063dad",
            "curriculum_source": str(trainer.CURRICULUM_SOURCE),
            "curriculum_source_sha256": native_build["source_sha256"],
            "curriculum_reader": str(trainer.CURRICULUM_READER_SOURCE),
            "curriculum_reader_sha256": sha256_path(trainer.CURRICULUM_READER_SOURCE),
            "ephemeral_or_supplied_native_binary_sha256": native_build["binary_sha256"],
        },
        "attacker_contract": {
            "inference_inputs": ["public_counter_nonce", "feedforward_final"],
            "visible_bits": 768,
            "internal_target_state_input_bits": 0,
            "key_input_bits": 0,
            "synthetic_key_used_only_as_scoring_label": True,
            "internal_trajectory_generated_by_native_schema_then_discarded_before_inference": True,
            "solver_or_cnf_used": False,
            "target_or_reveal_opened": False,
        },
        "dataset": {
            "seed": args.seed,
            "seed_hex": hex(args.seed),
            "train_seed_distinct": args.seed != train_seed,
            "fixed_dev_seed_distinct": args.seed != dev_seed,
            "anchor_start_group": args.anchor_start,
            "anchors": args.anchors,
            "flips_per_anchor": flip_count,
            "rows_per_anchor_including_anchor": flip_count + 1,
            "total_scored_rows": args.anchors * (flip_count + 1),
            "fixed_dev_rows": 41,
            "regenerated_fixed_dev_manifest_sha256": regenerated_dev_manifest,
            "public_label_panel_manifest_sha256": data_digest.hexdigest(),
            "anchor_receipts": anchor_receipts,
        },
        "target": target_result,
        "sealed_parent_baseline": baseline_result,
        "paired_target_minus_baseline": comparison,
        "controls": {
            "uniform_key_bce": math.log(2.0),
            "uniform_sign_accuracy": 0.5,
            "uniform_pivot_rank_mean": UNIFORM_RANK_MEAN,
            "prospective_seed_and_anchor_start_preencoded_before_scoring": True,
            "prospective_panel_disjoint_from_fixed_dev": True,
            "output_path_was_explicit": args.output is not None,
        },
        "claim_boundary": {
            "recovery_claim": False,
            "inverse_claim": False,
            "recovered_keys": target_result["all_rows_key_metrics"]["exact_keys"],
            "result_interpretation": (
                "Partial smoke only; no scientific inference."
                if smoke
                else "Prospective synthetic output-only evidence at the pre-encoded schedule boundary; exact recovery requires exact keys and external replication."
            ),
        },
        "runtime": {
            "device": str(device),
            "batch_size": args.batch_size,
            "elapsed_seconds": time.perf_counter() - started,
            "peak_rss_bytes": current_peak_rss_bytes(),
            "python": platform.python_version(),
            "torch": torch.__version__,
        },
    }
    report["scientific_payload_sha256"] = sha256_bytes(
        canonical_bytes(
            {
                "scientific_gate": report["scientific_gate"],
                "boundary": report["boundary"],
                "provenance": report["provenance"],
                "attacker_contract": report["attacker_contract"],
                "dataset": report["dataset"],
                "target": report["target"],
                "sealed_parent_baseline": report["sealed_parent_baseline"],
                "paired_target_minus_baseline": report["paired_target_minus_baseline"],
                "controls": report["controls"],
                "claim_boundary": report["claim_boundary"],
            }
        )
    )
    if args.output is None:
        sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    else:
        atomic_create_json(args.output, report)
        summary = {
            "status": report["status"],
            "output": str(args.output.resolve()),
            "output_sha256": sha256_path(args.output.resolve()),
            "scientific_payload_sha256": report["scientific_payload_sha256"],
        }
        sys.stdout.buffer.write(canonical_bytes(summary) + b"\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvaluationError as error:
        print(f"evaluation contract error: {error}", file=sys.stderr)
        raise SystemExit(2) from None
