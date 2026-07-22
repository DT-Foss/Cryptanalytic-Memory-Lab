#!/usr/bin/env python3
"""Exercise the repaired O1C-0137 anchor path on the real MPS backend."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import torch


HERE = Path(__file__).resolve().parent
LAB_ROOT = HERE.parents[1]
TRAINER_SOURCE = (
    LAB_ROOT
    / "scratch"
    / "o1c0137_contrast_reverse_teacher"
    / "train_contrast_reverse_teacher.py"
)
WARM_CHECKPOINT = (
    LAB_ROOT
    / "scratch"
    / "o1c0134_reverse_teacher"
    / "run"
    / "checkpoints"
    / "latest.pt"
)
PRE_FIX_SOURCE_SHA256 = (
    "e8b1e582c2dbf55d34ee8216b561968b22bc025cfbd415987d00f7cd721a3288"
)


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def load_trainer() -> object:
    specification = importlib.util.spec_from_file_location(
        "_o1c0141_fixed_trainer", TRAINER_SOURCE
    )
    if specification is None or specification.loader is None:
        raise RuntimeError("cannot import the repaired trainer")
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def atomic_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            json.dump(
                value,
                handle,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    if not torch.backends.mps.is_available():
        raise RuntimeError("the O1C-0141 regression requires Apple MPS")
    if not WARM_CHECKPOINT.is_file():
        raise RuntimeError("the clean O1C-0134 warm checkpoint is unavailable")

    started = time.perf_counter()
    trainer = load_trainer()
    config = trainer.Config()
    device = torch.device("mps")
    with tempfile.TemporaryDirectory(prefix="o1c0141-mps-anchor-") as temporary:
        binary = Path(temporary) / "chacha20_contrast_curriculum"
        native = trainer.compile_curriculum_binary(binary)
        dev, header, cache = trainer.fixed_dev_curriculum(binary, config)
        batch = trainer.slice_batch(dev, slice(0, 9))
        expected_hamming = [0] + [1] * 8
        if batch.hamming_to_anchor.tolist() != expected_hamming:
            raise AssertionError("fixed-dev single-flip layout differs")

        torch.manual_seed(config.train_seed)
        torch.mps.manual_seed(config.train_seed)
        model = trainer.ReverseTeacherModel(config.slot_size, config.depth)
        optimizer = torch.optim.AdamW(
            model.parameters(),
            lr=config.learning_rate,
            betas=(0.9, 0.95),
            weight_decay=config.weight_decay,
            foreach=False,
            fused=False,
        )
        warm = trainer.warm_load_o1c0134(
            WARM_CHECKPOINT, model, optimizer, config
        )
        model.to(device)

        member_view = trainer.FinalOnlyView(
            batch.public.to(device), batch.final.to(device)
        )
        anchor_view, row_positions = trainer.anchors_for_batch(
            batch, cache, None, device
        )
        anchor_record = cache.get(0, None)
        anchor_public_exact = torch.equal(
            anchor_view.public_counter_nonce.cpu(), anchor_record.public
        )
        anchor_final_exact = torch.equal(
            anchor_view.feedforward_final.cpu(), anchor_record.final
        )
        if not anchor_public_exact or not anchor_final_exact:
            raise AssertionError("synchronous MPS anchor input transfer differs")

        member_logits = model.final_only_rollout(member_view).state_logits[
            -1, :, 0, 4:12
        ].reshape(-1, 256)
        unique_anchor_logits = model.final_only_rollout(anchor_view).state_logits[
            -1, :, 0, 4:12
        ].reshape(-1, 256)
        anchor_logits = torch.index_select(unique_anchor_logits, 0, row_positions)
        member_keys = batch.key.to(device)
        anchor_keys = batch.anchor_key.to(device)
        families = torch.from_numpy(batch.families.astype(np.int64)).to(device)
        primary = torch.from_numpy(
            batch.primary_coordinates.astype(np.int64)
        ).to(device)
        changed = (
            (member_keys != anchor_keys).reshape(len(batch.indices), 256).sum(dim=1)
        )
        changed_list = changed.cpu().tolist()
        if changed_list != expected_hamming:
            raise AssertionError("authoritative MPS anchor labels differ")

        orientation, consistency, _ = trainer.contrast_objectives(
            member_logits,
            anchor_logits,
            member_keys,
            anchor_keys,
            families,
        )
        diagnostics = trainer.contrast_diagnostics(
            member_logits.detach(),
            anchor_logits.detach(),
            member_keys,
            anchor_keys,
            families,
            primary,
        )["single_flip"]
        shared = [
            parameter
            for name, parameter in model.named_parameters()
            if name.startswith("reverse_core.")
        ]
        gradients = torch.autograd.grad(
            orientation + consistency, shared, allow_unused=True
        )
        torch.mps.synchronize()
        nonzero_finite = sum(
            gradient is not None
            and bool(torch.isfinite(gradient).all().cpu())
            and bool((gradient != 0).any().cpu())
            for gradient in gradients
        )
        orientation_correct = diagnostics["orientation_correct"]
        sign_accuracy = orientation_correct / diagnostics["changed_coordinates"]
        if diagnostics["changed_coordinates"] != 8.0:
            raise AssertionError("single-flip changed-coordinate denominator differs")
        if diagnostics["unchanged_coordinates"] != 8.0 * 255.0:
            raise AssertionError("single-flip unchanged-coordinate denominator differs")
        if diagnostics["pivot_count"] != 8.0:
            raise AssertionError("single-flip pivot count differs")
        if not math.isclose(sign_accuracy * 8.0, round(sign_accuracy * 8.0)):
            raise AssertionError("single-flip sign accuracy is not quantized by 1/8")
        if nonzero_finite < 1:
            raise AssertionError("contrast objective has no finite shared-core gradient")

    report = {
        "schema": "o1c0141-mps-anchor-transfer-fix-result-v1",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "status": "PASS",
        "cause_boundary": (
            "temporary concatenated CPU anchor tensors were submitted through "
            "non-blocking MPS transfers; the repaired path retains CPU integrity "
            "checks and uses a bounded synchronous transfer"
        ),
        "pre_fix_observation": {
            "unique_anchor_key_sum_expected": 125.0,
            "unique_anchor_key_sum_observed_on_mps": 0.0,
            "member_vs_anchor_changed_counts": [
                126,
                126,
                125,
                127,
                127,
                125,
                125,
                125,
                125,
            ],
        },
        "post_fix_mps": {
            "member_vs_anchor_changed_counts": expected_hamming,
            "anchor_public_exact": anchor_public_exact,
            "anchor_final_exact": anchor_final_exact,
            "single_flip_changed_coordinates": diagnostics[
                "changed_coordinates"
            ],
            "single_flip_unchanged_coordinates": diagnostics[
                "unchanged_coordinates"
            ],
            "single_flip_pivot_count": diagnostics["pivot_count"],
            "single_flip_orientation_correct": orientation_correct,
            "single_flip_sign_accuracy": sign_accuracy,
            "shared_core_nonzero_finite_gradients": nonzero_finite,
            "shared_core_gradient_parameters": len(shared),
        },
        "warm_origin": warm,
        "curriculum": {
            "group_size": header.group_size,
            "native_source_sha256": native["source_sha256"],
            "native_binary_sha256": native["binary_sha256"],
        },
        "artifacts": {
            "pre_fix_trainer_source_sha256": PRE_FIX_SOURCE_SHA256,
            "fixed_trainer_source_sha256": sha256_path(TRAINER_SOURCE),
            "verifier_sha256": sha256_path(Path(__file__)),
            "warm_checkpoint_sha256": sha256_path(WARM_CHECKPOINT),
        },
        "elapsed_seconds": time.perf_counter() - started,
        "recovery_claim": False,
    }
    atomic_json(arguments.report.resolve(), report)
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
