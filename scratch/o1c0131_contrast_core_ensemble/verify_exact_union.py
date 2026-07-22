#!/usr/bin/env python3
"""Recompute O1C-0131's exact five-subcube union from sealed clauses."""

from __future__ import annotations

import itertools
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RESULT = ROOT / "research" / "O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json"


def mask_variables(mask_hex: str) -> set[int]:
    raw = bytes.fromhex(mask_hex)
    if len(raw) != 32:
        raise ValueError("mask must contain exactly 256 bits")
    return {
        index + 1
        for index in range(256)
        if (raw[index // 8] >> (index % 8)) & 1
    }


def key_assignment(key_hex: str) -> dict[int, int]:
    raw = bytes.fromhex(key_hex)
    if len(raw) != 32:
        raise ValueError("key must contain exactly 256 bits")
    return {
        index + 1: (raw[index // 8] >> (index % 8)) & 1
        for index in range(256)
    }


def main() -> int:
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    center = result["center"]
    center_mask = mask_variables(center["exact_mask_hex"])
    center_assignment = key_assignment(center["candidate_key_hex"])
    cubes: list[tuple[str, set[int], dict[int, int]]] = [
        ("CENTER", center_mask, center_assignment)
    ]

    derived_free = result["resolution"]["derived_free_variables_by_arm"]
    for arm in result["contrast_shrink"]["arms"]:
        if len(arm["native_row_sha256"]) != 64 or len(
            arm["derived_width246_clause_sha256"]
        ) != 64:
            raise AssertionError("sealed parent/derived hash is malformed")
        free = set(derived_free[arm["id"]])
        mask = set(range(1, 257)) - free
        if len(mask) != result["resolution"]["derived_width_each"]:
            raise AssertionError("derived free-variable/width mismatch")
        # Each one-pivot resolvent removes the sole flipped literal. Every
        # retained literal therefore has the sealed center assignment.
        cubes.append((arm["id"], mask, center_assignment))

    all_variables = set(range(1, 257))
    free_union = sorted(
        set().union(*(all_variables - mask for _, mask, _ in cubes))
    )
    common_fixed = all_variables - set(free_union)
    for (_, _, left), (_, _, right) in itertools.combinations(cubes, 2):
        if any(left[variable] != right[variable] for variable in common_fixed):
            raise AssertionError("cubes disagree outside the enumerated coordinate union")

    base = center_assignment.copy()
    union_count = 0
    histogram: dict[tuple[str, ...], int] = {}
    for values in itertools.product((0, 1), repeat=len(free_union)):
        assignment = base.copy()
        assignment.update(zip(free_union, values, strict=True))
        hits = tuple(
            name
            for name, mask, fixed in cubes
            if all(assignment[variable] == fixed[variable] for variable in mask)
        )
        if hits:
            union_count += 1
            histogram[hits] = histogram.get(hits, 0) + 1

    expected = result["exact_union"]
    if free_union != expected["free_coordinate_union"]:
        raise AssertionError("free-coordinate union mismatch")
    if 2 ** len(free_union) != expected["enumerated_assignments"]:
        raise AssertionError("enumeration size mismatch")
    if union_count != expected["excluded_complete_keys"]:
        raise AssertionError("exact union count mismatch")

    print(
        json.dumps(
            {
                "status": "PASS",
                "cubes": [name for name, _, _ in cubes],
                "free_coordinate_union": free_union,
                "enumerated_assignments": 2 ** len(free_union),
                "excluded_complete_keys": union_count,
                "overlap_histogram": {
                    "|".join(names): count
                    for names, count in sorted(histogram.items())
                },
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
