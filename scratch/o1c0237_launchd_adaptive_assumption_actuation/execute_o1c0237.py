#!/usr/bin/env python3
"""Run the sealed adaptive science engine in O1C-0237 private paths."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any, Mapping, cast


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "o1c0236_adaptive_assumption_actuation"
for path in (HERE, SOURCE):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import o1c0237_preflight as _target  # noqa: E402
import execute_o1c0236 as _base  # noqa: E402  # pyright: ignore[reportMissingImports]


target = cast(Any, _target)


_base.target = target
_base.controller.ATTEMPT_ID = target.ATTEMPT_ID


def command_payload(
    state: _base.controller.AdaptiveAssumptionController,
    sequence: int,
) -> tuple[Mapping[str, object], bytes]:
    command, payload = state.query_command(
        _base.controller.DROP_MASK_HEX,
        command_id=f"O1C0237_M238_{sequence:03d}",
        policy_label="assumption_crossover_m238",
        context_label="m238_p200_p18",
        phase="motif",
        retry_prior_status0=sequence > 0,
    )
    return command, payload


_base.command_payload = command_payload


def main() -> int:
    return _base.main()


if __name__ == "__main__":
    raise SystemExit(main())
