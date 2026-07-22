#!/usr/bin/env python3
"""Promote two naturally completed exact M244 clauses into the exact Attic.

This is a zero-science derivation.  It starts no solver, reads no target or
reveal, and never inspects or signals a process.  All predecessor bytes are
SHA-pinned, their terminal proof transcripts are validated, and every complete
key in the common 19-coordinate domain is enumerated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESULT = HERE / "O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json"

RECORDED_AT = "2026-07-23T01:04:10+02:00"
FORMULA_NAME = "full256-eight-block-a518b-k44"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
ANCHOR_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
ZERO_MASK_HEX = "00" * 32

COORDINATE_UNION = (*range(1, 11), 34, 110, 143, 159, 225, 244, 246, 255, 256)

O1C0160_DIR = ROOT / "scratch/o1c0160_m242_union_promotion"
O1C0160_CAPSULE = O1C0160_DIR / "O1C0160_M242_UNION_PROMOTION_20260722.json"
O1C0160_CAPSULE_SHA256 = (
    "7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb"
)
O1C0160_GENERATOR = O1C0160_DIR / "generate_capsule.py"
O1C0160_GENERATOR_SHA256 = (
    "fd2ff6e3fd8736075c7b6c661ac7c2f2adfe1c562c27ae0b38131b0f7ef675f4"
)

O1C0161_DIR = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0161_RESULT = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json"
O1C0161_RESULT_SHA256 = (
    "d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259"
)
O1C0161_PREFLIGHT = (
    O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_PREFLIGHT.json"
)
O1C0161_PREFLIGHT_SHA256 = (
    "0abb1e7162d7a6544d768d0cca1612e015bb380fb41a3eaee55ad2045be9f0e4"
)
O1C0161_PAYLOAD_SHA256 = (
    "1c8a68b9697e905be10d2ebd372103105ae9b3cdc9d3bd960f9d5bedec235ec4"
)
O1C0161_LIVE = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl"
O1C0161_LIVE_SHA256 = "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260"
M242_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M242_CLAUSE_SHA256 = "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
M240_CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M240_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
M240_CLAUSE_SHA256 = "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
M240_DROP_MASK_HEX = "0000000000000000000000000000000000000000000000000000000001002000"

O1C0126_MANIFEST = ROOT / "research/O1C0126_WIDTH246_ENSEMBLE_MANIFEST_20260722.json"
O1C0126_MANIFEST_SHA256 = (
    "d256f769721cbb8a39f7752bd4799345194d1ba3bde0454233c0219ee75a634a"
)
O1C0126_RESULT = ROOT / "research/O1C0126_BYTE_FORWARD_20260722_RESULT.json"
O1C0126_RESULT_SHA256 = (
    "d3f2e5245e8e12795682c56a214f3521a17b49edbe7c0408de8d31681ad7dad9"
)
O1C0126_LIVE = ROOT / "research/O1C0126_BYTE_FORWARD_20260722_LIVE.jsonl"
O1C0126_LIVE_SHA256 = "05216543a8dd76f65c647d5810831e7912974f08e16f2014cfb45c55ef95c6fd"
O1C0126_COMPLETION = (
    ROOT / "research/O1C0126_WIDTH246_ENSEMBLE_COMPLETION_20260722.json"
)
O1C0126_COMPLETION_SHA256 = (
    "80751319d984e7a1b503f2d0d0a5781e6cbe653403e9d9fd528c8828dc1d1566"
)

O1C0131_MANIFEST = (
    ROOT / "research/O1C0131_CONTRAST_CORE_ENSEMBLE_MANIFEST_20260722.json"
)
O1C0131_MANIFEST_SHA256 = (
    "3a58e6bd3424bd66cca2ed9b4a6c71c07aa7eb254395b17133004e0b47c5517b"
)
O1C0131_RESULT = ROOT / "research/O1C0131_P159_20260722_RESULT.json"
O1C0131_RESULT_SHA256 = (
    "0da194a0bcf98122cdea7047d0fd6f67dfe2717735ac09831b2b5525189a497c"
)
O1C0131_LIVE = ROOT / "research/O1C0131_P159_20260722_LIVE.jsonl"
O1C0131_LIVE_SHA256 = "fdf8bc18a6ce17017f6e3b56099382858bb0a5c5acedfafef857095e85baef3d"

BYTE_MASK_HEX = "00fcffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f"
BYTE_CLAUSE_SHA256 = "ce2d4fe23b617277dd84f3653a74ae4240ab8ace8c1b06368d18d9b0b29c4ad6"
P159_CANDIDATE_HEX = "3f28ee4249f1c1b82f71187b480b06937381893e553919b0a3600d746880ed92"
P159_MASK_HEX = "00fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
P159_CLAUSE_SHA256 = "2469322d8b99aa5bd4eedce1dfca112f84697ab0fe30f7188b086dfb6a1fc2ea"

EXPECTED_FINGERPRINTS = {
    "baseline_ordinals_sha256": "d288263f1c59955b8ab881d347dd86ed30b991b5dfa6acf77c84c5fab27edb41",
    "baseline_full_keys_sha256": "4c22815082e5e42d9d12893312d81d6f503bad7cf94f0da49d332adbace294a0",
    "byte_ordinals_sha256": "cb8984cc712b1a08d7000719487c4fb460b009b79483d273d9b342b95ee6cd1a",
    "byte_full_keys_sha256": "57d673ed74915968bea006e18d47bbf24346ec3b05e4775ad8e5e99a44613188",
    "byte_intersection_ordinals_sha256": "7826eaa985a8a1c6185fb4eb66ceca79b43e9ffb727c478e8c66531acfdacde5",
    "byte_intersection_full_keys_sha256": "b285fa0cbe70d893688efda186995c50b3465170c8e58e2c5307a26505f3135a",
    "byte_marginal_ordinals_sha256": "180d1df736900c25d50c832f8236521fdc9a38d1475ba28563afe7f550435254",
    "byte_marginal_full_keys_sha256": "445d0e5996ae795fbc2faeb73e47af7b36cfdb96140715c6544eb7f0a8ad7a40",
    "p159_ordinals_sha256": "96d793bef46cace8f7e5e94d531dcccfa74ecdc6c7c9b97b8fd8f0ef4152cf45",
    "p159_full_keys_sha256": "98008e3d0a8a58ea1f421efb5d06bf2d4f9f31dd53ef2c1040a220452624a3b2",
    "p159_intersection_ordinals_sha256": "bd4f110adf1d20d85abc4badec488410e013539c66a84ce72700ce741f39fab6",
    "p159_intersection_full_keys_sha256": "f011763edaf631389761a9f70954b3e04252c4d37ffc440c688df7390563b250",
    "p159_marginal_ordinals_sha256": "02a1660f50515b0cbe4330a4b1be1ace8adee3a120680ea1d9ab9ea030281757",
    "p159_marginal_full_keys_sha256": "4cde961d70a429bd3a93e25bbc419efca0c1b933bda86c20f287c613fd6471de",
    "promotion_intersection_ordinals_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    "promotion_intersection_full_keys_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    "combined_marginal_ordinals_sha256": "06860a8005379cce618295b2d9055c251a7096b0ae52803fee451bf41a8d01f4",
    "combined_marginal_full_keys_sha256": "5050f8ca876a84071d3ffd11142d8992382b07eb6e3c4bf19ef5dd401fa26598",
    "combined_ordinals_sha256": "45a12c0d9c0cd2e943fd6bbcfbb42273fc86ebd2f6e1cc7e130977b388a6437c",
    "combined_full_keys_sha256": "029071f1285da6bd5e5d7cce5739c71b0a2468e46cb5e55cb47565a333ec7709",
}


class VerificationError(RuntimeError):
    """A sealed byte, proof transcript, or schema contract differs."""


class ImplementationDefect(VerificationError):
    """Exact enumeration failed to reproduce its hard-gated result."""


@dataclass(frozen=True)
class ArmSpec:
    label: str
    attempt_id: str
    arm_name: str
    manifest_path: Path
    manifest_sha256: str
    result_path: Path
    result_sha256: str
    live_path: Path
    live_sha256: str
    candidate_hex: str
    initial_mask_hex: str
    initial_width: int
    final_mask_hex: str
    clause_sha256: str
    query_count: int
    status20_ordinals: tuple[int, ...]
    accepted_ordinals: tuple[int, ...]
    accepted_trajectory: tuple[int, ...]
    total_conflicts: int
    total_decisions: int
    total_propagations: int
    completion_path: Path | None = None
    completion_sha256: str | None = None
    pivot: int | None = None
    contrast_ordinal: int | None = None


BYTE_SPEC = ArmSpec(
    label="O1C0126_BYTE_FORWARD",
    attempt_id="O1C-0126",
    arm_name="BYTE_FORWARD",
    manifest_path=O1C0126_MANIFEST,
    manifest_sha256=O1C0126_MANIFEST_SHA256,
    result_path=O1C0126_RESULT,
    result_sha256=O1C0126_RESULT_SHA256,
    live_path=O1C0126_LIVE,
    live_sha256=O1C0126_LIVE_SHA256,
    candidate_hex=ANCHOR_HEX,
    initial_mask_hex="00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f",
    initial_width=246,
    final_mask_hex=BYTE_MASK_HEX,
    clause_sha256=BYTE_CLAUSE_SHA256,
    query_count=495,
    status20_ordinals=(0, 247, 248, 249, 250),
    accepted_ordinals=(247, 249),
    accepted_trajectory=(246, 245, 244),
    total_conflicts=2_015_373,
    total_decisions=3_226_280,
    total_propagations=199_846_505_486,
    completion_path=O1C0126_COMPLETION,
    completion_sha256=O1C0126_COMPLETION_SHA256,
)

P159_SPEC = ArmSpec(
    label="O1C0131_P159",
    attempt_id="O1C-0131",
    arm_name="P159",
    manifest_path=O1C0131_MANIFEST,
    manifest_sha256=O1C0131_MANIFEST_SHA256,
    result_path=O1C0131_RESULT,
    result_sha256=O1C0131_RESULT_SHA256,
    live_path=O1C0131_LIVE,
    live_sha256=O1C0131_LIVE_SHA256,
    candidate_hex=P159_CANDIDATE_HEX,
    initial_mask_hex="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    initial_width=255,
    final_mask_hex=P159_MASK_HEX,
    clause_sha256=P159_CLAUSE_SHA256,
    query_count=496,
    status20_ordinals=(0, 31, 32, 126, 127, 250, 251),
    accepted_ordinals=(31, 126, 250),
    accepted_trajectory=(255, 247, 245, 244),
    total_conflicts=2_010_732,
    total_decisions=3_318_847,
    total_propagations=186_193_227_717,
    pivot=159,
    contrast_ordinal=7,
)


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in values:
            if key in output:
                raise VerificationError(f"{label}: duplicate JSON key {key}")
            output[key] = value
        return output

    try:
        value = json.loads(payload, object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{label}: invalid JSON") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label}: expected object")
    return value


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label}: expected mapping")
    return value


def exact_int(value: object, label: str) -> int:
    if type(value) is not int:
        raise VerificationError(f"{label}: expected exact integer")
    return value


def exact_bool(value: object, label: str) -> bool:
    if type(value) is not bool:
        raise VerificationError(f"{label}: expected exact boolean")
    return value


def mask_bytes(value: object, label: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64 or value.lower() != value:
        raise VerificationError(f"{label}: expected lowercase 256-bit hex mask")
    try:
        result = bytes.fromhex(value)
    except ValueError as error:
        raise VerificationError(f"{label}: invalid mask") from error
    return result


def mask_width(value: object, label: str) -> int:
    return sum(byte.bit_count() for byte in mask_bytes(value, label))


def sealed_bytes(path: Path, expected_sha256: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label}: not a regular non-symlink file")
    payload = path.read_bytes()
    actual = digest(payload)
    if actual != expected_sha256:
        raise VerificationError(f"{label}: sha256 {actual} != {expected_sha256}")
    return payload


def sealed_json(path: Path, expected_sha256: str, label: str) -> dict[str, Any]:
    return strict_json(sealed_bytes(path, expected_sha256, label), label)


def clause_from_key(candidate_hex: str, mask_hex: str) -> tuple[int, ...]:
    try:
        candidate = bytes.fromhex(candidate_hex)
    except ValueError as error:
        raise VerificationError("candidate is invalid hex") from error
    mask = mask_bytes(mask_hex, "clause mask")
    if len(candidate) != 32:
        raise VerificationError("candidate is not 256 bits")
    return tuple(
        -(variable + 1)
        if candidate[variable // 8] & (1 << (variable % 8))
        else variable + 1
        for variable in range(256)
        if mask[variable // 8] & (1 << (variable % 8))
    )


def clause_digest(value: Sequence[int]) -> str:
    if any(type(literal) is not int for literal in value):
        raise VerificationError("clause contains a non-integer literal")
    return digest(canonical(list(value)))


def clause_identity(label: str, group: str, value: Sequence[int]) -> dict[str, object]:
    """Return a self-contained candidate/mask representation of one exact clause."""
    candidate = bytearray.fromhex(ANCHOR_HEX)
    mask = bytearray(32)
    for literal in value:
        if type(literal) is not int or not 1 <= abs(literal) <= 256:
            raise VerificationError(f"{label}: invalid clause literal")
        index = abs(literal) - 1
        flag = 1 << (index % 8)
        if mask[index // 8] & flag:
            raise VerificationError(f"{label}: repeated clause variable")
        mask[index // 8] |= flag
        if literal < 0:
            candidate[index // 8] |= flag
        else:
            candidate[index // 8] &= ~flag
    candidate_hex = candidate.hex()
    mask_hex = mask.hex()
    rebuilt = clause_from_key(candidate_hex, mask_hex)
    if tuple(value) != rebuilt:
        raise VerificationError(f"{label}: clause identity does not round-trip")
    return {
        "source": label,
        "group": group,
        "width": len(value),
        "candidate_hex": candidate_hex,
        "mask_hex": mask_hex,
        "free_variables": list(free_variables(value)),
        "clause_sha256": clause_digest(value),
    }


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed: set[int] = set()
    for literal in value:
        if type(literal) is not int or not 1 <= abs(literal) <= 256:
            raise VerificationError("clause literal outside the key domain")
        if abs(literal) in fixed:
            raise VerificationError("clause repeats a variable")
        fixed.add(abs(literal))
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def compile_clause(value: Sequence[int]) -> tuple[int, int]:
    fixed_mask = 0
    required_bits = 0
    for literal in value:
        if type(literal) is not int or not 1 <= abs(literal) <= 256:
            raise VerificationError("clause literal outside the key domain")
        flag = 1 << (abs(literal) - 1)
        if fixed_mask & flag:
            raise VerificationError("clause repeats a variable")
        fixed_mask |= flag
        if literal < 0:
            required_bits |= flag
    return fixed_mask, required_bits


def key_for_ordinal(anchor: bytes, coordinates: Sequence[int], ordinal: int) -> bytes:
    if len(anchor) != 32 or not 0 <= ordinal < (1 << len(coordinates)):
        raise VerificationError("ordinal outside coordinate domain")
    output = bytearray(anchor)
    for offset, variable in enumerate(coordinates):
        flag = 1 << ((variable - 1) % 8)
        if ordinal & (1 << offset):
            output[(variable - 1) // 8] |= flag
        else:
            output[(variable - 1) // 8] &= ~flag
    return bytes(output)


def member_fingerprints(
    members: set[int], ordinal_keys: Sequence[str]
) -> tuple[str, str]:
    ordered = sorted(members)
    return (
        digest(canonical(ordered)),
        digest(canonical(sorted(ordinal_keys[ordinal] for ordinal in ordered))),
    )


def load_pinned_o1c0160_module() -> types.ModuleType:
    payload = sealed_bytes(
        O1C0160_GENERATOR, O1C0160_GENERATOR_SHA256, "O1C-0160 generator"
    )
    name = "_o1c0170_pinned_o1c0160_generator"
    module = types.ModuleType(name)
    module.__file__ = str(O1C0160_GENERATOR)
    module.__package__ = ""
    sys.modules[name] = module
    try:
        exec(compile(payload, str(O1C0160_GENERATOR), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def parse_live(payload: bytes, label: str) -> tuple[list[bytes], list[dict[str, Any]]]:
    raw_lines = payload.splitlines(keepends=True)
    if not raw_lines or any(not line.endswith(b"\n") for line in raw_lines):
        raise VerificationError(f"{label}: non-canonical JSONL framing")
    return raw_lines, [
        strict_json(line, f"{label} line {index}")
        for index, line in enumerate(raw_lines, 1)
    ]


def argv_value(command: object, flag: str, label: str) -> str:
    if not isinstance(command, list) or any(
        not isinstance(item, str) for item in command
    ):
        raise VerificationError(f"{label}: command is not a string list")
    if command.count(flag) != 1:
        raise VerificationError(f"{label}: missing or repeated {flag}")
    index = command.index(flag)
    if index + 1 >= len(command):
        raise VerificationError(f"{label}: {flag} has no value")
    return command[index + 1]


def load_arm_payloads(
    spec: ArmSpec,
) -> tuple[dict[str, Any], dict[str, Any], bytes, dict[str, Any] | None]:
    manifest = sealed_json(
        spec.manifest_path, spec.manifest_sha256, f"{spec.label} manifest"
    )
    result = sealed_json(spec.result_path, spec.result_sha256, f"{spec.label} result")
    live = sealed_bytes(spec.live_path, spec.live_sha256, f"{spec.label} live")
    completion = None
    if spec.completion_path is not None and spec.completion_sha256 is not None:
        completion = sealed_json(
            spec.completion_path,
            spec.completion_sha256,
            f"{spec.label} completion",
        )
    return manifest, result, live, completion


def validate_arm_payloads(
    spec: ArmSpec,
    manifest: Mapping[str, Any],
    result: Mapping[str, Any],
    live_payload: bytes,
    completion: Mapping[str, Any] | None,
) -> tuple[tuple[int, ...], dict[str, object]]:
    arms = mapping(manifest.get("arms"), f"{spec.label} manifest arms")
    arm_manifest = mapping(arms.get(spec.arm_name), f"{spec.label} manifest arm")
    sources = mapping(arm_manifest.get("sources"), f"{spec.label} manifest sources")
    plan = mapping(arm_manifest.get("plan"), f"{spec.label} manifest plan")
    command = arm_manifest.get("command")
    if (
        manifest.get("schema") != "o1-256-parallel-core-ensemble-manifest-v1"
        or manifest.get("attempt_id") != spec.attempt_id
        or exact_bool(manifest.get("historical_reveal_read"), "manifest reveal")
        or exact_int(manifest.get("page_burns"), "manifest pages") != 0
        or manifest.get("wall_clock_timeout_seconds") is not None
        or plan.get("order_kind") != "natural"
        or sources.get("cnf_sha256") != CNF_SHA256
        or sources.get("candidate_key_hex", sources.get("anchor_key_hex"))
        != spec.candidate_hex
        or sources.get("initial_mask_hex") != spec.initial_mask_hex
        or exact_int(sources.get("initial_width"), "manifest initial width")
        != spec.initial_width
        or sources.get("order_sha256") != ORDER_SHA256
        or argv_value(command, "--candidate-hex", spec.label) != spec.candidate_hex
        or argv_value(command, "--initial-mask-hex", spec.label)
        != spec.initial_mask_hex
        or argv_value(command, "--conflict-limit", spec.label) != "4096"
        or argv_value(command, "--query-limit", spec.label) != "512"
        or argv_value(command, "--seed", spec.label) != "0"
    ):
        raise VerificationError(f"{spec.label}: manifest identity differs")
    if spec.pivot is not None and (
        exact_int(plan.get("pivot"), "manifest pivot") != spec.pivot
        or exact_int(sources.get("pivot_variable"), "source pivot") != spec.pivot
        or exact_int(plan.get("contrast_ordinal"), "manifest contrast ordinal")
        != spec.contrast_ordinal
    ):
        raise VerificationError(f"{spec.label}: contrast provenance differs")

    result_arm = mapping(result.get("arm"), f"{spec.label} result arm")
    result_sources = mapping(result.get("sources"), f"{spec.label} result sources")
    raw = mapping(result.get("raw_jsonl"), f"{spec.label} result raw")
    science = mapping(result.get("science"), f"{spec.label} result science")
    native_footer = mapping(result.get("native_footer"), f"{spec.label} native footer")
    if (
        result.get("schema") != "o1-256-parallel-core-ensemble-arm-result-v1"
        or result.get("attempt_id") != spec.attempt_id
        or result.get("classification") != "EXACT_PARALLEL_CORE_DISTILLATION"
        or result_arm.get("name") != spec.arm_name
        or result_arm.get("order_kind") != "natural"
        or exact_bool(result.get("historical_reveal_read"), "result reveal")
        or exact_int(result.get("page_burns"), "result pages") != 0
        or result.get("wall_clock_timeout_seconds") is not None
        or result_sources.get("cnf_sha256") != CNF_SHA256
        or result_sources.get("candidate_key_hex", result_sources.get("anchor_key_hex"))
        != spec.candidate_hex
        or result_sources.get("initial_mask_hex") != spec.initial_mask_hex
        or exact_int(result_sources.get("initial_width"), "result initial width")
        != spec.initial_width
        or result_sources.get("order_sha256") != ORDER_SHA256
        or raw.get("path") != str(spec.live_path.relative_to(ROOT))
        or raw.get("sha256") != spec.live_sha256
        or exact_int(raw.get("bytes"), "raw bytes") != len(live_payload)
    ):
        raise VerificationError(f"{spec.label}: result identity differs")
    if spec.pivot is not None and (
        exact_int(result_arm.get("pivot"), "result pivot") != spec.pivot
        or exact_int(result_arm.get("contrast_ordinal"), "result contrast")
        != spec.contrast_ordinal
    ):
        raise VerificationError(f"{spec.label}: result contrast identity differs")

    raw_lines, records = parse_live(live_payload, f"{spec.label} live")
    if len(records) != spec.query_count + 2:
        raise VerificationError(f"{spec.label}: missing or extra LIVE rows")
    header, queries, footer = records[0], records[1:-1], records[-1]
    if (
        header.get("schema") != "o1-256-cadical-core-shrinker-header-v1"
        or header.get("candidate_hex") != spec.candidate_hex
        or header.get("initial_mask_hex") != spec.initial_mask_hex
        or exact_int(header.get("initial_width"), "header initial width")
        != spec.initial_width
        or exact_int(header.get("conflict_limit_per_query"), "header conflicts") != 4096
        or exact_int(header.get("query_limit"), "header query limit") != 512
        or exact_int(header.get("seed"), "header seed") != 0
        or header.get("order_sha256") != ORDER_SHA256
        or header.get("state_lifecycle") != "persistent-learned-clauses-across-queries"
        or header.get("core_semantics")
        != "status-20-negated-failed-assumptions-exact-clause-no-projection"
        or mask_width(spec.initial_mask_hex, "initial mask") != spec.initial_width
    ):
        raise VerificationError(f"{spec.label}: LIVE header differs")

    active_mask = spec.initial_mask_hex
    active_width = spec.initial_width
    status20: list[int] = []
    accepted: list[int] = []
    trajectory = [active_width]
    sums = [0, 0, 0]
    for ordinal, query in enumerate(queries):
        if (
            query.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
            or exact_int(query.get("query_ordinal"), "query ordinal") != ordinal
        ):
            raise VerificationError(
                f"{spec.label}: query sequence differs at {ordinal}"
            )
        status = exact_int(query.get("status"), f"query {ordinal} status")
        query_width = exact_int(query.get("query_width"), f"query {ordinal} width")
        result_width = exact_int(
            query.get("result_core_width"), f"query {ordinal} result width"
        )
        width_after = exact_int(
            query.get("active_width_after"), f"query {ordinal} active width"
        )
        accepted_flag = exact_bool(query.get("accepted"), f"query {ordinal} accepted")
        query_mask = query.get("query_mask_hex")
        result_mask = query.get("result_core_mask_hex")
        attempted_mask = query.get("attempted_drop_mask_hex")
        query_bits = int.from_bytes(mask_bytes(query_mask, "query mask"), "little")
        active_bits = int.from_bytes(mask_bytes(active_mask, "active mask"), "little")
        attempted_bits = int.from_bytes(
            mask_bytes(attempted_mask, "attempted mask"), "little"
        )
        if (
            query_bits != active_bits & ~attempted_bits
            or query_width != query_bits.bit_count()
            or result_width != mask_width(result_mask, "result mask")
        ):
            raise VerificationError(
                f"{spec.label}: query mask algebra differs at {ordinal}"
            )
        deltas = [
            exact_int(query.get("delta_conflicts"), "delta conflicts"),
            exact_int(query.get("delta_decisions"), "delta decisions"),
            exact_int(query.get("delta_propagations"), "delta propagations"),
        ]
        sums = [left + right for left, right in zip(sums, deltas, strict=True)]
        cumulative = [
            exact_int(query.get("cumulative_conflicts"), "cumulative conflicts"),
            exact_int(query.get("cumulative_decisions"), "cumulative decisions"),
            exact_int(query.get("cumulative_propagations"), "cumulative propagations"),
        ]
        if cumulative != sums:
            raise VerificationError(f"{spec.label}: counters differ at {ordinal}")
        if status == 0:
            if (
                result_mask != ZERO_MASK_HEX
                or result_width != 0
                or accepted_flag
                or width_after != active_width
            ):
                raise VerificationError(f"{spec.label}: status0 contract differs")
        elif status == 20:
            status20.append(ordinal)
            if result_mask != query_mask or result_width != query_width:
                raise VerificationError(f"{spec.label}: status20 core differs")
            if accepted_flag:
                if query_width >= active_width:
                    raise VerificationError(
                        f"{spec.label}: non-shrinking accepted core"
                    )
                active_mask = str(result_mask)
                active_width = result_width
                accepted.append(ordinal)
                trajectory.append(active_width)
            elif query_mask != active_mask or width_after != active_width:
                raise VerificationError(f"{spec.label}: status20 refeed differs")
            if width_after != active_width:
                raise VerificationError(f"{spec.label}: status20 active width differs")
        else:
            raise VerificationError(
                f"{spec.label}: unexpected scientific status {status}"
            )
    if (
        tuple(status20) != spec.status20_ordinals
        or tuple(accepted) != spec.accepted_ordinals
        or tuple(trajectory) != spec.accepted_trajectory
        or active_mask != spec.final_mask_hex
        or active_width != 244
        or sums != [spec.total_conflicts, spec.total_decisions, spec.total_propagations]
    ):
        raise VerificationError(f"{spec.label}: terminal trajectory differs")

    expected_footer = {
        "schema": "o1-256-cadical-core-shrinker-footer-v1",
        "initial_width": spec.initial_width,
        "final_width": 244,
        "free_bits": 12,
        "query_count": spec.query_count,
        "sat_count": 0,
        "unsat_count": len(spec.status20_ordinals),
        "unknown_count": spec.query_count - len(spec.status20_ordinals),
        "accepted_shrink_count": len(spec.accepted_ordinals),
        "terminal_reason": "hierarchical_deletion_complete",
        "total_conflicts": spec.total_conflicts,
        "total_decisions": spec.total_decisions,
        "total_propagations": spec.total_propagations,
    }
    for key, expected in expected_footer.items():
        actual = footer.get(key)
        if isinstance(expected, int):
            actual = exact_int(actual, f"footer {key}")
        if actual != expected:
            raise VerificationError(f"{spec.label}: footer {key} differs")
    if dict(native_footer) != footer:
        raise VerificationError(f"{spec.label}: Result/LIVE footer mismatch")
    if (
        science.get("accepted_width_trajectory") != list(spec.accepted_trajectory)
        or exact_int(science.get("final_core_width"), "science final width") != 244
        or exact_int(science.get("free_bits"), "science free bits") != 12
        or exact_int(science.get("query_count"), "science query count")
        != spec.query_count
        or exact_int(science.get("total_conflicts"), "science conflicts")
        != spec.total_conflicts
        or science.get("terminal_reason") != "hierarchical_deletion_complete"
    ):
        raise VerificationError(f"{spec.label}: result science summary differs")

    if completion is not None:
        completion_arms = mapping(completion.get("arms"), "completion arms")
        completion_arm = mapping(completion_arms.get(spec.arm_name), "completion arm")
        if (
            completion.get("schema") != "o1-256-parallel-core-ensemble-completion-v1"
            or completion.get("attempt_id") != spec.attempt_id
            or completion.get("wall_clock_timeout_seconds") is not None
            or completion.get("failures") != []
            or completion_arm.get("result_sha256") != spec.result_sha256
            or exact_bool(completion_arm.get("header_seen"), "completion header")
            is not True
            or exact_bool(completion_arm.get("footer_seen"), "completion footer")
            is not True
            or exact_int(completion_arm.get("returncode"), "completion returncode") != 0
            or completion_arm.get("error") is not None
            or completion_arm.get("accepted_width_trajectory")
            != list(spec.accepted_trajectory)
            or exact_int(completion_arm.get("final_width"), "completion width") != 244
            or exact_int(completion_arm.get("query_count"), "completion queries")
            != spec.query_count
            or completion_arm.get("terminal_reason") != "hierarchical_deletion_complete"
        ):
            raise VerificationError(f"{spec.label}: completion record differs")

    clause = clause_from_key(spec.candidate_hex, spec.final_mask_hex)
    if (
        len(clause) != 244
        or clause_digest(clause) != spec.clause_sha256
        or len(free_variables(clause)) != 12
    ):
        raise VerificationError(f"{spec.label}: exact terminal clause differs")
    provenance: dict[str, object] = {
        "manifest_sha256": spec.manifest_sha256,
        "result_sha256": spec.result_sha256,
        "live_sha256": spec.live_sha256,
        "live_line_count": len(raw_lines),
        "query_count": spec.query_count,
        "status20_ordinals": list(spec.status20_ordinals),
        "accepted_status20_ordinals": list(spec.accepted_ordinals),
        "accepted_width_trajectory": list(spec.accepted_trajectory),
        "footer_terminal_reason": "hierarchical_deletion_complete",
        "completion_kind": (
            "sealed_ensemble_completion"
            if completion is not None
            else "terminal_arm_result_plus_native_footer"
        ),
    }
    if spec.completion_sha256 is not None:
        provenance["completion_sha256"] = spec.completion_sha256
    return clause, provenance


def load_natural_arm(spec: ArmSpec) -> tuple[tuple[int, ...], dict[str, object]]:
    return validate_arm_payloads(spec, *load_arm_payloads(spec))


def validate_o1c0161_live(
    result: Mapping[str, Any], preflight: Mapping[str, Any], live_payload: bytes
) -> tuple[tuple[int, ...], dict[str, object]]:
    payload = mapping(preflight.get("scientific_payload"), "O1C-0161 payload")
    formula = mapping(payload.get("formula"), "O1C-0161 formula")
    query = mapping(payload.get("query"), "O1C-0161 query")
    if (
        preflight.get("schema")
        != "o1c0161-resident-m240-compounding-preflight-envelope-v1"
        or preflight.get("attempt_id") != "O1C-0161"
        or preflight.get("scientific_payload_sha256") != O1C0161_PAYLOAD_SHA256
        or digest(canonical(payload)) != O1C0161_PAYLOAD_SHA256
        or formula.get("sha256") != CNF_SHA256
        or formula.get("candidate_hex") != M240_CANDIDATE_HEX
        or query.get("injected_exact_clause_mask_hex") != M242_MASK_HEX
        or query.get("injected_exact_clause_sha256") != M242_CLAUSE_SHA256
        or query.get("query_mask_hex") != M240_MASK_HEX
        or query.get("query_clause_sha256") != M240_CLAUSE_SHA256
        or query.get("attempted_drop_mask_hex") != M240_DROP_MASK_HEX
        or mapping(payload.get("claim_boundary"), "O1C-0161 boundary").get(
            "target_or_reveal_reads"
        )
        != 0
    ):
        raise VerificationError("O1C-0161 preflight identity differs")

    terminal = mapping(result.get("terminal_outcome"), "O1C-0161 terminal")
    projection = mapping(terminal.get("exact_projection"), "O1C-0161 projection")
    resident = mapping(result.get("resident_contract"), "O1C-0161 resident")
    parent = mapping(result.get("parent_exact_clause"), "O1C-0161 parent")
    artifacts = mapping(result.get("artifacts"), "O1C-0161 artifacts")
    boundary = mapping(result.get("claim_boundary"), "O1C-0161 boundary")
    attempts = result.get("attempts")
    if (
        result.get("schema") != "o1c0161-resident-m240-compounding-result-v1"
        or result.get("attempt_id") != "O1C-0161"
        or result.get("classification") != "RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES"
        or exact_int(result.get("status"), "O1C-0161 status") != 20
        or not isinstance(attempts, list)
        or len(attempts) != 107
        or exact_int(terminal.get("attempt_count"), "O1C-0161 attempts") != 107
        or exact_int(terminal.get("attempt_index"), "O1C-0161 terminal index") != 106
        or exact_int(terminal.get("status"), "O1C-0161 terminal status") != 20
        or terminal.get("result_core_mask_hex") != M240_MASK_HEX
        or exact_int(terminal.get("result_core_width"), "O1C-0161 width") != 240
        or projection.get("core_mask_hex") != M240_MASK_HEX
        or projection.get("direct_clause_sha256") != M240_CLAUSE_SHA256
        or exact_int(projection.get("projected_union_keys"), "O1C-0161 union") != 68_096
        or parent.get("parent_mask_hex") != M242_MASK_HEX
        or parent.get("parent_clause_sha256") != M242_CLAUSE_SHA256
        or exact_bool(resident.get("same_solver_instance"), "same solver") is not True
        or exact_int(resident.get("native_pid_count"), "native PID count") != 1
        or resident.get("scientific_wall_timeout_seconds") is not None
        or artifacts.get("live_sha256") != O1C0161_LIVE_SHA256
        or artifacts.get("preflight_scientific_payload_sha256")
        != O1C0161_PAYLOAD_SHA256
        or exact_bool(boundary.get("target_or_reveal_consumed"), "result reveal")
    ):
        raise VerificationError("O1C-0161 exact result contract differs")

    raw_lines, records = parse_live(live_payload, "O1C-0161 LIVE")
    if len(records) != 109:
        raise VerificationError("O1C-0161 LIVE row count differs")
    header, receipts, footer = records[0], records[1:-1], records[-1]
    native_pid = exact_int(header.get("native_pid"), "O1C-0161 PID")
    if (
        header.get("schema") != "o1c0156-explicit-mask-resident-header-v1"
        or header.get("candidate_hex") != M240_CANDIDATE_HEX
        or header.get("initial_mask_hex") != M242_MASK_HEX
        or exact_int(header.get("initial_width"), "O1C-0161 initial width") != 242
        or header.get("injected_clause_sha256") != M242_CLAUSE_SHA256
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or exact_bool(header.get("target_or_reveal_consumed"), "header reveal")
        or header.get("scientific_timeout") is not None
    ):
        raise VerificationError("O1C-0161 LIVE header differs")
    sums = [0, 0, 0]
    for index, (receipt, attempt, raw_line) in enumerate(
        zip(receipts, attempts, raw_lines[1:-1], strict=True)
    ):
        attempt_map = mapping(attempt, f"O1C-0161 attempt {index}")
        expected_status = 0 if index < 106 else 20
        if (
            receipt.get("schema") != "o1c0156-explicit-mask-resident-receipt-v1"
            or exact_int(receipt.get("native_pid"), "receipt PID") != native_pid
            or exact_int(receipt.get("command_sequence"), "receipt sequence") != index
            or receipt.get("query_mask_hex") != M240_MASK_HEX
            or exact_int(receipt.get("query_width"), "receipt width") != 240
            or receipt.get("attempted_drop_mask_hex") != M240_DROP_MASK_HEX
            or exact_int(receipt.get("status"), "receipt status") != expected_status
            or exact_int(attempt_map.get("attempt_index"), "attempt index") != index
            or exact_int(attempt_map.get("native_pid"), "attempt PID") != native_pid
            or attempt_map.get("query_mask_hex") != M240_MASK_HEX
            or exact_int(attempt_map.get("status"), "attempt status") != expected_status
            or attempt_map.get("receipt_sha256") != digest(raw_line)
        ):
            raise VerificationError(f"O1C-0161 attempt {index} differs")
        deltas = [
            exact_int(receipt.get("delta_conflicts"), "receipt conflicts"),
            exact_int(receipt.get("delta_decisions"), "receipt decisions"),
            exact_int(receipt.get("delta_propagations"), "receipt propagations"),
        ]
        sums = [left + right for left, right in zip(sums, deltas, strict=True)]
        if sums != [
            exact_int(receipt.get("cumulative_conflicts"), "cumulative conflicts"),
            exact_int(receipt.get("cumulative_decisions"), "cumulative decisions"),
            exact_int(
                receipt.get("cumulative_propagations"), "cumulative propagations"
            ),
        ]:
            raise VerificationError(f"O1C-0161 cumulative counters differ at {index}")
        if index < 106 and (
            receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
            or exact_bool(receipt.get("adopted_core"), "adopted core")
        ):
            raise VerificationError("O1C-0161 status0 state transition differs")
        if index == 106 and (
            receipt.get("result_core_mask_hex") != M240_MASK_HEX
            or exact_int(receipt.get("result_core_width"), "terminal result width")
            != 240
            or exact_bool(receipt.get("adopted_core"), "terminal adopted") is not True
        ):
            raise VerificationError("O1C-0161 terminal status20 differs")
    expected_footer = {
        "schema": "o1c0156-explicit-mask-resident-footer-v1",
        "native_pid": native_pid,
        "append_only": True,
        "explicit_terminal": True,
        "terminal_reason": "controller_stop",
        "terminal_detail": "status20_exact_M240_core",
        "initial_width": 242,
        "final_active_mask_hex": M240_MASK_HEX,
        "final_width": 240,
        "query_count": 107,
        "next_sequence": 108,
        "active_generation": 1,
        "sat_count": 0,
        "unsat_count": 1,
        "unknown_count": 106,
        "adopted_core_count": 1,
        "total_conflicts": 438_214,
        "total_decisions": 791_022,
        "total_propagations": 53_855_841_732,
        "injected_clause_sha256": M242_CLAUSE_SHA256,
    }
    for key, expected in expected_footer.items():
        actual = footer.get(key)
        if type(expected) is int:
            actual = exact_int(actual, f"O1C-0161 footer {key}")
        elif type(expected) is bool:
            actual = exact_bool(actual, f"O1C-0161 footer {key}")
        if actual != expected:
            raise VerificationError(f"O1C-0161 footer {key} differs")
    if mapping(result.get("native_footer"), "result native footer") != footer:
        raise VerificationError("O1C-0161 Result/LIVE footer mismatch")
    if sums != [438_214, 791_022, 53_855_841_732]:
        raise VerificationError("O1C-0161 summed counters differ")

    clause = clause_from_key(M240_CANDIDATE_HEX, M240_MASK_HEX)
    if len(clause) != 240 or clause_digest(clause) != M240_CLAUSE_SHA256:
        raise VerificationError("O1C-0161 M240 clause identity differs")
    return clause, {
        "result_sha256": O1C0161_RESULT_SHA256,
        "preflight_sha256": O1C0161_PREFLIGHT_SHA256,
        "scientific_payload_sha256": O1C0161_PAYLOAD_SHA256,
        "live_sha256": O1C0161_LIVE_SHA256,
        "live_line_count": len(raw_lines),
        "native_pid": native_pid,
        "attempt_count": 107,
        "prior_status0_attempts": 106,
        "terminal_status": 20,
        "footer_query_count": 107,
    }


def load_o1c0161_clause() -> tuple[tuple[int, ...], dict[str, object]]:
    result = sealed_json(O1C0161_RESULT, O1C0161_RESULT_SHA256, "O1C-0161 result")
    preflight = sealed_json(
        O1C0161_PREFLIGHT, O1C0161_PREFLIGHT_SHA256, "O1C-0161 preflight"
    )
    live = sealed_bytes(O1C0161_LIVE, O1C0161_LIVE_SHA256, "O1C-0161 LIVE")
    return validate_o1c0161_live(result, preflight, live)


def load_baseline() -> tuple[dict[str, tuple[int, ...]], dict[str, object]]:
    capsule_payload = sealed_bytes(
        O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256, "O1C-0160 capsule"
    )
    module = load_pinned_o1c0160_module()
    rebuilt = module.build_capsule()
    if module.result_bytes(rebuilt) != capsule_payload:
        raise VerificationError("O1C-0160 capsule does not exactly regenerate")
    current, _, _ = module.load_current_attic()
    m242, _ = module.load_m242_clause()
    m240, provenance = load_o1c0161_clause()
    clauses = {
        **{str(label): tuple(value) for label, value in current.items()},
        "O1C0158_M242": tuple(m242),
        "O1C0161_M240": tuple(m240),
    }
    if len(clauses) != 16 or len(set(clauses.values())) != 16:
        raise VerificationError("68,096-key baseline clause inventory differs")
    return clauses, provenance


def validate_exact_summary(value: Mapping[str, object]) -> None:
    expected_counts = {
        "enumerated_complete_keys": 524_288,
        "baseline_keys": 68_096,
        "byte_forward_keys": 4_096,
        "byte_forward_baseline_intersection_keys": 2_560,
        "byte_forward_marginal_keys": 1_536,
        "p159_keys": 4_096,
        "p159_baseline_intersection_keys": 2_048,
        "p159_marginal_keys": 2_048,
        "promotion_pairwise_intersection_keys": 0,
        "combined_marginal_keys": 3_584,
        "combined_exact_union_keys": 71_680,
    }
    for key, expected in expected_counts.items():
        if exact_int(value.get(key), f"exact union {key}") != expected:
            raise ImplementationDefect(f"exact union {key} differs")
    fingerprints = mapping(value.get("membership_fingerprints"), "fingerprints")
    if dict(fingerprints) != EXPECTED_FINGERPRINTS:
        raise ImplementationDefect("exact-union fingerprints differ")


def enumerate_exact_union(
    baseline: Mapping[str, Sequence[int]],
    byte_clause: Sequence[int],
    p159_clause: Sequence[int],
) -> dict[str, object]:
    all_clauses = {
        **baseline,
        "O1C0126_BYTE_FORWARD": tuple(byte_clause),
        "O1C0131_P159": tuple(p159_clause),
    }
    coordinates = tuple(
        sorted(
            {
                variable
                for clause in all_clauses.values()
                for variable in free_variables(clause)
            }
        )
    )
    if coordinates != COORDINATE_UNION:
        raise ImplementationDefect(f"coordinate union {coordinates} differs")
    compiled = {label: compile_clause(clause) for label, clause in all_clauses.items()}
    coordinate_mask = sum(1 << (variable - 1) for variable in coordinates)
    anchor = bytes.fromhex(ANCHOR_HEX)
    anchor_bits = int.from_bytes(anchor, "little")
    for label, (fixed_mask, required_bits) in compiled.items():
        outside = fixed_mask & ~coordinate_mask
        if anchor_bits & outside != required_bits & outside:
            raise ImplementationDefect(f"{label}: leaves the common local domain")

    baseline_labels = tuple(baseline)
    baseline_compiled = tuple(compiled[label] for label in baseline_labels)
    byte_compiled = compiled["O1C0126_BYTE_FORWARD"]
    p159_compiled = compiled["O1C0131_P159"]
    baseline_set: set[int] = set()
    byte_set: set[int] = set()
    p159_set: set[int] = set()
    ordinal_keys: list[str] = []
    for ordinal in range(1 << len(coordinates)):
        key = key_for_ordinal(anchor, coordinates, ordinal)
        ordinal_keys.append(key.hex())
        key_bits = int.from_bytes(key, "little")
        if any(key_bits & fixed == required for fixed, required in baseline_compiled):
            baseline_set.add(ordinal)
        if key_bits & byte_compiled[0] == byte_compiled[1]:
            byte_set.add(ordinal)
        if key_bits & p159_compiled[0] == p159_compiled[1]:
            p159_set.add(ordinal)

    byte_intersection = baseline_set & byte_set
    byte_marginal = byte_set - baseline_set
    p159_intersection = baseline_set & p159_set
    p159_marginal = p159_set - baseline_set
    promotion_intersection = byte_set & p159_set
    combined_marginal = (byte_set | p159_set) - baseline_set
    combined = baseline_set | byte_set | p159_set
    named_sets = {
        "baseline": baseline_set,
        "byte": byte_set,
        "byte_intersection": byte_intersection,
        "byte_marginal": byte_marginal,
        "p159": p159_set,
        "p159_intersection": p159_intersection,
        "p159_marginal": p159_marginal,
        "promotion_intersection": promotion_intersection,
        "combined_marginal": combined_marginal,
        "combined": combined,
    }
    fingerprints: dict[str, str] = {}
    for label, members in named_sets.items():
        ordinal_fp, key_fp = member_fingerprints(members, ordinal_keys)
        fingerprints[f"{label}_ordinals_sha256"] = ordinal_fp
        fingerprints[f"{label}_full_keys_sha256"] = key_fp

    result: dict[str, object] = {
        "method": (
            "complete enumeration of every one of 2^19 full 256-bit keys in the "
            "common coordinate union; membership evaluated against all sixteen "
            "sealed baseline clauses and both naturally terminal exact M244 clauses"
        ),
        "enumeration_uses_external_solver": False,
        "coordinate_union": list(coordinates),
        "enumerated_complete_keys": 1 << len(coordinates),
        "baseline_keys": len(baseline_set),
        "byte_forward_keys": len(byte_set),
        "byte_forward_baseline_intersection_keys": len(byte_intersection),
        "byte_forward_marginal_keys": len(byte_marginal),
        "p159_keys": len(p159_set),
        "p159_baseline_intersection_keys": len(p159_intersection),
        "p159_marginal_keys": len(p159_marginal),
        "promotion_pairwise_intersection_keys": len(promotion_intersection),
        "combined_marginal_keys": len(combined_marginal),
        "combined_exact_union_keys": len(combined),
        "membership_fingerprints": fingerprints,
        "fingerprint_contract": {
            "ordinals": "ascending integer order under coordinate_union",
            "full_keys": "lexicographically sorted lowercase 64-hex complete-key set",
        },
    }
    validate_exact_summary(result)
    return result


def source_artifact(path: Path, sha256: str) -> dict[str, object]:
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": sha256,
        "bytes": path.stat().st_size,
    }


def build_capsule() -> dict[str, object]:
    baseline, m240_provenance = load_baseline()
    byte_clause, byte_provenance = load_natural_arm(BYTE_SPEC)
    p159_clause, p159_provenance = load_natural_arm(P159_SPEC)
    exact_union = enumerate_exact_union(baseline, byte_clause, p159_clause)
    exact_clause_inventory = [
        clause_identity(label, "68,096-key baseline", clause)
        for label, clause in baseline.items()
    ]
    exact_clause_inventory.extend(
        (
            clause_identity(
                "O1C0126_BYTE_FORWARD", "O1C-0170 natural M244 promotion", byte_clause
            ),
            clause_identity(
                "O1C0131_P159", "O1C-0170 natural M244 promotion", p159_clause
            ),
        )
    )
    return {
        "schema": "o1-256-natural-m244-union-promotion-v1",
        "attempt_id": "O1C-0170",
        "recorded_at": RECORDED_AT,
        "classification": "PROVEN",
        "result": "EXACT_TWO_NATURAL_M244_UNION_PROMOTION",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "same_formula_across_every_source": True,
        },
        "source_boundary": {
            "baseline_o1c0160_capsule": source_artifact(
                O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256
            ),
            "baseline_o1c0160_generator": source_artifact(
                O1C0160_GENERATOR, O1C0160_GENERATOR_SHA256
            ),
            "baseline_o1c0161_result": source_artifact(
                O1C0161_RESULT, O1C0161_RESULT_SHA256
            ),
            "baseline_o1c0161_preflight": source_artifact(
                O1C0161_PREFLIGHT, O1C0161_PREFLIGHT_SHA256
            ),
            "baseline_o1c0161_live": source_artifact(O1C0161_LIVE, O1C0161_LIVE_SHA256),
            "o1c0161_terminal_provenance": m240_provenance,
            "o1c0126_manifest": source_artifact(
                O1C0126_MANIFEST, O1C0126_MANIFEST_SHA256
            ),
            "o1c0126_result": source_artifact(O1C0126_RESULT, O1C0126_RESULT_SHA256),
            "o1c0126_live": source_artifact(O1C0126_LIVE, O1C0126_LIVE_SHA256),
            "o1c0126_completion": source_artifact(
                O1C0126_COMPLETION, O1C0126_COMPLETION_SHA256
            ),
            "o1c0126_terminal_provenance": byte_provenance,
            "o1c0131_manifest": source_artifact(
                O1C0131_MANIFEST, O1C0131_MANIFEST_SHA256
            ),
            "o1c0131_result": source_artifact(O1C0131_RESULT, O1C0131_RESULT_SHA256),
            "o1c0131_live": source_artifact(O1C0131_LIVE, O1C0131_LIVE_SHA256),
            "o1c0131_terminal_provenance": p159_provenance,
        },
        "attic_before": {
            "source_chain": ["O1C-0159", "O1C-0160", "O1C-0161"],
            "exact_complete_keys": 68_096,
            "clause_count": len(baseline),
            "clause_sha256s": {
                label: clause_digest(clause) for label, clause in baseline.items()
            },
            "membership_fingerprints": {
                "ordinals_sha256": EXPECTED_FINGERPRINTS["baseline_ordinals_sha256"],
                "full_keys_sha256": EXPECTED_FINGERPRINTS["baseline_full_keys_sha256"],
            },
        },
        "promotions": [
            {
                "source": "O1C-0126 BYTE_FORWARD natural terminal arm",
                "candidate_hex": ANCHOR_HEX,
                "mask_hex": BYTE_MASK_HEX,
                "width": 244,
                "free_variables": list(free_variables(byte_clause)),
                "clause_sha256": clause_digest(byte_clause),
                "complete_key_coverage": 4_096,
                "baseline_overlap_keys": 2_560,
                "marginal_keys": 1_536,
            },
            {
                "source": "O1C-0131 P159 natural terminal arm",
                "candidate_hex": P159_CANDIDATE_HEX,
                "mask_hex": P159_MASK_HEX,
                "width": 244,
                "free_variables": list(free_variables(p159_clause)),
                "clause_sha256": clause_digest(p159_clause),
                "complete_key_coverage": 4_096,
                "baseline_overlap_keys": 2_048,
                "marginal_keys": 2_048,
            },
        ],
        "exact_clause_inventory": exact_clause_inventory,
        "exact_union": exact_union,
        "boundaries": {
            "new_scientific_full_round_calls": 0,
            "new_solver_calls": 0,
            "processes_started_stopped_or_signaled": [],
            "running_pids_or_logs_modified": [],
            "historical_reveal_read": False,
            "target_or_reveal_consumed": False,
            "page_consumed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
            "claim": (
                "exact zero-science promotion of two naturally completed M244 "
                "clauses: 68,096 -> 71,680 excluded complete keys (+3,584)"
            ),
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": file_digest(Path(__file__)),
            "standard_library_only": True,
        },
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError as error:
            raise VerificationError(
                f"refusing to overwrite immutable result {path}"
            ) from error
        temporary.unlink()
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def verify_result(value: Mapping[str, object]) -> str:
    if not RESULT.is_file() or RESULT.is_symlink():
        raise VerificationError("immutable result is missing or not a regular file")
    if stat.S_IMODE(RESULT.stat().st_mode) & 0o222:
        raise VerificationError("immutable result has write bits set")
    expected = result_bytes(value)
    actual = RESULT.read_bytes()
    if actual != expected:
        raise VerificationError("immutable result bytes differ from exact regeneration")
    return digest(actual)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="atomically create capsule")
    mode.add_argument("--verify", action="store_true", help="regenerate and verify")
    mode.add_argument("--print", action="store_true", dest="print_result")
    arguments = parser.parse_args(argv)
    try:
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"PROVEN O1C-0170 {digest(payload)}")
        elif arguments.verify:
            print(f"PROVEN O1C-0170 {verify_result(value)}")
        else:
            sys.stdout.buffer.write(payload)
        return 0
    except ImplementationDefect as error:
        print(f"IMPLEMENTATION-DEFECT: {error}", file=sys.stderr)
        return 2
    except VerificationError as error:
        print(f"VERIFICATION-ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
