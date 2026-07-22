#!/usr/bin/env python3
"""Promote the paid O1C-0158 M242 clause into the O1C-0159 exact Attic.

No solver, ChaCha, or resident process is invoked.  The generator verifies the
sealed O1C-0158 result/live transcript and the sealed O1C-0159 capsule, rebuilds
all fourteen current clauses from their paid provenance, and enumerates every
complete key in the common 2^16 coordinate domain.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import types
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
O1C0158 = ROOT / "scratch/o1c0158_resident_m242_compounding"
O1C0159 = ROOT / "scratch/o1c0159_m245_union_promotion"
RESULT = HERE / "O1C0160_M242_UNION_PROMOTION_20260722.json"

RECORDED_AT = "2026-07-22T10:41:38+02:00"
FORMULA_NAME = "full256-eight-block-a518b-k44"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
ANCHOR_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
M242_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M242_FREE = (*range(1, 11), 34, 110, 244, 256)
COORDINATE_UNION = (*range(1, 11), 34, 110, 143, 159, 244, 256)

O1C0159_CAPSULE = O1C0159 / "O1C0159_M245_UNION_PROMOTION_20260722.json"
O1C0159_CAPSULE_SHA256 = (
    "f2ebb17b6fe87e87dcc4ec0ae0bba0a73c115dfc8ef0ba06ac0550d4937f9206"
)
O1C0159_GENERATOR = O1C0159 / "generate_capsule.py"
O1C0159_GENERATOR_SHA256 = (
    "f49a53b4bf76a09e2522998cbaacf48c86b0807876ccfc622b88807b824b625b"
)

O1C0158_RESULT = O1C0158 / "O1C0158_RESIDENT_M242_COMPOUNDING_20260722_RESULT.json"
O1C0158_RESULT_SHA256 = (
    "611b19f5ecf0f1de09b2adca8016ec062e72eb4209329ebcecb814cf4a1881f5"
)
O1C0158_PREFLIGHT = (
    O1C0158 / "O1C0158_RESIDENT_M242_COMPOUNDING_20260722_PREFLIGHT.json"
)
O1C0158_PREFLIGHT_SHA256 = (
    "b81b07b11fde3e52521a7d24512acbf7f85712e6996d289144092dba7c843618"
)
O1C0158_SCIENTIFIC_PAYLOAD_SHA256 = (
    "9cf1847a376455082e0fc4d6215373aeab232f032ba0248823f98b77f28ab18a"
)
O1C0158_LIVE = O1C0158 / "O1C0158_RESIDENT_M242_COMPOUNDING_20260722_LIVE.jsonl"
O1C0158_LIVE_SHA256 = (
    "dd33d4b49c267011d592371475405c58980331fc4c867004a1163b3140129639"
)
O1C0158_TERMINAL_LINE = 18
O1C0158_TERMINAL_RAW_SHA256 = (
    "2340a4bf49fffb79e7714c1678ececb827a5a52878884b1242a35793118ee5a0"
)
M242_CLAUSE_SHA256 = (
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
)

SOURCE_ORDER = (
    "CENTER_M246",
    "P034_M246",
    "P110_M246",
    "P159_M246",
    "P244_M246",
    "P034_P110_M245",
    "P110_P244_M245",
    "P034_P244_M245",
    "P034_P110_P244_M244",
    "P034_Q126",
    "P110_Q126",
    "P159_Q126",
    "P244_Q126",
    "P034_P110_Q124",
)

# coverage, overlap with M242, incremental current-Attic keys, ordinal fp, key fp
EXPECTED_PER_SOURCE = {
    "CENTER_M246": (
        1024,
        512,
        1024,
        "27403249d12d2abb3b142d2bc9f8aa05ccee11626d2b34454d4f3f8b700a7d4f",
        "d125db33c61354a59327f0a430f5d523e5b830b9a2ae28e4a1397b1c669cd859",
    ),
    "P034_M246": (
        1024,
        1024,
        512,
        "e5b61244022f7c13bb2400abb0be2adcd9996566540868c88ab79a58b8756243",
        "f660ee16d83f189978d0173a993d4f3c87ca08539e4ecee7db080d0f324d4246",
    ),
    "P110_M246": (
        1024,
        1024,
        512,
        "49f82a988cd098c1429b68f7a3bdbb5537f039d2b82862da53d1ba6c4610671a",
        "a2be9603523e8baca4019567c446a05375e9470762ba77860f06198e2f6d01dc",
    ),
    "P159_M246": (
        1024,
        512,
        512,
        "8e34189f9b87dc41481cab19e54eec1c278c8ccc1f03b0e7b29b21b3c4613779",
        "876179028b6d907f5da3a278c563a617adc938f99f4ea264e6206398e778b151",
    ),
    "P244_M246": (
        1024,
        1024,
        512,
        "543365d8f08947ec5a0920b79cb19d0bb0acd5d7a060a949b0808ceddfa76a38",
        "6033b94ad9300700c6f59dac6382f7195cb57e9f0225efb2d8810a24657ec718",
    ),
    "P034_P110_M245": (
        2048,
        2048,
        512,
        "b1bcfd6d57ff3946a029915db4078548adcb74854cb85381b58951aa0169d912",
        "3886c3ab7b60a1af7d76fd24a6b87a103a2fcdc8cf88978251766f7d81b5cb7f",
    ),
    "P110_P244_M245": (
        2048,
        2048,
        512,
        "56f4728cec2c8bef07ecd57f760d24ee0d5280c1a0f1663c02772008e687ed01",
        "673f6813f2244d292d043d5cf6aadeb891e97c12a9de01edf0c8e40bd2d4ed11",
    ),
    "P034_P244_M245": (
        2048,
        2048,
        512,
        "02b06994231cddc06e60fe8efd99003d789610d5f8c011253c10a3a3cbffe3a5",
        "02993a7746305503901333867c960b59579fbe8ab407113326d6ce7aeea3a558",
    ),
    "P034_P110_P244_M244": (
        4096,
        4096,
        512,
        "4af460978ac9f041ca4737592fbd55f5ecfad6f32a1c29a9aebd43d16af6a179",
        "03027fe1a1538beeafe6e4ba1d4ffd98438427926ff560d022ffd19b806e84ef",
    ),
    "P034_Q126": (
        2048,
        2048,
        1536,
        "6af9c4461fdc320f24c8b1928c03b36caa890807a6a188943205fbd502ba00fd",
        "4885c9dfa8862ba0c298f791eeffb5b48a15b1ce4a888499c46830a6d300d2d7",
    ),
    "P110_Q126": (
        2048,
        2048,
        1536,
        "2d40cc64db9316dda4b0b7bbbfba4b20c20f539b3f974c432bdb4aa2855a958f",
        "ed43db7fe27f982154d552eb9692a148c08dd5122405580b89441744756489a6",
    ),
    "P159_Q126": (
        2048,
        0,
        1536,
        "af01b8859e28b30a29552cc2e87e0f4d2527312331463dc7273ace186f5d58f7",
        "f011763edaf631389761a9f70954b3e04252c4d37ffc440c688df7390563b250",
    ),
    "P244_Q126": (
        2048,
        2048,
        1536,
        "8ab0260fc56e7ad24af01bf2097caf4dbd6dff86f0e5e7ec9c1653f75f191590",
        "d426de493946bdafe0baa9e541624261b171b1bd99d8e5f28a9acde44e42c206",
    ),
    "P034_P110_Q124": (
        2048,
        2048,
        1536,
        "c91f3a6765425cfdc9cd85b2913432b13a72e0865c275734655de66cd6060fbd",
        "dfb02c11224343e47ad12fedccac3b370cf6d02a49331e3e27c11e59bc8dfa00",
    ),
}

EXPECTED_FINGERPRINTS = {
    "current_attic_ordinals_sha256": "34f7673e1e53cc781da5b4f2be050729a2b2a126a98ffdb686141c9957ecc357",
    "current_attic_full_keys_sha256": "2a726d32f6559f8bb20e566222d5392a48b94929f2367c44fb1f01ddb5579cf3",
    "m242_ordinals_sha256": "430d22a1436920c1dbcf3ead55f0d2c599acb83f0a86bdac5ead37aa0870d417",
    "m242_full_keys_sha256": "4479b606f76990db98844b9835883ec8f0fdc888bca9d22680bd787ad32e6ed0",
    "intersection_ordinals_sha256": "6c9756b6e1574f16038aeaf058e46d2ee37048a3b005cfefb3c9a82f2c446d71",
    "intersection_full_keys_sha256": "dccf81433d77e611010d6058e35d2c3cc716b3b15e151d5dd532a0c7564c8882",
    "marginal_ordinals_sha256": "badb8b4bdf7693fee794fbb28fd931d8332a757a9b48bb5ecfbdc1ea064fc5e7",
    "marginal_full_keys_sha256": "c0d173d14204de69915f9ad495819cb939e5c7298ede021bb1faeeef79dbb97b",
    "combined_ordinals_sha256": "e3fbf83f584127c50311f2cc3132ae07a003b9e72e6c542fc68c56b332eaf638",
    "combined_full_keys_sha256": "0bf56ca94b8a3ade344dbf86a6f05eb6e9e874cb3dcf22c994370ecc116909f6",
}


class VerificationError(RuntimeError):
    """A sealed source or semantic contract differs."""


class ImplementationDefect(VerificationError):
    """The expected exact promotion was not reproduced."""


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


def load_pinned_o1c0159_module() -> types.ModuleType:
    payload = sealed_bytes(
        O1C0159_GENERATOR, O1C0159_GENERATOR_SHA256, "O1C-0159 generator"
    )
    name = "_o1c0160_pinned_o1c0159_generator"
    module = types.ModuleType(name)
    module.__file__ = str(O1C0159_GENERATOR)
    module.__package__ = ""
    sys.modules[name] = module
    try:
        exec(compile(payload, str(O1C0159_GENERATOR), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def clause_digest(value: Sequence[int]) -> str:
    return digest(canonical(list(value)))


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    if len(fixed) != len(value):
        raise VerificationError("clause repeats a variable")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def compile_clause(value: Sequence[int]) -> tuple[int, int]:
    fixed_mask = 0
    required_bits = 0
    for literal in value:
        variable = abs(literal)
        if not 1 <= variable <= 256:
            raise VerificationError("clause literal outside key domain")
        flag = 1 << (variable - 1)
        if fixed_mask & flag:
            raise VerificationError("clause repeats a variable")
        fixed_mask |= flag
        if literal < 0:
            required_bits |= flag
    return fixed_mask, required_bits


def falsifies_compiled(compiled: tuple[int, int], assignment: bytes) -> bool:
    if len(assignment) != 32:
        raise VerificationError("assignment is not 256 bits")
    fixed_mask, required_bits = compiled
    return int.from_bytes(assignment, "little") & fixed_mask == required_bits


def key_for_ordinal(anchor: bytes, coordinates: Sequence[int], ordinal: int) -> bytes:
    if len(anchor) != 32 or not 0 <= ordinal < (1 << len(coordinates)):
        raise VerificationError("ordinal outside 256-bit coordinate domain")
    output = bytearray(anchor)
    for offset, variable in enumerate(coordinates):
        index = variable - 1
        if (ordinal >> offset) & 1:
            output[index // 8] |= 1 << (index % 8)
        else:
            output[index // 8] &= ~(1 << (index % 8))
    return bytes(output)


def member_fingerprints(
    members: set[int], ordinal_keys: Sequence[str]
) -> tuple[str, str]:
    ordered = sorted(members)
    return (
        digest(canonical(ordered)),
        digest(canonical(sorted(ordinal_keys[ordinal] for ordinal in ordered))),
    )


def load_current_attic() -> tuple[
    dict[str, tuple[int, ...]], dict[str, Any], types.ModuleType
]:
    capsule = sealed_json(O1C0159_CAPSULE, O1C0159_CAPSULE_SHA256, "O1C-0159 capsule")
    formula = mapping(capsule.get("formula"), "O1C-0159 formula")
    exact_union = mapping(capsule.get("exact_union"), "O1C-0159 exact union")
    if (
        capsule.get("schema") != "o1-256-exact-m245-union-promotion-v1"
        or capsule.get("attempt_id") != "O1C-0159"
        or capsule.get("classification") != "PROVEN"
        or capsule.get("scientific_gate") != "SUPPORTED"
        or formula.get("name") != FORMULA_NAME
        or formula.get("cnf_sha256") != CNF_SHA256
        or exact_union.get("enumerated_complete_keys") != 65_536
        or exact_union.get("combined_exact_union_keys") != 12_800
        or tuple(exact_union.get("coordinate_union", ())) != COORDINATE_UNION
    ):
        raise VerificationError("O1C-0159 exact-Attic contract differs")

    generator = load_pinned_o1c0159_module()
    receipts, manifests = generator.load_sources()
    generator.verify_manifests(manifests)
    baseline = generator.reconstruct_baseline(receipts)
    promoted: dict[str, tuple[int, ...]] = {}
    for spec in generator.PAID_ROWS:
        value, _, _ = generator.verify_paid_row(spec)
        promoted[spec.label] = tuple(value)
    generator.verify_refeed(promoted["P034_P110_Q124"])
    current = {**baseline, **promoted}
    if tuple(current) != SOURCE_ORDER or len(set(current.values())) != len(current):
        raise VerificationError("O1C-0159 exact clause source inventory differs")

    attic_before = mapping(capsule.get("attic_before"), "O1C-0159 attic_before")
    promotion = mapping(capsule.get("promotion"), "O1C-0159 promotion")
    expected_clause_shas = {
        **mapping(attic_before.get("clause_sha256s"), "O1C-0159 baseline clauses"),
        **mapping(promotion.get("clause_sha256s"), "O1C-0159 promoted clauses"),
    }
    actual_clause_shas = {label: clause_digest(value) for label, value in current.items()}
    if actual_clause_shas != expected_clause_shas:
        raise VerificationError("O1C-0159 reconstructed clause inventory differs")
    return current, capsule, generator


def validate_live_and_result(
    result: Mapping[str, Any], live_payload: bytes
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    raw_lines = live_payload.splitlines(keepends=True)
    if len(raw_lines) != 19 or any(not line.endswith(b"\n") for line in raw_lines):
        raise VerificationError("O1C-0158 live transcript framing differs")
    records = [
        strict_json(raw, f"O1C-0158 live line {index}")
        for index, raw in enumerate(raw_lines, 1)
    ]
    header, receipts, footer = records[0], records[1:-1], records[-1]
    attempts = result.get("attempts")
    if not isinstance(attempts, list) or len(attempts) != 17 or len(receipts) != 17:
        raise VerificationError("O1C-0158 attempt inventory differs")
    if digest(raw_lines[O1C0158_TERMINAL_LINE - 1]) != O1C0158_TERMINAL_RAW_SHA256:
        raise VerificationError("O1C-0158 terminal raw row differs")

    native_pid = header.get("native_pid")
    for index, (receipt, attempt, raw) in enumerate(
        zip(receipts, attempts, raw_lines[1:-1], strict=True)
    ):
        attempt_map = mapping(attempt, f"O1C-0158 result attempt {index}")
        expected_status = 0 if index < 16 else 20
        if (
            receipt.get("schema") != "o1c0156-explicit-mask-resident-receipt-v1"
            or receipt.get("native_pid") != native_pid
            or receipt.get("command_sequence") != index
            or receipt.get("query_mask_hex") != M242_MASK_HEX
            or receipt.get("query_width") != 242
            or receipt.get("status") != expected_status
            or attempt_map.get("attempt_index") != index
            or attempt_map.get("native_pid") != native_pid
            or attempt_map.get("query_mask_hex") != M242_MASK_HEX
            or attempt_map.get("status") != expected_status
            or attempt_map.get("receipt_sha256") != digest(raw)
        ):
            raise VerificationError(f"O1C-0158 attempt {index} contract differs")
    terminal = receipts[-1]
    if (
        header.get("schema") != "o1c0156-explicit-mask-resident-header-v1"
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
        or terminal.get("result_core_mask_hex") != M242_MASK_HEX
        or terminal.get("result_core_width") != 242
        or terminal.get("adopted_core") is not True
        or terminal.get("cumulative_conflicts") != 67_132
        or footer.get("schema") != "o1c0156-explicit-mask-resident-footer-v1"
        or footer.get("native_pid") != native_pid
        or footer.get("query_count") != 17
        or footer.get("unknown_count") != 16
        or footer.get("unsat_count") != 1
        or footer.get("total_conflicts") != 67_132
    ):
        raise VerificationError("O1C-0158 terminal resident contract differs")
    return header, footer, receipts


def load_m242_clause() -> tuple[tuple[int, ...], dict[str, Any]]:
    result = sealed_json(O1C0158_RESULT, O1C0158_RESULT_SHA256, "O1C-0158 result")
    preflight = sealed_json(
        O1C0158_PREFLIGHT, O1C0158_PREFLIGHT_SHA256, "O1C-0158 preflight"
    )
    live_payload = sealed_bytes(O1C0158_LIVE, O1C0158_LIVE_SHA256, "O1C-0158 live")
    payload = mapping(preflight.get("scientific_payload"), "O1C-0158 payload")
    formula = mapping(payload.get("formula"), "O1C-0158 formula")
    query = mapping(payload.get("query"), "O1C-0158 query")
    if (
        preflight.get("scientific_payload_sha256")
        != O1C0158_SCIENTIFIC_PAYLOAD_SHA256
        or digest(canonical(payload)) != O1C0158_SCIENTIFIC_PAYLOAD_SHA256
        or formula.get("sha256") != CNF_SHA256
        or query.get("query_mask_hex") != M242_MASK_HEX
        or query.get("query_clause_sha256") != M242_CLAUSE_SHA256
    ):
        raise VerificationError("O1C-0158 sealed formula/query identity differs")
    terminal_outcome = mapping(result.get("terminal_outcome"), "O1C-0158 terminal")
    projection = mapping(terminal_outcome.get("exact_projection"), "O1C-0158 projection")
    resident = mapping(result.get("resident_contract"), "O1C-0158 resident contract")
    claim = mapping(result.get("claim_boundary"), "O1C-0158 claim boundary")
    if (
        result.get("schema") != "o1c0158-resident-m242-compounding-result-v1"
        or result.get("attempt_id") != "O1C-0158"
        or result.get("classification")
        != "EXACT_STATUS20_CORE_AFTER_RESIDENT_STATUS0_RETRIES"
        or result.get("status") != 20
        or terminal_outcome.get("attempt_count") != 17
        or terminal_outcome.get("status") != 20
        or terminal_outcome.get("result_core_mask_hex") != M242_MASK_HEX
        or projection.get("direct_clause_sha256") != M242_CLAUSE_SHA256
        or resident.get("native_pid_count") != 1
        or resident.get("same_M242_query_every_attempt") is not True
        or resident.get("same_solver_instance") is not True
        or resident.get("scientific_wall_timeout_seconds") is not None
        or claim.get("resident_status_change_followed_prior_status0_retries") is not True
        or claim.get("target_or_reveal_consumed") is not False
        or mapping(result.get("artifacts"), "O1C-0158 artifacts").get("live_sha256")
        != O1C0158_LIVE_SHA256
    ):
        raise VerificationError("O1C-0158 exact status20 result contract differs")
    header, footer, receipts = validate_live_and_result(result, live_payload)

    candidate_hex = formula.get("candidate_hex")
    if not isinstance(candidate_hex, str):
        raise VerificationError("O1C-0158 candidate is missing")
    generator = load_pinned_o1c0159_module()
    value = tuple(
        generator.clause(bytes.fromhex(candidate_hex), bytes.fromhex(M242_MASK_HEX))
    )
    if (
        len(value) != 242
        or free_variables(value) != M242_FREE
        or clause_digest(value) != M242_CLAUSE_SHA256
    ):
        raise VerificationError("O1C-0158 exact M242 clause differs")
    provenance = {
        "native_pid": header["native_pid"],
        "attempt_count": len(receipts),
        "prior_status0_attempts": 16,
        "terminal_status": 20,
        "cumulative_conflicts": footer["total_conflicts"],
        "terminal_raw_line": O1C0158_TERMINAL_LINE,
        "terminal_raw_sha256": O1C0158_TERMINAL_RAW_SHA256,
    }
    return value, provenance


def enumerate_exact_union(
    current: Mapping[str, Sequence[int]], m242: Sequence[int], capsule: Mapping[str, Any]
) -> dict[str, object]:
    coordinates = tuple(
        sorted(
            {
                variable
                for value in (*current.values(), m242)
                for variable in free_variables(value)
            }
        )
    )
    if coordinates != COORDINATE_UNION:
        raise ImplementationDefect(f"coordinate union {coordinates} differs")
    all_clauses = {**current, "O1C0158_M242": tuple(m242)}
    compiled = {label: compile_clause(value) for label, value in all_clauses.items()}
    members: dict[str, set[int]] = {label: set() for label in all_clauses}
    ordinal_keys: list[str] = []
    anchor = bytes.fromhex(ANCHOR_HEX)
    coordinate_mask = sum(1 << (variable - 1) for variable in coordinates)
    anchor_bits = int.from_bytes(anchor, "little")
    for label, (fixed_mask, required_bits) in compiled.items():
        outside_mask = fixed_mask & ~coordinate_mask
        if anchor_bits & outside_mask != required_bits & outside_mask:
            raise ImplementationDefect(f"{label}: clause leaves the common local domain")
    for ordinal in range(1 << len(coordinates)):
        complete_key = key_for_ordinal(anchor, coordinates, ordinal)
        ordinal_keys.append(complete_key.hex())
        for label, value in compiled.items():
            if falsifies_compiled(value, complete_key):
                members[label].add(ordinal)

    current_set = set().union(*(members[label] for label in current))
    m242_set = members["O1C0158_M242"]
    intersection = current_set & m242_set
    marginal = m242_set - current_set
    combined = current_set | m242_set
    counts = (
        len(current_set),
        len(m242_set),
        len(intersection),
        len(marginal),
        len(combined),
    )
    if counts != (12_800, 16_384, 10_240, 6_144, 18_944):
        raise ImplementationDefect(
            f"exact union counts {counts} != (12800, 16384, 10240, 6144, 18944)"
        )

    fingerprints: dict[str, str] = {}
    for label, values in (
        ("current_attic", current_set),
        ("m242", m242_set),
        ("intersection", intersection),
        ("marginal", marginal),
        ("combined", combined),
    ):
        ordinal_fp, full_key_fp = member_fingerprints(values, ordinal_keys)
        fingerprints[f"{label}_ordinals_sha256"] = ordinal_fp
        fingerprints[f"{label}_full_keys_sha256"] = full_key_fp
    if fingerprints != EXPECTED_FINGERPRINTS:
        raise ImplementationDefect("exact-union membership fingerprints differ")
    prior_fingerprints = mapping(
        mapping(capsule.get("exact_union"), "O1C-0159 exact union").get(
            "membership_fingerprints"
        ),
        "O1C-0159 fingerprints",
    )
    if (
        fingerprints["current_attic_ordinals_sha256"]
        != prior_fingerprints.get("combined_ordinals_sha256")
        or fingerprints["current_attic_full_keys_sha256"]
        != prior_fingerprints.get("combined_full_keys_sha256")
    ):
        raise ImplementationDefect("reconstructed current Attic differs from O1C-0159")

    baseline_labels = set(
        mapping(capsule.get("attic_before"), "O1C-0159 attic").get(
            "clause_sha256s", {}
        )
    )
    per_source: list[dict[str, object]] = []
    accumulated: set[int] = set()
    for label in SOURCE_ORDER:
        own = members[label]
        ordinal_fp, full_key_fp = member_fingerprints(own, ordinal_keys)
        coverage, overlap_m242, incremental, expected_ofp, expected_kfp = (
            EXPECTED_PER_SOURCE[label]
        )
        actual = (len(own), len(own & m242_set), len(own - accumulated), ordinal_fp, full_key_fp)
        expected = (coverage, overlap_m242, incremental, expected_ofp, expected_kfp)
        if actual != expected:
            raise ImplementationDefect(f"{label}: source accounting differs")
        accumulated_before = len(accumulated)
        accumulated |= own
        per_source.append(
            {
                "label": label,
                "origin": (
                    "O1C-0159 attic_before" if label in baseline_labels else "O1C-0159 promotion"
                ),
                "clause_sha256": clause_digest(current[label]),
                "width": len(current[label]),
                "free_variables": list(free_variables(current[label])),
                "complete_key_coverage": len(own),
                "overlap_with_m242_keys": len(own & m242_set),
                "outside_m242_keys": len(own - m242_set),
                "overlap_with_prior_current_sources": len(own) - incremental,
                "incremental_current_attic_keys": incremental,
                "current_attic_union_before_source": accumulated_before,
                "current_attic_union_after_source": len(accumulated),
                "member_ordinals_sha256": ordinal_fp,
                "member_full_keys_sha256": full_key_fp,
            }
        )
    if accumulated != current_set:
        raise ImplementationDefect("per-source accounting does not close current Attic")

    return {
        "method": (
            "complete enumeration of every one of 2^16 full 256-bit keys in the "
            "common coordinate union; membership evaluated against all fourteen "
            "O1C-0159 clauses and the paid O1C-0158 M242 clause"
        ),
        "enumeration_uses_external_solver": False,
        "coordinate_union": list(coordinates),
        "enumerated_complete_keys": 1 << len(coordinates),
        "current_attic_keys": len(current_set),
        "m242_clause_keys": len(m242_set),
        "current_m242_intersection_keys": len(intersection),
        "marginal_new_keys": len(marginal),
        "combined_exact_union_keys": len(combined),
        "membership_fingerprints": fingerprints,
        "fingerprint_contract": {
            "ordinals": "ascending integer order under coordinate_union",
            "full_keys": "lexicographically sorted lowercase 64-hex complete-key set",
        },
        "source_group_accounting": [
            {
                "source": "O1C-0159 exact Attic",
                "complete_key_coverage": len(current_set),
                "overlap_with_accumulated_union": 0,
                "incremental_keys": len(current_set),
                "combined_union_keys_after_source": len(current_set),
            },
            {
                "source": "O1C-0158 exact M242 clause",
                "complete_key_coverage": len(m242_set),
                "overlap_with_accumulated_union": len(intersection),
                "incremental_keys": len(marginal),
                "combined_union_keys_after_source": len(combined),
            },
        ],
        "per_clause_source_accounting": per_source,
    }


def build_capsule() -> dict[str, object]:
    current, prior_capsule, _ = load_current_attic()
    m242, m242_provenance = load_m242_clause()
    exact_union = enumerate_exact_union(current, m242, prior_capsule)
    prior_union = mapping(prior_capsule.get("exact_union"), "O1C-0159 exact union")
    return {
        "schema": "o1-256-exact-m242-union-promotion-v1",
        "attempt_id": "O1C-0160",
        "recorded_at": RECORDED_AT,
        "classification": "PROVEN",
        "result": "EXACT_M242_UNION_PROMOTION",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "same_formula_for_o1c0158_and_o1c0159": True,
        },
        "source_boundary": {
            "o1c0159_capsule": {
                "path": str(O1C0159_CAPSULE.relative_to(ROOT)),
                "sha256": O1C0159_CAPSULE_SHA256,
                "classification": "PROVEN",
                "exact_complete_keys": 12_800,
            },
            "o1c0159_generator": {
                "path": str(O1C0159_GENERATOR.relative_to(ROOT)),
                "sha256": O1C0159_GENERATOR_SHA256,
                "role": "pinned paid-provenance clause reconstruction",
            },
            "o1c0158_result": {
                "path": str(O1C0158_RESULT.relative_to(ROOT)),
                "sha256": O1C0158_RESULT_SHA256,
                "classification": "EXACT_STATUS20_CORE_AFTER_RESIDENT_STATUS0_RETRIES",
            },
            "o1c0158_preflight": {
                "path": str(O1C0158_PREFLIGHT.relative_to(ROOT)),
                "sha256": O1C0158_PREFLIGHT_SHA256,
                "scientific_payload_sha256": O1C0158_SCIENTIFIC_PAYLOAD_SHA256,
            },
            "o1c0158_live": {
                "path": str(O1C0158_LIVE.relative_to(ROOT)),
                "sha256": O1C0158_LIVE_SHA256,
                **m242_provenance,
            },
            "source_formula_match": True,
        },
        "attic_before": {
            "sealed_by": "O1C-0159",
            "source_capsule_sha256": O1C0159_CAPSULE_SHA256,
            "exact_complete_keys": prior_union["combined_exact_union_keys"],
            "clause_count": len(current),
            "membership_fingerprints": {
                "ordinals_sha256": EXPECTED_FINGERPRINTS[
                    "current_attic_ordinals_sha256"
                ],
                "full_keys_sha256": EXPECTED_FINGERPRINTS[
                    "current_attic_full_keys_sha256"
                ],
            },
        },
        "promotion": {
            "source": "O1C-0158 terminal status20 exact core",
            "mask_hex": M242_MASK_HEX,
            "width": len(m242),
            "free_variables": list(free_variables(m242)),
            "clause_sha256": clause_digest(m242),
            "complete_key_coverage": 16_384,
        },
        "exact_union": exact_union,
        "boundaries": {
            "scientific_full_round_calls": 0,
            "solver_calls": 0,
            "processes_started_stopped_or_signaled": [],
            "running_pids_or_logs_modified": [],
            "historical_reveal_read": False,
            "target_or_reveal_consumed": False,
            "page_consumed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
            "claim": (
                "exact promotion of the already-paid O1C-0158 M242 clause: "
                "12,800 -> 18,944 excluded complete keys (+6,144), not key recovery"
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
            raise VerificationError(f"refusing to overwrite immutable result {path}") from error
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
    mode.add_argument("--write", action="store_true", help="atomically create the capsule")
    mode.add_argument("--verify", action="store_true", help="regenerate and verify the capsule")
    mode.add_argument("--print", action="store_true", dest="print_result")
    arguments = parser.parse_args(argv)
    try:
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"PROVEN O1C-0160 {digest(payload)}")
        elif arguments.verify:
            print(f"PROVEN O1C-0160 {verify_result(value)}")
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
