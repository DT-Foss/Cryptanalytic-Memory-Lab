#!/usr/bin/env python3
"""Promote six already-paid live M244 rows into the exact O1 Attic.

This is a fail-closed, zero-science operation.  It verifies an immutable
O1C-0170 baseline capsule, sealed launch identities, and immutable byte
prefixes of still-live transcripts.  It then explicitly enumerates every
complete 256-bit key represented by every exact clause; no overlap heuristic
or solver is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
O1C0170_DIR = ROOT / "scratch/o1c0170_natural_m244_union_promotion"
O1C0170_CAPSULE = O1C0170_DIR / "O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json"
O1C0170_GENERATOR = O1C0170_DIR / "generate_capsule.py"
RESULT = HERE / "O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json"

RECORDED_AT = "2026-07-23T01:11:34+02:00"
FORMULA_NAME = "full256-eight-block-a518b-k44"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
ANCHOR_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"

# Filled only after the sibling zero-science capsule is immutable.  A missing
# or drifting baseline never falls back to locally inferred counts.
O1C0170_CAPSULE_SHA256 = (
    "71bd4fa1e5110e684edde26945abf8c6aef34b21c6d48a90d4f474a42e58a211"
)
O1C0170_GENERATOR_SHA256 = (
    "8b426fb55712c8feba09f9009823ed5f6f343e5cdb3dcc365b384ba452bb8ab5"
)

BASELINE_KEYS = 71_680
BASELINE_FULL_KEYS_SHA256 = (
    "029071f1285da6bd5e5d7cce5739c71b0a2468e46cb5e55cb47565a333ec7709"
)
FINAL_KEYS = 85_504
FINAL_FULL_KEYS_SHA256 = (
    "b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b"
)


class VerificationError(RuntimeError):
    """A byte identity, source contract, or proof semantic differs."""


class ImplementationDefect(VerificationError):
    """Exact set reconstruction did not reproduce its hard-gated result."""


@dataclass(frozen=True)
class PaidRowSpec:
    label: str
    attempt_id: str
    arm: str
    transcript: str
    paid_line: int
    query_ordinal: int
    candidate_hex: str
    header_sha256: str
    header_bytes: int
    row_sha256: str
    row_bytes: int
    prefix_sha256: str
    prefix_bytes: int
    header_schema: str
    initial_mask_hex: str
    initial_width: int
    query_mask_hex: str
    attempted_drop_mask_hex: str
    block_size: int
    clause_sha256: str
    expected_incremental_keys: int
    expected_member_full_keys_sha256: str
    expected_marginal_full_keys_sha256: str
    expected_cumulative_keys: int
    expected_cumulative_full_keys_sha256: str
    adaptive: bool = False


PAID_ROWS = (
    PaidRowSpec(
        "O1C0127_CORE_HASH_Q249",
        "O1C-0127",
        "CORE_HASH",
        "O1C0127_CORE_HASH_20260722_LIVE.jsonl",
        251,
        249,
        ANCHOR_HEX,
        "1c442c9eaa58a145b2a21d18c41f2a011581c6c0a23e0bc3665f691b6dee4d8a",
        822,
        "aacf51bdc1fb2a561f38f1095c26f6a8b6553c12178c82ca64a8f18d024da3a6",
        728,
        "be9e12338e508d6bb26577f2855db476a8e372e412ed76eb9772d1d495e47b98",
        181_902,
        "o1-256-cadical-dual-order-core-shrinker-header-v1",
        "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f",
        246,
        "00ffffffffffffffffffffdffffffffdffbfffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000200000000000000000000000000000000",
        1,
        "611fc25d8e0fde836c4f8d48322159c19f95608cc2654fa3e852fef5df6cdf9d",
        3_072,
        "be83fd87be53a095140da2a16ca592b0bb7f123df728ce4261d74615a2e03786",
        "3deace7831f7df1f6163aaa9d20ffbcc23f6fdc40d67db5fd24087ab2b63485e",
        74_752,
        "dd26bbfcec641702ab06718c30de0035eb743428301e3ce3952d565ee5cbd858",
    ),
    PaidRowSpec(
        "O1C0127_WORD_BITPLANE_Q249",
        "O1C-0127",
        "WORD_BITPLANE",
        "O1C0127_WORD_BITPLANE_20260722_LIVE.jsonl",
        251,
        249,
        ANCHOR_HEX,
        "604bd31113af72cf58a90af4349a213259c79692423e2e1315b6bae6264aa7d1",
        822,
        "d2994877af82dd978213fdc558c0fb077984dd3c26e9885cefa723179e05492d",
        728,
        "70a4997eaf6f24a850c4b081613e51b34d437a910d4400c48c42a0bc86462225",
        181_876,
        "o1-256-cadical-dual-order-core-shrinker-header-v1",
        "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f",
        246,
        "00fffffffefffffffeffffffffffffffffbfffffffffffffffffffffffffff7f",
        "0000000000000000010000000000000000000000000000000000000000000000",
        1,
        "24fb3ca8044ccfa72e8a9bc9a4f27506d6eec7a1993cc0541bceafa8d385f23a",
        3_072,
        "409bfa7e919442967a1dcfa9d81ebefe21c3ab7943f26d6a8c9e227e47c6d294",
        "6dd26abbfee4de6e661d8be36da2367861539928126d5b359d4d641b332a71c1",
        77_824,
        "4e52196c255d685146754252116326636d1648c660bd3353eb17f6703a210dd2",
    ),
    PaidRowSpec(
        "O1C0130_LIVING_ORDER_Q249",
        "O1C-0130",
        "LIVING_ORDER",
        "O1C0130_LIVING_ORDER_PAID_ARM_20260722_LIVE.jsonl",
        251,
        249,
        ANCHOR_HEX,
        "e0521fc1170528af81d3281d203543584a5d3df07d9e6bfa8ef98fe6efd8bbac",
        822,
        "0c4b012598ff7b3f10cbb6a7b26ad095ee1a993288986aa0fc8ca73826577740",
        728,
        "75c060e4f4f7db4e049aecb384b2f9f29f16deebda908322b4f5f7866b1bdebc",
        181_897,
        "o1-256-cadical-dual-order-core-shrinker-header-v1",
        "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f",
        246,
        "00ffffffffffffffffffffffffffffffffbffffffffffffffffffffffeffdf7f",
        "0000000000000000000000000000000000000000000000000000000001000000",
        1,
        "47e480b604e053a3c0e34f9175169545faf35b0bc1507c037e322224a67d9a80",
        1_536,
        "613f11a5f09fb4a7ae48b82f25f70d55da1bd1393ad7e261992f5ce07b64b17a",
        "dc944b568d30ec880c05e42a48577710be11b7db55abaeb472eedf0ebe1d31c6",
        79_360,
        "d746e53f2ab598f33626badba0064c71a3dfffdb45a5585aa7cba579826c78d4",
    ),
    PaidRowSpec(
        "O1C0131_P034_Q250",
        "O1C-0131",
        "P034",
        "O1C0131_P034_20260722_LIVE.jsonl",
        252,
        250,
        "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880ed92",
        "120c25ee8a1cc45fd039fc6c801649ae478915c82ce9ce9186a4210eb0ac075f",
        659,
        "310b83dead4361a6a0295f97b1f46944fcb0cd13a4914c8355af397cb8fb8e1f",
        728,
        "3b961fe5602c0fa5716fedcab449999ced8f530cd5c98a033f22d371dc1b8577",
        182_406,
        "o1-256-cadical-core-shrinker-header-v1",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        255,
        "00fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
        "0000000000000000000000000000000000000000000000000000000000000040",
        2,
        "97ed2014c74b74ce9229a0c7df1e082f7b17d156648306ec49e18cd0b63915fb",
        2_048,
        "a3f2cfb6938146e36a3863ce0f9bfbf74d96726a7564101a4011990926250ea3",
        "4efb7e5cd7e2016775ffaf32090457138c27363eb90a9035f1a4c69c609e9ca2",
        81_408,
        "05ec02734cb56afa319ed7431a7a85fd8f317f8c6c1b5694905d90f96707ffc8",
    ),
    PaidRowSpec(
        "O1C0131_P110_Q250",
        "O1C-0131",
        "P110",
        "O1C0131_P110_20260722_LIVE.jsonl",
        252,
        250,
        "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880ed92",
        "55a295ca941423b9d7e4f519cbe6f5f712e6d059d52a6befc0ad655960cd87e4",
        659,
        "cd2d17f192dfa372392b82c3ee8b687e20019612b74003c53141cc3c5b48386f",
        728,
        "a3dc78b2d4068d9252d6d17480159ca8471f46beed6550c63ad78a7389a4c4f1",
        182_377,
        "o1-256-cadical-core-shrinker-header-v1",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        255,
        "00fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
        "0000000000000000000000000000000000000000000000000000000000000040",
        2,
        "dbfd4f5d13a3437182b5db3058568feea1a09657a5730d1a04c07e03a1c4e2e9",
        2_048,
        "460794e64bef87ee9e57c829fc043a6b167c53eee21c44ad7cedf0a264a5815f",
        "c676acf124e40184496347ab4ab34c9ab5fc3cc19aaad2f6b16b062502ac625e",
        83_456,
        "504623b267f9d7d7eee1a4fae5a5316d7f24aa1236865f3c9c29005cc12ef4d9",
    ),
    PaidRowSpec(
        "O1C0131_P244_Q251",
        "O1C-0131",
        "P244",
        "O1C0131_P244_20260722_LIVE.jsonl",
        253,
        251,
        "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880e592",
        "eaf0e4d7c5f9313b28c5b291a21c8b56ac9e6d7c878691cb6e6f68f79915610a",
        659,
        "c335222ad73f4f49a39ac4a69f3af0cb62a52435ef7705252a9e621b820c165e",
        728,
        "9d86ec9e617307007ff918786897607b6ed81ac97a163a99a373200db4a3978e",
        183_101,
        "o1-256-cadical-core-shrinker-header-v1",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        255,
        "00f8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0004000000000000000000000000000000000000000000000000000000000000",
        1,
        "8125dec367af10066373a8a02e2b1244c3f39117437f933d48754b60405af008",
        2_048,
        "fe0dd76f3e161b1d534556540afe7fb03702c821e30db1598642412c3665e651",
        "886186acb3b09e70352712c6e3f159803a5ed8bd81aefc5966b9f77a8492e7b6",
        85_504,
        FINAL_FULL_KEYS_SHA256,
    ),
)


SUBSUMED_CONTROL = PaidRowSpec(
    "O1C0136_ADAPTIVE_Q248_SUBSUMED",
    "O1C-0136",
    "ADAPTIVE",
    "O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_LIVE.jsonl",
    250,
    248,
    "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880ed92",
    "fd78a77286d538d4c6730cb8d4f86b53e940489de2a8ab16b0a0ef3e7e7b7ece",
    1_038,
    "45150885ca8ed9d369ba5cf0bb379d0275cb71ea7cbabff34f618a62f5feb0f0",
    912,
    "dc45f40e08169a834dd1a8fa0e6007fd023f632fb7f3e0321cbf5c7be3b8750d",
    226_993,
    "o1-256-cadical-live-adaptive-core-shrinker-header-v1",
    "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    247,
    "00fcffffffffffffffffffffffdfffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000020000000000000000000000000000000000000",
    2,
    "c2bcdcf3b6b7ecdd3ac45613ed6bd523d236f271c7227efe9225cb363a94643a",
    0,
    "6652a34ad7cfbd5965394acbc4e2971f38c1c2b8290ff29646307dde19f1a7b0",
    "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    FINAL_KEYS,
    FINAL_FULL_KEYS_SHA256,
    True,
)


IDENTITY_FILES = {
    "research/O1C0127_DUAL_ORDER_ENSEMBLE_MANIFEST_20260722.json": "2715a7cf4ff4e5ea43bc0bfac82c83e124ca53a44ea99960bdc64e58329ffb32",
    "research/O1C0127_DUAL_ORDER_ENSEMBLE_PRELAUNCH_20260722.json": "ba465e6d445318953874cf2d385dae631c64c30453f9471fc69d246f78a11356",
    "research/O1C0130_LIVING_ORDER_PAID_ARM_20260722_MANIFEST.json": "f62a2c0626dab4a99f4dc20040a2947a1e31083feb513b30cec03d5c28068e3f",
    "research/O1C0130_LIVING_ORDER_SELECTION_FREEZE_20260722.json": "492e012fcb8f2d9165ce8f515b709af7bc36b4c17761571b4c7097f81c6c3cf5",
    "research/O1C0131_CONTRAST_CORE_ENSEMBLE_MANIFEST_20260722.json": "3a58e6bd3424bd66cca2ed9b4a6c71c07aa7eb254395b17133004e0b47c5517b",
    "research/O1C0131_CONTRAST_CORE_ENSEMBLE_PRELAUNCH_20260722.json": "497167c4b8bb15421c8c86ad885e0f24b2cd92d8f5cf01e4ff8b230d089032f5",
    "research/O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_MANIFEST.json": "d4d1c1889bb790e6d7268bfe5240d7561510e56dd77e9adfd9087bdcf8100fa4",
    "research/O1C0136_PRELAUNCH_123ee3b1cf4b.json": "bc74d58db5e8ae6f5de7ff77a421b9ae4c4a2f88c390117b62f162197be0f1c0",
    "research/O1C0132_PRELAUNCH_c78471c0f7d7.json": "bd006cedbb4512a2e5c06846384ab4b86fadf1ebf028cef1935f266f7898925d",
    "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf": CNF_SHA256,
    "scratch/o1c0131_contrast_core_ensemble/full256-eight-block-a518b-k44.cnf": CNF_SHA256,
    "scratch/o1c0127_dual_order_width246/cadical-dual-order-core-shrinker": "2620ac124fdd0c3e6b72e3a5e5bca990493b9fa313fd4abf5f3fb6bed5136a81",
    "scratch/o1c0127_dual_order_width246/cadical_dual_order_core_shrinker.cpp": "66e8dbca7cf103497b62fe0082c641778556864c4d5d00d3e7bd5050bf4eaf2d",
    "scratch/o1c0131_contrast_core_ensemble/cadical-full256-core-shrinker": "cc6a172d1254ec3d59b56fc53e2035bf28a6d0418619bcca4a1b1ab288a04ba4",
    "scratch/cadical_full256_core_shrinker.cpp": "3cbe8e519bd7d6386e38255fd993e14391be421e53cc25866ce3ef6e4a7eb858",
    "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker": "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade",
    "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp": "c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c",
    "scratch/o1c0127_dual_order_width246/feed_order_natural.txt": "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e",
    "scratch/o1c0127_dual_order_width246/order_core_hash.txt": "53964f6a944a03e09f44b66d779a7b33adb5710fcfdd0b735a9512a2485baddb",
    "scratch/o1c0127_dual_order_width246/order_word_bitplane.txt": "b70f9be89d2e8167a3cd3e125fdb7ba9ce67c22fc5e3d814d43379fed914f746",
    "scratch/o1c0128_living_core_selector/o1c0130_paid_arm/selector_order_frozen.txt": "2d5081aacff1337980dde28f749c759fe77b301413b64d3a8da6151de71e660d",
}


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


def bit(value: bytes, variable: int) -> bool:
    if len(value) != 32 or not 1 <= variable <= 256:
        raise VerificationError("invalid 256-bit value or variable")
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def clause_from_key(candidate: bytes, mask: bytes) -> tuple[int, ...]:
    if len(candidate) != 32 or len(mask) != 32:
        raise VerificationError("candidate and mask must be 256 bits")
    return tuple(
        -variable if bit(candidate, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def clause_digest(value: Sequence[int]) -> str:
    return digest(canonical(list(value)))


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    if (
        len(fixed) != len(value)
        or any(literal == 0 or abs(literal) > 256 for literal in value)
    ):
        raise VerificationError("invalid exact clause")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def complete_key_set(value: Sequence[int]) -> set[bytes]:
    """Enumerate the entire complete-key subcube falsifying one exact clause."""
    free = free_variables(value)
    fixed_bits = 0
    for literal in value:
        if literal < 0:
            fixed_bits |= 1 << (-literal - 1)
    output: set[bytes] = set()
    for ordinal in range(1 << len(free)):
        key_bits = fixed_bits
        for offset, variable in enumerate(free):
            if (ordinal >> offset) & 1:
                key_bits |= 1 << (variable - 1)
        output.add(key_bits.to_bytes(32, "little"))
    if len(output) != 1 << len(free):
        raise ImplementationDefect("complete-key enumeration is not injective")
    return output


def full_key_fingerprint(values: set[bytes]) -> str:
    return digest(canonical(sorted(value.hex() for value in values)))


def verify_pinned_prefix(
    path: Path, spec: PaidRowSpec
) -> tuple[dict[str, Any], dict[str, Any], dict[str, object]]:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{spec.label}: transcript is not a regular file")
    with path.open("rb") as handle:
        prefix = handle.read(spec.prefix_bytes)
    if len(prefix) != spec.prefix_bytes or digest(prefix) != spec.prefix_sha256:
        raise VerificationError(f"{spec.label}: paid byte prefix differs")
    lines = prefix.splitlines(keepends=True)
    if len(lines) != spec.paid_line or any(not line.endswith(b"\n") for line in lines):
        raise VerificationError(f"{spec.label}: paid prefix framing differs")
    header_raw, row_raw = lines[0], lines[-1]
    if len(header_raw) != spec.header_bytes or digest(header_raw) != spec.header_sha256:
        raise VerificationError(f"{spec.label}: header raw identity differs")
    if len(row_raw) != spec.row_bytes or digest(row_raw) != spec.row_sha256:
        raise VerificationError(f"{spec.label}: paid row raw identity differs")
    header = strict_json(header_raw, f"{spec.label} header")
    row = strict_json(row_raw, f"{spec.label} paid row")
    return header, row, {
        "transcript": f"research/{spec.transcript}",
        "prefix_through_line": spec.paid_line,
        "prefix_bytes": spec.prefix_bytes,
        "prefix_sha256": spec.prefix_sha256,
        "later_appends_permitted": True,
        "prefix_mutation_permitted": False,
        "header_line": 1,
        "header_raw_bytes": spec.header_bytes,
        "header_raw_sha256": spec.header_sha256,
        "paid_row_line": spec.paid_line,
        "paid_row_raw_bytes": spec.row_bytes,
        "paid_row_raw_sha256": spec.row_sha256,
    }


def validate_header_and_row(
    spec: PaidRowSpec, header: Mapping[str, Any], row: Mapping[str, Any]
) -> tuple[int, ...]:
    lifecycle = (
        "single-process-persistent-core-and-learned-clauses"
        if spec.adaptive
        else (
            "persistent-learned-clauses-across-queries"
            if "dual-order" in spec.header_schema
            else "persistent-learned-clauses-across-queries"
        )
    )
    if (
        header.get("schema") != spec.header_schema
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != 259_616
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4_096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("candidate_hex") != spec.candidate_hex
        or header.get("initial_mask_hex") != spec.initial_mask_hex
        or header.get("initial_width") != spec.initial_width
        or header.get("state_lifecycle") != lifecycle
        or header.get("core_semantics")
        != "status-20-negated-failed-assumptions-exact-clause-no-projection"
    ):
        raise VerificationError(f"{spec.label}: header semantic contract differs")
    if spec.adaptive and (
        header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise VerificationError(f"{spec.label}: public adaptive boundary differs")
    if not spec.adaptive and "dual-order" in spec.header_schema:
        if (
            header.get("feed_order_sha256")
            != "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
            or header.get("order_contract")
            != "natural-feed-separate-deletion-order"
        ):
            raise VerificationError(f"{spec.label}: dual-order semantics differ")
    if not spec.adaptive and "dual-order" not in spec.header_schema:
        if header.get("order_sha256") != (
            "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
        ):
            raise VerificationError(f"{spec.label}: natural-order identity differs")

    if (
        row.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or row.get("query_ordinal") != spec.query_ordinal
        or row.get("phase") != "chunk_deletion"
        or row.get("block_size") != spec.block_size
        or row.get("attempted_drop_mask_hex") != spec.attempted_drop_mask_hex
        or row.get("query_mask_hex") != spec.query_mask_hex
        or row.get("query_width") != 244
        or row.get("status") != 20
        or row.get("result_core_mask_hex") != spec.query_mask_hex
        or row.get("result_core_width") != 244
        or row.get("active_width_after") != 244
        or row.get("accepted") is not True
        or row.get("key_model_hex") is not None
        or not isinstance(row.get("delta_conflicts"), int)
        or row["delta_conflicts"] <= 0
    ):
        raise VerificationError(f"{spec.label}: accepted exact M244 row differs")

    value = clause_from_key(
        bytes.fromhex(spec.candidate_hex), bytes.fromhex(spec.query_mask_hex)
    )
    if len(value) != 244 or clause_digest(value) != spec.clause_sha256:
        raise VerificationError(f"{spec.label}: exact M244 clause identity differs")
    return value


def verify_identity_files() -> dict[str, dict[str, Any]]:
    payloads: dict[str, bytes] = {}
    for relative, expected in IDENTITY_FILES.items():
        payloads[relative] = sealed_bytes(ROOT / relative, expected, relative)

    json_files = {
        relative: strict_json(payload, relative)
        for relative, payload in payloads.items()
        if relative.endswith(".json")
    }
    m127 = json_files[
        "research/O1C0127_DUAL_ORDER_ENSEMBLE_MANIFEST_20260722.json"
    ]
    p127 = json_files[
        "research/O1C0127_DUAL_ORDER_ENSEMBLE_PRELAUNCH_20260722.json"
    ]
    m130 = json_files[
        "research/O1C0130_LIVING_ORDER_PAID_ARM_20260722_MANIFEST.json"
    ]
    freeze = json_files[
        "research/O1C0130_LIVING_ORDER_SELECTION_FREEZE_20260722.json"
    ]
    m131 = json_files[
        "research/O1C0131_CONTRAST_CORE_ENSEMBLE_MANIFEST_20260722.json"
    ]
    p131 = json_files[
        "research/O1C0131_CONTRAST_CORE_ENSEMBLE_PRELAUNCH_20260722.json"
    ]
    m136 = json_files[
        "research/O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_MANIFEST.json"
    ]
    p136 = json_files["research/O1C0136_PRELAUNCH_123ee3b1cf4b.json"]

    if (
        m127.get("attempt_id") != "O1C-0127"
        or m127.get("historical_reveal_read") is not False
        or m127.get("wall_clock_timeout_seconds") is not None
        or p127.get("attempt_id") != "O1C-0127"
        or mapping(p127.get("sources"), "O1C-0127 prelaunch sources").get(
            "cnf_sha256"
        )
        != CNF_SHA256
        or mapping(p127.get("sources"), "O1C-0127 prelaunch sources").get(
            "native_executable_sha256"
        )
        != IDENTITY_FILES[
            "scratch/o1c0127_dual_order_width246/cadical-dual-order-core-shrinker"
        ]
    ):
        raise VerificationError("O1C-0127 manifest/prelaunch identity differs")
    arms127 = mapping(m127.get("arms"), "O1C-0127 arms")
    for spec in PAID_ROWS[:2]:
        arm = mapping(arms127.get(spec.arm), f"O1C-0127 {spec.arm}")
        sources = mapping(arm.get("sources"), f"O1C-0127 {spec.arm} sources")
        paths = mapping(arm.get("paths"), f"O1C-0127 {spec.arm} paths")
        if (
            sources.get("anchor_key_hex") != spec.candidate_hex
            or sources.get("cnf_sha256") != CNF_SHA256
            or paths.get("raw") != f"research/{spec.transcript}"
        ):
            raise VerificationError(f"{spec.label}: O1C-0127 provenance differs")

    spec130 = PAID_ROWS[2]
    sources130 = mapping(m130.get("sources"), "O1C-0130 sources")
    if (
        m130.get("attempt_id") != "O1C-0130"
        or m130.get("historical_reveal_read") is not False
        or m130.get("wall_clock_timeout_seconds") is not None
        or sources130.get("anchor_key_hex") != spec130.candidate_hex
        or sources130.get("cnf_sha256") != CNF_SHA256
        or sources130.get("native_executable_sha256")
        != IDENTITY_FILES[
            "scratch/o1c0127_dual_order_width246/cadical-dual-order-core-shrinker"
        ]
        or freeze.get("attempt_id") != "O1C-0130"
        or freeze.get("target_or_reveal_consumed") is not False
        or freeze.get("deletion_order_sha256")
        != "2d5081aacff1337980dde28f749c759fe77b301413b64d3a8da6151de71e660d"
    ):
        raise VerificationError("O1C-0130 manifest/freeze identity differs")

    if (
        m131.get("attempt_id") != "O1C-0131"
        or m131.get("historical_reveal_read") is not False
        or m131.get("wall_clock_timeout_seconds") is not None
        or p131.get("attempt_id") != "O1C-0131"
        or mapping(p131.get("sources"), "O1C-0131 sources").get("cnf_sha256")
        != CNF_SHA256
        or mapping(p131.get("sources"), "O1C-0131 sources").get(
            "native_executable_sha256"
        )
        != IDENTITY_FILES[
            "scratch/o1c0131_contrast_core_ensemble/cadical-full256-core-shrinker"
        ]
    ):
        raise VerificationError("O1C-0131 manifest/prelaunch identity differs")
    arms131 = mapping(m131.get("arms"), "O1C-0131 arms")
    for spec in PAID_ROWS[3:]:
        arm = mapping(arms131.get(spec.arm), f"O1C-0131 {spec.arm}")
        sources = mapping(arm.get("sources"), f"O1C-0131 {spec.arm} sources")
        paths = mapping(arm.get("paths"), f"O1C-0131 {spec.arm} paths")
        if (
            sources.get("candidate_key_hex") != spec.candidate_hex
            or sources.get("cnf_sha256") != CNF_SHA256
            or paths.get("raw") != f"research/{spec.transcript}"
        ):
            raise VerificationError(f"{spec.label}: O1C-0131 provenance differs")

    dependencies136 = mapping(
        p136.get("sealed_dependencies"), "O1C-0136 sealed dependencies"
    )
    if (
        m136.get("attempt_id") != "O1C-0136"
        or m136.get("candidate_key_hex") != SUBSUMED_CONTROL.candidate_hex
        or m136.get("historical_reveal_read") is not False
        or m136.get("wall_clock_timeout_seconds") is not None
        or mapping(m136.get("paths"), "O1C-0136 paths").get("raw")
        != f"research/{SUBSUMED_CONTROL.transcript}"
        or p136.get("attempt_id") != "O1C-0136"
        or p136.get("scientific_preflight") != "GO"
        or p136.get("paid_or_full_cnf_queries_performed") != 0
        or mapping(dependencies136.get("full_cnf"), "O1C-0136 full CNF").get(
            "sha256"
        )
        != CNF_SHA256
        or mapping(dependencies136.get("native_binary"), "O1C-0136 binary").get(
            "sha256"
        )
        != IDENTITY_FILES[
            "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker"
        ]
    ):
        raise VerificationError("O1C-0136 manifest/prelaunch identity differs")

    return {
        relative: {"sha256": expected, "bytes": len(payloads[relative])}
        for relative, expected in IDENTITY_FILES.items()
    }


def load_o1c0170_baseline() -> tuple[dict[str, tuple[int, ...]], dict[str, Any]]:
    if "TO_BE_PINNED" in (O1C0170_CAPSULE_SHA256, O1C0170_GENERATOR_SHA256):
        raise VerificationError("O1C-0170 immutable capsule pins are not installed")
    capsule = sealed_json(O1C0170_CAPSULE, O1C0170_CAPSULE_SHA256, "O1C-0170 capsule")
    sealed_bytes(O1C0170_GENERATOR, O1C0170_GENERATOR_SHA256, "O1C-0170 generator")
    formula = mapping(capsule.get("formula"), "O1C-0170 formula")
    exact = mapping(capsule.get("exact_union"), "O1C-0170 exact union")
    fingerprints = mapping(
        exact.get("membership_fingerprints"), "O1C-0170 fingerprints"
    )
    generator = mapping(capsule.get("generator"), "O1C-0170 generator record")
    if (
        capsule.get("schema") != "o1-256-natural-m244-union-promotion-v1"
        or capsule.get("attempt_id") != "O1C-0170"
        or capsule.get("classification") != "PROVEN"
        or capsule.get("scientific_gate") != "SUPPORTED"
        or formula.get("name") != FORMULA_NAME
        or formula.get("cnf_sha256") != CNF_SHA256
        or exact.get("combined_exact_union_keys") != BASELINE_KEYS
        or fingerprints.get("combined_full_keys_sha256")
        != BASELINE_FULL_KEYS_SHA256
        or generator.get("sha256") != O1C0170_GENERATOR_SHA256
    ):
        raise VerificationError("O1C-0170 baseline capsule contract differs")

    raw_inventory = capsule.get("exact_clause_inventory")
    if not isinstance(raw_inventory, list) or len(raw_inventory) != 18:
        raise VerificationError("O1C-0170 exact clause inventory differs")
    clauses: dict[str, tuple[int, ...]] = {}
    for index, raw in enumerate(raw_inventory):
        item = mapping(raw, f"O1C-0170 clause {index}")
        label = item.get("source")
        candidate_hex = item.get("candidate_hex")
        mask_hex = item.get("mask_hex")
        if not all(isinstance(value, str) for value in (label, candidate_hex, mask_hex)):
            raise VerificationError(f"O1C-0170 clause {index}: identity missing")
        assert isinstance(label, str)
        assert isinstance(candidate_hex, str)
        assert isinstance(mask_hex, str)
        if label in clauses:
            raise VerificationError(f"O1C-0170 duplicate clause label {label}")
        try:
            value = clause_from_key(bytes.fromhex(candidate_hex), bytes.fromhex(mask_hex))
        except ValueError as error:
            raise VerificationError(f"O1C-0170 {label}: invalid hex") from error
        if (
            item.get("width") != len(value)
            or item.get("clause_sha256") != clause_digest(value)
            or tuple(item.get("free_variables", ())) != free_variables(value)
            or not isinstance(item.get("group"), str)
        ):
            raise VerificationError(f"O1C-0170 {label}: exact clause record differs")
        clauses[label] = value

    baseline_set = set().union(*(complete_key_set(value) for value in clauses.values()))
    if (
        len(baseline_set) != BASELINE_KEYS
        or full_key_fingerprint(baseline_set) != BASELINE_FULL_KEYS_SHA256
    ):
        raise ImplementationDefect("O1C-0170 global complete-key reconstruction differs")
    return clauses, capsule


def load_paid_clause(spec: PaidRowSpec) -> tuple[tuple[int, ...], dict[str, object]]:
    header, row, provenance = verify_pinned_prefix(RESEARCH / spec.transcript, spec)
    value = validate_header_and_row(spec, header, row)
    provenance.update(
        {
            "attempt_id": spec.attempt_id,
            "arm": spec.arm,
            "query_ordinal": spec.query_ordinal,
            "candidate_hex": spec.candidate_hex,
            "query_mask_hex": spec.query_mask_hex,
            "status": 20,
            "accepted": True,
            "result_core_width": 244,
            "clause_sha256": spec.clause_sha256,
            "delta_conflicts": row.get("delta_conflicts"),
            "delta_decisions": row.get("delta_decisions"),
            "delta_propagations": row.get("delta_propagations"),
            "wall_microseconds": row.get("wall_microseconds"),
        }
    )
    return value, provenance


def reconstruct_exact_union(
    baseline: Mapping[str, Sequence[int]], promoted: Mapping[str, Sequence[int]],
    control: Sequence[int]
) -> dict[str, object]:
    baseline_set = set().union(*(complete_key_set(value) for value in baseline.values()))
    if (
        len(baseline_set) != BASELINE_KEYS
        or full_key_fingerprint(baseline_set) != BASELINE_FULL_KEYS_SHA256
    ):
        raise ImplementationDefect("baseline membership hard gate differs")

    accumulated = set(baseline_set)
    rows: list[dict[str, object]] = []
    for spec in PAID_ROWS:
        value = promoted[spec.label]
        own = complete_key_set(value)
        marginal = own - accumulated
        member_fp = full_key_fingerprint(own)
        marginal_fp = full_key_fingerprint(marginal)
        accumulated |= own
        cumulative_fp = full_key_fingerprint(accumulated)
        actual = (
            len(own),
            member_fp,
            len(marginal),
            marginal_fp,
            len(accumulated),
            cumulative_fp,
        )
        expected = (
            4_096,
            spec.expected_member_full_keys_sha256,
            spec.expected_incremental_keys,
            spec.expected_marginal_full_keys_sha256,
            spec.expected_cumulative_keys,
            spec.expected_cumulative_full_keys_sha256,
        )
        if actual != expected:
            raise ImplementationDefect(f"{spec.label}: exact promotion fingerprint differs")
        rows.append(
            {
                "label": spec.label,
                "clause_sha256": spec.clause_sha256,
                "width": len(value),
                "free_variables": list(free_variables(value)),
                "complete_key_coverage": len(own),
                "overlap_with_accumulated_union": len(own) - len(marginal),
                "incremental_marginal_new_keys": len(marginal),
                "combined_union_keys_after_promotion": len(accumulated),
                "member_full_keys_sha256": member_fp,
                "marginal_full_keys_sha256": marginal_fp,
                "combined_full_keys_sha256_after_promotion": cumulative_fp,
            }
        )

    if len(accumulated) != FINAL_KEYS or full_key_fingerprint(accumulated) != FINAL_FULL_KEYS_SHA256:
        raise ImplementationDefect("final 85,504-key global union differs")

    control_set = complete_key_set(control)
    control_overlap = control_set & accumulated
    control_marginal = control_set - accumulated
    if (
        len(control_set) != 4_096
        or len(control_overlap) != 4_096
        or control_marginal
        or full_key_fingerprint(control_set)
        != SUBSUMED_CONTROL.expected_member_full_keys_sha256
    ):
        raise ImplementationDefect("O1C-0136 adaptive exact-subsumption audit differs")

    return {
        "method": (
            "independent complete enumeration of each clause's entire 256-bit "
            "falsifying subcube, followed by literal global set union; no solver, "
            "counting shortcut, or overlap heuristic"
        ),
        "enumeration_uses_external_solver": False,
        "baseline_exact_clause_count": len(baseline),
        "baseline_complete_keys": len(baseline_set),
        "promoted_exact_clause_count": len(promoted),
        "total_promoted_marginal_keys": len(accumulated) - len(baseline_set),
        "combined_exact_union_keys": len(accumulated),
        "fingerprint_contract": (
            "sha256(canonical JSON of lexicographically sorted lowercase "
            "64-hex complete-key set)"
        ),
        "baseline_full_keys_sha256": full_key_fingerprint(baseline_set),
        "combined_full_keys_sha256": full_key_fingerprint(accumulated),
        "sequential_promotions": rows,
        "subsumed_exact_control": {
            "label": SUBSUMED_CONTROL.label,
            "clause_sha256": SUBSUMED_CONTROL.clause_sha256,
            "complete_key_coverage": len(control_set),
            "overlap_with_final_union": len(control_overlap),
            "marginal_new_keys": len(control_marginal),
            "counted_as_positive_promotion": False,
            "member_full_keys_sha256": full_key_fingerprint(control_set),
            "marginal_full_keys_sha256": full_key_fingerprint(control_marginal),
        },
    }


def build_capsule() -> dict[str, object]:
    identities = verify_identity_files()
    baseline, baseline_capsule = load_o1c0170_baseline()
    promoted: dict[str, tuple[int, ...]] = {}
    provenance: list[dict[str, object]] = []
    for spec in PAID_ROWS:
        value, source = load_paid_clause(spec)
        promoted[spec.label] = value
        provenance.append(source)
    control, control_provenance = load_paid_clause(SUBSUMED_CONTROL)
    if len(set(promoted.values())) != len(promoted):
        raise ImplementationDefect("promoted exact clause inventory contains duplicates")
    union = reconstruct_exact_union(baseline, promoted, control)
    baseline_exact = mapping(
        baseline_capsule.get("exact_union"), "O1C-0170 exact union"
    )
    return {
        "schema": "o1-256-live-m244-union-promotion-v1",
        "attempt_id": "O1C-0171",
        "recorded_at": RECORDED_AT,
        "classification": "PROVEN",
        "result": "EXACT_SIX_PAID_LIVE_M244_UNION_PROMOTION",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "same_formula_across_baseline_and_every_paid_row": True,
        },
        "source_boundary": {
            "baseline_o1c0170_capsule": {
                "path": str(O1C0170_CAPSULE.relative_to(ROOT)),
                "sha256": O1C0170_CAPSULE_SHA256,
                "exact_complete_keys": baseline_exact["combined_exact_union_keys"],
                "full_keys_sha256": BASELINE_FULL_KEYS_SHA256,
            },
            "baseline_o1c0170_generator": {
                "path": str(O1C0170_GENERATOR.relative_to(ROOT)),
                "sha256": O1C0170_GENERATOR_SHA256,
            },
            "sealed_formula_launch_identities": identities,
            "paid_live_prefixes": provenance,
            "subsumed_control_live_prefix": control_provenance,
            "mutable_source_contract": (
                "each live source may append after its paid row; every byte from "
                "header through that row is length+SHA pinned and any prefix "
                "mutation is rejected"
            ),
        },
        "attic_before": {
            "sealed_by": "O1C-0170",
            "exact_clause_count": len(baseline),
            "exact_complete_keys": BASELINE_KEYS,
            "full_keys_sha256": BASELINE_FULL_KEYS_SHA256,
        },
        "promotion": {
            "width": 244,
            "paid_status20_rows": len(promoted),
            "sequential_order": [spec.label for spec in PAID_ROWS],
            "clause_sha256s": {
                spec.label: spec.clause_sha256 for spec in PAID_ROWS
            },
            "expected_sequential_marginals": [
                spec.expected_incremental_keys for spec in PAID_ROWS
            ],
            "total_exact_marginal_keys": 13_824,
        },
        "exact_union": union,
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
                "exact promotion of six already-paid same-formula M244 clauses: "
                "71,680 -> 85,504 excluded complete keys (+13,824); the audited "
                "O1C-0136 adaptive M244 is exact but fully subsumed and not counted"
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
    mode.add_argument("--write", action="store_true", help="atomically create capsule")
    mode.add_argument("--verify", action="store_true", help="regenerate and verify")
    mode.add_argument("--print", action="store_true", dest="print_result")
    arguments = parser.parse_args(argv)
    try:
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"PROVEN O1C-0171 {digest(payload)}")
        elif arguments.verify:
            print(f"PROVEN O1C-0171 {verify_result(value)}")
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
