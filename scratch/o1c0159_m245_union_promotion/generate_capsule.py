#!/usr/bin/env python3
"""Promote already-paid exact M245 clauses into the O1 exact Attic.

This program performs no SAT/ChaCha query.  It verifies sealed receipts and raw
status-20 rows, reconstructs the current 5,120-key Attic, and enumerates every
complete key in the resulting 2^16 local coordinate domain.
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
RESULT = HERE / "O1C0159_M245_UNION_PROMOTION_20260722.json"

RECORDED_AT = "2026-07-22T10:10:56+02:00"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
FORMULA_NAME = "full256-eight-block-a518b-k44"
ANCHOR_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
M245_MASK_HEX = "00fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
M245_FREE = (*range(1, 11), 256)
COORDINATE_UNION = (*range(1, 11), 34, 110, 143, 159, 244, 256)

RECEIPT_SEALS = {
    "o1c0131": (
        "O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json",
        "db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d",
    ),
    "o1c0136": (
        "O1C0136_EXACT_CONTRAST_SQUARE_MILESTONE_RESULT_20260722.json",
        "8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373",
    ),
    "o1c0142": (
        "O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json",
        "406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3",
    ),
    "o1c0144": (
        "O1C0144_P034_P244_EXACT_GAIN_RESULT_20260722.json",
        "f9bec3dd495eabd393eff0888d209a9629487d0cc4ccde8db1a743d7d8216599",
    ),
    "o1c0146": (
        "O1C0146_P034_P110_P244_EXACT_GAIN_RESULT_20260722.json",
        "dec706e862f0e79ba09ad3070b708840a01ebf4c6ada5f0af426a80392e58b72",
    ),
}

MANIFEST_SEALS = {
    "o1c0131": (
        "O1C0131_CONTRAST_CORE_ENSEMBLE_MANIFEST_20260722.json",
        "3a58e6bd3424bd66cca2ed9b4a6c71c07aa7eb254395b17133004e0b47c5517b",
    ),
    "o1c0136": (
        "O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_MANIFEST.json",
        "d4d1c1889bb790e6d7268bfe5240d7561510e56dd77e9adfd9087bdcf8100fa4",
    ),
}

CNF_SOURCES = (
    ROOT / "scratch/o1c0131_contrast_core_ensemble/full256-eight-block-a518b-k44.cnf",
    ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf",
)

BASELINE_CLAUSE_SHAS = {
    "CENTER_M246": "ccad4924f4a5d0dbca20a925cf71121cad2fa46e85f0a82acbcfeb829a8fd3e4",
    "P034_M246": "a5cd502b3fd5b66b19fa45c0607fe215a69901a3d161617dd44f1afb9d1a9300",
    "P110_M246": "5458d1f126dc7e281739bd2072e0fb5281de780d387749ea20868165af204948",
    "P159_M246": "4f2ed1da1da79f158aeb3e417e7209de3bed87cca9f21eaff18a6eeb847bb60f",
    "P244_M246": "e47a82dd4a22c79b364654a1f4e0861e51f8b0b8c36571fa3c67585fc4dfa064",
    "P034_P110_M245": "701ae0acffdbb8ed1d5075056a2d3b70f7e6504edfc03c50ade61f45c00cfb59",
    "P110_P244_M245": "ef1938d5a69cf92d80e7f0965b655dda8a16a6a74735abc3897fbb5d02fbf722",
    "P034_P244_M245": "419c83f7853e795f7f05526540dbcd541a99af35a26ca7d649876197f112239d",
    "P034_P110_P244_M244": "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047",
}

PROMOTED_CLAUSE_SHAS = {
    "P034_Q126": "28bdf9a2d92154b66f14ff5b83667a655119318eeb47a01613b256f68d829c27",
    "P110_Q126": "e67f242c04ea5870e34dee3f24dbbc873508d2d70e115ca92b16aa2cc562265e",
    "P159_Q126": "641c85b274ebf4443456e178797a0b5d2710ac8308d6279cac1e72e616a93460",
    "P244_Q126": "71fc4a7be247bcbb0ea2c63a653a60dd3a219ce13471a180a5c2474c5a113663",
    "P034_P110_Q124": "2ae507aa7ffbe943b1dee5295c5d1f51dc6a0bb7e2d7eb27046da80057d26be9",
}

EXPECTED_FINGERPRINTS = {
    "baseline_ordinals": "78c833091962d6036611da255c0c9a7b40c437fae319d72b3abaa754eddddb52",
    "baseline_full_keys": "4f4166309c68adf23a739acb6293ba5cf1e9aea1b753d50088285ae6d65d00fa",
    "promoted_ordinals": "d13fd474519f596adc1dd840d92f52a6af87c044e734b28cc29c0a60a4287192",
    "promoted_full_keys": "54b998c69f10dc1634d1e04970e7162f73c4f3a8c5a5fa2769168dc94336ec45",
    "combined_ordinals": "34f7673e1e53cc781da5b4f2be050729a2b2a126a98ffdb686141c9957ecc357",
    "combined_full_keys": "2a726d32f6559f8bb20e566222d5392a48b94929f2367c44fb1f01ddb5579cf3",
}

EXPECTED_CLAUSE_FINGERPRINTS = {
    "P034_Q126": (
        "6af9c4461fdc320f24c8b1928c03b36caa890807a6a188943205fbd502ba00fd",
        "4885c9dfa8862ba0c298f791eeffb5b48a15b1ce4a888499c46830a6d300d2d7",
    ),
    "P110_Q126": (
        "2d40cc64db9316dda4b0b7bbbfba4b20c20f539b3f974c432bdb4aa2855a958f",
        "ed43db7fe27f982154d552eb9692a148c08dd5122405580b89441744756489a6",
    ),
    "P159_Q126": (
        "af01b8859e28b30a29552cc2e87e0f4d2527312331463dc7273ace186f5d58f7",
        "f011763edaf631389761a9f70954b3e04252c4d37ffc440c688df7390563b250",
    ),
    "P244_Q126": (
        "8ab0260fc56e7ad24af01bf2097caf4dbd6dff86f0e5e7ec9c1653f75f191590",
        "d426de493946bdafe0baa9e541624261b171b1bd99d8e5f28a9acde44e42c206",
    ),
    "P034_P110_Q124": (
        "c91f3a6765425cfdc9cd85b2913432b13a72e0865c275734655de66cd6060fbd",
        "dfb02c11224343e47ad12fedccac3b370cf6d02a49331e3e27c11e59bc8dfa00",
    ),
}


@dataclass(frozen=True)
class PaidRowSpec:
    label: str
    transcript: str
    line_number: int
    query_ordinal: int
    candidate_hex: str
    header_sha256: str
    row_sha256: str
    header_bytes: int
    row_bytes: int
    adaptive: bool = False


PAID_ROWS = (
    PaidRowSpec(
        "P034_Q126",
        "O1C0131_P034_20260722_LIVE.jsonl",
        128,
        126,
        "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880ed92",
        "120c25ee8a1cc45fd039fc6c801649ae478915c82ce9ce9186a4210eb0ac075f",
        "b8151ddd80c163b7821c991d402edc1e36cea641619b6a30ad5992947ecd3bf5",
        659,
        726,
    ),
    PaidRowSpec(
        "P110_Q126",
        "O1C0131_P110_20260722_LIVE.jsonl",
        128,
        126,
        "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880ed92",
        "55a295ca941423b9d7e4f519cbe6f5f712e6d059d52a6befc0ad655960cd87e4",
        "3f51ac089f5836ddd9b9c29291ae70f558b74f1d258b1b62ced9a81b757c2583",
        659,
        726,
    ),
    PaidRowSpec(
        "P159_Q126",
        "O1C0131_P159_20260722_LIVE.jsonl",
        128,
        126,
        "3f28ee4249f1c1b82f71187b480b06937381893e553919b0a3600d746880ed92",
        "06bdc9101dad3ca2842531f90d62acaef27d57b67383a51ea694c82a7f49afe5",
        "cf9aa6e34c0e1ee8ce93a66ee850c4d16665368751e30001dcd1c2d58121e8ab",
        659,
        726,
    ),
    PaidRowSpec(
        "P244_Q126",
        "O1C0131_P244_20260722_LIVE.jsonl",
        128,
        126,
        "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880e592",
        "eaf0e4d7c5f9313b28c5b291a21c8b56ac9e6d7c878691cb6e6f68f79915610a",
        "e4966c4a084227c035d76af3275dc63cafb8ab9b2ba1bb6d1b3d0f2f812c71ef",
        659,
        726,
    ),
    PaidRowSpec(
        "P034_P110_Q124",
        "O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_LIVE.jsonl",
        126,
        124,
        "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880ed92",
        "fd78a77286d538d4c6730cb8d4f86b53e940489de2a8ab16b0a0ef3e7e7b7ece",
        "cba7fe7aa5a0610a2ccd0812e33ab31e49936e4e4dd153908f11369b66e64030",
        1038,
        913,
        True,
    ),
)

REFEED_LINE = 127
REFEED_SHA256 = "f2e43a410fc7abc34074d7548c14b6cfc7b6d3bb54d620e114c18390a4c600e3"
REFEED_BYTES = 895


class VerificationError(RuntimeError):
    """A source seal or exact semantic contract differs."""


class ImplementationDefect(VerificationError):
    """The expected exact-union result was not reproduced."""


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


def sealed_json(path: Path, expected_sha256: str, label: str) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label}: source is not a regular non-symlink file")
    payload = path.read_bytes()
    actual = digest(payload)
    if actual != expected_sha256:
        raise VerificationError(f"{label}: sha256 {actual} != {expected_sha256}")
    return strict_json(payload, label)


def sealed_line(
    path: Path, line_number: int, expected_sha256: str, expected_bytes: int, label: str
) -> tuple[dict[str, Any], bytes]:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label}: transcript is not a regular non-symlink file")
    lines = path.read_bytes().splitlines(keepends=True)
    if line_number < 1 or line_number > len(lines):
        raise VerificationError(f"{label}: missing line {line_number}")
    raw = lines[line_number - 1]
    if not raw.endswith(b"\n") or len(raw) != expected_bytes:
        raise VerificationError(f"{label}: raw framing differs")
    actual = digest(raw)
    if actual != expected_sha256:
        raise VerificationError(f"{label}: raw sha256 {actual} != {expected_sha256}")
    return strict_json(raw, label), raw


def bit(value: bytes, variable: int) -> bool:
    if len(value) != 32 or not 1 <= variable <= 256:
        raise VerificationError("invalid 256-bit value or variable")
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def clause(key: bytes, mask: bytes) -> tuple[int, ...]:
    if len(key) != 32 or len(mask) != 32:
        raise VerificationError("key and mask must be 32 bytes")
    return tuple(
        -variable if bit(key, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def clause_digest(value: Sequence[int]) -> str:
    return digest(canonical(list(value)))


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def mask_from_free(values: Sequence[int]) -> bytes:
    inventory = set(values)
    if len(inventory) != len(values) or any(not 1 <= value <= 256 for value in inventory):
        raise VerificationError("invalid free-variable inventory")
    output = bytearray(32)
    for variable in range(1, 257):
        if variable not in inventory:
            index = variable - 1
            output[index // 8] |= 1 << (index % 8)
    return bytes(output)


def falsifies(value: Sequence[int], assignment: bytes) -> bool:
    return all(bit(assignment, abs(literal)) == (literal < 0) for literal in value)


def key_for_ordinal(anchor: bytes, coordinates: Sequence[int], ordinal: int) -> bytes:
    if not 0 <= ordinal < (1 << len(coordinates)):
        raise VerificationError("ordinal outside coordinate domain")
    output = bytearray(anchor)
    for offset, variable in enumerate(coordinates):
        index = variable - 1
        if (ordinal >> offset) & 1:
            output[index // 8] |= 1 << (index % 8)
        else:
            output[index // 8] &= ~(1 << (index % 8))
    return bytes(output)


def verify_formula(receipts: Mapping[str, Mapping[str, Any]]) -> None:
    for label, receipt in receipts.items():
        formula = mapping(receipt.get("formula"), f"{label} formula")
        if formula.get("name") != FORMULA_NAME or formula.get("cnf_sha256") != CNF_SHA256:
            raise VerificationError(f"{label}: formula identity differs")


def load_sources() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    receipts = {
        label: sealed_json(RESEARCH / filename, seal, f"{label} receipt")
        for label, (filename, seal) in RECEIPT_SEALS.items()
    }
    manifests = {
        label: sealed_json(RESEARCH / filename, seal, f"{label} manifest")
        for label, (filename, seal) in MANIFEST_SEALS.items()
    }
    verify_formula(receipts)
    for path in CNF_SOURCES:
        if not path.is_file() or path.is_symlink() or file_digest(path) != CNF_SHA256:
            raise VerificationError(f"CNF source identity differs: {path}")
    return receipts, manifests


def verify_manifests(manifests: Mapping[str, Mapping[str, Any]]) -> None:
    ensemble = manifests["o1c0131"]
    if (
        ensemble.get("schema") != "o1-256-parallel-core-ensemble-manifest-v1"
        or ensemble.get("attempt_id") != "O1C-0131"
        or ensemble.get("historical_reveal_read") is not False
        or ensemble.get("wall_clock_timeout_seconds") is not None
    ):
        raise VerificationError("O1C-0131 manifest boundary differs")
    arms = mapping(ensemble.get("arms"), "O1C-0131 manifest arms")
    expected = {spec.label.split("_")[0]: spec for spec in PAID_ROWS[:4]}
    if set(arms) != set(expected):
        raise VerificationError("O1C-0131 manifest arm inventory differs")
    for arm_id, spec in expected.items():
        arm = mapping(arms.get(arm_id), f"{arm_id} manifest arm")
        sources = mapping(arm.get("sources"), f"{arm_id} sources")
        paths = mapping(arm.get("paths"), f"{arm_id} paths")
        if (
            sources.get("candidate_key_hex") != spec.candidate_hex
            or sources.get("cnf_sha256") != CNF_SHA256
            or sources.get("initial_width") != 255
            or paths.get("raw") != f"research/{spec.transcript}"
        ):
            raise VerificationError(f"{arm_id}: manifest-to-row provenance differs")

    adaptive = manifests["o1c0136"]
    if (
        adaptive.get("schema") != "o1-256-adaptive-contrast-square-manifest-v1"
        or adaptive.get("attempt_id") != "O1C-0136"
        or adaptive.get("candidate_key_hex") != PAID_ROWS[-1].candidate_hex
        or adaptive.get("historical_reveal_read") is not False
        or adaptive.get("wall_clock_timeout_seconds") is not None
        or mapping(adaptive.get("paths"), "O1C-0136 paths").get("raw")
        != f"research/{PAID_ROWS[-1].transcript}"
    ):
        raise VerificationError("O1C-0136 manifest-to-row provenance differs")


def validate_paid_row_fields(
    spec: PaidRowSpec, header: Mapping[str, Any], row: Mapping[str, Any]
) -> None:
    expected_header_schema = (
        "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
        if spec.adaptive
        else "o1-256-cadical-core-shrinker-header-v1"
    )
    expected_lifecycle = (
        "single-process-persistent-core-and-learned-clauses"
        if spec.adaptive
        else "persistent-learned-clauses-across-queries"
    )
    if (
        header.get("schema") != expected_header_schema
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != 259_616
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("candidate_hex") != spec.candidate_hex
        or header.get("state_lifecycle") != expected_lifecycle
        or header.get("core_semantics")
        != "status-20-negated-failed-assumptions-exact-clause-no-projection"
        or header.get("initial_mask_hex")
        != (
            "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            if spec.adaptive
            else "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        )
        or header.get("initial_width") != (247 if spec.adaptive else 255)
    ):
        raise VerificationError(f"{spec.label}: header semantics differ")
    if spec.adaptive and (
        header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise VerificationError(f"{spec.label}: adaptive public boundary differs")

    if (
        row.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or row.get("query_ordinal") != spec.query_ordinal
        or row.get("phase") != "chunk_deletion"
        or row.get("block_size") != 2
        or row.get("attempted_drop_mask_hex")
        != "0003000000000000000000000000000000000000000000000000000000000000"
        or row.get("query_mask_hex") != M245_MASK_HEX
        or row.get("query_width") != 245
        or row.get("status") != 20
        or row.get("result_core_mask_hex") != M245_MASK_HEX
        or row.get("result_core_width") != 245
        or row.get("active_width_after") != 245
        or row.get("accepted") is not True
        or row.get("key_model_hex") is not None
        or not isinstance(row.get("delta_conflicts"), int)
        or row["delta_conflicts"] <= 0
    ):
        raise VerificationError(f"{spec.label}: paid M245 status20 contract differs")


def verify_paid_row(
    spec: PaidRowSpec,
) -> tuple[tuple[int, ...], dict[str, object], dict[str, Any]]:
    path = RESEARCH / spec.transcript
    header, header_raw = sealed_line(
        path, 1, spec.header_sha256, spec.header_bytes, f"{spec.label} header"
    )
    row, row_raw = sealed_line(
        path,
        spec.line_number,
        spec.row_sha256,
        spec.row_bytes,
        f"{spec.label} paid row",
    )
    validate_paid_row_fields(spec, header, row)

    value = clause(bytes.fromhex(spec.candidate_hex), bytes.fromhex(M245_MASK_HEX))
    if (
        len(value) != 245
        or free_variables(value) != M245_FREE
        or clause_digest(value) != PROMOTED_CLAUSE_SHAS[spec.label]
    ):
        raise VerificationError(f"{spec.label}: exact M245 clause differs")
    provenance = {
        "transcript": f"research/{spec.transcript}",
        "header_line": 1,
        "header_raw_bytes": len(header_raw),
        "header_raw_sha256": digest(header_raw),
        "paid_line": spec.line_number,
        "paid_row_raw_bytes": len(row_raw),
        "paid_row_raw_sha256": digest(row_raw),
        "query_ordinal": spec.query_ordinal,
        "candidate_key_hex": spec.candidate_hex,
        "status": 20,
        "query_mask_hex": M245_MASK_HEX,
        "query_width": 245,
        "result_core_mask_hex": M245_MASK_HEX,
        "result_core_width": 245,
        "accepted": True,
        "delta_conflicts": row.get("delta_conflicts"),
        "delta_decisions": row.get("delta_decisions"),
        "delta_propagations": row.get("delta_propagations"),
        "wall_microseconds": row.get("wall_microseconds"),
        "peak_rss_bytes": row.get("peak_rss_bytes"),
    }
    return value, provenance, row


def verify_refeed(q124_clause: Sequence[int]) -> dict[str, object]:
    spec = PAID_ROWS[-1]
    path = RESEARCH / spec.transcript
    row, raw = sealed_line(
        path,
        REFEED_LINE,
        REFEED_SHA256,
        REFEED_BYTES,
        "O1C-0136 q125 zero-conflict refeed",
    )
    if (
        row.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or row.get("query_ordinal") != 125
        or row.get("phase") != "core_feed"
        or row.get("block_size") is not None
        or row.get("attempted_drop_mask_hex") != "00" * 32
        or row.get("query_mask_hex") != M245_MASK_HEX
        or row.get("query_width") != 245
        or row.get("status") != 20
        or row.get("result_core_mask_hex") != M245_MASK_HEX
        or row.get("result_core_width") != 245
        or row.get("active_width_after") != 245
        or row.get("accepted") is not False
        or row.get("delta_conflicts") != 0
        or row.get("delta_decisions") != 0
        or row.get("key_model_hex") is not None
    ):
        raise VerificationError("O1C-0136 q125 refeed contract differs")
    refeed_clause = clause(bytes.fromhex(spec.candidate_hex), bytes.fromhex(M245_MASK_HEX))
    if tuple(q124_clause) != refeed_clause:
        raise VerificationError("q125 refeed does not preserve q124 exact clause")
    return {
        "transcript": f"research/{spec.transcript}",
        "line": REFEED_LINE,
        "query_ordinal": 125,
        "raw_bytes": len(raw),
        "raw_sha256": digest(raw),
        "status": 20,
        "delta_conflicts": 0,
        "delta_decisions": 0,
        "delta_propagations": row.get("delta_propagations"),
        "wall_microseconds": row.get("wall_microseconds"),
        "same_clause_sha256_as_q124": clause_digest(refeed_clause),
        "counted_as_additional_clause": False,
        "role": "zero-conflict exact refeed provenance only",
    }


def reconstruct_baseline(
    receipts: Mapping[str, Mapping[str, Any]],
) -> dict[str, tuple[int, ...]]:
    r0131 = receipts["o1c0131"]
    center = mapping(r0131.get("center"), "O1C-0131 center")
    contrast = mapping(r0131.get("contrast_shrink"), "O1C-0131 contrast")
    resolution = mapping(r0131.get("resolution"), "O1C-0131 resolution")
    anchor = bytes.fromhex(ANCHOR_HEX)
    baseline: dict[str, tuple[int, ...]] = {
        "CENTER_M246": clause(
            bytes.fromhex(str(center.get("candidate_key_hex"))),
            bytes.fromhex(str(center.get("exact_mask_hex"))),
        )
    }
    arms = contrast.get("arms")
    free_by_arm = mapping(
        resolution.get("derived_free_variables_by_arm"), "O1C-0131 free variables"
    )
    if not isinstance(arms, list):
        raise VerificationError("O1C-0131 arm inventory differs")
    for item in arms:
        arm = mapping(item, "O1C-0131 arm")
        arm_id = arm.get("id")
        values = free_by_arm.get(arm_id) if isinstance(arm_id, str) else None
        if not isinstance(arm_id, str) or not isinstance(values, list):
            raise VerificationError("O1C-0131 arm geometry differs")
        value = clause(
            bytes.fromhex(str(arm.get("candidate_key_hex"))), mask_from_free(values)
        )
        if arm.get("derived_width246_clause_sha256") != clause_digest(value):
            raise VerificationError(f"{arm_id}: predecessor clause receipt differs")
        baseline[f"{arm_id}_M246"] = value

    prior = (
        ("P034_P110_M245", "o1c0136"),
        ("P110_P244_M245", "o1c0142"),
        ("P034_P244_M245", "o1c0144"),
        ("P034_P110_P244_M244", "o1c0146"),
    )
    for label, receipt_name in prior:
        receipt = receipts[receipt_name]
        final_mask = mapping(receipt.get("resolution"), f"{label} resolution").get(
            "final_mask_hex"
        )
        if not isinstance(final_mask, str):
            raise VerificationError(f"{label}: final mask missing")
        baseline[label] = clause(anchor, bytes.fromhex(final_mask))

    if set(baseline) != set(BASELINE_CLAUSE_SHAS):
        raise VerificationError("current Attic clause inventory differs")
    for label, value in baseline.items():
        if clause_digest(value) != BASELINE_CLAUSE_SHAS[label]:
            raise VerificationError(f"{label}: current Attic clause differs")

    attic = receipts["o1c0146"]
    exact_union = mapping(attic.get("exact_union"), "O1C-0146 exact union")
    fingerprints = mapping(
        exact_union.get("membership_fingerprints"), "O1C-0146 fingerprints"
    )
    if (
        attic.get("schema") != "o1-256-exact-cube-gain-milestone-v1"
        or attic.get("scientific_gate") != "SUPPORTED"
        or exact_union.get("combined_exact_union_keys") != 5120
        or fingerprints.get("combined_union_ordinals_sha256")
        != "d6b4b7455067c53ebc210e3328d7e87fb559c32ceee9a3c03d0f8b5efe964ad2"
    ):
        raise VerificationError("sealed O1C-0146 5,120-key Attic receipt differs")
    return baseline


def member_fingerprints(
    members: set[int], ordinal_keys: Sequence[str]
) -> tuple[str, str]:
    ordered = sorted(members)
    return (
        digest(canonical(ordered)),
        digest(canonical(sorted(ordinal_keys[ordinal] for ordinal in ordered))),
    )


def enumerate_exact_union(
    baseline: Mapping[str, Sequence[int]], promoted: Mapping[str, Sequence[int]]
) -> dict[str, object]:
    coordinates = tuple(
        sorted(
            {
                variable
                for value in (*baseline.values(), *promoted.values())
                for variable in free_variables(value)
            }
        )
    )
    if coordinates != COORDINATE_UNION:
        raise ImplementationDefect(f"coordinate union {coordinates} differs")
    all_clauses = {**baseline, **promoted}
    members: dict[str, set[int]] = {label: set() for label in all_clauses}
    ordinal_keys: list[str] = []
    anchor = bytes.fromhex(ANCHOR_HEX)
    for ordinal in range(1 << len(coordinates)):
        complete_key = key_for_ordinal(anchor, coordinates, ordinal)
        ordinal_keys.append(complete_key.hex())
        for label, value in all_clauses.items():
            if falsifies(value, complete_key):
                members[label].add(ordinal)

    baseline_set = set().union(*(members[label] for label in baseline))
    promoted_set = set().union(*(members[label] for label in promoted))
    combined_set = baseline_set | promoted_set
    intersection = baseline_set & promoted_set
    marginal = promoted_set - baseline_set
    expected_counts = (5120, 10_240, 2560, 7680, 12_800)
    actual_counts = (
        len(baseline_set),
        len(promoted_set),
        len(intersection),
        len(marginal),
        len(combined_set),
    )
    if actual_counts != expected_counts:
        raise ImplementationDefect(
            f"exact union counts {actual_counts} != {expected_counts}"
        )

    fingerprints: dict[str, str] = {}
    for label, values in (
        ("baseline", baseline_set),
        ("promoted", promoted_set),
        ("combined", combined_set),
    ):
        ordinal_fp, full_key_fp = member_fingerprints(values, ordinal_keys)
        fingerprints[f"{label}_ordinals_sha256"] = ordinal_fp
        fingerprints[f"{label}_full_keys_sha256"] = full_key_fp
    if fingerprints != {
        "baseline_ordinals_sha256": EXPECTED_FINGERPRINTS["baseline_ordinals"],
        "baseline_full_keys_sha256": EXPECTED_FINGERPRINTS["baseline_full_keys"],
        "promoted_ordinals_sha256": EXPECTED_FINGERPRINTS["promoted_ordinals"],
        "promoted_full_keys_sha256": EXPECTED_FINGERPRINTS["promoted_full_keys"],
        "combined_ordinals_sha256": EXPECTED_FINGERPRINTS["combined_ordinals"],
        "combined_full_keys_sha256": EXPECTED_FINGERPRINTS["combined_full_keys"],
    }:
        raise ImplementationDefect("exact union membership fingerprint differs")

    per_clause: list[dict[str, object]] = []
    accumulated = set(baseline_set)
    for label, value in promoted.items():
        own = members[label]
        ordinal_fp, full_key_fp = member_fingerprints(own, ordinal_keys)
        if (ordinal_fp, full_key_fp) != EXPECTED_CLAUSE_FINGERPRINTS[label]:
            raise ImplementationDefect(f"{label}: exact member fingerprint differs")
        entry = {
            "label": label,
            "clause_sha256": clause_digest(value),
            "width": len(value),
            "free_variables": list(free_variables(value)),
            "complete_key_coverage": len(own),
            "overlap_with_baseline_attic": len(own & baseline_set),
            "marginal_vs_baseline_attic": len(own - baseline_set),
            "overlap_with_prior_promotions": len(
                own & (accumulated - baseline_set)
            ),
            "incremental_overlap_with_accumulated_union": len(own & accumulated),
            "incremental_marginal_new_keys": len(own - accumulated),
            "combined_union_keys_after_promotion": len(accumulated | own),
            "member_ordinals_sha256": ordinal_fp,
            "member_full_keys_sha256": full_key_fp,
        }
        if (
            entry["complete_key_coverage"] != 2048
            or entry["overlap_with_baseline_attic"] != 512
            or entry["marginal_vs_baseline_attic"] != 1536
            or entry["overlap_with_prior_promotions"] != 0
            or entry["incremental_overlap_with_accumulated_union"] != 512
            or entry["incremental_marginal_new_keys"] != 1536
        ):
            raise ImplementationDefect(f"{label}: per-clause accounting differs")
        per_clause.append(entry)
        accumulated |= own

    pairwise: list[dict[str, object]] = []
    labels = list(promoted)
    for left_index, left in enumerate(labels):
        for right in labels[left_index + 1 :]:
            count = len(members[left] & members[right])
            if count != 0:
                raise ImplementationDefect(
                    f"promoted pair {left}/{right} intersection is {count}, expected 0"
                )
            pairwise.append(
                {"left": left, "right": right, "intersection_complete_keys": count}
            )

    return {
        "method": (
            "complete enumeration of every one of 2^16 full 256-bit keys in the "
            "exact coordinate union; membership evaluated against every clause"
        ),
        "enumeration_uses_external_solver": False,
        "coordinate_union": list(coordinates),
        "enumerated_complete_keys": 1 << len(coordinates),
        "baseline_attic_keys": len(baseline_set),
        "promoted_clause_count": len(promoted),
        "promoted_clause_union_keys": len(promoted_set),
        "baseline_promoted_overlap_keys": len(intersection),
        "marginal_new_keys": len(marginal),
        "combined_exact_union_keys": len(combined_set),
        "factor_vs_o1c0119_four_key_subcube": len(combined_set) // 4,
        "fingerprint_contract": {
            "ordinals": "ascending integer order under coordinate_union",
            "full_keys": "lexicographically sorted lowercase 64-hex complete-key set",
        },
        "membership_fingerprints": fingerprints,
        "per_clause": per_clause,
        "promoted_pairwise_intersections": pairwise,
    }


def build_capsule() -> dict[str, object]:
    receipts, manifests = load_sources()
    verify_manifests(manifests)
    baseline = reconstruct_baseline(receipts)
    promoted: dict[str, tuple[int, ...]] = {}
    provenance: list[dict[str, object]] = []
    for spec in PAID_ROWS:
        value, receipt, _ = verify_paid_row(spec)
        promoted[spec.label] = value
        provenance.append(receipt)
    if len(set(promoted.values())) != len(promoted):
        raise ImplementationDefect("paid promotion inventory contains duplicate clauses")
    refeed = verify_refeed(promoted["P034_P110_Q124"])
    union = enumerate_exact_union(baseline, promoted)
    return {
        "schema": "o1-256-exact-m245-union-promotion-v1",
        "attempt_id": "O1C-0159",
        "recorded_at": RECORDED_AT,
        "classification": "PROVEN",
        "result": "EXACT_M245_UNION_PROMOTION",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "same_formula_for_current_attic_and_all_paid_status20_rows": True,
        },
        "source_boundary": {
            "receipt_sha256s": {
                label: seal for label, (_, seal) in RECEIPT_SEALS.items()
            },
            "manifest_sha256s": {
                label: seal for label, (_, seal) in MANIFEST_SEALS.items()
            },
            "cnf_source_sha256s": {
                str(path.relative_to(ROOT)): CNF_SHA256 for path in CNF_SOURCES
            },
            "paid_status20_rows": provenance,
            "zero_conflict_refeed_provenance": refeed,
            "paid_promoting_rows": 5,
            "additional_provenance_rows_not_double_counted": 1,
        },
        "attic_before": {
            "sealed_by": "O1C-0146",
            "exact_complete_keys": 5120,
            "clause_count": len(baseline),
            "clause_sha256s": {
                label: clause_digest(value) for label, value in baseline.items()
            },
        },
        "promotion": {
            "mask_hex": M245_MASK_HEX,
            "width": 245,
            "free_variables": list(M245_FREE),
            "unique_exact_clauses": len(promoted),
            "clause_sha256s": {
                label: clause_digest(value) for label, value in promoted.items()
            },
            "q125_refeed_counted_as_new_clause": False,
        },
        "exact_union": union,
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
                "exact promotion of five already-paid same-formula M245 clauses: "
                "5,120 -> 12,800 excluded complete keys (+7,680), not key recovery"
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
    mode = stat.S_IMODE(RESULT.stat().st_mode)
    if mode & 0o222:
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
    mode.add_argument("--print", action="store_true", dest="print_result", help="print regenerated JSON")
    arguments = parser.parse_args(argv)
    try:
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"PROVEN O1C-0159 {digest(payload)}")
        elif arguments.verify:
            print(f"PROVEN O1C-0159 {verify_result(value)}")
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
