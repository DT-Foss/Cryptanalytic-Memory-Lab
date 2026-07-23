#!/usr/bin/env python3
"""Seal the audited O1C-0196 r447 fallback and strict-K coevent."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import subprocess
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence, cast


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LIVE_DIR = ROOT / "scratch/o1c0166_resident_m238_extended"
LIVE = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
ACKS = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_ACKS.jsonl"
CHECKPOINT = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_CHECKPOINT.json"
PID_MANIFEST = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_PID.json"
O1C0195_DIR = ROOT / "scratch/o1c0195_o1c0166_seq415_fallback_kmax"
O1C0195_CAPSULE = O1C0195_DIR / "O1C0195_O1C0166_SEQ415_FALLBACK_KMAX_20260723.json"
O1C0195_GENERATOR = O1C0195_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0196_O1C0166_SEQ447_FALLBACK_KMAX_20260723.json"

SCHEMA = "o1c0196-o1c0166-seq447-fallback-kmax-checkpoint-v1"
ATTEMPT_ID = "O1C-0196"
EVENT_SEQUENCE = 447
SCORE_START = 440
BRANCH_R447_FALLBACK = "R447_FIXED_FALLBACK"
BRANCHES = (BRANCH_R447_FALLBACK,)
NEXT_FIXED_FALLBACK_SEQUENCE = 479

O1C0195_SOURCE_COMMIT = "cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb"
O1C0195_DIRECT_PARENT_COMMIT = "30ab5de8d0df8c94c037cb2c64b9e87e772bcd1b"
O1C0195_ANCESTRY = (
    O1C0195_SOURCE_COMMIT,
    O1C0195_DIRECT_PARENT_COMMIT,
    "3d71c6de67e302aebab725d0b042003cf1cff83a",
    "f1b1d847fad129a6404d6c0b86a978afd4bab124",
    "837026a03b6f3935829e8a7c02dc19d8d23c2ce0",
    "c456f107c908e0e30ca0d7b8228d1dea3b9a4df6",
    "df3b53b01059a49c1727c21b04010ef9e4f84e6b",
    "d417fee8fcc56a0c9302b7aa38a429cfa155de12",
    "f24b89f0355fedf2787dd1af166bed26097fac5d",
    "6cc0df476f850b7dae9cb4a8e3d1d9fa452dc308",
    "6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8",
    "c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8",
    "573ad3f0fe312432368151302fd72b977da6e22e",
    "6bb801b9794dcbce534f2d6f66aabf814c784d2a",
    "e0422be2e13782e2c21523e1f862de81fa93fbb9",
    "7fca50f88f43861d4056abb665431d5e96d41a03",
)
O1C0183_SOURCE_COMMIT = O1C0195_ANCESTRY[-1]
O1C0195_ROOT_TREE = "1e24ff9fbd3148a8bf289e739f7627bd739bebf1"
O1C0195_SCRATCH_TREE = "a5fffa4bc217d691d46317d0d3d87971c1ef914a"
O1C0195_CAPSULE_TREE = "1462ed4739862714aedeed821ec06430e3ffe4aa"
O1C0195_CAPSULE_GIT_BLOB = "6ad8a6637b8747b7f2e480f97ceb8172f170b930"
O1C0195_GENERATOR_GIT_BLOB = "42b30d5ce7a7e6e66e7d85edabe8f10f32618b1d"
O1C0195_CAPSULE_BYTES = 19_707
O1C0195_GENERATOR_BYTES = 62_003
O1C0195_CAPSULE_SHA256 = (
    "cb9715cec6a362420c0ddabc5e58ee36bf964eee87b683b09d4ac2baf0f0f5ea"
)
O1C0195_GENERATOR_SHA256 = (
    "bd4f0b68cd3b38b0cd1417481982e15e2f844ff2978ad984298b264421cf90e7"
)
COMMITTED_O1C0195_PINS: dict[str, object] = {
    "source_commit": O1C0195_SOURCE_COMMIT,
    "direct_parent_commit": O1C0195_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0195_ROOT_TREE,
    "scratch_tree": O1C0195_SCRATCH_TREE,
    "capsule_directory_tree": O1C0195_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0195_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0195_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0195_CAPSULE_BYTES,
    "generator_bytes": O1C0195_GENERATOR_BYTES,
    "capsule_sha256": O1C0195_CAPSULE_SHA256,
    "generator_sha256": O1C0195_GENERATOR_SHA256,
}

PARENT_PREAD_FIXTURE: tuple[tuple[str, int, int], ...] = (
    ("LIVE", 301_543, 0),
    ("ACK", 123_044, 0),
    ("LIVE", 314_079, 0),
    ("ACK", 128_180, 0),
    ("LIVE", 351_687, 0),
    ("ACK", 143_588, 0),
    ("LIVE", 389_301, 0),
    ("ACK", 158_996, 0),
    ("LIVE", 401_853, 0),
    ("ACK", 164_132, 0),
    ("LIVE", 452_061, 0),
    ("ACK", 184_676, 0),
    ("LIVE", 502_270, 0),
    ("ACK", 205_220, 0),
    ("LIVE", 552_480, 0),
    ("ACK", 225_764, 0),
    ("LIVE", 602_692, 0),
    ("ACK", 246_308, 0),
    ("LIVE", 640_348, 0),
    ("ACK", 261_716, 0),
    ("LIVE", 652_900, 0),
    ("ACK", 266_852, 0),
)
PARENT_PREAD_CALLS = 22
PARENT_LIVE_PREAD_CALLS = 11
PARENT_ACK_PREAD_CALLS = 11
PARENT_LIVE_PREAD_BYTES = 5_161_214
PARENT_ACK_PREAD_BYTES = 2_108_476
PARENT_TOTAL_PREAD_BYTES = 7_269_690
PARENT_ACK_VALIDATION_OCCURRENCES = 3_288
PARENT_UNIQUE_ACK_SEQUENCES = 416
FINAL_PREAD_CALLS = 24
FINAL_LIVE_PREAD_CALLS = 12
FINAL_ACK_PREAD_CALLS = 12

RETAINED_K_MAXIMUM = 2.4132442581270843
RETAINED_K_MAXIMUM_HEX = "0x1.34e53016f532bp+1"
RETAINED_K_MAXIMUM_SQUARED = Fraction(
    711_774_902_629_044_014_609_981_440,
    122_219_388_791_774_615_347_207_253,
)
CHECKPOINT_SCHEMA = "o1c0166-resident-m238-extended-checkpoint-v1"
CHECKPOINT_ATTEMPT_ID = "O1C-0166"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
LIVE_HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
LIVE_RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
ZERO_RESULT_CORE_MASK_HEX = "0" * 64
BASELINE_P_PER_C = "290717783/4096"
BASELINE_D_PER_C = "128194955/33603594"
BASELINE_W_PER_P = "7747619302067099/16235605074689256"

CHECKPOINT_RAW_PREFIX_BYTES = 806_874
NEW_K_MAXIMUM = 2.463399808900144
NEW_K_MAXIMUM_HEX = "0x1.3b50af5819714p+1"
NEW_K_MAXIMUM_SQUARED = Fraction(
    255_181_887_777_173_288_960,
    42_051_359_329_170_343_059,
)
K_SQUARED_DELTA_FROM_R415 = Fraction(
    772_065_475_875_505_743_970_157_557_760,
    3_156_560_154_325_162_990_572_321_723_231,
)
UNRESOLVED = "__UNOBSERVED_EVENT_EVIDENCE_PIN__"

STABLE_PINS: dict[int, dict[str, Any]] = {
    423: {
        "recorded_at": "2026-07-23T10:25:46+02:00",
        "LIVE": {
            "prefix_bytes": 665_452,
            "prefix_lines": 425,
            "prefix_sha256": (
                "36ec729c1e73293b15bf1c4527239d2ea844c408c1809223aeadf843bcd74a43"
            ),
            "receipt_count": 424,
        },
        "ACK": {
            "prefix_bytes": 271_988,
            "prefix_lines": 424,
            "prefix_sha256": (
                "a624361fd6f5aaae7387e33a44758d624f2caee21bb3a26ae85211951b9b07ec"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 424,
            "projection_bytes": 763_554,
            "projection_sha256": (
                "8b3dd8435c102667bbb704f172624cb3647343a36ce6a97c9d8e12d4cfa1243c"
            ),
            "raw_event_boundary_bytes": 763_570,
        },
        "block": {
            "start": 416,
            "bytes": 12_552,
            "sha256": (
                "c6ca2409648338376e5c94d6ffd864b136d6a036b455c643a83bf7fd941126e8"
            ),
        },
        "ACK_block": {
            "start": 416,
            "bytes": 5_136,
            "sha256": (
                "bd5ada40ca1e0e1735cd1b2c13241d5369fb6bc5944e6d25b1fe53432a646bf8"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "6e38aa22a3401728e638f73550f3498dc0d1af963a76febdc164b6d34df4289a"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "result_core_mask_hex": ZERO_RESULT_CORE_MASK_HEX,
            "observed_selector_generation": 2_121,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "c28da7b1125e4b5cec36d8b1f803a9e076f19f92b469645bbd08a3b6b8318134"
            ),
            "selector_generation": 2_122,
        },
        "score": {
            "start": 416,
            "document_bytes": 1_187,
            "document_sha256": (
                "9643777bb5f1a7195bf033871d6867b87f9275d882364189fa2e536b18f1849a"
            ),
            "propagations_per_conflict": "1978488094713/16781312",
            "decisions_per_conflict": "9257/8192",
            "wall_us_per_propagation": "5080945108290087/27325424390567420",
            "RP": "1978488094713/1191070756951",
            "RD": "525086535680/155534234829",
            "RW": ("20623054546093021965665257551318/52926746361383809643880880828645"),
            "K_squared": "346292486512324297953280/61750759603190539348793",
            "K": 2.3681018782407,
            "K_float_hex": "0x1.2f1df65c51eaep+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "strict_new_K_maximum": False,
            "K_squared_delta_from_r415_maximum": (
                "-244199633133016657977086545920/1131384882045457614269097541021"
            ),
        },
    },
    431: {
        "recorded_at": "2026-07-23T10:36:50+02:00",
        "LIVE": {
            "prefix_bytes": 678_004,
            "prefix_lines": 433,
            "prefix_sha256": (
                "3c7dcabf691da7691a16004ffab6a6094bed90300c04d2c9c95f2b2d31661879"
            ),
            "receipt_count": 432,
        },
        "ACK": {
            "prefix_bytes": 277_124,
            "prefix_lines": 432,
            "prefix_sha256": (
                "cf8827e2b008e5fe8b65a138dab89225b916967ac30a0c795ebe98d3f0fd1eb7"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 432,
            "projection_bytes": 777_986,
            "projection_sha256": (
                "463985e9424bd59692508b9c981077fe8b1a40add5a7745d88129067702dd5bf"
            ),
            "raw_event_boundary_bytes": 778_002,
        },
        "block": {
            "start": 424,
            "bytes": 12_552,
            "sha256": (
                "d36990d814f219e9219541280aa8dd9cad5f7c19c07a9172bb9888a9087f4d99"
            ),
        },
        "ACK_block": {
            "start": 424,
            "bytes": 5_136,
            "sha256": (
                "28290fa27fb4d043c2751df019b83a12da22aed2cc7c047d01c541862e4c6f57"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "3b8025eaac90dc614b0ef7c2d9cc5004798e0258dd883899e34f72c43b2889b7"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "result_core_mask_hex": ZERO_RESULT_CORE_MASK_HEX,
            "observed_selector_generation": 2_129,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "7ec3533260b41f424890af4570c350f76e3cacc373db400ee618091967da1265"
            ),
            "selector_generation": 2_130,
        },
        "score": {
            "start": 424,
            "document_bytes": 1_216,
            "document_sha256": (
                "7a55c58fb61f179a40ecafc579118f78c5851b7830b8875215e6ea8dbd8cf3ff"
            ),
            "propagations_per_conflict": "1837610860580/16793603",
            "decisions_per_conflict": "17557793/16789506",
            "wall_us_per_propagation": "2528720189132511/13613363396711680",
            "RP": "7526854084935680/4882199032742149",
            "RD": "87557154265/24001503031",
            "RW": ("5131912791893621351580191500227/13183894627302142295925414627040"),
            "K_squared": ("59911811294987158760243200/10652737716573268860450329"),
            "K": 2.37151353520703,
            "K_float_hex": "0x1.2f8dc169de262p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "strict_new_K_maximum": False,
            "K_squared_delta_from_r415_maximum": (
                "-159665517139127961167597250093588480/"
                "799641389649113870616065474967409661"
            ),
        },
    },
    439: {
        "recorded_at": "2026-07-23T10:48:13+02:00",
        "LIVE": {
            "prefix_bytes": 690_556,
            "prefix_lines": 441,
            "prefix_sha256": (
                "6b8418176faafcc3f75168e2daecdcfd91f8adb8363e65a4ca0bcc2e1effabec"
            ),
            "receipt_count": 440,
        },
        "ACK": {
            "prefix_bytes": 282_260,
            "prefix_lines": 440,
            "prefix_sha256": (
                "bc4f5236cf7a4d9c290c8a9f1a6f2ad992e40c6834618463ce9557571cfa514f"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 440,
            "projection_bytes": 792_420,
            "projection_sha256": (
                "e8ef83e12bed350ae89288afc4bb9c9c06d7604ff32f57b61f13151bf0aa73a3"
            ),
            "raw_event_boundary_bytes": 792_436,
        },
        "block": {
            "start": 432,
            "bytes": 12_552,
            "sha256": (
                "7bb8591e6fabc4adc1c85c3a70a8c2a9fe09d0b952bc3e8db5f85372e1e7e602"
            ),
        },
        "ACK_block": {
            "start": 432,
            "bytes": 5_136,
            "sha256": (
                "0f16b0fbf4994c978db01c9b793f2c56d7355402278f5149c0510bd52c43460c"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "45be84758f3a0b1696c5e20ebcce82a444e68117da4b8d4d6a25c3f964aadf2a"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "result_core_mask_hex": ZERO_RESULT_CORE_MASK_HEX,
            "observed_selector_generation": 2_137,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "5d9c7a2ab74fbbaf3bd05455859c492ed1c32dc245cf0402c4a7e2d6b3bae308"
            ),
            "selector_generation": 2_138,
        },
        "score": {
            "start": 432,
            "document_bytes": 1_198,
            "document_sha256": (
                "a2f60001e4bf0cc955cbc570a90c8fdb0c4d0a0b45cd35ea027c0be918e8955f"
            ),
            "propagations_per_conflict": "464825869/4096",
            "decisions_per_conflict": "18623223/16789504",
            "wall_us_per_propagation": "84246910427036599/451395137155734682",
            "RP": "464825869/290717783",
            "RD": "1076164854876160/312903612331731",
            "RW": (
                "683899783228043301000700432040172/1748618838743497782281022302713759"
            ),
            "K_squared": "500229263855069959383040/90966644469772296872373",
            "K": 2.34500330904272,
            "K_float_hex": "0x1.2c291184acd57p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "strict_new_K_maximum": False,
            "K_squared_delta_from_r415_maximum": (
                "-2217217503640035182222023157504000/6828356797178757682050789299509257"
            ),
        },
    },
}

R447_EVENT_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T11:00:03+02:00",
    "LIVE": {
        "prefix_bytes": 703_109,
        "prefix_lines": 449,
        "prefix_sha256": (
            "26976f6a0a97c137aac397bcd0997b3d9aa2efee50f7c81cb9d67b437352a8b9"
        ),
        "receipt_count": 448,
    },
    "ACK": {
        "prefix_bytes": 287_396,
        "prefix_lines": 448,
        "prefix_sha256": (
            "812eff3a01734c27afbef07e47f055be76bd3ac4072e37443c7edaf880d10b68"
        ),
    },
    "checkpoint": {
        "attempt_count_covered": 448,
        "projection_bytes": 806_858,
        "projection_sha256": (
            "af95b6d184497f01d1c1c57ed59cc30b32794b87dfb800cc9198c13cfb0cfec2"
        ),
        "raw_event_boundary_bytes": CHECKPOINT_RAW_PREFIX_BYTES,
    },
    "block": {
        "start": SCORE_START,
        "bytes": 12_553,
        "sha256": ("7bf77cb3b19ecc86a18cd588720d11939ed85e8453cca94f0b8f2aeb1ec4b65f"),
    },
    "ACK_block": {
        "start": SCORE_START,
        "bytes": 5_136,
        "sha256": ("c8e04767572be123310691b15945b8daeec99b80cd7d2f8691d9a6302d85edbe"),
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "4bd35326d57961c1ab063b360d40a58f92809b49c266a9874581e0b2f3b9ee71"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "result_core_mask_hex": ZERO_RESULT_CORE_MASK_HEX,
        "observed_selector_generation": 2_145,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "28c90606e22c006284ad3142c712058eb5ed13836b9dda31ea2e564bbeabfccc"
        ),
        "selector_generation": 2_146,
    },
    "score": {
        "start": SCORE_START,
        "document_bytes": 1_160,
        "document_sha256": (
            "51e7102013b7c5880b1c0959a817c2b0ff4931c9a0a491e2cf67a928d8011986"
        ),
        "propagations_per_conflict": "971961269/8192",
        "decisions_per_conflict": "8609/8192",
        "wall_us_per_propagation": "979878747414715/5316971734010236",
        "RP": "971961269/581435566",
        "RD": "525086535680/144646670373",
        "RW": ("3977231091026624635547996700510/10298468208740719446388906206341"),
        "K_squared": str(NEW_K_MAXIMUM_SQUARED),
        "K": NEW_K_MAXIMUM,
        "K_float_hex": NEW_K_MAXIMUM_HEX,
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "strict_new_K_maximum": True,
        "K_squared_delta_from_r415_maximum": str(K_SQUARED_DELTA_FROM_R415),
    },
}

BRANCH_SPECS: dict[str, dict[str, object]] = {
    BRANCH_R447_FALLBACK: {
        "event_horizon": EVENT_SEQUENCE,
        "score_start": SCORE_START,
        "stable_horizons": (423, 431, 439),
        "expected_score_starts": (416, 424, 432, SCORE_START),
        "current_ACK_validation_occurrences": 448,
        "unique_ACK_sequences": 448,
        "full_ACK_validation_occurrences": 3_736,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
    },
}


class ScaffoldError(RuntimeError):
    """Fail-closed scaffold error."""


class UnresolvedEvidencePins(ScaffoldError):
    """The selected natural event has not been pinned."""


class ImplementationDefect(ScaffoldError):
    """A branch or arithmetic invariant differs."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def git_object_oid(kind: str, payload: bytes) -> str:
    header = f"{kind} {len(payload)}\0".encode()
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def git_blob_oid(payload: bytes) -> str:
    return git_object_oid("blob", payload)


def canonical_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    ordered = sorted(values)
    if not ordered:
        raise ScaffoldError("cannot take median of an empty sequence")
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def receipt_fraction(
    receipt: Mapping[str, Any], numerator: str, denominator: str
) -> Fraction:
    denominator_value = integer(receipt.get(denominator), denominator)
    if denominator_value == 0:
        raise ScaffoldError(f"{denominator} is zero")
    return Fraction(integer(receipt.get(numerator), numerator), denominator_value)


def raw_window_medians(
    receipts: Sequence[Mapping[str, Any]], start: int
) -> tuple[Fraction, Fraction, Fraction]:
    window = receipts[start : start + 8]
    if len(window) != 8:
        raise ScaffoldError(f"window {start}..{start + 7} is incomplete")
    propagations = median_fraction(
        [
            receipt_fraction(receipt, "delta_propagations", "delta_conflicts")
            for receipt in window
        ]
    )
    decisions = median_fraction(
        [
            receipt_fraction(receipt, "delta_decisions", "delta_conflicts")
            for receipt in window
        ]
    )
    wall = median_fraction(
        [
            receipt_fraction(receipt, "wall_microseconds", "delta_propagations")
            for receipt in window
        ]
    )
    if propagations <= 0 or decisions <= 0 or wall <= 0:
        raise ScaffoldError(f"window {start} has a non-positive score component")
    return propagations, decisions, wall


def score_document(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> tuple[dict[str, object], dict[str, Any]]:
    propagations, decisions, wall = raw_window_medians(receipts, start)
    baseline_propagations, baseline_decisions, baseline_wall = baseline
    rp = propagations / baseline_propagations
    rd = baseline_decisions / decisions
    rw = wall / baseline_wall
    structural_squared = rp * rd
    score_squared = structural_squared / max(Fraction(1), rw) ** 2
    structural_score = math.sqrt(float(structural_squared))
    k = math.sqrt(float(score_squared))
    guards = [
        score_squared >= Fraction(7, 4) ** 2,
        rp >= Fraction(3, 2),
        rd >= Fraction(2),
        rw <= Fraction(5, 4),
    ]
    qualifies = all(guards)
    structural_green = (
        structural_squared >= Fraction(7, 4) ** 2
        and rp >= Fraction(3, 2)
        and rd >= Fraction(2)
    )
    routing_state = (
        "GREEN"
        if qualifies
        else "STRUCTURAL_GREEN_COST_CONTENDED"
        if structural_green
        else "NOT_GREEN"
    )
    end = start + 7
    document = {
        "sequence_start": start,
        "sequence_end": end,
        "selector_generation_end": integer(
            receipts[end].get("observed_selector_generation"),
            f"window {start} selector generation",
        ),
        "medians": {
            "propagations_per_conflict": fraction_document(propagations),
            "decisions_per_conflict": fraction_document(decisions),
            "wall_microseconds_per_propagation": fraction_document(wall),
        },
        "relative": {
            "RP": fraction_document(rp),
            "RD": fraction_document(rd),
            "RW": fraction_document(rw),
            "structural_score_squared": fraction_document(structural_squared),
            "structural_score": structural_score,
            "structural_score_float_hex": structural_score.hex(),
            "K_squared": fraction_document(score_squared),
            "K": k,
            "K_float_hex": k.hex(),
        },
        "thresholds": {
            "K_at_least_1_75": guards[0],
            "RP_at_least_1_5": guards[1],
            "RD_at_least_2": guards[2],
            "RW_at_most_1_25": guards[3],
        },
        "structural_green": structural_green,
        "routing_state": routing_state,
        "qualifies": qualifies,
    }
    return document, {
        "propagations_per_conflict": propagations,
        "decisions_per_conflict": decisions,
        "wall_us_per_propagation": wall,
        "RP": rp,
        "RD": rd,
        "RW": rw,
        "K_squared": score_squared,
        "K": k,
        "K_float_hex": k.hex(),
        "guards": guards,
        "qualifies": qualifies,
        "routing_state": routing_state,
    }


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate object key {key!r}")
        value[key] = item
    return value


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            payload,
            object_pairs_hook=unique_json_object,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ValueError(f"non-finite {token}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ScaffoldError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict):
        raise ScaffoldError(f"{label} is not a JSON object")
    return cast(dict[str, Any], value)


def mapping(value: object, label: str) -> Mapping[Any, Any]:
    if not isinstance(value, Mapping):
        raise ScaffoldError(f"{label} is not a mapping")
    return cast(Mapping[Any, Any], value)


def integer(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ScaffoldError(f"{label} is not an integer")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ScaffoldError(f"{label} is not a string")
    return value


def boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise ScaffoldError(f"{label} is not a boolean")
    return value


def branch_spec(branch: str) -> Mapping[str, object]:
    if branch not in BRANCHES:
        raise ScaffoldError(f"unsupported branch {branch!r}")
    return BRANCH_SPECS[branch]


def _open_regular(path: Path, label: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ScaffoldError(f"{label} cannot be opened safely") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ScaffoldError(f"{label} is not a regular file")
        return descriptor, metadata
    except BaseException:
        os.close(descriptor)
        raise


def regular_bytes(path: Path, label: str, *, require_0444: bool) -> bytes:
    descriptor, metadata = _open_regular(path, label)
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        payload = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(payload) != metadata.st_size:
        raise ScaffoldError(f"{label} changed during read")
    if require_0444 and stat.S_IMODE(metadata.st_mode) != 0o444:
        raise ScaffoldError(f"{label} mode is not 0444")
    return payload


def pread_exact(path: Path, size: int, label: str) -> bytes:
    descriptor, metadata = _open_regular(path, label)
    try:
        if metadata.st_size < size:
            raise ScaffoldError(f"{label} is shorter than pinned prefix")
        payload = os.pread(descriptor, size, 0)
    finally:
        os.close(descriptor)
    if len(payload) != size:
        raise ScaffoldError(f"{label} short pread")
    return payload


def unresolved_paths(value: object, prefix: str) -> tuple[str, ...]:
    if value == UNRESOLVED:
        return (prefix,)
    if isinstance(value, Mapping):
        paths: list[str] = []
        for key, item in value.items():
            paths.extend(unresolved_paths(item, f"{prefix}.{key}"))
        return tuple(paths)
    return ()


def required_pin_documents(branch: str) -> tuple[tuple[str, Mapping[str, Any]], ...]:
    spec = branch_spec(branch)
    stable = tuple(
        (f"STABLE_PINS.{horizon}", STABLE_PINS[horizon])
        for horizon in cast(tuple[int, ...], spec["stable_horizons"])
    )
    return (*stable, ("R447_EVENT_PINS", R447_EVENT_PINS))


def unresolved_branch_pins(branch: str) -> tuple[str, ...]:
    paths: list[str] = []
    for prefix, document in required_pin_documents(branch):
        paths.extend(unresolved_paths(document, prefix))
    return tuple(paths)


def require_branch_pins(branch: str) -> None:
    unresolved = unresolved_branch_pins(branch)
    if unresolved:
        raise UnresolvedEvidencePins(
            f"{branch} has {len(unresolved)} unresolved evidence pins; "
            f"first={unresolved[0]}"
        )


def read_git_objects(oids: Sequence[str]) -> dict[str, tuple[str, bytes]]:
    request = b"".join(f"{oid}\n".encode() for oid in oids)
    try:
        completed = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=ROOT,
            input=request,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ScaffoldError("O1C-0195 git object validation failed") from error
    if completed.returncode != 0 or completed.stderr:
        raise ScaffoldError("O1C-0195 git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise ScaffoldError("O1C-0195 git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise ScaffoldError("O1C-0195 git object is missing or malformed")
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise ScaffoldError("O1C-0195 git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise ScaffoldError("O1C-0195 git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise ScaffoldError("O1C-0195 git object identity differs")
        result[expected_oid] = (kind, payload)
    if cursor != len(output):
        raise ScaffoldError("O1C-0195 git batch has trailing output")
    return result


def parse_commit(payload: bytes, label: str) -> tuple[str, tuple[str, ...]]:
    header = payload.split(b"\n\n", 1)[0].splitlines()
    try:
        trees = [
            line[5:].decode("ascii") for line in header if line.startswith(b"tree ")
        ]
        parents = tuple(
            line[7:].decode("ascii") for line in header if line.startswith(b"parent ")
        )
    except UnicodeError as error:
        raise ScaffoldError(f"{label} has invalid headers") from error
    if len(trees) != 1:
        raise ScaffoldError(f"{label} commit tree header differs")
    return trees[0], parents


def parse_tree(payload: bytes, label: str) -> dict[str, tuple[str, str]]:
    cursor = 0
    result: dict[str, tuple[str, str]] = {}
    while cursor < len(payload):
        space = payload.find(b" ", cursor)
        nul = payload.find(b"\0", space + 1)
        if space < 0 or nul < 0 or nul + 21 > len(payload):
            raise ScaffoldError(f"{label} is a malformed tree")
        try:
            mode = payload[cursor:space].decode("ascii")
            name = payload[space + 1 : nul].decode("utf-8")
        except UnicodeError as error:
            raise ScaffoldError(f"{label} has an invalid tree entry") from error
        oid = payload[nul + 1 : nul + 21].hex()
        if name in result:
            raise ScaffoldError(f"{label} has a duplicate tree entry")
        result[name] = (mode, oid)
        cursor = nul + 21
    return result


def validate_parent_git_identity(
    capsule_payload: bytes, generator_payload: bytes
) -> dict[str, object]:
    requested = (
        *O1C0195_ANCESTRY,
        O1C0195_ROOT_TREE,
        O1C0195_SCRATCH_TREE,
        O1C0195_CAPSULE_TREE,
        O1C0195_CAPSULE_GIT_BLOB,
        O1C0195_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    source_kind, source_payload = objects[O1C0195_SOURCE_COMMIT]
    if source_kind != "commit" or parse_commit(source_payload, "O1C-0195 commit") != (
        O1C0195_ROOT_TREE,
        (O1C0195_DIRECT_PARENT_COMMIT,),
    ):
        raise ScaffoldError("O1C-0195 source commit identity differs")
    for current, expected_parent in zip(
        O1C0195_ANCESTRY[:-1], O1C0195_ANCESTRY[1:], strict=True
    ):
        kind, payload = objects[current]
        if kind != "commit":
            raise ScaffoldError("O1C-0195 ancestry member is not a commit")
        _, parents = parse_commit(payload, current)
        if parents != (expected_parent,):
            raise ScaffoldError("O1C-0195 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise ScaffoldError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0195_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0195_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0195_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0195 root tree").get("scratch")
        != ("40000", O1C0195_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0195 scratch tree").get(O1C0195_DIR.name)
        != ("40000", O1C0195_CAPSULE_TREE)
    ):
        raise ScaffoldError("O1C-0195 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0195 capsule tree")
    if (
        entries.get(O1C0195_CAPSULE.name) != ("100644", O1C0195_CAPSULE_GIT_BLOB)
        or entries.get(O1C0195_GENERATOR.name) != ("100644", O1C0195_GENERATOR_GIT_BLOB)
        or objects[O1C0195_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0195_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0195_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0195_GENERATOR_GIT_BLOB
    ):
        raise ScaffoldError("O1C-0195 committed blob identity differs")
    return {
        "source_commit": O1C0195_SOURCE_COMMIT,
        "direct_parent_commit": O1C0195_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0195_ANCESTRY),
        "root_tree": O1C0195_ROOT_TREE,
        "scratch_tree": O1C0195_SCRATCH_TREE,
        "capsule_directory_tree": O1C0195_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0195_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0195_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, dict[str, object]
]:
    capsule_payload = regular_bytes(
        O1C0195_CAPSULE,
        "O1C-0195 capsule",
        require_0444=True,
    )
    generator_payload = regular_bytes(
        O1C0195_GENERATOR,
        "O1C-0195 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0195_CAPSULE_BYTES
        or len(generator_payload) != O1C0195_GENERATOR_BYTES
        or sha256_bytes(capsule_payload) != O1C0195_CAPSULE_SHA256
        or sha256_bytes(generator_payload) != O1C0195_GENERATOR_SHA256
    ):
        raise ScaffoldError("O1C-0195 local artifact identity differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0195 capsule")
    source = mapping(capsule.get("source"), "O1C-0195 source")
    prefix = mapping(source.get("prefix"), "O1C-0195 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0195 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0195 policy")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0195 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0195 claims")
    decision = mapping(capsule.get("decision"), "O1C-0195 decision")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0195 trajectory")
    expected_prefix = {
        "bytes": 652_900,
        "lines": 417,
        "sha256": "e6697cbe4c14bc07b3aa68ac076ee18cc0b99cc388159f97531ee1e5e91c5e39",
    }
    if (
        capsule.get("schema") != "o1c0195-o1c0166-seq415-fallback-kmax-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0195"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R415_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT"
        or prefix != expected_prefix
        or capsule.get("ACK_prefix_sha256")
        != "d8dbb103e4d02cbbeaa987396b33e8b40c9b9ab0177bc4f9e13df7bf4bee810d"
        or generator.get("sha256") != O1C0195_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 447
        or resources.get("full_regeneration_pread_calls") != PARENT_PREAD_CALLS
        or resources.get("full_regeneration_LIVE_bytes") != PARENT_LIVE_PREAD_BYTES
        or resources.get("full_regeneration_ACK_bytes") != PARENT_ACK_PREAD_BYTES
        or resources.get("full_regeneration_combined_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered") != PARENT_UNIQUE_ACK_SEQUENCES
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != PARENT_ACK_VALIDATION_OCCURRENCES
        or decision.get("fixed_fallback_and_new_K_are_coevents") is not True
        or decision.get("fixed_fallback_is_sole_sealing_trigger") is not False
        or decision.get("new_K_maximum_is_sole_sealing_trigger") is not False
        or decision.get("process_action_authorized") is not False
        or decision.get("stop_authorized") is not False
        or decision.get("switch_authorized") is not False
        or trajectory.get("resulting_pinned_K_maximum") != RETAINED_K_MAXIMUM
        or trajectory.get("new_K_maximum_at_r415_float_hex") != RETAINED_K_MAXIMUM_HEX
        or mapping(
            trajectory.get("new_K_maximum_at_r415_squared"),
            "O1C-0195 K squared",
        ).get("fraction")
        != str(RETAINED_K_MAXIMUM_SQUARED)
    ):
        raise ScaffoldError("O1C-0195 pinned capsule contract differs")
    return capsule, capsule_payload, generator_payload, identity


def validate_bounded_prefix(
    payload: bytes,
    pins: Mapping[str, Any],
    label: str,
    *,
    expected_lines: int | None = None,
) -> None:
    pinned_bytes = integer(pins.get("prefix_bytes"), f"{label} bytes")
    pinned_lines = integer(pins.get("prefix_lines"), f"{label} lines")
    pinned_sha256 = string(pins.get("prefix_sha256"), f"{label} SHA")
    if expected_lines is not None:
        expected = integer(expected_lines, f"{label} expected lines")
        if expected != pinned_lines:
            raise ScaffoldError(f"{label} line horizon differs")
    if (
        len(payload) != pinned_bytes
        or not payload.endswith(b"\n")
        or payload.count(b"\n") != pinned_lines
        or sha256_bytes(payload) != pinned_sha256
    ):
        raise ScaffoldError(f"{label} bounded prefix differs")


def validate_attempts(attempts: Sequence[object], attempt_count: int) -> None:
    count = integer(attempt_count, "attempt count")
    if count < 1 or len(attempts) != count:
        raise ScaffoldError("checkpoint attempt horizon differs")
    for sequence, attempt_value in enumerate(attempts):
        attempt = mapping(attempt_value, f"checkpoint attempt {sequence}")
        if (
            integer(attempt.get("attempt_index"), f"attempt {sequence} index")
            != sequence
            or integer(attempt.get("status"), f"attempt {sequence} status") != 0
            or integer(attempt.get("native_pid"), f"attempt {sequence} native PID")
            != NATIVE_PID
            or boolean(
                attempt.get("same_native_pid"),
                f"attempt {sequence} same native PID",
            )
            is not True
        ):
            raise ScaffoldError(f"checkpoint attempt {sequence} differs")


def checkpoint_projection(
    checkpoint: Mapping[str, Any], attempt_count: int
) -> tuple[list[Any], bytes]:
    count = integer(attempt_count, "attempt count")
    attempts_value = checkpoint.get("attempts")
    if (
        count < 1
        or checkpoint.get("schema") != CHECKPOINT_SCHEMA
        or checkpoint.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or boolean(checkpoint.get("single_native_pid"), "checkpoint single PID")
        is not True
        or boolean(
            checkpoint.get("same_solver_instance"),
            "checkpoint same solver instance",
        )
        is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or not isinstance(attempts_value, list)
        or len(attempts_value) < count
    ):
        raise ScaffoldError("O1C-0166 checkpoint identity or horizon differs")
    attempts = attempts_value[:count]
    validate_attempts(attempts, count)
    projection = {
        key: checkpoint[key]
        for key in (
            "schema",
            "attempt_id",
            "native_pid",
            "single_native_pid",
            "same_solver_instance",
            "active_generation",
        )
    }
    projection["attempts"] = attempts
    return attempts, canonical_bytes(projection).removesuffix(b"\n")


def validate_raw_attempt_boundary(
    raw: bytes,
    checkpoint: Mapping[str, Any],
    attempt_count: int,
    boundary_bytes: int,
) -> None:
    count = integer(attempt_count, "raw boundary attempt count")
    boundary = integer(boundary_bytes, "raw boundary bytes")
    attempts_value = checkpoint.get("attempts")
    covered_attempts, _ = checkpoint_projection(checkpoint, count)
    if (
        boundary < 1
        or not isinstance(attempts_value, list)
        or raw != canonical_bytes(checkpoint)
    ):
        raise ScaffoldError("checkpoint raw attempt boundary differs")
    attempt_raw = canonical_bytes(covered_attempts[-1]).removesuffix(b"\n")
    offset = raw.find(attempt_raw)
    expected_delimiter = b"," if len(attempts_value) > count else b"]"
    if (
        raw.count(attempt_raw) != 1
        or offset < 0
        or offset + len(attempt_raw) != boundary
        or raw[boundary : boundary + 1] != expected_delimiter
    ):
        raise ScaffoldError("checkpoint raw attempt boundary differs")


def checkpoint_from_bounded_prefix(
    raw_prefix: bytes,
) -> tuple[dict[str, Any], list[Any]]:
    if len(raw_prefix) != CHECKPOINT_RAW_PREFIX_BYTES or not raw_prefix.endswith(b"}"):
        raise ScaffoldError("checkpoint r447 bounded raw prefix differs")
    partial = strict_json(raw_prefix + b"]}\n", "checkpoint bounded r447 prefix")
    attempts_value = partial.get("attempts")
    if (
        canonical_bytes(partial) != raw_prefix + b"]}\n"
        or partial.get("O1C0162_in_memory_state_retained") is not False
        or integer(partial.get("active_generation"), "checkpoint generation") != 0
        or integer(partial.get("attempt_count"), "checkpoint attempt count") < 448
        or partial.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or not isinstance(attempts_value, list)
        or len(attempts_value) != 448
    ):
        raise ScaffoldError("checkpoint bounded prefix identity differs")
    checkpoint = {
        **partial,
        "schema": CHECKPOINT_SCHEMA,
        "native_pid": NATIVE_PID,
        "single_native_pid": True,
        "same_solver_instance": True,
    }
    attempts = cast(list[Any], attempts_value)
    validate_attempts(attempts, 448)
    return checkpoint, attempts


def validate_bounded_raw_attempt_boundary(
    raw_prefix: bytes,
    attempts: Sequence[object],
    attempt_count: int,
    boundary_bytes: int,
) -> None:
    count = integer(attempt_count, "bounded raw attempt count")
    boundary = integer(boundary_bytes, "bounded raw boundary bytes")
    if count < 1 or len(attempts) < count:
        raise ScaffoldError("bounded checkpoint attempt horizon differs")
    validate_attempts(attempts[:count], count)
    attempt_raw = canonical_bytes(attempts[count - 1]).removesuffix(b"\n")
    offset = raw_prefix.find(attempt_raw)
    if (
        raw_prefix.count(attempt_raw) != 1
        or offset < 0
        or offset + len(attempt_raw) != boundary
    ):
        raise ScaffoldError("checkpoint bounded raw attempt boundary differs")
    if count < len(attempts):
        if raw_prefix[boundary : boundary + 1] != b",":
            raise ScaffoldError("checkpoint bounded raw delimiter differs")
    elif boundary != len(raw_prefix):
        raise ScaffoldError("checkpoint final bounded raw boundary differs")


def validate_score_pins(
    start: int,
    document: Mapping[str, Any],
    exact: Mapping[str, Any],
    pins: Mapping[str, Any],
) -> Fraction:
    fields = (
        "propagations_per_conflict",
        "decisions_per_conflict",
        "wall_us_per_propagation",
        "RP",
        "RD",
        "RW",
        "K_squared",
    )
    score_squared = exact.get("K_squared")
    if not isinstance(score_squared, Fraction):
        raise ImplementationDefect(f"block {start} score is not exact")
    expected_new = boolean(
        pins.get("strict_new_K_maximum"),
        f"score {start} strict-new flag",
    )
    expected_delta = Fraction(
        string(
            pins.get("K_squared_delta_from_r415_maximum"),
            f"score {start} r415 delta",
        )
    )
    if (
        integer(pins.get("start"), f"score {start} start") != start
        or len(canonical_bytes(document))
        != integer(pins.get("document_bytes"), f"score {start} document bytes")
        or sha256_bytes(canonical_bytes(document))
        != string(pins.get("document_sha256"), f"score {start} document SHA")
        or any(
            str(exact.get(field)) != string(pins.get(field), f"score {start} {field}")
            for field in fields
        )
        or exact.get("K") != pins.get("K")
        or exact.get("K_float_hex") != pins.get("K_float_hex")
        or exact.get("guards") != pins.get("guards")
        or exact.get("qualifies") != pins.get("qualifies")
        or exact.get("routing_state") != pins.get("routing_state")
        or (score_squared > RETAINED_K_MAXIMUM_SQUARED) is not expected_new
        or score_squared - RETAINED_K_MAXIMUM_SQUARED != expected_delta
    ):
        raise ImplementationDefect(f"block {start}..{start + 7} score differs")
    return score_squared


def validate_snapshot(
    *,
    horizon: int,
    pins: Mapping[str, Any],
    live_lines: Sequence[bytes],
    receipt_lines: Sequence[bytes],
    receipts: Sequence[Mapping[str, Any]],
    ack_lines: Sequence[bytes],
    acknowledgements: Sequence[Mapping[str, Any]],
    checkpoint: Mapping[str, Any],
    attempts: Sequence[object],
    checkpoint_raw_prefix: bytes,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> dict[str, object]:
    count = horizon + 1
    live_pin = mapping(pins.get("LIVE"), f"r{horizon} LIVE pins")
    ack_pin = mapping(pins.get("ACK"), f"r{horizon} ACK pins")
    checkpoint_pin = mapping(
        pins.get("checkpoint"),
        f"r{horizon} checkpoint pins",
    )
    block_pin = mapping(pins.get("block"), f"r{horizon} block pins")
    ack_block_pin = mapping(pins.get("ACK_block"), f"r{horizon} ACK block pins")
    receipt_pin = mapping(pins.get("receipt"), f"r{horizon} receipt pins")
    ack_boundary_pin = mapping(
        pins.get("ACK_boundary"),
        f"r{horizon} ACK boundary pins",
    )
    score_pin = mapping(pins.get("score"), f"r{horizon} score pins")

    live_prefix = b"".join(live_lines[: count + 1])
    ack_prefix = b"".join(ack_lines[:count])
    validate_bounded_prefix(
        live_prefix,
        live_pin,
        f"r{horizon} LIVE",
        expected_lines=count + 1,
    )
    validate_bounded_prefix(
        ack_prefix,
        ack_pin,
        f"r{horizon} ACK",
        expected_lines=count,
    )
    if integer(live_pin.get("receipt_count"), f"r{horizon} receipt count") != count:
        raise ScaffoldError(f"r{horizon} LIVE receipt count differs")

    block_start = integer(block_pin.get("start"), f"r{horizon} block start")
    ack_block_start = integer(
        ack_block_pin.get("start"),
        f"r{horizon} ACK block start",
    )
    if block_start != horizon - 7 or ack_block_start != block_start:
        raise ScaffoldError(f"r{horizon} block chronology differs")
    block = b"".join(receipt_lines[block_start : block_start + 8])
    ack_block = b"".join(ack_lines[ack_block_start : ack_block_start + 8])
    if (
        len(block) != integer(block_pin.get("bytes"), f"r{horizon} block bytes")
        or sha256_bytes(block)
        != string(block_pin.get("sha256"), f"r{horizon} block SHA")
        or len(ack_block)
        != integer(ack_block_pin.get("bytes"), f"r{horizon} ACK block bytes")
        or sha256_bytes(ack_block)
        != string(ack_block_pin.get("sha256"), f"r{horizon} ACK block SHA")
    ):
        raise ScaffoldError(f"r{horizon} LIVE/ACK block differs")

    score_value, score_exact = score_document(receipts, block_start, baseline)
    score_squared = validate_score_pins(
        block_start,
        score_value,
        score_exact,
        score_pin,
    )

    covered, projection = checkpoint_projection(checkpoint, count)
    if (
        integer(
            checkpoint_pin.get("attempt_count_covered"),
            f"r{horizon} checkpoint attempts",
        )
        != count
        or len(projection)
        != integer(
            checkpoint_pin.get("projection_bytes"),
            f"r{horizon} checkpoint projection bytes",
        )
        or sha256_bytes(projection)
        != string(
            checkpoint_pin.get("projection_sha256"),
            f"r{horizon} checkpoint projection SHA",
        )
    ):
        raise ScaffoldError(f"r{horizon} checkpoint projection differs")
    raw_boundary = integer(
        checkpoint_pin.get("raw_event_boundary_bytes"),
        f"r{horizon} checkpoint raw boundary",
    )
    validate_bounded_raw_attempt_boundary(
        checkpoint_raw_prefix,
        attempts,
        count,
        raw_boundary,
    )
    if covered[-1] != attempts[count - 1]:
        raise ImplementationDefect(f"r{horizon} checkpoint slice differs")

    receipt = receipts[horizon]
    acknowledgement = acknowledgements[horizon]
    if (
        len(receipt_lines[horizon])
        != integer(receipt_pin.get("line_bytes"), f"receipt {horizon} bytes")
        or sha256_bytes(receipt_lines[horizon])
        != string(receipt_pin.get("line_sha256"), f"receipt {horizon} SHA")
        or any(
            receipt.get(field) != receipt_pin.get(field)
            for field in (
                "status",
                "native_pid",
                "adopted_core",
                "result_core_width",
                "result_core_mask_hex",
                "observed_selector_generation",
                "key_model_hex",
            )
        )
        or len(ack_lines[horizon])
        != integer(
            ack_boundary_pin.get("line_bytes"),
            f"ACK {horizon} bytes",
        )
        or sha256_bytes(ack_lines[horizon])
        != string(
            ack_boundary_pin.get("line_sha256"),
            f"ACK {horizon} SHA",
        )
        or acknowledgement.get("selector_generation")
        != ack_boundary_pin.get("selector_generation")
        or acknowledgement.get("recorded_at") != pins.get("recorded_at")
    ):
        raise ScaffoldError(f"r{horizon} receipt or ACK boundary differs")
    return {
        "horizon": horizon,
        "recorded_at": pins["recorded_at"],
        "LIVE_prefix": {
            "bytes": len(live_prefix),
            "lines": live_prefix.count(b"\n"),
            "sha256": sha256_bytes(live_prefix),
        },
        "ACK_prefix": {
            "bytes": len(ack_prefix),
            "lines": ack_prefix.count(b"\n"),
            "sha256": sha256_bytes(ack_prefix),
        },
        "checkpoint_projection": {
            "attempts": count,
            "bytes": len(projection),
            "sha256": sha256_bytes(projection),
            "raw_event_boundary_bytes": raw_boundary,
        },
        "block": {"bytes": len(block), "sha256": sha256_bytes(block)},
        "ACK_block": {
            "bytes": len(ack_block),
            "sha256": sha256_bytes(ack_block),
        },
        "receipt": dict(receipt_pin),
        "ACK_selector_generation": acknowledgement["selector_generation"],
        "score_document": score_value,
        "score_squared": score_squared,
    }


def validate_natural_r447_sources() -> dict[str, object]:
    require_branch_pins(BRANCH_R447_FALLBACK)
    live_pin = mapping(R447_EVENT_PINS.get("LIVE"), "r447 LIVE pins")
    ack_pin = mapping(R447_EVENT_PINS.get("ACK"), "r447 ACK pins")
    live_raw = pread_exact(
        LIVE,
        integer(live_pin.get("prefix_bytes"), "r447 LIVE bytes"),
        "O1C-0166 LIVE header+r0..447",
    )
    ack_raw = pread_exact(
        ACKS,
        integer(ack_pin.get("prefix_bytes"), "r447 ACK bytes"),
        "O1C-0166 ACK0..447",
    )
    checkpoint_raw = pread_exact(
        CHECKPOINT,
        CHECKPOINT_RAW_PREFIX_BYTES,
        "O1C-0166 checkpoint through attempt447",
    )
    validate_bounded_prefix(
        live_raw,
        live_pin,
        "r447 LIVE",
        expected_lines=449,
    )
    validate_bounded_prefix(
        ack_raw,
        ack_pin,
        "r447 ACK",
        expected_lines=448,
    )
    live_lines = tuple(live_raw.splitlines(keepends=True))
    ack_lines = tuple(ack_raw.splitlines(keepends=True))
    header = strict_json(live_lines[0], "O1C-0166 LIVE header")
    receipt_lines = live_lines[1:]
    receipts = tuple(
        strict_json(line, f"O1C-0166 receipt {sequence}")
        for sequence, line in enumerate(receipt_lines)
    )
    acknowledgements = tuple(
        strict_json(line, f"O1C-0166 ACK {sequence}")
        for sequence, line in enumerate(ack_lines)
    )
    if (
        len(live_lines) != 449
        or len(receipts) != 448
        or len(acknowledgements) != 448
        or header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE header native PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE header query limit") != 512
    ):
        raise ScaffoldError("O1C-0166 r447 LIVE/ACK framing differs")
    for sequence, receipt in enumerate(receipts):
        expected_previous: int | None = sequence - 1 if sequence else None
        if (
            receipt.get("schema") != LIVE_RECEIPT_SCHEMA
            or integer(receipt.get("command_sequence"), f"receipt {sequence} sequence")
            != sequence
            or receipt.get("previous_receipt_sequence") != expected_previous
            or integer(receipt.get("native_pid"), f"receipt {sequence} native PID")
            != NATIVE_PID
            or integer(receipt.get("status"), f"receipt {sequence} status") != 0
            or receipt.get("adopted_core") is not False
            or integer(
                receipt.get("result_core_width"),
                f"receipt {sequence} core width",
            )
            != 0
            or receipt.get("result_core_mask_hex") != ZERO_RESULT_CORE_MASK_HEX
            or receipt.get("key_model_hex") is not None
            or integer(
                receipt.get("active_generation_before"),
                f"receipt {sequence} generation before",
            )
            != 0
            or integer(
                receipt.get("active_generation_after"),
                f"receipt {sequence} generation after",
            )
            != 0
            or receipt.get("expected_selector_order_sha256") != SELECTOR_ORDER_SHA256
            or receipt.get("observed_selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise ScaffoldError(f"O1C-0166 receipt {sequence} differs")
    for sequence, (acknowledgement, receipt) in enumerate(
        zip(acknowledgements, receipts, strict=True)
    ):
        controller = mapping(
            acknowledgement.get("controller_ack"),
            f"ACK {sequence} controller",
        )
        observed = integer(
            receipt.get("observed_selector_generation"),
            f"receipt {sequence} selector generation",
        )
        generation = integer(
            acknowledgement.get("selector_generation"),
            f"ACK {sequence} selector generation",
        )
        if (
            acknowledgement.get("schema") != ACK_SCHEMA
            or integer(
                acknowledgement.get("receipt_sequence"),
                f"ACK {sequence} receipt sequence",
            )
            != sequence
            or acknowledgement.get("receipt_ingested") is not True
            or acknowledgement.get("receipt_fsynced_before_ingest") is not True
            or acknowledgement.get("metadata_fsynced_before_ACK") is not True
            or acknowledgement.get("ACK_fsynced_before_next_command") is not True
            or acknowledgement.get("order_changed") is not False
            or acknowledgement.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
            or generation != observed + 1
            or integer(
                controller.get("receipt_sequence"),
                f"ACK {sequence} controller receipt",
            )
            != sequence
            or controller.get("receipt_ingested") is not True
            or controller.get("order_changed") is not False
            or integer(
                controller.get("previous_selector_generation"),
                f"ACK {sequence} controller previous generation",
            )
            != observed
            or integer(
                controller.get("selector_generation"),
                f"ACK {sequence} controller generation",
            )
            != generation
            or controller.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise ScaffoldError(f"O1C-0166 ACK {sequence} differs")

    checkpoint, attempts = checkpoint_from_bounded_prefix(checkpoint_raw)
    for sequence, (attempt_value, acknowledgement, receipt_line) in enumerate(
        zip(attempts, acknowledgements, receipt_lines, strict=True)
    ):
        attempt = mapping(attempt_value, f"checkpoint attempt {sequence}")
        if (
            attempt.get("receipt_sha256") != sha256_bytes(receipt_line)
            or attempt.get("selector_ACK") != acknowledgement
        ):
            raise ScaffoldError(f"checkpoint attempt {sequence} linkage differs")

    parent_live = b"".join(live_lines[:417])
    parent_ack = b"".join(ack_lines[:416])
    if (
        len(parent_live) != 652_900
        or sha256_bytes(parent_live)
        != "e6697cbe4c14bc07b3aa68ac076ee18cc0b99cc388159f97531ee1e5e91c5e39"
        or len(parent_ack) != 266_852
        or sha256_bytes(parent_ack)
        != "d8dbb103e4d02cbbeaa987396b33e8b40c9b9ab0177bc4f9e13df7bf4bee810d"
    ):
        raise ScaffoldError("nested committed O1C-0195 prefixes differ")

    baseline = raw_window_medians(receipts, 0)
    if tuple(str(value) for value in baseline) != (
        BASELINE_P_PER_C,
        BASELINE_D_PER_C,
        BASELINE_W_PER_P,
    ):
        raise ImplementationDefect("score baseline differs")
    snapshots: dict[int, dict[str, object]] = {}
    for horizon, pins in (
        (423, STABLE_PINS[423]),
        (431, STABLE_PINS[431]),
        (439, STABLE_PINS[439]),
        (447, R447_EVENT_PINS),
    ):
        snapshots[horizon] = validate_snapshot(
            horizon=horizon,
            pins=pins,
            live_lines=live_lines,
            receipt_lines=receipt_lines,
            receipts=receipts,
            ack_lines=ack_lines,
            acknowledgements=acknowledgements,
            checkpoint=checkpoint,
            attempts=attempts,
            checkpoint_raw_prefix=checkpoint_raw,
            baseline=baseline,
        )
    scores = {
        horizon - 7: cast(Fraction, snapshot["score_squared"])
        for horizon, snapshot in snapshots.items()
    }
    if (
        not validate_chronology(BRANCH_R447_FALLBACK, scores)
        or scores[SCORE_START] != NEW_K_MAXIMUM_SQUARED
        or scores[SCORE_START] - RETAINED_K_MAXIMUM_SQUARED != K_SQUARED_DELTA_FROM_R415
    ):
        raise ImplementationDefect("r447 strict-new-K chronology differs")
    return {
        "LIVE_raw": live_raw,
        "ACK_raw": ack_raw,
        "checkpoint_raw_prefix": checkpoint_raw,
        "snapshots": snapshots,
        "nested_O1C0195_prefix": {
            "LIVE": {
                "bytes": len(parent_live),
                "lines": parent_live.count(b"\n"),
                "sha256": sha256_bytes(parent_live),
            },
            "ACK": {
                "bytes": len(parent_ack),
                "lines": parent_ack.count(b"\n"),
                "sha256": sha256_bytes(parent_ack),
            },
        },
    }


def validate_chronology(branch: str, scores_by_start: Mapping[int, Fraction]) -> bool:
    spec = branch_spec(branch)
    expected = cast(tuple[int, ...], spec["expected_score_starts"])
    if (
        any(
            isinstance(start, bool) or not isinstance(start, int)
            for start in scores_by_start
        )
        or any(
            isinstance(value, bool) or not isinstance(value, Fraction)
            for value in scores_by_start.values()
        )
        or len(scores_by_start) != len(expected)
        or any(start not in scores_by_start for start in expected)
    ):
        raise ScaffoldError(f"{branch} score chronology differs")
    final_start = expected[-1]
    if any(
        scores_by_start[start] > RETAINED_K_MAXIMUM_SQUARED for start in expected[:-1]
    ):
        raise ScaffoldError(f"{branch} contains an earlier strict K maximum")
    return scores_by_start[final_start] > RETAINED_K_MAXIMUM_SQUARED


def branch_outcome(branch: str, new_maximum: bool) -> dict[str, object]:
    strict_new = boolean(new_maximum, "strict new K maximum")
    spec = branch_spec(branch)
    horizon = integer(spec["event_horizon"], "event horizon")
    score_start = integer(spec["score_start"], "score start")
    if not strict_new:
        raise ScaffoldError("audited r447 branch requires the strict-K coevent")
    classification = (
        "IMMUTABLE_ZERO_SCIENCE_R447_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT"
    )
    classification_events = [
        {
            "trigger": "FIXED_FALLBACK_SEQUENCE",
            "receipt_horizon": horizon,
            "sole_sealing_trigger": False,
            "new_K_maximum_coevent": True,
            "terminal_or_SAT_coevent": False,
            "core_or_model_coevent": False,
        },
        {
            "trigger": "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT",
            "receipt_horizon": horizon,
            "block": f"{score_start}..{horizon}",
            "sole_sealing_trigger": False,
            "fixed_fallback_coevent": True,
            "strictly_above_retained_r415_maximum": True,
            "terminal_or_SAT_coevent": False,
            "core_or_model_coevent": False,
        },
    ]
    return {
        "classification": classification,
        "classification_events": classification_events,
        "event_sequence": horizon,
        "score_block": f"{score_start}..{horizon}",
        "decision": {
            "fixed_fallback_triggered": True,
            "fixed_fallback_r447_triggered": True,
            "strict_new_K_maximum": True,
            "new_K_maximum_triggered": True,
            "new_K_maximum_r447_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": False,
            "new_K_maximum_is_sole_sealing_trigger": False,
            "fixed_fallback_and_new_K_are_coevents": True,
            "terminal_or_SAT_triggered": False,
            "core_or_recovery_triggered": False,
            "public_model_triggered": False,
            "process_action_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
        },
        "next_sparse_observation": {
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
    }


def expected_full_pread_calls(
    live_bytes: int, ack_bytes: int
) -> tuple[tuple[Path, int, int], ...]:
    live_size = integer(live_bytes, "current LIVE bytes")
    ack_size = integer(ack_bytes, "current ACK bytes")
    if live_size < 1 or ack_size < 1:
        raise ScaffoldError("current pread sizes must be positive")
    parent = tuple(
        (LIVE if stream == "LIVE" else ACKS, size, offset)
        for stream, size, offset in PARENT_PREAD_FIXTURE
    )
    return (
        *parent,
        (LIVE, live_size, 0),
        (ACKS, ack_size, 0),
    )


def pread_contract_document(
    branch: str, live_bytes: int, ack_bytes: int
) -> dict[str, object]:
    spec = branch_spec(branch)
    live_size = integer(live_bytes, "current LIVE bytes")
    ack_size = integer(ack_bytes, "current ACK bytes")
    calls = expected_full_pread_calls(live_size, ack_size)
    parent_live = tuple(item for item in PARENT_PREAD_FIXTURE if item[0] == "LIVE")
    parent_ack = tuple(item for item in PARENT_PREAD_FIXTURE if item[0] == "ACK")
    current_occurrences = integer(
        spec["current_ACK_validation_occurrences"],
        "current ACK validation occurrences",
    )
    full_occurrences = integer(
        spec["full_ACK_validation_occurrences"],
        "full ACK validation occurrences",
    )
    unique_sequences = integer(
        spec["unique_ACK_sequences"],
        "unique ACK sequences",
    )
    if (
        len(calls) != FINAL_PREAD_CALLS
        or len(parent_live) != PARENT_LIVE_PREAD_CALLS
        or len(parent_ack) != PARENT_ACK_PREAD_CALLS
        or sum(item[1] for item in parent_live) != PARENT_LIVE_PREAD_BYTES
        or sum(item[1] for item in parent_ack) != PARENT_ACK_PREAD_BYTES
        or PARENT_LIVE_PREAD_BYTES + PARENT_ACK_PREAD_BYTES != PARENT_TOTAL_PREAD_BYTES
        or unique_sequences != current_occurrences
        or PARENT_ACK_VALIDATION_OCCURRENCES + current_occurrences != full_occurrences
    ):
        raise ImplementationDefect("full replay pread count differs")
    return {
        "ordered_full_pread_fixture": [
            {
                "ordinal": ordinal,
                "stream": "LIVE" if path == LIVE else "ACK",
                "bytes": size,
                "offset": offset,
            }
            for ordinal, (path, size, offset) in enumerate(calls, start=1)
        ],
        "current_O1C0196_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_size},
            "ACK": {"calls": 1, "bytes": ack_size},
            "combined_bytes": live_size + ack_size,
        },
        "full_O1C0196_replay": {
            "calls": FINAL_PREAD_CALLS,
            "LIVE": {
                "calls": FINAL_LIVE_PREAD_CALLS,
                "bytes": PARENT_LIVE_PREAD_BYTES + live_size,
            },
            "ACK": {
                "calls": FINAL_ACK_PREAD_CALLS,
                "bytes": PARENT_ACK_PREAD_BYTES + ack_size,
            },
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES + live_size + ack_size,
        },
        "ACK_validation": {
            "parent_occurrences": PARENT_ACK_VALIDATION_OCCURRENCES,
            "current_occurrences": current_occurrences,
            "full_occurrences": full_occurrences,
            "unique_sequences": unique_sequences,
        },
    }


def _public_snapshot(snapshot: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in snapshot.items() if key != "score_squared"}


def build_capsule() -> dict[str, object]:
    require_branch_pins(BRANCH_R447_FALLBACK)
    parent_capsule, _, _, parent_identity = validate_parent_artifacts()
    natural = validate_natural_r447_sources()
    snapshots = mapping(natural.get("snapshots"), "r447 snapshots")
    snapshot423 = mapping(snapshots.get(423), "r423 snapshot")
    snapshot431 = mapping(snapshots.get(431), "r431 snapshot")
    snapshot439 = mapping(snapshots.get(439), "r439 snapshot")
    snapshot447 = mapping(snapshots.get(447), "r447 snapshot")
    score423 = mapping(snapshot423.get("score_document"), "score 416")
    score431 = mapping(snapshot431.get("score_document"), "score 424")
    score439 = mapping(snapshot439.get("score_document"), "score 432")
    score447 = mapping(snapshot447.get("score_document"), "score 440")
    parent_trajectory = mapping(
        parent_capsule.get("trajectory"),
        "O1C-0195 trajectory",
    )
    parent_k = parent_trajectory.get("disjoint_K_through_r415")
    if not isinstance(parent_k, list):
        raise ScaffoldError("O1C-0195 K trajectory differs")
    outcome = branch_outcome(BRANCH_R447_FALLBACK, True)
    contract = pread_contract_document(
        BRANCH_R447_FALLBACK,
        703_109,
        287_396,
    )
    full = mapping(contract.get("full_O1C0196_replay"), "full pread contract")
    windows = {
        "block_416_423": score423,
        "block_424_431": score431,
        "block_432_439": score439,
        "block_440_447": score447,
    }
    stable_snapshots = {
        "r423": _public_snapshot(snapshot423),
        "r431": _public_snapshot(snapshot431),
        "r439": _public_snapshot(snapshot439),
    }
    final_live = mapping(snapshot447.get("LIVE_prefix"), "r447 LIVE prefix")
    final_ack = mapping(snapshot447.get("ACK_prefix"), "r447 ACK prefix")
    final_checkpoint = mapping(
        snapshot447.get("checkpoint_projection"),
        "r447 checkpoint projection",
    )
    decision = mapping(outcome.get("decision"), "r447 decision")
    next_observation = mapping(
        outcome.get("next_sparse_observation"),
        "r447 next observation",
    )
    classification_events = outcome.get("classification_events")
    if not isinstance(classification_events, list):
        raise ImplementationDefect("r447 classification events differ")
    k_values = [
        mapping(
            mapping(windows[key], key).get("relative"),
            f"{key} relative",
        )["K"]
        for key in windows
    ]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": R447_EVENT_PINS["recorded_at"],
        "classification": outcome["classification"],
        "classification_events": classification_events,
        "pinned_O1C0195": {
            **parent_identity,
            "capsule_path": str(O1C0195_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0195_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0195_CAPSULE_SHA256,
            "generator_sha256": O1C0195_GENERATOR_SHA256,
            "capsule_bytes": O1C0195_CAPSULE_BYTES,
            "generator_bytes": O1C0195_GENERATOR_BYTES,
            "exact_committed_payload_and_contract_validated": True,
            "live_parent_regeneration_executed": False,
            "reason_parent_regeneration_not_executed": (
                "avoid any checkpoint read beyond the audited r447 raw boundary"
            ),
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "committed_parent_lineage": (
                    "twenty-two previously audited bounded LIVE/ACK preads"
                ),
                "current_O1C0196_layer": (
                    "one exact LIVE pread through r447, one exact ACK pread "
                    "through r447, and one exact checkpoint pread ending at "
                    "attempt447"
                ),
                "full_lineage_LIVE_ACK_replay_contract": (
                    "twenty-four bounded LIVE/ACK preads; twelve per stream"
                ),
            },
            "ordered_full_LIVE_ACK_pread_fixture": contract[
                "ordered_full_pread_fixture"
            ],
            "pread_accounting": contract,
            "prefix": dict(final_live),
            "nested_O1C0195_prefix": natural["nested_O1C0195_prefix"],
            "stable_snapshots": stable_snapshots,
            "block_440_447": snapshot447["block"],
            "ACK_block_440_447": snapshot447["ACK_block"],
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid_from_committed_lineage": CONTROLLER_PID,
            "PID_manifest_accessed": False,
            "receipt447": snapshot447["receipt"],
            "ACK447_selector_generation": snapshot447["ACK_selector_generation"],
            "ACK_prefix": dict(final_ack),
            "checkpoint_projection": dict(final_checkpoint),
            "checkpoint_raw_prefix": {
                "bytes": CHECKPOINT_RAW_PREFIX_BYTES,
                "ends_exactly_after_attempt": EVENT_SEQUENCE,
                "whole_prefix_sha256_claimed": False,
                "reason": (
                    "the earlier attempt_count header may reflect later excluded "
                    "attempts; the canonical attempts[:448] projection is pinned"
                ),
            },
            "access_mode": (
                "read-only exact bounded LIVE, ACK, and checkpoint preads; "
                "no PID-manifest read, process inspection, command, or signal"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 448,
            "last_command_sequence": EVENT_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence447": False,
            "core_or_recovery_at_or_before_sequence447": False,
            "public_model_at_or_before_sequence447": False,
        },
        "windows": windows,
        "trajectory": {
            "disjoint_K_through_r447": [*parent_k, *k_values],
            "retained_r415_K_maximum": RETAINED_K_MAXIMUM,
            "retained_r415_K_maximum_float_hex": RETAINED_K_MAXIMUM_HEX,
            "retained_r415_K_maximum_squared": fraction_document(
                RETAINED_K_MAXIMUM_SQUARED
            ),
            "new_K_maximum_at_r447": NEW_K_MAXIMUM,
            "new_K_maximum_at_r447_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_at_r447_squared": fraction_document(NEW_K_MAXIMUM_SQUARED),
            "K_squared_delta_from_r415_maximum": fraction_document(
                K_SQUARED_DELTA_FROM_R415
            ),
            "first_strict_new_K_window_since_r415": "440..447",
            "resulting_pinned_K_maximum": NEW_K_MAXIMUM,
        },
        "routing_observation": {
            "blocks": ["416..423", "424..431", "432..439", "440..447"],
            "routing_states": [
                score423["routing_state"],
                score431["routing_state"],
                score439["routing_state"],
                score447["routing_state"],
            ],
            "all_four_GREEN": True,
            "descriptive_only": True,
            "coevent_fires_from_predefined_fallback_and_strict_K_rules": True,
            "causal_or_endpoint_predictive_claimed": False,
            "stop_switch_or_recovery_authorized": False,
        },
        "next_sparse_observation": dict(next_observation),
        "decision": dict(decision),
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "nested_parent_LIVE_ACK_pread_calls": PARENT_PREAD_CALLS,
            "current_layer_LIVE_ACK_pread_calls": 2,
            "current_layer_checkpoint_boundary_pread_calls": 1,
            "full_lineage_LIVE_ACK_pread_calls": full["calls"],
            "full_lineage_LIVE_bytes": mapping(
                full.get("LIVE"),
                "full LIVE accounting",
            )["bytes"],
            "full_lineage_ACK_bytes": mapping(
                full.get("ACK"),
                "full ACK accounting",
            )["bytes"],
            "full_lineage_combined_LIVE_ACK_pread_bytes": full["combined_bytes"],
            "checkpoint_boundary_pread_bytes": CHECKPOINT_RAW_PREFIX_BYTES,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": 448,
            "nested_parent_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": 448,
            "full_lineage_ACK_validation_occurrences": 3_736,
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r447_claimed": True,
            "strict_new_K_maximum_r447_claimed": True,
            "coevent_semantics_claimed": True,
            "terminal_or_SAT_coevent_claimed": False,
            "core_or_model_coevent_claimed": False,
            "routing_observation_descriptive_only": True,
            "causal_or_endpoint_predictive_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "core_claimed": False,
            "recovery_claimed": False,
            "stop_or_switch_authorized": False,
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": sha256_bytes(
                regular_bytes(Path(__file__), "generator", require_0444=False)
            ),
            "python_dependencies": "standard library only",
            "external_read_only_helper": "git cat-file --batch",
        },
        "ACK_prefix_sha256": final_ack["sha256"],
        "checkpoint_projection_sha256": final_checkpoint["sha256"],
        "block_440_447_sha256": mapping(
            snapshot447.get("block"),
            "r447 block",
        )["sha256"],
    }


def prepare_branch(branch: str) -> dict[str, object]:
    branch_spec(branch)
    return build_capsule()


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, allow_nan=False, indent=2, sort_keys=True).encode() + b"\n"


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    descriptor: int | None = None
    try:
        descriptor = os.open(temporary, flags, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ScaffoldError("capsule write made no progress")
            view = view[written:]
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o444)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.link(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        os.unlink(temporary)
    except FileExistsError as error:
        raise ScaffoldError(f"refusing to replace existing {path.name}") from error
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def verify_result(value: Mapping[str, object]) -> str:
    expected = result_bytes(value)
    observed = regular_bytes(RESULT, "sealed O1C-0196 capsule", require_0444=True)
    if observed != expected:
        raise ScaffoldError("sealed O1C-0196 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    unresolved = unresolved_branch_pins(BRANCH_R447_FALLBACK)
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "state": (
            "UNSEALABLE_R447_EVENT_PINS_MISSING"
            if unresolved
            else "COMMITTED_PARENT_AND_R447_COEVENT_RESOLVED_READY_TO_SEAL"
        ),
        "event_sequence": EVENT_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_O1C0195": COMMITTED_O1C0195_PINS,
        "unresolved_pin_count": len(unresolved),
        "unresolved_pin_fields": list(unresolved),
        "pread_contract_plan": pread_contract_document(
            BRANCH_R447_FALLBACK,
            703_109,
            287_396,
        ),
        "checkpoint_boundary_pread_plan": {
            "calls": 1,
            "bytes": CHECKPOINT_RAW_PREFIX_BYTES,
            "ends_exactly_after_attempt": EVENT_SEQUENCE,
        },
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "result_filesystem_state_inspected": False,
        "process_action_authorized": False,
    }


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv = tuple(sys.argv[1:] if argv is None else argv)
    if "--write" in effective_argv or "--verify" in effective_argv:
        try:
            require_branch_pins(BRANCH_R447_FALLBACK)
        except ScaffoldError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
    arguments = parser.parse_args(effective_argv)
    if arguments.status or (not arguments.write and not arguments.verify):
        print(json.dumps(status_document(), indent=2, sort_keys=True))
        return 0
    try:
        capsule = build_capsule()
        payload = result_bytes(capsule)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"SEALED {ATTEMPT_ID} {sha256_bytes(payload)}")
        else:
            print(f"SEALED {ATTEMPT_ID} {verify_result(capsule)}")
    except ScaffoldError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
