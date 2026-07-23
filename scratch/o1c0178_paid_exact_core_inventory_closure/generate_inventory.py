#!/usr/bin/env python3
"""Seal the O1C-0178 paid exact-core inventory closure.

The scanner enumerates every project JSON/JSONL path in the pinned snapshot,
but bounded replay opens only frozen raw header+receipt candidate streams.
Known mutable streams are clipped at byte-exact paid prefixes.  No solver,
ChaCha, reveal, target, process-control, or key-recovery operation is used.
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
RESULT = HERE / "O1C0178_PAID_EXACT_CORE_INVENTORY_CLOSURE_20260723.json"

RECORDED_AT = "2026-07-23T03:20:58+02:00"
FORMULA_NAME = "full256-eight-block-a518b-k44"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
CLAIM = "VERIFIED_PAID_EXACT_CORE_INVENTORY_CLOSED_AT_SNAPSHOT"
WIDTH_CAP = 245
SNAPSHOT_PATH_COUNT = 2_299
SNAPSHOT_PATHS_SHA256 = (
    "690205213cbd2286edbbb5660b170bc85404f24502edf9c3564348633ffb8b0d"
)
EMPTY_JSON_PATH = (
    "runs/20260721_004001_986566_O1C-0099_apple8-parent-centered-"
    "continuation-v1/episodes/00/native-stdout.json"
)
POST_BOUNDARY_PATH = (
    "scratch/o1c0177_o1c0166_seq95_fallback/"
    "O1C0177_O1C0166_SEQ95_FALLBACK_20260723.json"
)

CURRENT_ATTIC_KEYS = 85_504
CURRENT_ATTIC_FULL_KEYS_SHA256 = (
    "b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b"
)

QUERY_SCHEMAS = frozenset(
    {
        "o1-256-cadical-core-shrinker-query-v1",
        "o1c0156-explicit-mask-resident-receipt-v1",
    }
)
EXACT_CORE_SEMANTICS = "status-20-negated-failed-assumptions-exact-clause-no-projection"


class VerificationError(RuntimeError):
    """Pinned bytes, provenance, or semantic evidence differs."""


class ImplementationDefect(VerificationError):
    """An independently reconstructed hard gate differs."""


@dataclass(frozen=True)
class TranscriptSpec:
    label: str
    path: str
    candidate_hex: str
    boundary_bytes: int
    boundary_sha256: str
    boundary_lines: int
    header_bytes: int
    header_sha256: str
    mutable_suffix: bool


@dataclass(frozen=True)
class ExactRowSpec:
    label: str
    transcript: str
    line: int
    width: int
    clause_sha256: str
    raw_bytes: int
    raw_sha256: str


@dataclass(frozen=True)
class FilePin:
    label: str
    path: str
    size: int
    sha256: str


CENTER = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
P034 = "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
P110 = "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880ed92"
P159 = "3f28ee4249f1c1b82f71187b480b06937381893e553919b0a3600d746880ed92"
P244 = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880e592"
P034_P110 = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880ed92"
COMBINED = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"


TRANSCRIPTS = (
    TranscriptSpec(
        "O1C0126_BYTE_FORWARD",
        "research/O1C0126_BYTE_FORWARD_20260722_LIVE.jsonl",
        CENTER,
        360_114,
        "05216543a8dd76f65c647d5810831e7912974f08e16f2014cfb45c55ef95c6fd",
        497,
        659,
        "225d9e7474bc1314fe0ba2619e460f5be299d8ece92c5b52ee3eae56e181e2b0",
        False,
    ),
    TranscriptSpec(
        "O1C0127_CORE_HASH",
        "research/O1C0127_CORE_HASH_20260722_LIVE.jsonl",
        CENTER,
        181_902,
        "be9e12338e508d6bb26577f2855db476a8e372e412ed76eb9772d1d495e47b98",
        251,
        822,
        "1c442c9eaa58a145b2a21d18c41f2a011581c6c0a23e0bc3665f691b6dee4d8a",
        True,
    ),
    TranscriptSpec(
        "O1C0127_WORD_BITPLANE",
        "research/O1C0127_WORD_BITPLANE_20260722_LIVE.jsonl",
        CENTER,
        181_876,
        "70a4997eaf6f24a850c4b081613e51b34d437a910d4400c48c42a0bc86462225",
        251,
        822,
        "604bd31113af72cf58a90af4349a213259c79692423e2e1315b6bae6264aa7d1",
        True,
    ),
    TranscriptSpec(
        "O1C0130_LIVING_ORDER",
        "research/O1C0130_LIVING_ORDER_PAID_ARM_20260722_LIVE.jsonl",
        CENTER,
        181_897,
        "75c060e4f4f7db4e049aecb384b2f9f29f16deebda908322b4f5f7866b1bdebc",
        251,
        822,
        "e0521fc1170528af81d3281d203543584a5d3df07d9e6bfa8ef98fe6efd8bbac",
        True,
    ),
    TranscriptSpec(
        "O1C0131_P034",
        "research/O1C0131_P034_20260722_LIVE.jsonl",
        P034,
        182_406,
        "3b961fe5602c0fa5716fedcab449999ced8f530cd5c98a033f22d371dc1b8577",
        252,
        659,
        "120c25ee8a1cc45fd039fc6c801649ae478915c82ce9ce9186a4210eb0ac075f",
        True,
    ),
    TranscriptSpec(
        "O1C0131_P110",
        "research/O1C0131_P110_20260722_LIVE.jsonl",
        P110,
        182_377,
        "a3dc78b2d4068d9252d6d17480159ca8471f46beed6550c63ad78a7389a4c4f1",
        252,
        659,
        "55a295ca941423b9d7e4f519cbe6f5f712e6d059d52a6befc0ad655960cd87e4",
        True,
    ),
    TranscriptSpec(
        "O1C0131_P159",
        "research/O1C0131_P159_20260722_LIVE.jsonl",
        P159,
        360_795,
        "fdf8bc18a6ce17017f6e3b56099382858bb0a5c5acedfafef857095e85baef3d",
        498,
        659,
        "06bdc9101dad3ca2842531f90d62acaef27d57b67383a51ea694c82a7f49afe5",
        False,
    ),
    TranscriptSpec(
        "O1C0131_P244",
        "research/O1C0131_P244_20260722_LIVE.jsonl",
        P244,
        183_101,
        "9d86ec9e617307007ff918786897607b6ed81ac97a163a99a373200db4a3978e",
        253,
        659,
        "eaf0e4d7c5f9313b28c5b291a21c8b56ac9e6d7c878691cb6e6f68f79915610a",
        True,
    ),
    TranscriptSpec(
        "O1C0136_ADAPTIVE",
        "research/O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_LIVE.jsonl",
        P034_P110,
        226_993,
        "dc45f40e08169a834dd1a8fa0e6007fd023f632fb7f3e0321cbf5c7be3b8750d",
        250,
        1_038,
        "fd78a77286d538d4c6730cb8d4f86b53e940489de2a8ab16b0a0ef3e7e7b7ece",
        True,
    ),
    TranscriptSpec(
        "O1C0150_BASELINE_REFEED",
        "research/O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl",
        COMBINED,
        1_914,
        "f09d49df88380d0a8dc02fdf5793ce9cfbd9316b9e963d208f42ec3923b40cd5",
        2,
        1_038,
        "9bd138f698d1b68e7ba526c4f25a25a40b50b729e9e5a49cebd378a5f3196d62",
        False,
    ),
    TranscriptSpec(
        "O1C0158_M242",
        "scratch/o1c0158_resident_m242_compounding/"
        "O1C0158_RESIDENT_M242_COMPOUNDING_20260722_LIVE.jsonl",
        COMBINED,
        28_215,
        "dd33d4b49c267011d592371475405c58980331fc4c867004a1163b3140129639",
        19,
        1_301,
        "64960d3c22ad4f5f58f596c43e05f48c122cbce096f7eddf88267534ca948de8",
        False,
    ),
    TranscriptSpec(
        "O1C0161_M240",
        "scratch/o1c0161_resident_m240_compounding/"
        "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl",
        COMBINED,
        168_478,
        "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260",
        109,
        1_304,
        "5f8686d8a613d3ba0f95d77368e299a94e828970865cb5d76a33ca1ebedf846e",
        False,
    ),
)

TRANSCRIPT_BY_PATH = {spec.path: spec for spec in TRANSCRIPTS}

# This is the complete bounded candidate-path inventory produced by the
# 2,299-path discovery pass.  It is intentionally much smaller than a full
# file manifest.  The byte limits freeze every candidate stream at the scan
# boundary: later files are still visited, and suffix appends are ignored.
SNAPSHOT_CANDIDATE_BYTES = {
    TRANSCRIPTS[0].path: 360_114,
    TRANSCRIPTS[1].path: 360_354,
    TRANSCRIPTS[2].path: 360_326,
    TRANSCRIPTS[3].path: 360_343,
    TRANSCRIPTS[4].path: 360_859,
    TRANSCRIPTS[5].path: 360_815,
    TRANSCRIPTS[6].path: 360_795,
    TRANSCRIPTS[7].path: 361_540,
    TRANSCRIPTS[8].path: 450_508,
    TRANSCRIPTS[9].path: 1_914,
    "research/O1C0152_PERSISTENT_M244_DELETION_Q1_20260722_LIVE.jsonl": 2_813,
    "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl": 427_436,
    "runs/20260722_073031_O1C-0150_persistent-m244-reuse-proof-work-v1/"
    "artifacts/evidence/O1C0150_q0_live.jsonl": 1_914,
    "runs/20260722_075819_O1C-0152_persistent-m244-same-pid-m116-status0-v1/"
    "artifacts/evidence/O1C0152_q0_q1_live.jsonl": 2_813,
    "scratch/o1c0132_live_adaptive_core/toy_generation_collision_transcript.jsonl": 4_050,
    "scratch/o1c0132_live_adaptive_core/toy_integration_transcript.jsonl": 4_023,
    "scratch/o1c0132_live_adaptive_core/toy_metadata_advanced_transcript.jsonl": 4_020,
    "scratch/o1c0132_live_adaptive_core/toy_stale_generation_transcript.jsonl": 4_042,
    "scratch/o1c0153_proof_receipt_stream/corpus/"
    "O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl": 1_914,
    TRANSCRIPTS[10].path: 28_215,
    TRANSCRIPTS[11].path: 168_478,
}
SNAPSHOT_CANDIDATE_PATHS_SHA256 = (
    "3572255d2ad44af426436355c3df6ec9a85e57943713109ea42cf7c968e12bca"
)


EXACT_ROWS = (
    ExactRowSpec(
        "O1C0126_BYTE_FORWARD_Q247",
        TRANSCRIPTS[0].path,
        249,
        245,
        "fa50f8016fe8c552e32934e5a419804ef460708736436dcbf90733f3280dd4b1",
        727,
        "e59dff15c7de940d4de9f9ace6bd0498ec020918b6dc69d14e96a1d3ac74ba23",
    ),
    ExactRowSpec(
        "O1C0127_CORE_HASH_Q247",
        TRANSCRIPTS[1].path,
        249,
        245,
        "d7cc55b04acf91b7e66b05e4b5260cd7f5c5803ad86b8a10a617c5ca09c391a5",
        727,
        "1e3c3a9722e0169c5acc161837c244019288037a0ebbb85422b823e9712a6752",
    ),
    ExactRowSpec(
        "O1C0127_WORD_BITPLANE_Q247",
        TRANSCRIPTS[2].path,
        249,
        245,
        "eb311972c79208ec556fccb0a611c5a48bc56445d7aa2da7746e54c1d50521dc",
        727,
        "21f4caf46f6df916beba65e9585d68e8537b3073ab6b4c7cfafc15d0ccfd734d",
    ),
    ExactRowSpec(
        "O1C0130_LIVING_ORDER_Q247",
        TRANSCRIPTS[3].path,
        249,
        245,
        "4b3a09f31847eea08dcd7b2005e589abc083c741a3624d66e4cdb942b7c61925",
        727,
        "d72b690135c24113c147752d65c219b68085e1581129757f22b5068c0d5abe42",
    ),
    ExactRowSpec(
        "O1C0131_P034_Q126",
        TRANSCRIPTS[4].path,
        128,
        245,
        "28bdf9a2d92154b66f14ff5b83667a655119318eeb47a01613b256f68d829c27",
        726,
        "b8151ddd80c163b7821c991d402edc1e36cea641619b6a30ad5992947ecd3bf5",
    ),
    ExactRowSpec(
        "O1C0131_P110_Q126",
        TRANSCRIPTS[5].path,
        128,
        245,
        "e67f242c04ea5870e34dee3f24dbbc873508d2d70e115ca92b16aa2cc562265e",
        726,
        "3f51ac089f5836ddd9b9c29291ae70f558b74f1d258b1b62ced9a81b757c2583",
    ),
    ExactRowSpec(
        "O1C0131_P159_Q126",
        TRANSCRIPTS[6].path,
        128,
        245,
        "641c85b274ebf4443456e178797a0b5d2710ac8308d6279cac1e72e616a93460",
        726,
        "cf9aa6e34c0e1ee8ce93a66ee850c4d16665368751e30001dcd1c2d58121e8ab",
    ),
    ExactRowSpec(
        "O1C0131_P244_Q126",
        TRANSCRIPTS[7].path,
        128,
        245,
        "71fc4a7be247bcbb0ea2c63a653a60dd3a219ce13471a180a5c2474c5a113663",
        726,
        "e4966c4a084227c035d76af3275dc63cafb8ab9b2ba1bb6d1b3d0f2f812c71ef",
    ),
    ExactRowSpec(
        "O1C0136_ADAPTIVE_Q124",
        TRANSCRIPTS[8].path,
        126,
        245,
        "2ae507aa7ffbe943b1dee5295c5d1f51dc6a0bb7e2d7eb27046da80057d26be9",
        913,
        "cba7fe7aa5a0610a2ccd0812e33ab31e49936e4e4dd153908f11369b66e64030",
    ),
    ExactRowSpec(
        "O1C0150_BASELINE_E247",
        TRANSCRIPTS[9].path,
        2,
        244,
        "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047",
        876,
        "9b4bb9bb34aa10af1ca3cf41ae07b340a16a8ea3704cd83346b15bf61958bf6e",
    ),
    ExactRowSpec(
        "O1C0126_BYTE_FORWARD_Q249",
        TRANSCRIPTS[0].path,
        251,
        244,
        "ce2d4fe23b617277dd84f3653a74ae4240ab8ace8c1b06368d18d9b0b29c4ad6",
        728,
        "c0b29b6fef080bb0213be3fa712686fc527673886b103db54743dbd93be50053",
    ),
    ExactRowSpec(
        "O1C0127_CORE_HASH_Q249",
        TRANSCRIPTS[1].path,
        251,
        244,
        "611fc25d8e0fde836c4f8d48322159c19f95608cc2654fa3e852fef5df6cdf9d",
        728,
        "aacf51bdc1fb2a561f38f1095c26f6a8b6553c12178c82ca64a8f18d024da3a6",
    ),
    ExactRowSpec(
        "O1C0127_WORD_BITPLANE_Q249",
        TRANSCRIPTS[2].path,
        251,
        244,
        "24fb3ca8044ccfa72e8a9bc9a4f27506d6eec7a1993cc0541bceafa8d385f23a",
        728,
        "d2994877af82dd978213fdc558c0fb077984dd3c26e9885cefa723179e05492d",
    ),
    ExactRowSpec(
        "O1C0130_LIVING_ORDER_Q249",
        TRANSCRIPTS[3].path,
        251,
        244,
        "47e480b604e053a3c0e34f9175169545faf35b0bc1507c037e322224a67d9a80",
        728,
        "0c4b012598ff7b3f10cbb6a7b26ad095ee1a993288986aa0fc8ca73826577740",
    ),
    ExactRowSpec(
        "O1C0131_P034_Q250",
        TRANSCRIPTS[4].path,
        252,
        244,
        "97ed2014c74b74ce9229a0c7df1e082f7b17d156648306ec49e18cd0b63915fb",
        728,
        "310b83dead4361a6a0295f97b1f46944fcb0cd13a4914c8355af397cb8fb8e1f",
    ),
    ExactRowSpec(
        "O1C0131_P110_Q250",
        TRANSCRIPTS[5].path,
        252,
        244,
        "dbfd4f5d13a3437182b5db3058568feea1a09657a5730d1a04c07e03a1c4e2e9",
        728,
        "cd2d17f192dfa372392b82c3ee8b687e20019612b74003c53141cc3c5b48386f",
    ),
    ExactRowSpec(
        "O1C0131_P159_Q250",
        TRANSCRIPTS[6].path,
        252,
        244,
        "2469322d8b99aa5bd4eedce1dfca112f84697ab0fe30f7188b086dfb6a1fc2ea",
        728,
        "c8d2f4fbed038d00d464be8b97a8e5fcefbee613bfbc66fe3d498001c9acffd2",
    ),
    ExactRowSpec(
        "O1C0131_P244_Q251",
        TRANSCRIPTS[7].path,
        253,
        244,
        "8125dec367af10066373a8a02e2b1244c3f39117437f933d48754b60405af008",
        728,
        "c335222ad73f4f49a39ac4a69f3af0cb62a52435ef7705252a9e621b820c165e",
    ),
    ExactRowSpec(
        "O1C0136_ADAPTIVE_Q248",
        TRANSCRIPTS[8].path,
        250,
        244,
        "c2bcdcf3b6b7ecdd3ac45613ed6bd523d236f271c7227efe9225cb363a94643a",
        912,
        "45150885ca8ed9d369ba5cf0bb379d0275cb71ea7cbabff34f618a62f5feb0f0",
    ),
    ExactRowSpec(
        "O1C0158_TERMINAL_M242",
        TRANSCRIPTS[10].path,
        18,
        242,
        "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f",
        1_552,
        "2340a4bf49fffb79e7714c1678ececb827a5a52878884b1242a35793118ee5a0",
    ),
    ExactRowSpec(
        "O1C0161_TERMINAL_M240",
        TRANSCRIPTS[11].path,
        108,
        240,
        "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558",
        1_564,
        "416b4053f702528401a4801b0e8560f66a8e0888c80c3c01d47c2f1fd7ed9f40",
    ),
)


SNAPSHOT_FILE_PINS = (
    FilePin(
        "O1C0159_CAPSULE",
        "scratch/o1c0159_m245_union_promotion/O1C0159_M245_UNION_PROMOTION_20260722.json",
        17_010,
        "f2ebb17b6fe87e87dcc4ec0ae0bba0a73c115dfc8ef0ba06ac0550d4937f9206",
    ),
    FilePin(
        "O1C0158_LIVE",
        TRANSCRIPTS[10].path,
        28_215,
        "dd33d4b49c267011d592371475405c58980331fc4c867004a1163b3140129639",
    ),
    FilePin(
        "O1C0158_RESULT",
        "scratch/o1c0158_resident_m242_compounding/O1C0158_RESIDENT_M242_COMPOUNDING_20260722_RESULT.json",
        37_267,
        "611b19f5ecf0f1de09b2adca8016ec062e72eb4209329ebcecb814cf4a1881f5",
    ),
    FilePin(
        "O1C0160_CAPSULE",
        "scratch/o1c0160_m242_union_promotion/O1C0160_M242_UNION_PROMOTION_20260722.json",
        18_918,
        "7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb",
    ),
    FilePin(
        "O1C0161_LIVE",
        TRANSCRIPTS[11].path,
        168_478,
        "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260",
    ),
    FilePin(
        "O1C0161_RESULT",
        "scratch/o1c0161_resident_m240_compounding/O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json",
        200_651,
        "d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259",
    ),
    FilePin(
        "O1C0170_CAPSULE",
        "scratch/o1c0170_natural_m244_union_promotion/O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json",
        22_223,
        "71bd4fa1e5110e684edde26945abf8c6aef34b21c6d48a90d4f474a42e58a211",
    ),
)


FORMULA_IDENTITIES = {
    "research/O1C0127_DUAL_ORDER_ENSEMBLE_MANIFEST_20260722.json": (
        5_167,
        "2715a7cf4ff4e5ea43bc0bfac82c83e124ca53a44ea99960bdc64e58329ffb32",
    ),
    "research/O1C0127_DUAL_ORDER_ENSEMBLE_PRELAUNCH_20260722.json": (
        2_017,
        "ba465e6d445318953874cf2d385dae631c64c30453f9471fc69d246f78a11356",
    ),
    "research/O1C0130_LIVING_ORDER_PAID_ARM_20260722_MANIFEST.json": (
        3_208,
        "f62a2c0626dab4a99f4dc20040a2947a1e31083feb513b30cec03d5c28068e3f",
    ),
    "research/O1C0130_LIVING_ORDER_SELECTION_FREEZE_20260722.json": (
        3_752,
        "492e012fcb8f2d9165ce8f515b709af7bc36b4c17761571b4c7097f81c6c3cf5",
    ),
    "research/O1C0131_CONTRAST_CORE_ENSEMBLE_MANIFEST_20260722.json": (
        24_824,
        "3a58e6bd3424bd66cca2ed9b4a6c71c07aa7eb254395b17133004e0b47c5517b",
    ),
    "research/O1C0131_CONTRAST_CORE_ENSEMBLE_PRELAUNCH_20260722.json": (
        3_746,
        "497167c4b8bb15421c8c86ad885e0f24b2cd92d8f5cf01e4ff8b230d089032f5",
    ),
    "research/O1C0132_PRELAUNCH_c78471c0f7d7.json": (
        8_631,
        "bd006cedbb4512a2e5c06846384ab4b86fadf1ebf028cef1935f266f7898925d",
    ),
    "research/O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_MANIFEST.json": (
        2_447,
        "d4d1c1889bb790e6d7268bfe5240d7561510e56dd77e9adfd9087bdcf8100fa4",
    ),
    "research/O1C0136_PRELAUNCH_123ee3b1cf4b.json": (
        9_426,
        "bc74d58db5e8ae6f5de7ff77a421b9ae4c4a2f88c390117b62f162197be0f1c0",
    ),
    "scratch/cadical_full256_core_shrinker.cpp": (
        35_579,
        "3cbe8e519bd7d6386e38255fd993e14391be421e53cc25866ce3ef6e4a7eb858",
    ),
    "scratch/o1c0127_dual_order_width246/cadical-dual-order-core-shrinker": (
        1_268_192,
        "2620ac124fdd0c3e6b72e3a5e5bca990493b9fa313fd4abf5f3fb6bed5136a81",
    ),
    "scratch/o1c0127_dual_order_width246/cadical_dual_order_core_shrinker.cpp": (
        36_673,
        "66e8dbca7cf103497b62fe0082c641778556864c4d5d00d3e7bd5050bf4eaf2d",
    ),
    "scratch/o1c0127_dual_order_width246/feed_order_natural.txt": (
        916,
        "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e",
    ),
    "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf": (
        39_905_696,
        CNF_SHA256,
    ),
    "scratch/o1c0127_dual_order_width246/order_core_hash.txt": (
        916,
        "53964f6a944a03e09f44b66d779a7b33adb5710fcfdd0b735a9512a2485baddb",
    ),
    "scratch/o1c0127_dual_order_width246/order_word_bitplane.txt": (
        916,
        "b70f9be89d2e8167a3cd3e125fdb7ba9ce67c22fc5e3d814d43379fed914f746",
    ),
    "scratch/o1c0128_living_core_selector/o1c0130_paid_arm/selector_order_frozen.txt": (
        916,
        "2d5081aacff1337980dde28f749c759fe77b301413b64d3a8da6151de71e660d",
    ),
    "scratch/o1c0131_contrast_core_ensemble/cadical-full256-core-shrinker": (
        1_268_032,
        "cc6a172d1254ec3d59b56fc53e2035bf28a6d0418619bcca4a1b1ab288a04ba4",
    ),
    "scratch/o1c0131_contrast_core_ensemble/full256-eight-block-a518b-k44.cnf": (
        39_905_696,
        CNF_SHA256,
    ),
    "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker": (
        1_288_800,
        "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade",
    ),
    "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp": (
        54_087,
        "c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c",
    ),
}


CHAIN_PINS = {
    "o1c0159": SNAPSHOT_FILE_PINS[0],
    "o1c0160": SNAPSHOT_FILE_PINS[3],
    "o1c0161": SNAPSHOT_FILE_PINS[5],
    "o1c0170": SNAPSHOT_FILE_PINS[6],
    "o1c0171": FilePin(
        "O1C0171_CAPSULE",
        "scratch/o1c0171_live_m244_union_promotion/"
        "O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json",
        22_873,
        "60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f",
    ),
}


CHECKPOINT_PINS = (
    FilePin(
        "O1C0158_CHECKPOINT",
        "scratch/o1c0158_resident_m242_compounding/O1C0158_RESIDENT_M242_COMPOUNDING_20260722_CHECKPOINT.json",
        35_099,
        "757e5dedc446abd20c3e1373097ba7def8708ac98fde3f6f9305699e0da03782",
    ),
    FilePin(
        "O1C0161_CHECKPOINT",
        "scratch/o1c0161_resident_m240_compounding/O1C0161_RESIDENT_M240_COMPOUNDING_20260722_CHECKPOINT.json",
        197_010,
        "11242f5b85598429ccc415401b09091cab41eddda1153f2f9edbad42e84b2331",
    ),
    FilePin(
        "O1C0150_RESULT",
        "research/O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json",
        3_542,
        "73529437e2a77ae9a1f15638e8e6589f923dece2e5ca3295463d6b24590892c6",
    ),
    FilePin(
        "O1C0146_RESOLUTION",
        "research/O1C0146_P034_P110_P244_EXACT_GAIN_RESULT_20260722.json",
        8_860,
        "dec706e862f0e79ba09ad3070b708840a01ebf4c6ada5f0af426a80392e58b72",
    ),
)


def canonical(value: object) -> bytes:
    return json.dumps(
        value, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite number {value}")

    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in values:
            if key in output:
                raise ValueError(f"duplicate key {key}")
            output[key] = value
        return output

    try:
        value = json.loads(
            payload,
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise VerificationError(f"{label}: invalid strict JSON") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label}: expected object")
    return value


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label}: expected mapping")
    return value


def exact_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VerificationError(f"{label}: expected integer")
    return value


def _open_regular(path: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise VerificationError(f"{path}: cannot open regular source") from error
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode):
        os.close(descriptor)
        raise VerificationError(f"{path}: not a regular file")
    return descriptor, metadata


def read_regular(path: Path) -> bytes:
    descriptor, metadata = _open_regular(path)
    try:
        payload = bytearray()
        offset = 0
        while offset < metadata.st_size:
            chunk = os.pread(
                descriptor, min(1 << 20, metadata.st_size - offset), offset
            )
            if not chunk:
                raise VerificationError(f"{path}: truncated during read")
            payload.extend(chunk)
            offset += len(chunk)
        return bytes(payload)
    finally:
        os.close(descriptor)


def file_digest(path: Path) -> tuple[int, str]:
    descriptor, metadata = _open_regular(path)
    try:
        hasher = hashlib.sha256()
        offset = 0
        while offset < metadata.st_size:
            chunk = os.pread(
                descriptor, min(1 << 20, metadata.st_size - offset), offset
            )
            if not chunk:
                raise VerificationError(f"{path}: truncated during hash")
            hasher.update(chunk)
            offset += len(chunk)
        return metadata.st_size, hasher.hexdigest()
    finally:
        os.close(descriptor)


def verify_file_pin(pin: FilePin, *, require_0444: bool = False) -> bytes:
    path = ROOT / pin.path
    descriptor, metadata = _open_regular(path)
    try:
        if metadata.st_size != pin.size:
            raise VerificationError(f"{pin.label}: byte length differs")
        if require_0444 and stat.S_IMODE(metadata.st_mode) != 0o444:
            raise VerificationError(f"{pin.label}: expected exact mode 0444")
        payload = os.pread(descriptor, pin.size, 0)
    finally:
        os.close(descriptor)
    if len(payload) != pin.size or digest(payload) != pin.sha256:
        raise VerificationError(f"{pin.label}: SHA-256 differs")
    return payload


def verify_transcript(
    spec: TranscriptSpec, *, root: Path = ROOT
) -> tuple[bytes, dict[str, Any]]:
    path = root / spec.path
    descriptor, metadata = _open_regular(path)
    try:
        if metadata.st_size < spec.boundary_bytes:
            raise VerificationError(f"{spec.label}: paid boundary truncated")
        if not spec.mutable_suffix and metadata.st_size != spec.boundary_bytes:
            raise VerificationError(
                f"{spec.label}: immutable transcript length differs"
            )
        payload = os.pread(descriptor, spec.boundary_bytes, 0)
    finally:
        os.close(descriptor)
    if len(payload) != spec.boundary_bytes or digest(payload) != spec.boundary_sha256:
        raise VerificationError(f"{spec.label}: paid boundary SHA-256 differs")
    lines = payload.splitlines(keepends=True)
    if len(lines) != spec.boundary_lines or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise VerificationError(f"{spec.label}: paid boundary framing differs")
    header_raw = lines[0]
    if len(header_raw) != spec.header_bytes or digest(header_raw) != spec.header_sha256:
        raise VerificationError(f"{spec.label}: raw header differs")
    header = strict_json(header_raw, f"{spec.label} header")
    if header.get("candidate_hex") != spec.candidate_hex:
        raise VerificationError(f"{spec.label}: candidate differs")
    return payload, header


def bit(value: bytes, variable: int) -> bool:
    if len(value) != 32 or not 1 <= variable <= 256:
        raise VerificationError("invalid 256-bit value or variable")
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def clause_from_key(candidate: bytes, mask: bytes) -> tuple[int, ...]:
    if len(candidate) != 32 or len(mask) != 32:
        raise VerificationError("candidate/mask must each be 256 bits")
    return tuple(
        -variable if bit(candidate, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def clause_digest(clause: Sequence[int]) -> str:
    return digest(canonical(list(clause)))


def decode_hex_256(value: object, label: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise VerificationError(f"{label}: expected 64 lowercase hex characters")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise VerificationError(f"{label}: invalid hex") from error
    if value != decoded.hex():
        raise VerificationError(f"{label}: non-canonical hex")
    return decoded


def qualify_row(
    header: Mapping[str, Any], row: Mapping[str, Any], source_path: str
) -> tuple[str, int, str, str] | None:
    """Return (kind, width, clause SHA, mask) or None outside the predicate."""
    status = row.get("status")
    if status != 20 or isinstance(status, bool):
        return None  # status=0 is deliberately outside before width/mask checks.
    if row.get("schema") not in QUERY_SCHEMAS:
        return None
    width = exact_int(row.get("result_core_width"), "result core width")
    if not 0 < width <= WIDTH_CAP:
        return None
    mask_hex = row.get("result_core_mask_hex")
    mask = decode_hex_256(mask_hex, "result core mask")
    if sum(byte.bit_count() for byte in mask) != width:
        raise VerificationError(f"{source_path}: mask/width mismatch")
    candidate_hex = header.get("candidate_hex")
    candidate = decode_hex_256(candidate_hex, "header candidate")
    clause = clause_from_key(candidate, mask)
    if len(clause) != width:
        raise ImplementationDefect(f"{source_path}: clause width differs")
    if _is_toy_path(source_path):
        kind = "toy"
    elif source_path.startswith("runs/") or "/corpus/" in source_path:
        kind = "byte_copy"
    else:
        kind = "authoritative"
    if kind != "toy":
        if (
            header.get("variables") != 259_616
            or header.get("key_variables") != 256
            or header.get("cadical_version") != "3.0.0"
        ):
            raise VerificationError(f"{source_path}: real Full-Round header differs")
        schema = header.get("schema")
        if schema != "o1c0156-explicit-mask-resident-header-v1" and (
            header.get("core_semantics") != EXACT_CORE_SEMANTICS
        ):
            raise VerificationError(f"{source_path}: exact-core semantics differ")
    return kind, width, clause_digest(clause), str(mask_hex)


def _is_toy_path(path: str) -> bool:
    parts = Path(path).parts
    return any(part.lower() == "toy" for part in parts) or Path(
        path
    ).name.lower().startswith("toy_")


def verify_exact_rows() -> list[dict[str, object]]:
    cached: dict[str, tuple[bytes, dict[str, Any]]] = {}
    output: list[dict[str, object]] = []
    for spec in TRANSCRIPTS:
        cached[spec.path] = verify_transcript(spec)
    for row_spec in EXACT_ROWS:
        payload, header = cached[row_spec.transcript]
        lines = payload.splitlines(keepends=True)
        if row_spec.line > len(lines):
            raise VerificationError(f"{row_spec.label}: row outside boundary")
        raw = lines[row_spec.line - 1]
        if len(raw) != row_spec.raw_bytes or digest(raw) != row_spec.raw_sha256:
            raise VerificationError(f"{row_spec.label}: raw row differs")
        row = strict_json(raw, f"{row_spec.label} row")
        qualified = qualify_row(header, row, row_spec.transcript)
        if qualified is None:
            raise VerificationError(f"{row_spec.label}: row no longer qualifies")
        kind, width, clause_sha256, mask_hex = qualified
        if kind != "authoritative" or (
            width,
            clause_sha256,
        ) != (row_spec.width, row_spec.clause_sha256):
            raise VerificationError(f"{row_spec.label}: exact identity differs")
        output.append(
            {
                "label": row_spec.label,
                "width": width,
                "candidate_hex": header["candidate_hex"],
                "mask_hex": mask_hex,
                "clause_sha256": clause_sha256,
                "representative": {
                    "path": row_spec.transcript,
                    "line": row_spec.line,
                    "raw_bytes": row_spec.raw_bytes,
                    "raw_sha256": row_spec.raw_sha256,
                },
            }
        )
    if len({row["clause_sha256"] for row in output}) != 21:
        raise ImplementationDefect("representative rows do not form 21 unique clauses")
    return output


def project_paths() -> list[str]:
    owned_result = str(RESULT.relative_to(ROOT))
    return sorted(
        path.relative_to(ROOT).as_posix()
        for path in ROOT.rglob("*")
        if path.is_file()
        and path.suffix in {".json", ".jsonl"}
        and path.relative_to(ROOT).as_posix() != owned_result
    )


def scan_project(*, bounded_live_sources: bool) -> dict[str, object]:
    groups: dict[str, dict[int, set[str]]] = {
        "authoritative": {},
        "byte_copy": {},
        "toy": {},
    }
    occurrences = {"authoritative": 0, "byte_copy": 0, "toy": 0}
    status0_observed = False
    paths = project_paths()
    opened_paths: list[str] = []
    candidate_paths = sorted(SNAPSHOT_CANDIDATE_BYTES)
    candidate_paths_sha256 = digest(
        "".join(f"{path}\n" for path in candidate_paths).encode()
    )
    if (
        len(candidate_paths) != 21
        or candidate_paths_sha256 != SNAPSHOT_CANDIDATE_PATHS_SHA256
    ):
        raise ImplementationDefect("frozen candidate-path inventory differs")
    for relative in paths:
        if bounded_live_sources:
            boundary_bytes = SNAPSHOT_CANDIDATE_BYTES.get(relative)
            if boundary_bytes is None:
                continue
        else:
            boundary_bytes = None
        payload = read_regular(ROOT / relative)
        opened_paths.append(relative)
        if boundary_bytes is not None:
            if len(payload) < boundary_bytes:
                raise VerificationError(
                    f"{relative}: snapshot candidate boundary truncated"
                )
            payload = payload[:boundary_bytes]
        if not relative.endswith(".jsonl") or not any(
            schema.encode() in payload for schema in QUERY_SCHEMAS
        ):
            continue
        lines = payload.splitlines(keepends=True)
        if not lines:
            continue
        header = strict_json(lines[0], f"{relative}:1")
        if not isinstance(header.get("candidate_hex"), str):
            continue
        for line_number, raw in enumerate(lines[1:], 2):
            if b'"status"' not in raw:
                continue
            row = strict_json(raw, f"{relative}:{line_number}")
            if row.get("schema") not in QUERY_SCHEMAS:
                continue
            if row.get("status") == 0 and not isinstance(row.get("status"), bool):
                status0_observed = True
            qualified = qualify_row(header, row, relative)
            if qualified is None:
                continue
            kind, width, clause_sha256, _mask_hex = qualified
            occurrences[kind] += 1
            groups[kind].setdefault(width, set()).add(clause_sha256)
    return {
        "paths_discovered": len(paths),
        "paths_scanned": len(opened_paths),
        "paths_sha256": digest("".join(f"{path}\n" for path in paths).encode()),
        "opened_paths": opened_paths,
        "opened_paths_sha256": digest(
            "".join(f"{path}\n" for path in opened_paths).encode()
        ),
        "bounded_live_sources": bounded_live_sources,
        "frozen_candidate_path_count": len(candidate_paths),
        "frozen_candidate_paths_sha256": candidate_paths_sha256,
        "status0_observed_outside_predicate": status0_observed,
        "occurrences": occurrences,
        "hashes_by_kind_and_width": {
            kind: {
                str(width): sorted(hashes)
                for width, hashes in sorted(width_groups.items())
            }
            for kind, width_groups in groups.items()
        },
    }


def expected_hashes_by_width() -> dict[str, list[str]]:
    output: dict[str, list[str]] = {}
    for row in EXACT_ROWS:
        output.setdefault(str(row.width), []).append(row.clause_sha256)
    return {width: sorted(values) for width, values in sorted(output.items())}


def verify_scan(scan: Mapping[str, object]) -> dict[str, object]:
    expected_opened_paths = sorted(SNAPSHOT_CANDIDATE_BYTES)
    forbidden_paths = {
        EMPTY_JSON_PATH,
        POST_BOUNDARY_PATH,
        str(RESULT.relative_to(ROOT)),
    }
    forbidden_path_class_present = any(
        path in forbidden_paths
        or any(
            token in path.lower() for token in ("reveal", "development", "noncandidate")
        )
        for path in expected_opened_paths
    )
    if (
        scan.get("bounded_live_sources") is not True
        or scan.get("opened_paths") != expected_opened_paths
        or scan.get("paths_scanned") != 21
        or scan.get("opened_paths_sha256") != SNAPSHOT_CANDIDATE_PATHS_SHA256
        or forbidden_path_class_present
    ):
        raise VerificationError("bounded replay opened paths differ")
    groups = mapping(scan.get("hashes_by_kind_and_width"), "scan groups")
    authoritative = mapping(groups.get("authoritative"), "authoritative scan")
    found = {
        str(width): sorted(str(value) for value in values)
        for width, values in authoritative.items()
        if isinstance(values, list)
    }
    expected = expected_hashes_by_width()
    expected_flat = {value for values in expected.values() for value in values}
    found_flat = {value for values in found.values() for value in values}
    if found != expected:
        raise VerificationError("bounded project scan exact inventory differs")
    toy = mapping(groups.get("toy"), "toy scan")
    if toy != {
        "200": ["5b59ed79f311e1937568dd044063049860c46884a2acc394024e657a469093e9"]
    }:
        raise VerificationError("toy-object classification differs")
    byte_copy = mapping(groups.get("byte_copy"), "byte-copy scan")
    if byte_copy != {
        "244": ["e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"]
    }:
        raise VerificationError("byte-copy classification differs")
    occurrences = mapping(scan.get("occurrences"), "scan occurrences")
    expected_occurrences = {"authoritative": 41, "byte_copy": 3, "toy": 8}
    if (
        occurrences != expected_occurrences
        or sum(
            exact_int(value, f"{kind} occurrence count")
            for kind, value in occurrences.items()
        )
        != 52
    ):
        raise VerificationError("snapshot occurrence classification differs")
    if scan.get("status0_observed_outside_predicate") is not True:
        raise VerificationError("status=0 outside-predicate witness missing")
    return {
        "counts_by_width": {width: len(values) for width, values in expected.items()},
        "total_unique_exact_clauses": len(expected_flat),
        "expected_minus_found": sorted(expected_flat - found_flat),
        "found_minus_expected": sorted(found_flat - expected_flat),
        "all_21_hashes_sha256": digest(canonical(sorted(expected_flat))),
        "hashes_by_width_sha256": digest(canonical(expected)),
    }


def verify_formula_identities() -> dict[str, dict[str, object]]:
    if len(FORMULA_IDENTITIES) != 21:
        raise ImplementationDefect("formula identity inventory is not 21 files")
    output: dict[str, dict[str, object]] = {}
    for relative, (expected_size, expected_sha) in FORMULA_IDENTITIES.items():
        actual_size, actual_sha = file_digest(ROOT / relative)
        if (actual_size, actual_sha) != (expected_size, expected_sha):
            raise VerificationError(f"formula identity differs: {relative}")
        output[relative] = {"bytes": actual_size, "sha256": actual_sha}
    cnf_hashes = {
        record["sha256"] for path, record in output.items() if path.endswith(".cnf")
    }
    if cnf_hashes != {CNF_SHA256}:
        raise VerificationError("formula CNF identity is not unique")
    return output


def verify_snapshot_hash_bundle() -> list[dict[str, object]]:
    output: list[dict[str, object]] = []
    for pin in SNAPSHOT_FILE_PINS:
        verify_file_pin(pin)
        output.append(
            {
                "label": pin.label,
                "kind": "complete_file",
                "path": pin.path,
                "bytes": pin.size,
                "sha256": pin.sha256,
            }
        )
    prefix_specs = TRANSCRIPTS[1:6] + TRANSCRIPTS[7:9]
    for spec in prefix_specs:
        verify_transcript(spec)
        output.append(
            {
                "label": spec.label,
                "kind": "paid_prefix",
                "path": spec.path,
                "bytes": spec.boundary_bytes,
                "sha256": spec.boundary_sha256,
            }
        )
    m244_labels = {
        "O1C0127_CORE_HASH_Q249",
        "O1C0127_WORD_BITPLANE_Q249",
        "O1C0130_LIVING_ORDER_Q249",
        "O1C0131_P034_Q250",
        "O1C0131_P110_Q250",
        "O1C0131_P244_Q251",
        "O1C0136_ADAPTIVE_Q248",
    }
    for row in EXACT_ROWS:
        if row.label in m244_labels:
            output.append(
                {
                    "label": row.label,
                    "kind": "paid_raw_row",
                    "path": row.transcript,
                    "line": row.line,
                    "bytes": row.raw_bytes,
                    "sha256": row.raw_sha256,
                }
            )
    if len(output) != 21 or len({entry["sha256"] for entry in output}) != 21:
        raise ImplementationDefect(
            "snapshot source hash bundle is not 21 unique hashes"
        )
    return output


def free_variables(clause: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in clause}
    if len(fixed) != len(clause):
        raise VerificationError("duplicate exact-clause variable")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def complete_key_set(clause: Sequence[int]) -> set[bytes]:
    free = free_variables(clause)
    fixed_bits = 0
    for literal in clause:
        if literal < 0:
            fixed_bits |= 1 << (-literal - 1)
    output: set[bytes] = set()
    for ordinal in range(1 << len(free)):
        bits = fixed_bits
        for offset, variable in enumerate(free):
            if (ordinal >> offset) & 1:
                bits |= 1 << (variable - 1)
        output.add(bits.to_bytes(32, "little"))
    return output


def full_key_fingerprint(values: set[bytes]) -> str:
    return digest(canonical(sorted(value.hex() for value in values)))


def load_chain() -> tuple[dict[str, dict[str, Any]], dict[str, object]]:
    capsules: dict[str, dict[str, Any]] = {}
    for label, pin in CHAIN_PINS.items():
        capsules[label] = strict_json(
            verify_file_pin(pin, require_0444=True), pin.label
        )
    for pin in CHECKPOINT_PINS:
        payload = verify_file_pin(pin)
        document = strict_json(payload, pin.label)
        if pin.label == "O1C0150_RESULT":
            artifacts = mapping(document.get("artifacts"), "O1C0150 artifacts")
            if (
                document.get("status") != 20
                or artifacts.get("cnf_sha256") != CNF_SHA256
                or artifacts.get("injected_clause_sha256")
                != "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
                or artifacts.get("result_direct_clause_sha256")
                != artifacts.get("injected_clause_sha256")
            ):
                raise VerificationError("O1C0150 baseline formula proof differs")
        if pin.label == "O1C0146_RESOLUTION":
            resolution = mapping(document.get("resolution"), "O1C0146 resolution")
            if (
                resolution.get("final_clause_sha256")
                != "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
            ):
                raise VerificationError("O1C0146 resolution ancestry differs")

    expected_schemas = {
        "o1c0159": "o1-256-exact-m245-union-promotion-v1",
        "o1c0160": "o1-256-exact-m242-union-promotion-v1",
        "o1c0161": "o1c0161-resident-m240-compounding-result-v1",
        "o1c0170": "o1-256-natural-m244-union-promotion-v1",
        "o1c0171": "o1-256-live-m244-union-promotion-v1",
    }
    for label, schema in expected_schemas.items():
        if capsules[label].get("schema") != schema:
            raise VerificationError(f"{label}: schema differs")
    for label in ("o1c0159", "o1c0160", "o1c0170", "o1c0171"):
        formula = mapping(capsules[label].get("formula"), f"{label} formula")
        if formula.get("cnf_sha256") != CNF_SHA256:
            raise VerificationError(f"{label}: formula differs")

    raw_inventory = capsules["o1c0170"].get("exact_clause_inventory")
    if not isinstance(raw_inventory, list) or len(raw_inventory) != 18:
        raise VerificationError("O1C0170 exact inventory differs")
    attic_clauses: list[tuple[int, ...]] = []
    for index, item_raw in enumerate(raw_inventory):
        item = mapping(item_raw, f"O1C0170 clause {index}")
        candidate = decode_hex_256(item.get("candidate_hex"), "attic candidate")
        mask = decode_hex_256(item.get("mask_hex"), "attic mask")
        clause = clause_from_key(candidate, mask)
        if item.get("width") != len(clause) or item.get(
            "clause_sha256"
        ) != clause_digest(clause):
            raise VerificationError(f"O1C0170 clause {index}: identity differs")
        attic_clauses.append(clause)

    exact0171 = mapping(capsules["o1c0171"].get("exact_union"), "O1C0171 exact union")
    promotions = exact0171.get("sequential_promotions")
    if not isinstance(promotions, list) or len(promotions) != 6:
        raise VerificationError("O1C0171 promotion list differs")
    row_by_hash = {row.clause_sha256: row for row in EXACT_ROWS}
    promoted_hashes: list[str] = []
    for item_raw in promotions:
        item = mapping(item_raw, "O1C0171 promotion")
        value = item.get("clause_sha256")
        if not isinstance(value, str) or value not in row_by_hash:
            raise VerificationError("O1C0171 promotion hash differs")
        promoted_hashes.append(value)
        row = row_by_hash[value]
        payload, header = verify_transcript(TRANSCRIPT_BY_PATH[row.transcript])
        parsed = strict_json(payload.splitlines(keepends=True)[row.line - 1], row.label)
        mask = decode_hex_256(parsed.get("result_core_mask_hex"), row.label)
        attic_clauses.append(
            clause_from_key(
                decode_hex_256(header.get("candidate_hex"), row.label), mask
            )
        )
    attic_keys = set().union(*(complete_key_set(clause) for clause in attic_clauses))
    attic_fp = full_key_fingerprint(attic_keys)
    if (
        len(attic_keys) != CURRENT_ATTIC_KEYS
        or attic_fp != CURRENT_ATTIC_FULL_KEYS_SHA256
    ):
        raise ImplementationDefect("current 85,504-key Attic reconstruction differs")

    control = mapping(exact0171.get("subsumed_exact_control"), "subsumed control")
    control_hash = control.get("clause_sha256")
    if (
        control_hash
        != "c2bcdcf3b6b7ecdd3ac45613ed6bd523d236f271c7227efe9225cb363a94643a"
    ):
        raise VerificationError("subsumed M244 control differs")
    control_row = row_by_hash[str(control_hash)]
    payload, header = verify_transcript(TRANSCRIPT_BY_PATH[control_row.transcript])
    parsed = strict_json(
        payload.splitlines(keepends=True)[control_row.line - 1], control_row.label
    )
    control_clause = clause_from_key(
        decode_hex_256(header.get("candidate_hex"), control_row.label),
        decode_hex_256(parsed.get("result_core_mask_hex"), control_row.label),
    )
    control_marginal = complete_key_set(control_clause) - attic_keys
    if control_marginal or control.get("marginal_new_keys") != 0:
        raise ImplementationDefect("subsumed M244 control gained keys")

    m244_expected = set(expected_hashes_by_width()["244"])
    m244_chain = {
        "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047",
        *(str(item["clause_sha256"]) for item in capsules["o1c0170"]["promotions"]),
        *promoted_hashes,
        str(control_hash),
    }
    if m244_chain != m244_expected:
        raise VerificationError("M244 scan/current-chain set difference is non-empty")
    return capsules, {
        "exact_complete_keys": len(attic_keys),
        "full_keys_sha256": attic_fp,
        "subsumed_control_marginal_keys": len(control_marginal),
        "m244_scan_minus_chain": sorted(m244_expected - m244_chain),
        "m244_chain_minus_scan": sorted(m244_chain - m244_expected),
    }


def build_capsule() -> dict[str, object]:
    representatives = verify_exact_rows()
    bounded_scan = scan_project(bounded_live_sources=True)
    closure = verify_scan(bounded_scan)
    formula_identities = verify_formula_identities()
    source_hash_bundle = verify_snapshot_hash_bundle()
    capsules, attic = load_chain()
    chain_pins = {
        label: {"path": pin.path, "bytes": pin.size, "sha256": pin.sha256}
        for label, pin in CHAIN_PINS.items()
    }
    if (
        closure["all_21_hashes_sha256"]
        != "8d23658a279f45e2f6fdf22dcc9e6b3b464217577cc83f533557dea860a9028d"
    ):
        raise ImplementationDefect("21-clause fingerprint differs")
    if (
        closure["hashes_by_width_sha256"]
        != "234ba0c84d682336a9d621fbb5e912ef838cda25194fd570eeb4a310915d1fb4"
    ):
        raise ImplementationDefect("width-partition fingerprint differs")
    if capsules["o1c0171"].get("result") != "EXACT_SIX_PAID_LIVE_M244_UNION_PROMOTION":
        raise VerificationError("O1C0171 result gate differs")
    return {
        "schema": "o1-256-paid-exact-core-inventory-closure-v1",
        "attempt_id": "O1C-0178",
        "recorded_at": RECORDED_AT,
        "classification": "PROVEN_ZERO_SCIENCE_PAID_EXACT_CORE_INVENTORY_CLOSURE",
        "result": CLAIM,
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "same_cnf_for_every_qualifying_representative": True,
            "sealed_launch_identity_count": len(formula_identities),
        },
        "qualification_contract": {
            "scope": "project-only JSON/JSONL raw header+receipt records",
            "required_status": 20,
            "status0_outside_predicate": True,
            "maximum_result_core_width": WIDTH_CAP,
            "canonical_clause": "ascending variables 1..256; literal is -v when candidate bit v is 1 else +v; include iff result-core mask bit v is 1",
            "deduplication": "sha256(canonical compact JSON literal list)",
            "accepted_flag_required": False,
            "accepted_false_status20_core_feed_is_exact_provenance": True,
            "real_full_round_gate": {
                "variables": 259_616,
                "key_variables": 256,
                "cadical_version": "3.0.0",
                "exact_core_semantics": EXACT_CORE_SEMANTICS,
            },
            "toy_objects": "classified separately before formula admission; never qualifying",
            "derived_resolution_clauses": "not raw paid status20 rows and therefore outside this inventory",
        },
        "scan_boundary": {
            "root": ".",
            "include_hidden_and_ignored": True,
            "extensions": [".json", ".jsonl"],
            "snapshot_path_count": SNAPSHOT_PATH_COUNT,
            "sorted_newline_path_list_sha256": SNAPSHOT_PATHS_SHA256,
            "owned_result_excluded": str(RESULT.relative_to(ROOT)),
            "first_observed_post_snapshot_path": POST_BOUNDARY_PATH,
            "empty_non_candidate_json": EMPTY_JSON_PATH,
            "full_snapshot_occurrences": {
                "authoritative_real": 41,
                "byte_copies": 3,
                "toy": 8,
                "total_raw_schema_status20_width_lte_245": 52,
            },
            "replay": {
                "known_mutable_sources_clipped_to_paid_prefix": True,
                "frozen_candidate_path_count": len(SNAPSHOT_CANDIDATE_BYTES),
                "frozen_candidate_paths_sha256": SNAPSHOT_CANDIDATE_PATHS_SHA256,
                "candidate_streams_clipped_to_snapshot_byte_boundaries": True,
                "later_suffix_appends_ignored": True,
                "verify_time_repository_path_count_is_invariant": False,
                "bounded_opened_path_count": len(SNAPSHOT_CANDIDATE_BYTES),
                "bounded_opened_paths_sha256": SNAPSHOT_CANDIDATE_PATHS_SHA256,
                "post_snapshot_paths_discovered_but_not_opened": True,
                "bounded_unique_hashes_equal_snapshot_unique_hashes": True,
            },
        },
        "source_boundary": {
            "snapshot_source_hash_bundle_count": len(source_hash_bundle),
            "snapshot_source_hash_bundle": source_hash_bundle,
            "formula_launch_identity_count": len(formula_identities),
            "formula_launch_identities": formula_identities,
            "chain_capsules": chain_pins,
            "representative_row_count": len(representatives),
        },
        "exact_core_inventory": representatives,
        "closure": {
            **closure,
            "hashes_by_width": expected_hashes_by_width(),
            "width_lte_243_unique": [
                "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f",
                "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558",
            ],
            "m242_already_o1c0160": True,
            "m240_already_current_chain": True,
            "m244_partition": {
                "baseline_e247": [
                    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
                ],
                "o1c0170_two": [
                    "ce2d4fe23b617277dd84f3653a74ae4240ab8ace8c1b06368d18d9b0b29c4ad6",
                    "2469322d8b99aa5bd4eedce1dfca112f84697ab0fe30f7188b086dfb6a1fc2ea",
                ],
                "o1c0171_six_promotions": [
                    "611fc25d8e0fde836c4f8d48322159c19f95608cc2654fa3e852fef5df6cdf9d",
                    "24fb3ca8044ccfa72e8a9bc9a4f27506d6eec7a1993cc0541bceafa8d385f23a",
                    "47e480b604e053a3c0e34f9175169545faf35b0bc1507c037e322224a67d9a80",
                    "97ed2014c74b74ce9229a0c7df1e082f7b17d156648306ec49e18cd0b63915fb",
                    "dbfd4f5d13a3437182b5db3058568feea1a09657a5730d1a04c07e03a1c4e2e9",
                    "8125dec367af10066373a8a02e2b1244c3f39117437f933d48754b60405af008",
                ],
                "subsumed_control": [
                    "c2bcdcf3b6b7ecdd3ac45613ed6bd523d236f271c7227efe9225cb363a94643a"
                ],
                "scan_minus_current_chain": attic["m244_scan_minus_chain"],
                "current_chain_minus_scan": attic["m244_chain_minus_scan"],
            },
        },
        "current_attic": {
            "exact_complete_keys": attic["exact_complete_keys"],
            "full_keys_sha256": attic["full_keys_sha256"],
            "subsumed_control_marginal_keys": attic["subsumed_control_marginal_keys"],
            "new_exact_keys_from_inventory_closure": 0,
        },
        "claim_boundary": {
            "claim": CLAIM,
            "new_solver_calls": 0,
            "new_scientific_full_round_calls": 0,
            "new_exact_keys": 0,
            "key_recovery_claimed": False,
            "recovered_keys": 0,
            "recovered_bits": 0,
            "target_or_reveal_consumed": False,
            "historical_reveal_read": False,
            "page_consumed": False,
            "processes_started_stopped_or_signaled": [],
            "running_pids_or_logs_modified": [],
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": file_digest(Path(__file__))[1],
            "standard_library_only": True,
        },
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, allow_nan=False, indent=2, sort_keys=True).encode() + b"\n"


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(temporary, flags, 0o444)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o444)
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
    descriptor, metadata = _open_regular(RESULT)
    try:
        if stat.S_IMODE(metadata.st_mode) != 0o444:
            raise VerificationError("immutable result mode is not exactly 0444")
        actual = os.pread(descriptor, metadata.st_size, 0)
    finally:
        os.close(descriptor)
    expected = result_bytes(value)
    if actual != expected:
        raise VerificationError("immutable result differs from exact regeneration")
    return digest(actual)


def scan_summary(scan: Mapping[str, object]) -> dict[str, object]:
    return {
        "paths_discovered": scan["paths_discovered"],
        "paths_scanned": scan["paths_scanned"],
        "paths_sha256": scan["paths_sha256"],
        "opened_paths_sha256": scan["opened_paths_sha256"],
        "bounded_live_sources": scan["bounded_live_sources"],
        "occurrences": scan["occurrences"],
        "hashes_by_kind_and_width": scan["hashes_by_kind_and_width"],
        "status0_observed_outside_predicate": scan[
            "status0_observed_outside_predicate"
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="atomically create capsule")
    mode.add_argument(
        "--verify", action="store_true", help="regenerate and verify capsule"
    )
    mode.add_argument(
        "--print",
        action="store_true",
        dest="print_result",
        help="print regenerated capsule",
    )
    mode.add_argument(
        "--scan", action="store_true", help="print current full-suffix scan summary"
    )
    arguments = parser.parse_args(argv)
    try:
        if arguments.scan:
            scan = scan_project(bounded_live_sources=False)
            sys.stdout.buffer.write(
                json.dumps(scan_summary(scan), indent=2, sort_keys=True).encode()
                + b"\n"
            )
            return 0
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"{CLAIM} {digest(payload)}")
        elif arguments.verify:
            print(f"{CLAIM} {verify_result(value)}")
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
