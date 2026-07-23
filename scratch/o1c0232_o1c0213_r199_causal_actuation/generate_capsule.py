#!/usr/bin/env python3
"""Seal the O1C-0213/O1C-0167 r199 causal core plus r223 persistence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, NoReturn, Sequence


sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FROZEN = HERE / "frozen"
CAPSULE = HERE / "O1C0232_O1C0213_R223_CAUSAL_PERSISTENCE_20260724.json"
GENERATOR = HERE / "generate_capsule.py"

ATTEMPT_ID = "O1C-0232"
TREATMENT_ATTEMPT_ID = "O1C-0213"
CONTROL_ATTEMPT_ID = "O1C-0167"
SCHEMA = "o1c0232-o1c0213-r223-causal-persistence-capsule-v1"
PRIMARY_CLASSIFICATION = "PROSPECTIVE_FIRST_BLOCK_CAUSAL_ASSUMPTION_ORDER_IMPROVEMENT"
CLASSIFICATION = "PROSPECTIVE_R223_CAUSAL_ASSUMPTION_ORDER_PERSISTENCE"
RECORD_DATE = "2026-07-24"

LAST_SEQUENCE = 199
ATTEMPT_COUNT = 200
FINAL_LAST_SEQUENCE = 223
FINAL_ATTEMPT_COUNT = 224
CROSSOVER_SEQUENCE = 192
PREHISTORY_COUNT = CROSSOVER_SEQUENCE
BLOCK_START = CROSSOVER_SEQUENCE
BLOCK_END = LAST_SEQUENCE
BLOCK_SIZE = BLOCK_END - BLOCK_START + 1
PERSISTENCE_BLOCK_STARTS = (200, 208, 216)
SEALED_MODE = 0o444
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

O1C0213_DIR = ROOT / "scratch/o1c0213_assumption_crossover_arm_preflight"
O1C0213_RUNTIME = O1C0213_DIR / "runtime"
O1C0213_LIVE = O1C0213_RUNTIME / "O1C0213_ASSUMPTION_CROSSOVER_LIVE.jsonl"
O1C0213_COMMANDS = O1C0213_RUNTIME / "O1C0213_ASSUMPTION_CROSSOVER_COMMANDS.jsonl"
O1C0213_ACKS = O1C0213_RUNTIME / "O1C0213_ASSUMPTION_CROSSOVER_ACKS.jsonl"
O1C0213_CHECKPOINT = O1C0213_RUNTIME / "O1C0213_ASSUMPTION_CROSSOVER_CHECKPOINT.json"
O1C0213_PID = O1C0213_RUNTIME / "O1C0213_ASSUMPTION_CROSSOVER_PID.json"
O1C0213_SELECTOR_ORDER = O1C0213_RUNTIME / "O1C0213_RUNTIME_SELECTOR_ORDER.txt"
O1C0213_STDERR = O1C0213_RUNTIME / "O1C0213_ASSUMPTION_CROSSOVER_STDERR.log"
O1C0213_NATURAL_ORDER = O1C0213_DIR / "FROZEN_NATURAL_FEED_ORDER_20260723.txt"
O1C0213_PREFLIGHT = (
    O1C0213_DIR
    / "O1C0213_ASSUMPTION_CROSSOVER_PARALLEL_PREFLIGHT_CAPSULE_20260723T203250+0200.json"
)

O1C0231_DIR = ROOT / "scratch/o1c0231_o1c0167_terminal_capsule"
O1C0231_FROZEN = O1C0231_DIR / "frozen"
O1C0231_CAPSULE = O1C0231_DIR / "O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json"
O1C0167_PREFIX = "O1C0167_RESIDENT_M238_THIRD_PAIR_20260722"
O1C0167_LIVE = O1C0231_FROZEN / f"{O1C0167_PREFIX}_LIVE.jsonl"
O1C0167_COMMANDS = O1C0231_FROZEN / f"{O1C0167_PREFIX}_COMMANDS.jsonl"
O1C0167_ACKS = O1C0231_FROZEN / f"{O1C0167_PREFIX}_ACKS.jsonl"
O1C0167_CHECKPOINT = O1C0231_FROZEN / f"{O1C0167_PREFIX}_CHECKPOINT.json"
O1C0167_PREFLIGHT = O1C0231_FROZEN / f"{O1C0167_PREFIX}_PREFLIGHT.json"

O1C0231_COMMIT = "2deb1619f3f02c28bf150f2ff4d24128162d30b2"
O1C0231_CAPSULE_GIT_BLOB = "8875a0c2eb7012c67a51048b343d7f1e24350599"
O1C0167_LIVE_GIT_BLOB = "30483bfc29b254aece86829741fd18aa1b9706b5"
O1C0167_COMMANDS_GIT_BLOB = "622703494a311b59dc09cce986c240fbf2f84d1e"
O1C0167_ACKS_GIT_BLOB = "bcdd8474c73da0000600cddfd7cc49fd43e5b468"
O1C0167_CHECKPOINT_GIT_BLOB = "85eea532aae32f8b7ff1d0d28f17e51680c0f3f9"
O1C0167_PREFLIGHT_GIT_BLOB = "5c7aad1d4ec25fb2558349713da3df87bc0daaa1"

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
PARENT_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
PARENT_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
DROP_MASK_HEX = "0000020000000000000000000000000000000000000000008000000000000000"
DROP_VARIABLES = (200, 18)
QUERY_MASK_HEX = "00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f"
QUERY_CLAUSE_SHA256 = "b1d24bbe7674a4ffb44af016903d64b117c90be53caec99e7b44804da321be8a"
ZERO_MASK_HEX = "0" * 64

VARIABLES = 259_616
KEY_VARIABLES = 256
PARENT_WIDTH = 240
QUERY_WIDTH = 238
CONFLICT_LIMIT = 4_096
QUERY_LIMIT = 512
SEED = 0
INITIAL_SELECTOR_GENERATION = 1_698
TREATMENT_NATIVE_PID = 16_108
CONTROL_NATIVE_PID = 50_123
TREATMENT_CP224_RECORDED_AT = "2026-07-24T01:02:49+02:00"

NATURAL_ORDER_SHA256 = (
    "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
)
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
O1C0213_PREFLIGHT_SHA256 = (
    "8d2fa6895b15ac3c084724ce7adf517e1da2738094f14592640b590ee1d2fc79"
)
O1C0213_PREFLIGHT_PAYLOAD_SHA256 = (
    "74980069a74817ef69518bd0f4a5dd4fa8ee08031180d2f2a1220dfe33a19f67"
)
O1C0213_PID_SHA256 = "3505804d91b9c75b6c178ac091df92f393b305b833f233c363b873e4c0c7c060"

O1C0167_PREFLIGHT_SHA256 = (
    "b8c17244a9efa4e5f701a44e1bd2d9be82b7c29fe09cf4ebf94df011f3303fa4"
)
O1C0167_PREFLIGHT_PAYLOAD_SHA256 = (
    "2f77d393224cb234f6a623f28681091882b011985a1e5d55a526ccb07efcb9c2"
)
O1C0231_CAPSULE_SHA256 = (
    "2b7b6e0f341544779c88dd8f4d4c8a59b08bc2bfa73fe86ac416fc35cfb1fc85"
)

TREATMENT_HEADER_SCHEMA = "o1c0210-assumption-feed-crossover-header-v1"
TREATMENT_COMMAND_SCHEMA = "o1c0210-assumption-feed-crossover-command-v1"
TREATMENT_RECEIPT_SCHEMA = "o1c0210-assumption-feed-crossover-receipt-v1"
TREATMENT_ACK_SCHEMA = "o1c0213-assumption-crossover-selector-ack-v1"
TREATMENT_CHECKPOINT_SCHEMA = "o1c0213-assumption-crossover-checkpoint-v1"
TREATMENT_PID_SCHEMA = "o1c0213-assumption-crossover-pid-v1"
CONTROL_HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
CONTROL_COMMAND_SCHEMA = "o1c0156-explicit-mask-resident-command-v1"
CONTROL_RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
CONTROL_ACK_SCHEMA = "o1c0167-resident-m238-third-pair-selector-ack-v1"
CONTROL_CHECKPOINT_SCHEMA = "o1c0167-resident-m238-third-pair-checkpoint-v1"

TREATMENT_TOTALS = {
    "conflicts": 32_774,
    "decisions": 33_719,
    "propagations": 3_665_605_496,
    "wall_microseconds": 606_915_063,
}
CONTROL_TOTALS = {
    "conflicts": 32_774,
    "decisions": 50_632,
    "propagations": 3_581_933_282,
    "wall_microseconds": 678_220_670,
}
EXPECTED_DELTAS = {
    "conflicts": 0,
    "decisions": -16_913,
    "propagations": 83_672_214,
    "wall_microseconds": -71_305_607,
}

FINAL_PREFIX_SEALS = {
    "treatment_commands": {
        "bytes": 160_508,
        "lines": 224,
        "sha256": "cb26b1ad0f96c909b64270f8aff852f9e595a8c372e7fc83312d588559abd641",
    },
    "treatment_live": {
        "bytes": 384_767,
        "lines": 225,
        "sha256": "9ea2ece08b064b4f4e2882e10fe62f11e43dc24bd85ff9f200b509f4df8525e3",
    },
    "treatment_acks": {
        "bytes": 115_812,
        "lines": 224,
        "sha256": "8ecf7f333bceafcfb4080c6928276491c597d042cb852b662928aa9f30031454",
    },
    "control_commands": {
        "bytes": 159_836,
        "lines": 224,
        "sha256": "37c9d5ce0aff5de0342009c9435bd95fa752d4a6810d3fbc2bdeb21e7a2b683b",
    },
    "control_live": {
        "bytes": 348_969,
        "lines": 225,
        "sha256": "24a914cd9cdd19976216a301e4a52806a58ea0880e4b06e7b231fccb51416bfe",
    },
    "control_acks": {
        "bytes": 144_036,
        "lines": 224,
        "sha256": "cc000a8f4cf3e5292a14afc98e51153aa015d9e4b9d0cc85237ee1f04cba1aee",
    },
}

TREATMENT_SCORE_DECIMALS = {
    "RP": 1.6438845170160234,
    "RD": 3.75105252396956,
    "RW": 0.8054965400330415,
    "K": 2.4832030055288343,
}
TREATMENT_SCORE_DOCUMENT_BYTES = 1_206
TREATMENT_SCORE_DOCUMENT_SHA256 = (
    "2511ffe1a1600e0bb6307f94eff378de98fc9fb80afe30b6786fcaac05c33430"
)
CONTROL_SCORE_DOCUMENT_BYTES = 1_330
CONTROL_SCORE_DOCUMENT_SHA256 = (
    "82b3ac651a5c2370e3f219ab23a14aba9ae02183ca6819c6fa36ad7a65c40772"
)

PERSISTENCE_EXPECTED = {
    200: {
        "treatment": {
            "RP": 1.6530891948056865,
            "RD": 3.622143778331604,
            "RW": 0.8225995206546028,
            "K": 2.446983192012691,
            "routing_state": "GREEN",
            "totals": {
                "conflicts": 32_776,
                "decisions": 35_367,
                "propagations": 3_807_424_938,
                "wall_microseconds": 651_320_294,
            },
            "document_bytes": 1_200,
            "document_sha256": (
                "156c357c72a390eeb6927230478f61b9ffd9eba28e48070df26c5e91b2b8bc77"
            ),
        },
        "control": {
            "RP": 1.4375931501612194,
            "RD": 2.3546443682451734,
            "RW": 1.0836087451321574,
            "K": 1.6978845546541814,
            "routing_state": "NOT_GREEN",
            "totals": {
                "conflicts": 32_776,
                "decisions": 52_535,
                "propagations": 3_264_265_980,
                "wall_microseconds": 618_277_799,
            },
            "document_bytes": 1_327,
            "document_sha256": (
                "5bd4e1915e8eaa1e48466e330536ab59de214e5b5504e25898185cb821739d0e"
            ),
        },
        "deltas": {
            "conflicts": 0,
            "decisions": -17_168,
            "propagations": 543_158_958,
            "wall_microseconds": 33_042_495,
        },
    },
    208: {
        "treatment": {
            "RP": 1.56240648569497,
            "RD": 3.161828196598744,
            "RW": 0.8114699089184338,
            "K": 2.2226247728798283,
            "routing_state": "GREEN",
            "totals": {
                "conflicts": 32_771,
                "decisions": 40_092,
                "propagations": 3_692_349_628,
                "wall_microseconds": 620_666_903,
            },
            "document_bytes": 1_195,
            "document_sha256": (
                "bcd3d061b69707cb040a8a87567e1a7db411e365e1f4dc521bd1e9a03cd76186"
            ),
        },
        "control": {
            "RP": 1.2675862677598395,
            "RD": 2.3144045036000085,
            "RW": 1.157847053398658,
            "K": 1.4793032144405938,
            "routing_state": "NOT_GREEN",
            "totals": {
                "conflicts": 32_776,
                "decisions": 54_138,
                "propagations": 3_049_441_283,
                "wall_microseconds": 608_524_902,
            },
            "document_bytes": 1_324,
            "document_sha256": (
                "f15bdd19a2a68be3f1b6292c82db970e5c18b357d0483fc5bd23fd4cbd467421"
            ),
        },
        "deltas": {
            "conflicts": -5,
            "decisions": -14_046,
            "propagations": 642_908_345,
            "wall_microseconds": 12_142_001,
        },
    },
    216: {
        "treatment": {
            "RP": 1.7115504210224222,
            "RD": 3.396689526696741,
            "RW": 0.8173446634556494,
            "K": 2.4111419264531606,
            "routing_state": "GREEN",
            "totals": {
                "conflicts": 32_769,
                "decisions": 37_722,
                "propagations": 3_873_808_819,
                "wall_microseconds": 651_919_194,
            },
            "document_bytes": 1_164,
            "document_sha256": (
                "34bd57587e7ce47f46531191b54f3c369b7d43f394cfb0243725713bf23acf54"
            ),
        },
        "control": {
            "RP": 1.6012867594117157,
            "RD": 2.781424190066079,
            "RW": 1.143708068541117,
            "K": 1.8452405295854866,
            "routing_state": "GREEN",
            "totals": {
                "conflicts": 32_772,
                "decisions": 45_492,
                "propagations": 3_664_770_748,
                "wall_microseconds": 723_000_686,
            },
            "document_bytes": 1_294,
            "document_sha256": (
                "824a4c0f1f4ec6f7f035e434d3ed50c6cc5a29304f1a37a5ad58d52bb7be9fbb"
            ),
        },
        "deltas": {
            "conflicts": -3,
            "decisions": -7_770,
            "propagations": 209_038_071,
            "wall_microseconds": -71_081_492,
        },
    },
}

PERSISTENCE_EXTENSION_TOTALS = {
    "treatment": {
        "conflicts": 98_316,
        "decisions": 113_181,
        "propagations": 11_373_583_385,
        "wall_microseconds": 1_923_906_391,
    },
    "control": {
        "conflicts": 98_324,
        "decisions": 152_165,
        "propagations": 9_978_478_011,
        "wall_microseconds": 1_949_803_387,
    },
    "deltas": {
        "conflicts": -8,
        "decisions": -38_984,
        "propagations": 1_395_105_374,
        "wall_microseconds": -25_896_996,
    },
}

IDENTITY_FIELDS = (
    "status",
    "attempted_drop_mask_hex",
    "query_mask_hex",
    "query_width",
    "result_core_mask_hex",
    "result_core_width",
    "key_model_hex",
    "public_verification_required",
    "adopted_core",
    "delta_conflicts",
    "delta_decisions",
    "delta_propagations",
    "cumulative_conflicts",
    "cumulative_decisions",
    "cumulative_propagations",
    "active_generation_before",
    "active_generation_after",
    "active_mask_before_hex",
    "active_mask_after_hex",
    "active_width_after",
)
IDENTITY_EXCLUSIONS = (
    "schema",
    "native_pid",
    "command_id",
    "command_sequence",
    "previous_receipt_sequence",
    "policy_label",
    "context_label",
    "phase",
    "attempted_count",
    "child_index",
    "depth",
    "parent_id",
    "mask_attempt_ordinal",
    "retry_of_sequence",
    "expected_selector_generation",
    "expected_selector_order_sha256",
    "observed_selector_generation",
    "observed_selector_order_sha256",
    "selector_reload_status",
    "wall_microseconds",
    "assumption_order_source",
    "assumption_order_sha256",
    "assumption_count",
)
COMMAND_IDENTITY_FIELDS = (
    "command",
    "sequence",
    "previous_receipt_sequence",
    "attempted_count",
    "expected_active_generation",
    "expected_active_mask_hex",
    "expected_selector_generation",
    "expected_selector_order_sha256",
    "attempted_drop_mask_hex",
    "mask_attempt_ordinal",
    "retry_of_sequence",
    "parent_id",
    "child_index",
    "depth",
)
ACTUATOR_FIELDS = (
    "assumption_order_source",
    "assumption_order_sha256",
    "assumption_count",
    "query_width",
)

TREATMENT_LINE_HASHES = {
    191: {
        "receipt_bytes": 1_715,
        "receipt_sha256": (
            "187890f22d8cd9e9484ba0ffc5c55d4379aad40f79903727e0ba0cb56f4220fb"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "aab6a6ee20926f5fcd3262d4d57fc5cd41a624ad16e5533f87890bdbba672bac"
        ),
    },
    192: {
        "receipt_bytes": 1_711,
        "receipt_sha256": (
            "43b62c86c7afc48a86905afd786a84447200a20bcdf9f3520e9c081fef5ef7ef"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "1d2d82f56ae3228d2d53493a1a6e2e4cf214f4c55166ecabdab5cc06a3948a89"
        ),
    },
    199: {
        "receipt_bytes": 1_711,
        "receipt_sha256": (
            "f195407bf31d1a21d5b0475f2764500adad23a3d83e18b6d50ad3c1e37c86b05"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "814336f278ca861c4bf16047d8f30a83659e04f2bdfea959c580303283a46836"
        ),
    },
}
TREATMENT_PERSISTENCE_LINE_HASHES = {
    200: {
        "receipt_bytes": 1_711,
        "receipt_sha256": (
            "a0d0ae92fc2620df6ff5acc1d6931ce823b2c8277c571d909b77422f5656e161"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "99b6f7a5d54fd892a19d70e749fdd3c2d74e6b8c8870f9cefea4f8aacecc7f42"
        ),
    },
    207: {
        "receipt_bytes": 1_711,
        "receipt_sha256": (
            "d5ceb0cb1cd3cb3943f6c242ab1115a2c2ed12c51cb8749ee356dea80434444b"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "3f3133fe53225403ff174cf601d191780efeead9bcf90627f593da89458de01f"
        ),
    },
    215: {
        "receipt_bytes": 1_711,
        "receipt_sha256": (
            "6a869344be3ad3c3ccc5949ccd4aaa6108bad74586d7f4ea5e2d8b93d63378d5"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "867d47268c288917a2f8ff5e769c37b1647d4085c0b3f9209492068987751a90"
        ),
    },
    223: {
        "receipt_bytes": 1_711,
        "receipt_sha256": (
            "27698a7aecad1635acd4b833e60f2c3d470f434a8a2cd001662182b725686476"
        ),
        "ack_bytes": 518,
        "ack_sha256": (
            "ac784971ae1b66ca5d2b84428bfbb50ddc8e736421cfe4831723eea994e9a7f4"
        ),
    },
}
CONTROL_LINE_HASHES = {
    191: {
        "receipt_bytes": 1_555,
        "receipt_sha256": (
            "827fd371d41452f9fe04d0891ea90f0effb0f55d9784c79d1dcf485a5525a238"
        ),
        "ack_bytes": 644,
        "ack_sha256": (
            "e7781bdc8669dbc6705f1e9175c7db3e0bcd03eddf1b2c718c4fbeb7ba3be41d"
        ),
    },
    192: {
        "receipt_bytes": 1_555,
        "receipt_sha256": (
            "755a35a90675ce5235d14be05cde0c14df9526cb9b1632118a40a5c756b17763"
        ),
        "ack_bytes": 644,
        "ack_sha256": (
            "c2072e270e72e0acbacdb1d1eacaacf7fb65f4391270c39c2cf364e6a7a09e83"
        ),
    },
    199: {
        "receipt_bytes": 1_555,
        "receipt_sha256": (
            "3ace01c8a61a0bb0fe946bfacacbc84af5cb123eeef4af59becacabc2c95df79"
        ),
        "ack_bytes": 644,
        "ack_sha256": (
            "bb1f86991894b730a3e32249f96bece08b382cb7437e9cb7d59700805599357e"
        ),
    },
}


@dataclass(frozen=True, slots=True)
class EvidenceSpec:
    name: str
    filename: str
    size: int
    sha256: str
    provenance: str

    @property
    def frozen(self) -> Path:
        return FROZEN / self.filename


EVIDENCE_SPECS = (
    EvidenceSpec(
        "treatment_commands",
        "O1C0213_COMMANDS_R000_R199.jsonl",
        143_252,
        "85147d24efc465c725a60878f5b9e62ae67859ae16f1c780480b0400305800c2",
        "bounded append-only source prefix, command rows 0..199",
    ),
    EvidenceSpec(
        "treatment_live",
        "O1C0213_LIVE_HEADER_R000_R199.jsonl",
        343_703,
        "818e4b9efbaa2ed1b4223b6ca7458226141b1d21083b2eeb51a20bae20744001",
        "bounded append-only source prefix, header plus receipts r0..r199",
    ),
    EvidenceSpec(
        "treatment_acks",
        "O1C0213_ACKS_R000_R199.jsonl",
        103_380,
        "c65fb3b290a0ae5b80be112379b31c6e8189511e5c12c1995132ed3019676c3c",
        "bounded append-only source prefix, ACK rows 0..199",
    ),
    EvidenceSpec(
        "treatment_checkpoint_projection",
        "O1C0213_CHECKPOINT_STABLE_PROJECTION_200.json",
        306_528,
        "d7b9783a0ac8b8d898553244dac416146b04c6f442f4bace1e459853eaa77ac3",
        "stable semantic projection over checkpoint attempts 0..199",
    ),
    EvidenceSpec(
        "treatment_cp203_physical_prefix",
        "O1C0213_CHECKPOINT_CP203_PHYSICAL_PREFIX_THROUGH_R199.prefix",
        306_414,
        "05956d201304a1276ffdb81c13de7dc27857f12ac791515eea5261016d4f204f",
        (
            "byte-exact CP203 raw prefix ending at attempt 199; mutable outer "
            "attempt_count=203 preamble; not a historical CP200 image"
        ),
    ),
    EvidenceSpec(
        "treatment_pid",
        "O1C0213_PID.json",
        1_460,
        O1C0213_PID_SHA256,
        "complete immutable O1C0213 PID manifest",
    ),
    EvidenceSpec(
        "natural_order",
        "O1C0213_FROZEN_NATURAL_FEED_ORDER.txt",
        916,
        NATURAL_ORDER_SHA256,
        "committed O1C0213 arm-private natural order",
    ),
    EvidenceSpec(
        "selector_order",
        "O1C0213_RUNTIME_SELECTOR_ORDER.txt",
        916,
        SELECTOR_ORDER_SHA256,
        "complete O1C0213 runtime selector order at the bounded event",
    ),
    EvidenceSpec(
        "treatment_preflight",
        "O1C0213_PARALLEL_PREFLIGHT.json",
        9_194,
        O1C0213_PREFLIGHT_SHA256,
        "committed O1C0213 parallel preflight capsule",
    ),
    EvidenceSpec(
        "treatment_stderr",
        "O1C0213_STDERR_AT_R199.log",
        0,
        EMPTY_SHA256,
        "empty O1C0213 stderr at the bounded event",
    ),
    EvidenceSpec(
        "control_commands",
        "O1C0167_COMMANDS_R000_R199.jsonl",
        142_652,
        "c92b67db4c483535825d81f632ca0830f71cddc37c1beffa2a44c6dcc92ab3b3",
        "matched prefix derived from the committed O1C0231 frozen bundle",
    ),
    EvidenceSpec(
        "control_live",
        "O1C0167_LIVE_HEADER_R000_R199.jsonl",
        311_647,
        "eae20c5d07116aebcecd645f4936bd9d91e8f60105345ad4ab3fe3118c69f3ff",
        "matched prefix derived from the committed O1C0231 frozen bundle",
    ),
    EvidenceSpec(
        "control_acks",
        "O1C0167_ACKS_R000_R199.jsonl",
        128_580,
        "42281da453e2c1366917260910cea5971203b253d32183ed8547d80c488bad35",
        "matched prefix derived from the committed O1C0231 frozen bundle",
    ),
    EvidenceSpec(
        "control_checkpoint_projection",
        "O1C0167_CHECKPOINT_PROJECTION_200.json",
        359_951,
        "da58be89c9d485844aa6240a172831eba361f00862f7a9ce7b3563914913c9e1",
        "matched 200-attempt projection from the committed O1C0231 frozen bundle",
    ),
    EvidenceSpec(
        "control_preflight",
        "O1C0167_PREFLIGHT.json",
        20_968,
        O1C0167_PREFLIGHT_SHA256,
        "complete preflight copied from the committed O1C0231 frozen bundle",
    ),
    EvidenceSpec(
        "parent_capsule",
        "O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json",
        24_124,
        O1C0231_CAPSULE_SHA256,
        "complete committed O1C0231 parent capsule",
    ),
    EvidenceSpec(
        "treatment_commands_suffix",
        "O1C0213_COMMANDS_R200_R223.jsonl",
        17_256,
        "eb3a4bd8c0fe92f57f0449894abd7bc17f6ee8df491966bdc1d81f59c3642ee0",
        "bounded append-only source suffix, command rows r200..r223",
    ),
    EvidenceSpec(
        "treatment_live_suffix",
        "O1C0213_LIVE_R200_R223.jsonl",
        41_064,
        "be0c73a153b2a84a7440fd8272a72ce3b9eee1b0f851275846ece755acce417f",
        "bounded append-only source suffix, receipt rows r200..r223",
    ),
    EvidenceSpec(
        "treatment_acks_suffix",
        "O1C0213_ACKS_R200_R223.jsonl",
        12_432,
        "924a3bcddbcf8bd29b5719aed44cf87da91e54a8087b8f780bdf36a4dd8dcb9c",
        "bounded append-only source suffix, ACK rows r200..r223",
    ),
    EvidenceSpec(
        "treatment_checkpoint_projection_224",
        "O1C0213_CHECKPOINT_STABLE_PROJECTION_224.json",
        343_208,
        "306fe9b3844dfd186175bc486b1e6f0563764472adb7ddc410ddf0856642ea2b",
        "stable semantic projection over checkpoint attempts r0..r223",
    ),
    EvidenceSpec(
        "treatment_checkpoint_full_224",
        "O1C0213_CHECKPOINT_FULL_CP224_20260724T010249+0200.json",
        343_287,
        "22412816d41ed61c4abaaab1ac357ac2406044c29cbf531a069020057381e5cd",
        (
            "byte-exact historical CP224 document reconstructed from the sealed "
            "attempts and captured mutable envelope; canonical compact JSON plus LF"
        ),
    ),
    EvidenceSpec(
        "treatment_cp224_physical_prefix",
        "O1C0213_CHECKPOINT_CP224_PHYSICAL_PREFIX_THROUGH_R223.prefix",
        343_094,
        "a180a496da6b51054774a2fd84754815a1af849b2c2958cea242afbb7896b8b6",
        (
            "byte-exact CP224 raw prefix ending at attempt r223 with the exact "
            "outer attempt_count=224 preamble; auxiliary incomplete JSON"
        ),
    ),
    EvidenceSpec(
        "control_commands_suffix",
        "O1C0167_COMMANDS_R200_R223.jsonl",
        17_184,
        "e055146a49d9267b93f79e1433c596a07c30f0d37a42884c3873adf8c25d1a2b",
        "matched control command suffix derived from committed O1C0231 evidence",
    ),
    EvidenceSpec(
        "control_live_suffix",
        "O1C0167_LIVE_R200_R223.jsonl",
        37_322,
        "18203fae17b2298e5bafdc7cd9a6b370148c2dbf9a10e1d9d43849efe3b98412",
        "matched control receipt suffix derived from committed O1C0231 evidence",
    ),
    EvidenceSpec(
        "control_acks_suffix",
        "O1C0167_ACKS_R200_R223.jsonl",
        15_456,
        "e6de793b1de2aadbf896faac3e1c0c2d28f0f01942de465d2304398090b5da8b",
        "matched control ACK suffix derived from committed O1C0231 evidence",
    ),
    EvidenceSpec(
        "control_checkpoint_projection_224",
        "O1C0167_CHECKPOINT_PROJECTION_224.json",
        403_255,
        "80fa3dcd9f477bc88be72492e452aa3ae2036902f581be7710ef626acada4e61",
        "matched 224-attempt projection from the committed O1C0231 frozen bundle",
    ),
)
SPEC_BY_NAME = {spec.name: spec for spec in EVIDENCE_SPECS}


class CapsuleError(RuntimeError):
    """An evidence seal, parity invariant, or causal gate failed."""


class BoundaryNotReady(CapsuleError):
    """The requested durable bounded prefix is incomplete."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def reject_json_constant(value: str) -> NoReturn:
    raise CapsuleError(f"non-finite JSON constant is forbidden: {value}")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CapsuleError(f"duplicate JSON key is forbidden: {key}")
        result[key] = value
    return result


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            payload,
            object_pairs_hook=unique_object,
            parse_constant=reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CapsuleError(f"{label}: invalid strict JSON") from exc
    if not isinstance(value, dict):
        raise CapsuleError(f"{label}: top level must be an object")
    return value


def canonical_compact(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def canonical_pretty(value: object) -> bytes:
    return (
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            indent=2,
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CapsuleError(f"{label}: expected object")
    return value


def sequence(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise CapsuleError(f"{label}: expected array")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise CapsuleError(f"{label}: expected integer >= {minimum}")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CapsuleError(f"{label}: expected string")
    return value


def open_regular(path: Path, label: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise CapsuleError(f"{label}: cannot open regular file {path}") from exc
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise CapsuleError(f"{label}: path is not a regular file")
    return descriptor


def read_regular(
    path: Path,
    label: str,
    *,
    allowed_modes: tuple[int, ...] | None = None,
) -> bytes:
    descriptor = open_regular(path, label)
    try:
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if allowed_modes is not None and mode not in allowed_modes:
            expected = " or ".join(f"{item:04o}" for item in allowed_modes)
            raise CapsuleError(f"{label}: mode {mode:04o}, expected {expected}")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 1 << 20):
            chunks.append(chunk)
        payload = b"".join(chunks)
        if len(payload) != metadata.st_size:
            raise CapsuleError(f"{label}: file changed while being read")
        return payload
    finally:
        os.close(descriptor)


def read_pinned_source(
    path: Path,
    label: str,
    *,
    size: int,
    sha256: str,
) -> bytes:
    payload = read_regular(path, label)
    if len(payload) != size or sha256_bytes(payload) != sha256:
        raise CapsuleError(f"{label}: pinned bytes differ")
    return payload


def read_prefix_lines(path: Path, count: int, label: str) -> bytes:
    """Read exactly count complete LF rows without reading a later byte."""
    descriptor = open_regular(path, label)
    result = bytearray()
    completed = 0
    try:
        while completed < count:
            byte = os.read(descriptor, 1)
            if not byte:
                raise BoundaryNotReady(
                    f"{label}: row {completed} is not durably complete"
                )
            result += byte
            if byte == b"\n":
                completed += 1
        return bytes(result)
    finally:
        os.close(descriptor)


def strict_jsonl(
    payload: bytes,
    label: str,
    *,
    expected_rows: int,
    canonical_rows: bool = True,
) -> tuple[list[Mapping[str, Any]], list[bytes]]:
    if not payload.endswith(b"\n"):
        raise CapsuleError(f"{label}: final row is not LF-terminated")
    rows = payload.splitlines(keepends=True)
    if len(rows) != expected_rows:
        raise CapsuleError(f"{label}: expected {expected_rows} rows")
    objects: list[Mapping[str, Any]] = []
    for index, row in enumerate(rows):
        if not row.endswith(b"\n"):
            raise CapsuleError(f"{label}: row {index} is incomplete")
        value = strict_json(row, f"{label} row {index}")
        if canonical_rows and canonical_compact(value) + b"\n" != row:
            raise CapsuleError(f"{label}: row {index} is not canonical JSONL")
        objects.append(value)
    return objects, rows


def checkpoint_attempt_prefix(
    path: Path,
    count: int,
) -> tuple[int, list[Mapping[str, Any]]]:
    """Read a canonical checkpoint only through the closing brace of attempt n."""
    marker = b'"attempts":['
    descriptor = open_regular(path, "O1C0213 checkpoint")
    prefix = bytearray()
    attempts: list[Mapping[str, Any]] = []
    try:
        while not prefix.endswith(marker):
            byte = os.read(descriptor, 1)
            if not byte:
                raise BoundaryNotReady("O1C0213 checkpoint attempts array is absent")
            prefix += byte
        match = re.fullmatch(
            rb'\{"attempt_count":([0-9]+),"attempt_id":"O1C-0213","attempts":\[',
            bytes(prefix),
        )
        if match is None:
            raise CapsuleError("O1C0213 checkpoint canonical preamble differs")
        outer_attempt_count = int(match.group(1))
        if outer_attempt_count < count:
            raise BoundaryNotReady("O1C0213 checkpoint has fewer than 200 attempts")

        for index in range(count):
            if index:
                separator = os.read(descriptor, 1)
                if separator != b",":
                    raise CapsuleError(
                        f"O1C0213 checkpoint separator before attempt {index} differs"
                    )
            first = os.read(descriptor, 1)
            if first != b"{":
                if not first:
                    raise BoundaryNotReady(
                        f"O1C0213 checkpoint attempt {index} is incomplete"
                    )
                raise CapsuleError(
                    f"O1C0213 checkpoint attempt {index} is not an object"
                )
            payload = bytearray(first)
            depth = 1
            in_string = False
            escaped = False
            while depth:
                byte = os.read(descriptor, 1)
                if not byte:
                    raise BoundaryNotReady(
                        f"O1C0213 checkpoint attempt {index} is incomplete"
                    )
                payload += byte
                character = byte[0]
                if in_string:
                    if escaped:
                        escaped = False
                    elif character == 92:
                        escaped = True
                    elif character == 34:
                        in_string = False
                else:
                    if character == 34:
                        in_string = True
                    elif character == 123:
                        depth += 1
                    elif character == 125:
                        depth -= 1
            value = strict_json(bytes(payload), f"O1C0213 checkpoint attempt {index}")
            if canonical_compact(value) != bytes(payload):
                raise CapsuleError(
                    f"O1C0213 checkpoint attempt {index} is not canonical"
                )
            attempts.append(value)
        return outer_attempt_count, attempts
    finally:
        os.close(descriptor)


def validate_evidence_seals(bundle: Mapping[str, bytes]) -> None:
    if set(bundle) != set(SPEC_BY_NAME):
        raise CapsuleError("frozen evidence inventory differs")
    for spec in EVIDENCE_SPECS:
        payload = bundle[spec.name]
        if len(payload) != spec.size or sha256_bytes(payload) != spec.sha256:
            raise CapsuleError(f"evidence bytes differ: {spec.name}")


def final_prefix_payloads(bundle: Mapping[str, bytes]) -> dict[str, bytes]:
    return {
        "treatment_commands": (
            bundle["treatment_commands"] + bundle["treatment_commands_suffix"]
        ),
        "treatment_live": bundle["treatment_live"] + bundle["treatment_live_suffix"],
        "treatment_acks": bundle["treatment_acks"] + bundle["treatment_acks_suffix"],
        "control_commands": (
            bundle["control_commands"] + bundle["control_commands_suffix"]
        ),
        "control_live": bundle["control_live"] + bundle["control_live_suffix"],
        "control_acks": bundle["control_acks"] + bundle["control_acks_suffix"],
    }


def validate_final_prefix_seals(bundle: Mapping[str, bytes]) -> dict[str, bytes]:
    payloads = final_prefix_payloads(bundle)
    for name, pins in FINAL_PREFIX_SEALS.items():
        payload = payloads[name]
        if (
            len(payload) != pins["bytes"]
            or len(payload.splitlines(keepends=True)) != pins["lines"]
            or sha256_bytes(payload) != pins["sha256"]
        ):
            raise CapsuleError(f"r0..r223 full-prefix seal differs: {name}")
    return payloads


def treatment_checkpoint_projection(
    attempts: Sequence[Mapping[str, Any]],
) -> bytes:
    return canonical_compact(
        {
            "schema": TREATMENT_CHECKPOINT_SCHEMA,
            "attempt_id": TREATMENT_ATTEMPT_ID,
            "native_pid": TREATMENT_NATIVE_PID,
            "crossover_sequence": CROSSOVER_SEQUENCE,
            "target_or_reveal_consumed": False,
            "attempts": list(attempts),
        }
    )


def treatment_cp203_physical_prefix(
    attempts: Sequence[Mapping[str, Any]],
) -> bytes:
    return b'{"attempt_count":203,"attempt_id":"O1C-0213","attempts":[' + b",".join(
        canonical_compact(attempt) for attempt in attempts
    )


def treatment_cp224_physical_prefix(
    attempts: Sequence[Mapping[str, Any]],
) -> bytes:
    return b'{"attempt_count":224,"attempt_id":"O1C-0213","attempts":[' + b",".join(
        canonical_compact(attempt) for attempt in attempts
    )


def treatment_checkpoint_full_224(
    attempts: Sequence[Mapping[str, Any]],
) -> bytes:
    return (
        canonical_compact(
            {
                "schema": TREATMENT_CHECKPOINT_SCHEMA,
                "attempt_id": TREATMENT_ATTEMPT_ID,
                "recorded_at": TREATMENT_CP224_RECORDED_AT,
                "native_pid": TREATMENT_NATIVE_PID,
                "attempt_count": FINAL_ATTEMPT_COUNT,
                "attempts": list(attempts),
                "terminal": None,
                "crossover_sequence": CROSSOVER_SEQUENCE,
                "target_or_reveal_consumed": False,
            }
        )
        + b"\n"
    )


def control_checkpoint_projection(
    attempts: Sequence[Mapping[str, Any]],
) -> bytes:
    return canonical_compact(
        {
            "schema": CONTROL_CHECKPOINT_SCHEMA,
            "attempt_id": CONTROL_ATTEMPT_ID,
            "native_pid": CONTROL_NATIVE_PID,
            "single_native_pid": True,
            "same_solver_instance": True,
            "active_generation": 0,
            "attempts": list(attempts),
        }
    )


def source_bundle() -> dict[str, bytes]:
    treatment_commands_full = read_prefix_lines(
        O1C0213_COMMANDS,
        FINAL_ATTEMPT_COUNT,
        "O1C0213 commands",
    )
    treatment_live_full = read_prefix_lines(
        O1C0213_LIVE,
        FINAL_ATTEMPT_COUNT + 1,
        "O1C0213 LIVE",
    )
    treatment_acks_full = read_prefix_lines(
        O1C0213_ACKS,
        FINAL_ATTEMPT_COUNT,
        "O1C0213 ACKs",
    )
    _outer_count, treatment_attempts = checkpoint_attempt_prefix(
        O1C0213_CHECKPOINT,
        FINAL_ATTEMPT_COUNT,
    )
    treatment_command_lines = treatment_commands_full.splitlines(keepends=True)
    treatment_live_lines = treatment_live_full.splitlines(keepends=True)
    treatment_ack_lines = treatment_acks_full.splitlines(keepends=True)

    parent_live = read_pinned_source(
        O1C0167_LIVE,
        "committed O1C0231 O1C0167 LIVE",
        size=797_990,
        sha256="e7c68cca0c00fe6a97340e34f82d0242babe5ee5160ac5f308f75b96812bb8cc",
    )
    parent_commands = read_pinned_source(
        O1C0167_COMMANDS,
        "committed O1C0231 O1C0167 commands",
        size=366_168,
        sha256="c87a0fd617f18d17f0f22fc43a26c04e9f751853a56bc389b9b7b646f42f65b2",
    )
    parent_acks = read_pinned_source(
        O1C0167_ACKS,
        "committed O1C0231 O1C0167 ACKs",
        size=329_508,
        sha256="e349b7e9ac20051614198e7c08a3ea2d1cfcb998cda62a185aeece8fc4b66d58",
    )
    parent_checkpoint_raw = read_pinned_source(
        O1C0167_CHECKPOINT,
        "committed O1C0231 O1C0167 checkpoint",
        size=928_080,
        sha256="dfed98a360e21e2742f3cb36ba9fc6ca21e67dc0fe97a8ab974dfc586f5dbbc4",
    )
    parent_checkpoint = strict_json(parent_checkpoint_raw, "O1C0167 checkpoint")
    parent_attempts = sequence(parent_checkpoint.get("attempts"), "O1C0167 attempts")
    if len(parent_attempts) < FINAL_ATTEMPT_COUNT:
        raise CapsuleError("committed O1C0167 checkpoint lacks r223")
    control_live_lines = parent_live.splitlines(keepends=True)
    control_command_lines = parent_commands.splitlines(keepends=True)
    control_ack_lines = parent_acks.splitlines(keepends=True)
    control_attempts = [
        mapping(attempt, f"O1C0167 attempt {index}")
        for index, attempt in enumerate(parent_attempts[:FINAL_ATTEMPT_COUNT])
    ]

    bundle = {
        "treatment_commands": b"".join(treatment_command_lines[:ATTEMPT_COUNT]),
        "treatment_live": b"".join(treatment_live_lines[: ATTEMPT_COUNT + 1]),
        "treatment_acks": b"".join(treatment_ack_lines[:ATTEMPT_COUNT]),
        "treatment_checkpoint_projection": treatment_checkpoint_projection(
            treatment_attempts[:ATTEMPT_COUNT]
        ),
        "treatment_cp203_physical_prefix": treatment_cp203_physical_prefix(
            treatment_attempts[:ATTEMPT_COUNT]
        ),
        "treatment_pid": read_pinned_source(
            O1C0213_PID,
            "O1C0213 PID",
            size=1_460,
            sha256=O1C0213_PID_SHA256,
        ),
        "natural_order": read_pinned_source(
            O1C0213_NATURAL_ORDER,
            "O1C0213 natural order",
            size=916,
            sha256=NATURAL_ORDER_SHA256,
        ),
        "selector_order": read_pinned_source(
            O1C0213_SELECTOR_ORDER,
            "O1C0213 selector order",
            size=916,
            sha256=SELECTOR_ORDER_SHA256,
        ),
        "treatment_preflight": read_pinned_source(
            O1C0213_PREFLIGHT,
            "O1C0213 preflight",
            size=9_194,
            sha256=O1C0213_PREFLIGHT_SHA256,
        ),
        "treatment_stderr": read_pinned_source(
            O1C0213_STDERR,
            "O1C0213 stderr",
            size=0,
            sha256=EMPTY_SHA256,
        ),
        "control_commands": b"".join(control_command_lines[:ATTEMPT_COUNT]),
        "control_live": b"".join(control_live_lines[: ATTEMPT_COUNT + 1]),
        "control_acks": b"".join(control_ack_lines[:ATTEMPT_COUNT]),
        "control_checkpoint_projection": control_checkpoint_projection(
            control_attempts[:ATTEMPT_COUNT]
        ),
        "control_preflight": read_pinned_source(
            O1C0167_PREFLIGHT,
            "committed O1C0231 O1C0167 preflight",
            size=20_968,
            sha256=O1C0167_PREFLIGHT_SHA256,
        ),
        "parent_capsule": read_pinned_source(
            O1C0231_CAPSULE,
            "committed O1C0231 capsule",
            size=24_124,
            sha256=O1C0231_CAPSULE_SHA256,
        ),
        "treatment_commands_suffix": b"".join(
            treatment_command_lines[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
        ),
        "treatment_live_suffix": b"".join(
            treatment_live_lines[ATTEMPT_COUNT + 1 : FINAL_ATTEMPT_COUNT + 1]
        ),
        "treatment_acks_suffix": b"".join(
            treatment_ack_lines[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
        ),
        "treatment_checkpoint_projection_224": treatment_checkpoint_projection(
            treatment_attempts
        ),
        "treatment_checkpoint_full_224": treatment_checkpoint_full_224(
            treatment_attempts
        ),
        "treatment_cp224_physical_prefix": treatment_cp224_physical_prefix(
            treatment_attempts
        ),
        "control_commands_suffix": b"".join(
            control_command_lines[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
        ),
        "control_live_suffix": b"".join(
            control_live_lines[ATTEMPT_COUNT + 1 : FINAL_ATTEMPT_COUNT + 1]
        ),
        "control_acks_suffix": b"".join(
            control_ack_lines[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
        ),
        "control_checkpoint_projection_224": control_checkpoint_projection(
            control_attempts
        ),
    }
    validate_evidence_seals(bundle)
    return bundle


def frozen_bundle() -> dict[str, bytes]:
    bundle = {
        spec.name: read_regular(
            spec.frozen,
            f"frozen {spec.name}",
            allowed_modes=(SEALED_MODE,),
        )
        for spec in EVIDENCE_SPECS
    }
    validate_evidence_seals(bundle)
    return bundle


def option_value(argv: Sequence[object], option: str) -> object:
    positions = [index for index, value in enumerate(argv) if value == option]
    if len(positions) != 1:
        raise CapsuleError(f"semantic argv option {option} is missing or duplicated")
    index = positions[0]
    if index + 1 >= len(argv):
        raise CapsuleError(f"semantic argv option {option} has no value")
    return argv[index + 1]


def validate_treatment_preflight(raw: bytes) -> dict[str, object]:
    capsule = strict_json(raw, "O1C0213 preflight")
    payload = mapping(capsule.get("preflight_payload"), "O1C0213 preflight payload")
    if (
        capsule.get("schema")
        != "o1c0213-assumption-crossover-parallel-preflight-capsule-v2"
        or capsule.get("attempt_id") != TREATMENT_ATTEMPT_ID
        or capsule.get("immutable") is not True
        or capsule.get("preflight_payload_sha256") != O1C0213_PREFLIGHT_PAYLOAD_SHA256
        or sha256_bytes(canonical_compact(payload)) != O1C0213_PREFLIGHT_PAYLOAD_SHA256
    ):
        raise CapsuleError("O1C0213 preflight capsule or payload seal differs")

    dependencies = mapping(payload.get("dependencies"), "O1C0213 dependencies")
    cnf = mapping(dependencies.get("cnf"), "O1C0213 CNF")
    science = mapping(payload.get("scientific_identity"), "O1C0213 science")
    launch = mapping(payload.get("launch"), "O1C0213 launch")
    wire = mapping(payload.get("wire_contract"), "O1C0213 wire contract")
    frozen_inputs = mapping(payload.get("frozen_inputs"), "O1C0213 frozen inputs")
    natural = mapping(frozen_inputs.get("natural_order"), "natural order pin")
    selector = mapping(frozen_inputs.get("o1_order"), "selector order pin")
    argv = sequence(launch.get("semantic_argv"), "O1C0213 semantic argv")
    if (
        cnf.get("bytes") != 39_905_696
        or cnf.get("sha256") != CNF_SHA256
        or science.get("candidate_hex") != CANDIDATE_HEX
        or science.get("parent_exact_clause_mask_hex") != PARENT_MASK_HEX
        or science.get("parent_exact_clause_sha256") != PARENT_CLAUSE_SHA256
        or science.get("parent_exact_clause_width") != PARENT_WIDTH
        or science.get("attempted_drop_variables") != list(DROP_VARIABLES)
        or science.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or science.get("query_mask_hex") != QUERY_MASK_HEX
        or science.get("query_width") != QUERY_WIDTH
        or science.get("conflict_limit_per_query") != CONFLICT_LIMIT
        or science.get("query_limit") != QUERY_LIMIT
        or science.get("seed") != SEED
        or science.get("target_or_reveal_consumed") is not False
        or launch.get("mode") != "selector-crossover"
        or launch.get("crossover_sequence") != CROSSOVER_SEQUENCE
        or launch.get("post_crossover_first_sequence") != CROSSOVER_SEQUENCE
        or launch.get("pre_crossover_sequences") != [0, CROSSOVER_SEQUENCE - 1]
        or launch.get("scientific_wall_timeout_seconds") is not None
        or wire.get("mode") != "selector-crossover"
        or wire.get("cutoff_sequence") != CROSSOVER_SEQUENCE
        or natural.get("sha256") != NATURAL_ORDER_SHA256
        or selector.get("sha256") != SELECTOR_ORDER_SHA256
        or frozen_inputs.get("same_variable_set") is not True
        or frozen_inputs.get("unique_variables") != KEY_VARIABLES
        or frozen_inputs.get("differing_positions") != 255
        or option_value(argv, "--candidate-hex") != CANDIDATE_HEX
        or option_value(argv, "--initial-mask-hex") != PARENT_MASK_HEX
        or option_value(argv, "--inject-proven-clause-sha256") != PARENT_CLAUSE_SHA256
        or option_value(argv, "--conflict-limit") != str(CONFLICT_LIMIT)
        or option_value(argv, "--query-limit") != str(QUERY_LIMIT)
        or option_value(argv, "--seed") != str(SEED)
        or option_value(argv, "--assumption-feed-mode") != "selector-crossover"
        or option_value(argv, "--assumption-crossover-sequence")
        != str(CROSSOVER_SEQUENCE)
    ):
        raise CapsuleError("O1C0213 preflight scientific or actuator identity differs")
    return {"capsule": capsule, "payload": dict(payload), "argv": argv}


def validate_control_preflight(raw: bytes) -> dict[str, object]:
    envelope = strict_json(raw, "O1C0167 preflight")
    payload = mapping(envelope.get("scientific_payload"), "O1C0167 payload")
    if (
        envelope.get("schema")
        != "o1c0167-resident-m238-third-pair-preflight-envelope-v1"
        or envelope.get("attempt_id") != CONTROL_ATTEMPT_ID
        or envelope.get("scientific_payload_sha256") != O1C0167_PREFLIGHT_PAYLOAD_SHA256
        or sha256_bytes(canonical_compact(payload)) != O1C0167_PREFLIGHT_PAYLOAD_SHA256
    ):
        raise CapsuleError("O1C0167 preflight envelope or payload seal differs")

    formula = mapping(payload.get("formula"), "O1C0167 formula")
    query = mapping(payload.get("query"), "O1C0167 query")
    launch = mapping(payload.get("launch"), "O1C0167 launch")
    selector = mapping(payload.get("selector"), "O1C0167 selector")
    argv = sequence(launch.get("semantic_argv"), "O1C0167 semantic argv")
    if (
        formula.get("sha256") != CNF_SHA256
        or formula.get("candidate_hex") != CANDIDATE_HEX
        or formula.get("seed") != SEED
        or query.get("injected_exact_clause_mask_hex") != PARENT_MASK_HEX
        or query.get("injected_exact_clause_sha256") != PARENT_CLAUSE_SHA256
        or query.get("injected_exact_clause_width") != PARENT_WIDTH
        or query.get("attempted_drop_variables") != list(DROP_VARIABLES)
        or query.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or query.get("query_mask_hex") != QUERY_MASK_HEX
        or query.get("query_width") != QUERY_WIDTH
        or query.get("query_clause_sha256") != QUERY_CLAUSE_SHA256
        or query.get("conflict_limit_per_attempt") != CONFLICT_LIMIT
        or query.get("maximum_attempts") != QUERY_LIMIT
        or query.get("seed") != SEED
        or launch.get("controller_max_attempts") != QUERY_LIMIT
        or launch.get("native_query_limit") != QUERY_LIMIT
        or launch.get("one_native_pid") is not True
        or launch.get("one_cadical_instance") is not True
        or launch.get(
            "surviving_learned_clause_DB_and_heuristics_retained_between_attempts"
        )
        is not True
        or launch.get("cold_restart_initial_state")
        != "proven O1C-0161 M240 clause only"
        or launch.get("scientific_wall_timeout_seconds") is not None
        or launch.get("same_attempted_drop_every_attempt") != DROP_MASK_HEX
        or launch.get("same_query_every_attempt") != QUERY_MASK_HEX
        or selector.get("initial_order_sha256") != SELECTOR_ORDER_SHA256
        or selector.get("mutable_live_selector_read_at_execution") is not False
        or option_value(argv, "--candidate-hex") != CANDIDATE_HEX
        or option_value(argv, "--initial-mask-hex") != PARENT_MASK_HEX
        or option_value(argv, "--inject-proven-clause-sha256") != PARENT_CLAUSE_SHA256
        or option_value(argv, "--conflict-limit") != str(CONFLICT_LIMIT)
        or option_value(argv, "--query-limit") != str(QUERY_LIMIT)
        or option_value(argv, "--seed") != str(SEED)
        or "--assumption-feed-mode" in argv
        or "--assumption-crossover-sequence" in argv
    ):
        raise CapsuleError("O1C0167 preflight scientific identity differs")
    return {"envelope": envelope, "payload": dict(payload), "argv": argv}


def validate_parent_capsule(raw: bytes) -> Mapping[str, Any]:
    capsule = strict_json(raw, "O1C0231 parent capsule")
    identity = mapping(capsule.get("o1c0167_identity"), "O1C0231 identity")
    inventory = mapping(capsule.get("evidence_inventory"), "O1C0231 inventory")
    expected_inventory = {
        "live": (
            797_990,
            "e7c68cca0c00fe6a97340e34f82d0242babe5ee5160ac5f308f75b96812bb8cc",
        ),
        "commands": (
            366_168,
            "c87a0fd617f18d17f0f22fc43a26c04e9f751853a56bc389b9b7b646f42f65b2",
        ),
        "acks": (
            329_508,
            "e349b7e9ac20051614198e7c08a3ea2d1cfcb998cda62a185aeece8fc4b66d58",
        ),
        "checkpoint": (
            928_080,
            "dfed98a360e21e2742f3cb36ba9fc6ca21e67dc0fe97a8ab974dfc586f5dbbc4",
        ),
        "preflight": (20_968, O1C0167_PREFLIGHT_SHA256),
    }
    if (
        capsule.get("schema") != "o1c0231-o1c0167-terminal-event-capsule-v1"
        or capsule.get("attempt_id") != "O1C-0231"
        or capsule.get("preserved_attempt_id") != CONTROL_ATTEMPT_ID
        or identity.get("candidate_hex") != CANDIDATE_HEX
        or identity.get("parent_M240_mask_hex") != PARENT_MASK_HEX
        or identity.get("parent_M240_clause_sha256") != PARENT_CLAUSE_SHA256
        or identity.get("drop_variables") != list(DROP_VARIABLES)
        or identity.get("drop_mask_hex") != DROP_MASK_HEX
        or identity.get("query_M238_mask_hex") != QUERY_MASK_HEX
        or identity.get("query_M238_clause_sha256") != QUERY_CLAUSE_SHA256
        or identity.get("conflict_limit_per_attempt") != CONFLICT_LIMIT
        or identity.get("maximum_attempts") != QUERY_LIMIT
        or identity.get("seed") != SEED
    ):
        raise CapsuleError("committed O1C0231 identity differs")
    for name, (size, digest) in expected_inventory.items():
        record = mapping(inventory.get(name), f"O1C0231 inventory {name}")
        if record.get("bytes") != size or record.get("sha256") != digest:
            raise CapsuleError(f"committed O1C0231 inventory differs: {name}")
    return capsule


def parse_order(raw: bytes, label: str) -> tuple[int, ...]:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CapsuleError(f"{label}: order is not ASCII") from exc
    if not text.endswith("\n"):
        raise CapsuleError(f"{label}: order lacks final LF")
    try:
        values = tuple(int(item) for item in text.splitlines())
    except ValueError as exc:
        raise CapsuleError(f"{label}: order has a non-integer row") from exc
    if len(values) != KEY_VARIABLES or sorted(values) != list(
        range(1, KEY_VARIABLES + 1)
    ):
        raise CapsuleError(f"{label}: order is not a permutation of 1..256")
    return values


def mask_test(mask_hex: str, variable: int) -> bool:
    raw = bytes.fromhex(mask_hex)
    bit = variable - 1
    return bool((raw[bit // 8] >> (bit % 8)) & 1)


def candidate_literal(variable: int) -> int:
    candidate = bytes.fromhex(CANDIDATE_HEX)
    bit = variable - 1
    return variable if (candidate[bit // 8] >> (bit % 8)) & 1 else -variable


def validate_orders(
    natural_raw: bytes,
    selector_raw: bytes,
) -> dict[str, object]:
    natural = parse_order(natural_raw, "natural feed order")
    selector = parse_order(selector_raw, "selector order")
    differing_positions = sum(
        left != right for left, right in zip(natural, selector, strict=True)
    )
    natural_selected = tuple(
        variable for variable in natural if mask_test(QUERY_MASK_HEX, variable)
    )
    selector_selected = tuple(
        variable for variable in selector if mask_test(QUERY_MASK_HEX, variable)
    )
    if (
        differing_positions != 255
        or len(natural_selected) != QUERY_WIDTH
        or len(selector_selected) != QUERY_WIDTH
        or set(natural_selected) != set(selector_selected)
        or natural_selected == selector_selected
    ):
        raise CapsuleError("natural/selector order intervention contract differs")
    variable_set = sorted(natural_selected)
    signed_literals = sorted(candidate_literal(variable) for variable in variable_set)
    return {
        "natural_full_order_sha256": sha256_bytes(natural_raw),
        "selector_full_order_sha256": sha256_bytes(selector_raw),
        "full_order_differing_positions": differing_positions,
        "selected_count": len(variable_set),
        "same_selected_variable_set": True,
        "same_candidate_derived_polarities": True,
        "selected_variable_set_sha256": sha256_bytes(canonical_compact(variable_set)),
        "signed_literal_multiset_sha256": sha256_bytes(
            canonical_compact(signed_literals)
        ),
        "natural_selected_call_order_sha256": sha256_bytes(
            canonical_compact(natural_selected)
        ),
        "selector_selected_call_order_sha256": sha256_bytes(
            canonical_compact(selector_selected)
        ),
        "selected_call_orders_differ": True,
    }


def validate_header(
    header: Mapping[str, Any],
    *,
    treatment: bool,
) -> int:
    schema = TREATMENT_HEADER_SCHEMA if treatment else CONTROL_HEADER_SCHEMA
    native_pid = TREATMENT_NATIVE_PID if treatment else CONTROL_NATIVE_PID
    if (
        header.get("schema") != schema
        or header.get("native_pid") != native_pid
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != VARIABLES
        or header.get("key_variables") != KEY_VARIABLES
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != PARENT_MASK_HEX
        or header.get("initial_width") != PARENT_WIDTH
        or header.get("injected_clause_sha256") != PARENT_CLAUSE_SHA256
        or header.get("feed_order_sha256") != NATURAL_ORDER_SHA256
        or header.get("initial_selector_generation") != INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256") != SELECTOR_ORDER_SHA256
        or header.get("conflict_limit_per_query") != CONFLICT_LIMIT
        or header.get("query_limit") != QUERY_LIMIT
        or header.get("seed") != SEED
        or header.get("active_generation") != 0
        or header.get("scientific_timeout") is not None
        or header.get("target_or_reveal_consumed") is not False
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
    ):
        arm = "O1C0213" if treatment else "O1C0167"
        raise CapsuleError(f"{arm} native header identity differs")
    if treatment:
        if (
            header.get("assumption_feed_mode") != "selector-crossover"
            or header.get("assumption_crossover_sequence") != CROSSOVER_SEQUENCE
            or header.get("command_schema") != TREATMENT_COMMAND_SCHEMA
            or header.get("receipt_schema") != TREATMENT_RECEIPT_SCHEMA
        ):
            raise CapsuleError("O1C0213 actuator header differs")
    elif (
        "assumption_feed_mode" in header
        or "assumption_crossover_sequence" in header
        or header.get("command_schema") != CONTROL_COMMAND_SCHEMA
        or header.get("receipt_schema") != CONTROL_RECEIPT_SCHEMA
    ):
        raise CapsuleError("O1C0167 static-natural header differs")
    return native_pid


def expected_prior(sequence_index: int) -> int | None:
    return None if sequence_index == 0 else sequence_index - 1


def validate_commands(
    treatment_commands: Sequence[Mapping[str, Any]],
    control_commands: Sequence[Mapping[str, Any]],
) -> None:
    if (
        len(treatment_commands) != FINAL_ATTEMPT_COUNT
        or len(control_commands) != FINAL_ATTEMPT_COUNT
    ):
        raise CapsuleError("r0..r223 command prefix counts differ")
    for index, (treatment, control) in enumerate(
        zip(treatment_commands, control_commands, strict=True)
    ):
        prior = expected_prior(index)
        common_expected = {
            "command": "query",
            "sequence": index,
            "previous_receipt_sequence": prior,
            "attempted_count": index,
            "expected_active_generation": 0,
            "expected_active_mask_hex": PARENT_MASK_HEX,
            "expected_selector_generation": INITIAL_SELECTOR_GENERATION + index,
            "expected_selector_order_sha256": SELECTOR_ORDER_SHA256,
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": prior,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
        }
        for field, expected in common_expected.items():
            if treatment.get(field) != expected or control.get(field) != expected:
                raise CapsuleError(f"command {field} differs at r{index}")
        if (
            treatment.get("schema") != TREATMENT_COMMAND_SCHEMA
            or treatment.get("command_id") != f"O1C0213_M238_{index:03d}"
            or treatment.get("policy_label") != "assumption_crossover_m238"
            or treatment.get("context_label") != "m238_p200_p18"
            or treatment.get("phase") != "motif"
            or control.get("schema") != CONTROL_COMMAND_SCHEMA
            or control.get("command_id") != f"O1C0167_M238_{index:03d}"
            or control.get("policy_label") != "third_pair_cold_successor"
            or control.get("context_label") != "m238_p200_p18"
            or control.get("phase") != "motif"
        ):
            raise CapsuleError(f"command schema or arm label differs at r{index}")
        if any(
            treatment.get(field) != control.get(field)
            for field in COMMAND_IDENTITY_FIELDS
        ):
            raise CapsuleError(f"matched command identity differs at r{index}")


def validate_common_receipt(
    receipt: Mapping[str, Any],
    *,
    sequence_index: int,
    native_pid: int,
    schema: str,
    command_prefix: str,
    policy_label: str,
    cumulative: dict[str, int],
) -> None:
    prior = expected_prior(sequence_index)
    if (
        receipt.get("schema") != schema
        or receipt.get("native_pid") != native_pid
        or receipt.get("command_sequence") != sequence_index
        or receipt.get("command_id") != f"{command_prefix}{sequence_index:03d}"
        or receipt.get("previous_receipt_sequence") != prior
        or receipt.get("policy_label") != policy_label
        or receipt.get("context_label") != "m238_p200_p18"
        or receipt.get("phase") != "motif"
        or receipt.get("attempted_count") != sequence_index
        or receipt.get("child_index") is not None
        or receipt.get("depth") != 0
        or receipt.get("parent_id") is not None
        or receipt.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or receipt.get("mask_attempt_ordinal") != sequence_index
        or receipt.get("retry_of_sequence") != prior
        or receipt.get("query_mask_hex") != QUERY_MASK_HEX
        or receipt.get("query_width") != QUERY_WIDTH
        or receipt.get("status") != 0
        or receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
        or receipt.get("result_core_width") != 0
        or receipt.get("key_model_hex") is not None
        or receipt.get("public_verification_required") is not False
        or receipt.get("adopted_core") is not False
        or receipt.get("active_generation_before") != 0
        or receipt.get("active_generation_after") != 0
        or receipt.get("active_mask_before_hex") != PARENT_MASK_HEX
        or receipt.get("active_mask_after_hex") != PARENT_MASK_HEX
        or receipt.get("active_width_after") != PARENT_WIDTH
        or receipt.get("expected_selector_generation")
        != INITIAL_SELECTOR_GENERATION + sequence_index
        or receipt.get("expected_selector_order_sha256") != SELECTOR_ORDER_SHA256
        or receipt.get("observed_selector_generation")
        != INITIAL_SELECTOR_GENERATION + sequence_index
        or receipt.get("observed_selector_order_sha256") != SELECTOR_ORDER_SHA256
        or receipt.get("selector_reload_status")
        != ("unchanged" if sequence_index == 0 else "metadata_advanced")
    ):
        raise CapsuleError(f"receipt invariant differs at r{sequence_index}")
    for stem in ("conflicts", "decisions", "propagations"):
        delta = integer(
            receipt.get(f"delta_{stem}"),
            f"r{sequence_index} delta {stem}",
            1,
        )
        cumulative[stem] += delta
        if receipt.get(f"cumulative_{stem}") != cumulative[stem]:
            raise CapsuleError(
                f"receipt cumulative {stem} differs at r{sequence_index}"
            )
    integer(
        receipt.get("wall_microseconds"),
        f"r{sequence_index} wall microseconds",
        1,
    )


def validate_treatment_actuator(
    receipt: Mapping[str, Any],
    sequence_index: int,
) -> None:
    if sequence_index < CROSSOVER_SEQUENCE:
        expected_source = "natural-feed"
        expected_sha256 = NATURAL_ORDER_SHA256
    else:
        expected_source = "selector"
        expected_sha256 = SELECTOR_ORDER_SHA256
    if (
        receipt.get("assumption_order_source") != expected_source
        or receipt.get("assumption_order_sha256") != expected_sha256
        or receipt.get("assumption_count") != QUERY_WIDTH
    ):
        raise CapsuleError(f"receipt assumption actuator differs at r{sequence_index}")


def validate_line_hashes(
    receipt_lines: Sequence[bytes],
    ack_lines: Sequence[bytes],
    expected: Mapping[int, Mapping[str, object]],
    label: str,
) -> None:
    for index, pins in expected.items():
        receipt = receipt_lines[index]
        ack = ack_lines[index]
        if (
            len(receipt) != pins["receipt_bytes"]
            or sha256_bytes(receipt) != pins["receipt_sha256"]
            or len(ack) != pins["ack_bytes"]
            or sha256_bytes(ack) != pins["ack_sha256"]
        ):
            raise CapsuleError(f"{label} physical LF seal differs at r{index}")


def validate_acks(
    treatment_acks: Sequence[Mapping[str, Any]],
    control_acks: Sequence[Mapping[str, Any]],
) -> None:
    if (
        len(treatment_acks) != FINAL_ATTEMPT_COUNT
        or len(control_acks) != FINAL_ATTEMPT_COUNT
    ):
        raise CapsuleError("r0..r223 ACK prefix counts differ")
    for index, (treatment, control) in enumerate(
        zip(treatment_acks, control_acks, strict=True)
    ):
        previous_generation = INITIAL_SELECTOR_GENERATION + index
        generation = previous_generation + 1
        treatment_ingest = mapping(
            treatment.get("controller_ingest"),
            f"O1C0213 ACK controller ingest r{index}",
        )
        control_ingest = mapping(
            control.get("controller_ack"),
            f"O1C0167 ACK controller ingest r{index}",
        )
        common_ingest = {
            "receipt_sequence": index,
            "receipt_ingested": True,
            "previous_selector_generation": previous_generation,
            "selector_generation": generation,
            "selector_order_sha256": SELECTOR_ORDER_SHA256,
            "order_changed": False,
        }
        if (
            treatment.get("schema") != TREATMENT_ACK_SCHEMA
            or treatment.get("receipt_sequence") != index
            or treatment.get("selector_generation") != generation
            or treatment.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
            or treatment.get("metadata_fsynced_before_ack") is not True
            or treatment.get("ack_fsynced_before_next_command") is not True
            or control.get("schema") != CONTROL_ACK_SCHEMA
            or control.get("receipt_sequence") != index
            or control.get("selector_generation") != generation
            or control.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
            or control.get("receipt_fsynced_before_ingest") is not True
            or control.get("receipt_ingested") is not True
            or control.get("metadata_fsynced_before_ACK") is not True
            or control.get("ACK_fsynced_before_next_command") is not True
            or control.get("order_changed") is not False
        ):
            raise CapsuleError(
                f"ACK durability or selector invariant differs at r{index}"
            )
        for field, expected in common_ingest.items():
            if (
                treatment_ingest.get(field) != expected
                or control_ingest.get(field) != expected
            ):
                raise CapsuleError(f"ACK controller {field} differs at r{index}")


def require_exact_value(left: object, right: object, label: str) -> None:
    if canonical_compact(left) != canonical_compact(right):
        raise CapsuleError(f"{label} differs")


def validate_prehistory_identity(
    treatment_receipts: Sequence[Mapping[str, Any]],
    control_receipts: Sequence[Mapping[str, Any]],
) -> dict[str, object]:
    comparisons = 0
    mismatches: list[dict[str, object]] = []
    for index in range(PREHISTORY_COUNT):
        treatment = treatment_receipts[index]
        control = control_receipts[index]
        for field in IDENTITY_FIELDS:
            comparisons += 1
            if (
                field not in treatment
                or field not in control
                or canonical_compact(treatment.get(field))
                != canonical_compact(control.get(field))
            ):
                mismatches.append({"sequence": index, "field": field})
    expected_comparisons = PREHISTORY_COUNT * len(IDENTITY_FIELDS)
    if (
        comparisons != 3_840
        or comparisons != expected_comparisons
        or mismatches
        or len(IDENTITY_FIELDS) != 20
    ):
        raise CapsuleError("r0..r191 20-field cold-prehistory identity gate failed")
    return {
        "sequence_range": [0, PREHISTORY_COUNT - 1],
        "receipt_count": PREHISTORY_COUNT,
        "field_count": len(IDENTITY_FIELDS),
        "fields": list(IDENTITY_FIELDS),
        "explicit_exclusions": list(IDENTITY_EXCLUSIONS),
        "comparison_count": comparisons,
        "expected_comparison_count": 3_840,
        "mismatches": mismatches,
        "result": "PASS_3840_OF_3840",
    }


def validate_treatment_checkpoint(
    raw: bytes,
    receipts: Sequence[Mapping[str, Any]],
    acks: Sequence[Mapping[str, Any]],
    *,
    expected_count: int = ATTEMPT_COUNT,
) -> tuple[list[Mapping[str, Any]], dict[str, object]]:
    projection = strict_json(raw, "O1C0213 checkpoint projection")
    if canonical_compact(projection) != raw:
        raise CapsuleError("O1C0213 checkpoint projection is not canonical")
    if set(projection) != {
        "schema",
        "attempt_id",
        "native_pid",
        "crossover_sequence",
        "target_or_reveal_consumed",
        "attempts",
    }:
        raise CapsuleError("O1C0213 stable projection inventory differs")
    attempts_raw = sequence(projection.get("attempts"), "O1C0213 attempts")
    attempts = [
        mapping(attempt, f"O1C0213 checkpoint attempt {index}")
        for index, attempt in enumerate(attempts_raw)
    ]
    if (
        projection.get("schema") != TREATMENT_CHECKPOINT_SCHEMA
        or projection.get("attempt_id") != TREATMENT_ATTEMPT_ID
        or projection.get("native_pid") != TREATMENT_NATIVE_PID
        or projection.get("crossover_sequence") != CROSSOVER_SEQUENCE
        or projection.get("target_or_reveal_consumed") is not False
        or len(attempts) != expected_count
        or len(receipts) != expected_count
        or len(acks) != expected_count
    ):
        raise CapsuleError("O1C0213 checkpoint stable projection differs")

    receipt_fields = (
        "status",
        "query_mask_hex",
        "query_width",
        "assumption_order_source",
        "assumption_order_sha256",
        "assumption_count",
        "delta_conflicts",
        "delta_decisions",
        "delta_propagations",
    )
    for index, (attempt, receipt, ack) in enumerate(
        zip(attempts, receipts, acks, strict=True)
    ):
        ingest = mapping(
            attempt.get("controller_ingest"),
            f"O1C0213 checkpoint ingest r{index}",
        )
        actuator = mapping(
            ingest.get("assumption_actuator"),
            f"O1C0213 checkpoint actuator r{index}",
        )
        if (
            attempt.get("sequence") != index
            or attempt.get("selector_ack") != ack
            or ingest.get("receipt_ingested") is not True
            or ingest.get("receipt_sequence") != index
            or actuator.get("sequence") != index
        ):
            raise CapsuleError(f"O1C0213 checkpoint parity differs at r{index}")
        for field in receipt_fields:
            require_exact_value(
                attempt.get(field),
                receipt.get(field),
                f"O1C0213 checkpoint {field} at r{index}",
            )
        for field in ACTUATOR_FIELDS:
            require_exact_value(
                actuator.get(field),
                receipt.get(field),
                f"O1C0213 nested actuator {field} at r{index}",
            )

    r192 = receipts[CROSSOVER_SEQUENCE]
    attempt192 = attempts[CROSSOVER_SEQUENCE]
    actuator192 = mapping(
        mapping(
            attempt192.get("controller_ingest"),
            "O1C0213 r192 controller ingest",
        ).get("assumption_actuator"),
        "O1C0213 r192 nested actuator",
    )
    expected = {
        "assumption_order_source": "selector",
        "assumption_order_sha256": SELECTOR_ORDER_SHA256,
        "assumption_count": QUERY_WIDTH,
        "query_width": QUERY_WIDTH,
    }
    checks: list[dict[str, object]] = []
    for layer_name, layer in (
        ("LIVE_receipt", r192),
        ("checkpoint_attempt", attempt192),
        ("controller_ingest_assumption_actuator", actuator192),
    ):
        for field, expected_value in expected.items():
            actual = layer.get(field)
            passed = canonical_compact(actual) == canonical_compact(expected_value)
            checks.append(
                {
                    "layer": layer_name,
                    "field": field,
                    "expected": expected_value,
                    "actual": actual,
                    "passed": passed,
                }
            )
    if len(checks) != 12 or not all(check["passed"] is True for check in checks):
        raise CapsuleError("r192 12-field actuator gate failed")
    return attempts, {
        "sequence": CROSSOVER_SEQUENCE,
        "check_count": len(checks),
        "passed_count": sum(check["passed"] is True for check in checks),
        "checks": checks,
        "result": "PASS_12_OF_12",
    }


def validate_cp203_physical_prefix(
    raw: bytes,
    attempts: Sequence[Mapping[str, Any]],
) -> None:
    expected = treatment_cp203_physical_prefix(attempts)
    if raw != expected:
        raise CapsuleError("CP203 mutable-header physical prefix differs")
    if not raw.startswith(b'{"attempt_count":203,"attempt_id":"O1C-0213","attempts":['):
        raise CapsuleError("CP203 physical prefix outer-count provenance differs")
    if raw.endswith(b"]}") or raw.endswith(b"\n"):
        raise CapsuleError("CP203 physical prefix was mislabeled as complete JSON")


def validate_cp224_physical_prefix(
    raw: bytes,
    attempts: Sequence[Mapping[str, Any]],
) -> None:
    expected = treatment_cp224_physical_prefix(attempts)
    if raw != expected:
        raise CapsuleError("CP224 physical prefix differs")
    if not raw.startswith(b'{"attempt_count":224,"attempt_id":"O1C-0213","attempts":['):
        raise CapsuleError("CP224 physical prefix outer-count provenance differs")
    if raw.endswith(b"]}") or raw.endswith(b"\n"):
        raise CapsuleError("CP224 physical prefix was mislabeled as complete JSON")


def validate_treatment_checkpoint_full_224(
    raw: bytes,
    attempts: Sequence[Mapping[str, Any]],
) -> Mapping[str, Any]:
    checkpoint = strict_json(raw, "O1C0213 full historical CP224")
    if canonical_compact(checkpoint) + b"\n" != raw:
        raise CapsuleError("O1C0213 full historical CP224 is not canonical plus LF")
    if raw != treatment_checkpoint_full_224(attempts):
        raise CapsuleError("O1C0213 full historical CP224 envelope or attempts differ")
    return checkpoint


def validate_control_checkpoint(
    raw: bytes,
    receipts: Sequence[Mapping[str, Any]],
    receipt_lines: Sequence[bytes],
    acks: Sequence[Mapping[str, Any]],
    *,
    expected_count: int = ATTEMPT_COUNT,
) -> list[Mapping[str, Any]]:
    projection = strict_json(raw, "O1C0167 checkpoint projection")
    if canonical_compact(projection) != raw:
        raise CapsuleError("O1C0167 checkpoint projection is not canonical")
    if set(projection) != {
        "schema",
        "attempt_id",
        "native_pid",
        "single_native_pid",
        "same_solver_instance",
        "active_generation",
        "attempts",
    }:
        raise CapsuleError("O1C0167 checkpoint projection inventory differs")
    attempts_raw = sequence(projection.get("attempts"), "O1C0167 attempts")
    attempts = [
        mapping(attempt, f"O1C0167 checkpoint attempt {index}")
        for index, attempt in enumerate(attempts_raw)
    ]
    if (
        projection.get("schema") != CONTROL_CHECKPOINT_SCHEMA
        or projection.get("attempt_id") != CONTROL_ATTEMPT_ID
        or projection.get("native_pid") != CONTROL_NATIVE_PID
        or projection.get("single_native_pid") is not True
        or projection.get("same_solver_instance") is not True
        or projection.get("active_generation") != 0
        or len(attempts) != expected_count
        or len(receipts) != expected_count
        or len(receipt_lines) != expected_count
        or len(acks) != expected_count
    ):
        raise CapsuleError("O1C0167 checkpoint projection identity differs")

    receipt_to_attempt = (
        ("status", "status"),
        ("query_mask_hex", "query_mask_hex"),
        ("query_width", "query_width"),
        ("attempted_drop_mask_hex", "attempted_drop_mask_hex"),
        ("mask_attempt_ordinal", "mask_attempt_ordinal"),
        ("retry_of_sequence", "retry_of_sequence"),
        ("delta_conflicts", "delta_conflicts"),
        ("delta_decisions", "delta_decisions"),
        ("delta_propagations", "delta_propagations"),
        ("cumulative_conflicts", "cumulative_conflicts"),
        ("cumulative_decisions", "cumulative_decisions"),
        ("cumulative_propagations", "cumulative_propagations"),
        ("wall_microseconds", "native_query_wall_microseconds"),
    )
    for index, (attempt, receipt, receipt_raw, ack) in enumerate(
        zip(attempts, receipts, receipt_lines, acks, strict=True)
    ):
        if (
            attempt.get("attempt_index") != index
            or attempt.get("native_pid") != CONTROL_NATIVE_PID
            or attempt.get("same_native_pid") is not True
            or attempt.get("receipt_sha256") != sha256_bytes(receipt_raw)
            or attempt.get("selector_ACK") != ack
        ):
            raise CapsuleError(f"O1C0167 checkpoint parity differs at r{index}")
        for receipt_field, attempt_field in receipt_to_attempt:
            require_exact_value(
                receipt.get(receipt_field),
                attempt.get(attempt_field),
                f"O1C0167 checkpoint {receipt_field} at r{index}",
            )
    return attempts


def validate_pid(
    raw: bytes,
    treatment_argv: Sequence[object],
) -> Mapping[str, Any]:
    pid = strict_json(raw, "O1C0213 PID")
    if canonical_compact(pid) + b"\n" != raw:
        raise CapsuleError("O1C0213 PID manifest is not canonical JSON plus LF")
    argv = sequence(pid.get("semantic_argv"), "O1C0213 PID semantic argv")
    if (
        pid.get("schema") != TREATMENT_PID_SCHEMA
        or pid.get("attempt_id") != TREATMENT_ATTEMPT_ID
        or pid.get("native_pid") != TREATMENT_NATIVE_PID
        or pid.get("controller_pid") != 15_998
        or pid.get("single_cold_native_pid") is not True
        or pid.get("solver_threads") != 1
        or pid.get("controller_nice") != 10
        or pid.get("native_nice") != 10
        or pid.get("gpu_mps_metal_enabled") is not False
        or pid.get("resource_check_interval_queries") != 8
        or pid.get("memory_pressure_floor_percent") != 20
        or pid.get("preflight_capsule_sha256") != O1C0213_PREFLIGHT_SHA256
        or pid.get("resource_gate_sha256")
        != "04f873f0fc693c9029724faebf900da09ac6b11b1a805e7607604f2bea843d5b"
        or canonical_compact(argv) != canonical_compact(treatment_argv)
    ):
        raise CapsuleError("O1C0213 PID/process-continuity manifest differs")
    return pid


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    if not values:
        raise CapsuleError("cannot compute median of empty values")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def receipt_fraction(
    receipt: Mapping[str, Any],
    numerator: str,
    denominator: str,
) -> Fraction:
    return Fraction(
        integer(receipt.get(numerator), numerator),
        integer(receipt.get(denominator), denominator, 1),
    )


def raw_window_medians(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
) -> tuple[Fraction, Fraction, Fraction]:
    window = receipts[start : start + BLOCK_SIZE]
    if len(window) != BLOCK_SIZE:
        raise CapsuleError(f"score window r{start} is incomplete")
    return (
        median_fraction(
            [
                receipt_fraction(row, "delta_propagations", "delta_conflicts")
                for row in window
            ]
        ),
        median_fraction(
            [
                receipt_fraction(row, "delta_decisions", "delta_conflicts")
                for row in window
            ]
        ),
        median_fraction(
            [
                receipt_fraction(row, "wall_microseconds", "delta_propagations")
                for row in window
            ]
        ),
    )


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


@dataclass(frozen=True, slots=True)
class WindowScore:
    sequence_start: int
    sequence_end: int
    selector_generation_end: int
    propagations_per_conflict: Fraction
    decisions_per_conflict: Fraction
    wall_us_per_propagation: Fraction
    rp: Fraction
    rd: Fraction
    rw: Fraction
    score_squared: Fraction
    qualifies: bool

    @property
    def structural_score(self) -> float:
        return math.sqrt(float(self.rp * self.rd))

    @property
    def k(self) -> float:
        return math.sqrt(float(self.score_squared))

    @property
    def structural_green(self) -> bool:
        return (
            self.rp * self.rd >= Fraction(7, 4) ** 2
            and self.rp >= Fraction(3, 2)
            and self.rd >= Fraction(2, 1)
        )

    @property
    def routing_state(self) -> str:
        if self.qualifies:
            return "GREEN"
        if self.structural_green:
            return "STRUCTURAL_GREEN_COST_CONTENDED"
        return "NOT_GREEN"

    def document(self) -> dict[str, object]:
        return {
            "sequence_start": self.sequence_start,
            "sequence_end": self.sequence_end,
            "selector_generation_end": self.selector_generation_end,
            "medians": {
                "propagations_per_conflict": fraction_document(
                    self.propagations_per_conflict
                ),
                "decisions_per_conflict": fraction_document(
                    self.decisions_per_conflict
                ),
                "wall_microseconds_per_propagation": fraction_document(
                    self.wall_us_per_propagation
                ),
            },
            "relative": {
                "RP": fraction_document(self.rp),
                "RD": fraction_document(self.rd),
                "RW": fraction_document(self.rw),
                "structural_score_squared": fraction_document(self.rp * self.rd),
                "structural_score": self.structural_score,
                "structural_score_float_hex": self.structural_score.hex(),
                "K_squared": fraction_document(self.score_squared),
                "K": self.k,
                "K_float_hex": self.k.hex(),
            },
            "thresholds": {
                "K_at_least_1_75": self.score_squared >= Fraction(7, 4) ** 2,
                "RP_at_least_1_5": self.rp >= Fraction(3, 2),
                "RD_at_least_2": self.rd >= Fraction(2, 1),
                "RW_at_most_1_25": self.rw <= Fraction(5, 4),
            },
            "structural_green": self.structural_green,
            "routing_state": self.routing_state,
            "qualifies": self.qualifies,
        }


def window_score(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> WindowScore:
    p_value, d_value, w_value = raw_window_medians(receipts, start)
    p_base, d_base, w_base = baseline
    rp = p_value / p_base
    rd = d_base / d_value
    rw = w_value / w_base
    penalty = max(Fraction(1), rw)
    score_squared = rp * rd / (penalty * penalty)
    qualifies = (
        score_squared >= Fraction(7, 4) ** 2
        and rp >= Fraction(3, 2)
        and rd >= Fraction(2, 1)
        and rw <= Fraction(5, 4)
    )
    end = start + BLOCK_SIZE - 1
    return WindowScore(
        start,
        end,
        integer(
            receipts[end].get("observed_selector_generation"),
            f"r{start} selector generation",
        ),
        p_value,
        d_value,
        w_value,
        rp,
        rd,
        rw,
        score_squared,
        qualifies,
    )


def window_totals(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
) -> dict[str, int]:
    block = receipts[start : start + BLOCK_SIZE]
    if len(block) != BLOCK_SIZE:
        raise CapsuleError(f"totals window r{start} is incomplete")
    return {
        "conflicts": sum(
            integer(row.get("delta_conflicts"), "window conflicts") for row in block
        ),
        "decisions": sum(
            integer(row.get("delta_decisions"), "window decisions") for row in block
        ),
        "propagations": sum(
            integer(row.get("delta_propagations"), "window propagations")
            for row in block
        ),
        "wall_microseconds": sum(
            integer(row.get("wall_microseconds"), "window wall") for row in block
        ),
    }


def block_totals(
    receipts: Sequence[Mapping[str, Any]],
) -> dict[str, int]:
    return window_totals(receipts, BLOCK_START)


def validate_scores(
    treatment_receipts: Sequence[Mapping[str, Any]],
    control_receipts: Sequence[Mapping[str, Any]],
) -> dict[str, object]:
    treatment_baseline = raw_window_medians(treatment_receipts, 0)
    control_baseline = raw_window_medians(control_receipts, 0)
    expected_common_baseline = (
        Fraction(2_396_122_010_321, 33_562_624),
        Fraction(10_759_023, 2_798_251),
    )
    if (
        treatment_baseline[:2] != expected_common_baseline
        or control_baseline[:2] != expected_common_baseline
    ):
        raise CapsuleError("matched structural r0..r7 baselines differ")
    if treatment_baseline[2] != Fraction(1_224_625_772_942_983, 5_952_519_626_098_036):
        raise CapsuleError("O1C0213 descriptive wall baseline differs")
    if control_baseline[2] != Fraction(6_585_682_903_679_321, 38_468_672_793_781_252):
        raise CapsuleError("O1C0167 descriptive wall baseline differs")

    treatment = window_score(treatment_receipts, BLOCK_START, treatment_baseline)
    control = window_score(control_receipts, BLOCK_START, control_baseline)
    treatment_document = treatment.document()
    control_document = control.document()
    treatment_document_raw = canonical_compact(treatment_document) + b"\n"
    control_document_raw = canonical_compact(control_document) + b"\n"
    if (
        float(treatment.rp) != TREATMENT_SCORE_DECIMALS["RP"]
        or float(treatment.rd) != TREATMENT_SCORE_DECIMALS["RD"]
        or float(treatment.rw) != TREATMENT_SCORE_DECIMALS["RW"]
        or treatment.k != TREATMENT_SCORE_DECIMALS["K"]
        or treatment.routing_state != "GREEN"
        or not treatment.qualifies
        or len(treatment_document_raw) != TREATMENT_SCORE_DOCUMENT_BYTES
        or sha256_bytes(treatment_document_raw) != TREATMENT_SCORE_DOCUMENT_SHA256
        or control.routing_state != "GREEN"
        or not control.qualifies
        or len(control_document_raw) != CONTROL_SCORE_DOCUMENT_BYTES
        or sha256_bytes(control_document_raw) != CONTROL_SCORE_DOCUMENT_SHA256
    ):
        raise CapsuleError("canonical r192..r199 score gate differs")

    treatment_totals = block_totals(treatment_receipts)
    control_totals = block_totals(control_receipts)
    deltas = {
        field: treatment_totals[field] - control_totals[field]
        for field in TREATMENT_TOTALS
    }
    if (
        treatment_totals != TREATMENT_TOTALS
        or control_totals != CONTROL_TOTALS
        or deltas != EXPECTED_DELTAS
    ):
        raise CapsuleError("fixed-block C/D/P/wall totals or deltas differ")
    return {
        "treatment_baseline": treatment_baseline,
        "control_baseline": control_baseline,
        "treatment": treatment,
        "control": control,
        "treatment_document": treatment_document,
        "control_document": control_document,
        "treatment_document_raw": treatment_document_raw,
        "control_document_raw": control_document_raw,
        "treatment_totals": treatment_totals,
        "control_totals": control_totals,
        "deltas": deltas,
    }


def validate_persistence_scores(
    treatment_receipts: Sequence[Mapping[str, Any]],
    control_receipts: Sequence[Mapping[str, Any]],
    primary_scores: Mapping[str, object],
) -> dict[str, object]:
    treatment_baseline = primary_scores["treatment_baseline"]
    control_baseline = primary_scores["control_baseline"]
    primary_treatment = primary_scores["treatment"]
    if (
        not isinstance(treatment_baseline, tuple)
        or not isinstance(control_baseline, tuple)
        or not isinstance(primary_treatment, WindowScore)
    ):
        raise CapsuleError("primary score types unavailable to persistence gate")

    blocks: dict[str, dict[str, object]] = {}
    treatment_extension_scores: list[WindowScore] = []
    aggregate = {
        "treatment": {
            "conflicts": 0,
            "decisions": 0,
            "propagations": 0,
            "wall_microseconds": 0,
        },
        "control": {
            "conflicts": 0,
            "decisions": 0,
            "propagations": 0,
            "wall_microseconds": 0,
        },
    }
    for start in PERSISTENCE_BLOCK_STARTS:
        expected = PERSISTENCE_EXPECTED[start]
        treatment = window_score(treatment_receipts, start, treatment_baseline)
        control = window_score(control_receipts, start, control_baseline)
        treatment_document = treatment.document()
        control_document = control.document()
        treatment_document_raw = canonical_compact(treatment_document)
        control_document_raw = canonical_compact(control_document)
        treatment_totals = window_totals(treatment_receipts, start)
        control_totals = window_totals(control_receipts, start)
        deltas = {
            field: treatment_totals[field] - control_totals[field]
            for field in TREATMENT_TOTALS
        }
        for arm_name, score, document_raw, totals in (
            (
                "treatment",
                treatment,
                treatment_document_raw,
                treatment_totals,
            ),
            ("control", control, control_document_raw, control_totals),
        ):
            arm_expected = mapping(expected[arm_name], f"r{start} {arm_name} expected")
            if (
                float(score.rp) != arm_expected["RP"]
                or float(score.rd) != arm_expected["RD"]
                or float(score.rw) != arm_expected["RW"]
                or score.k != arm_expected["K"]
                or score.routing_state != arm_expected["routing_state"]
                or len(document_raw) != arm_expected["document_bytes"]
                or sha256_bytes(document_raw) != arm_expected["document_sha256"]
                or totals != arm_expected["totals"]
            ):
                raise CapsuleError(
                    f"canonical r{start}..r{start + BLOCK_SIZE - 1} "
                    f"{arm_name} persistence score differs"
                )
            for field in aggregate[arm_name]:
                aggregate[arm_name][field] += totals[field]
        if deltas != expected["deltas"]:
            raise CapsuleError(
                f"r{start}..r{start + BLOCK_SIZE - 1} persistence deltas differ"
            )
        treatment_extension_scores.append(treatment)
        blocks[f"r{start}_r{start + BLOCK_SIZE - 1}"] = {
            "treatment": treatment,
            "control": control,
            "treatment_document": treatment_document,
            "control_document": control_document,
            "treatment_document_raw": treatment_document_raw,
            "control_document_raw": control_document_raw,
            "treatment_totals": treatment_totals,
            "control_totals": control_totals,
            "deltas": deltas,
        }

    aggregate_deltas = {
        field: aggregate["treatment"][field] - aggregate["control"][field]
        for field in TREATMENT_TOTALS
    }
    if (
        aggregate["treatment"] != PERSISTENCE_EXTENSION_TOTALS["treatment"]
        or aggregate["control"] != PERSISTENCE_EXTENSION_TOTALS["control"]
        or aggregate_deltas != PERSISTENCE_EXTENSION_TOTALS["deltas"]
    ):
        raise CapsuleError("r200..r223 aggregate persistence totals differ")
    if (
        primary_treatment.routing_state != "GREEN"
        or any(score.routing_state != "GREEN" for score in treatment_extension_scores)
        or len(treatment_extension_scores) != 3
    ):
        raise CapsuleError("treatment four-block GREEN persistence gate failed")
    extension_k_max = max(score.k for score in treatment_extension_scores)
    if extension_k_max >= primary_treatment.k:
        raise CapsuleError(
            "persistence extension unexpectedly replaced primary K maximum"
        )
    return {
        "blocks": blocks,
        "aggregate": {
            "treatment": aggregate["treatment"],
            "control": aggregate["control"],
            "deltas": aggregate_deltas,
        },
        "treatment_consecutive_green_block_count": 4,
        "treatment_extension_green_block_count": 3,
        "primary_K": primary_treatment.k,
        "extension_K_max": extension_k_max,
        "new_K_maximum_in_extension": False,
    }


def audit_bundle(
    bundle: Mapping[str, bytes],
    *,
    enforce_seals: bool = True,
) -> dict[str, object]:
    if enforce_seals:
        validate_evidence_seals(bundle)
    elif set(bundle) != set(SPEC_BY_NAME):
        raise CapsuleError("test evidence inventory differs")

    treatment_preflight = validate_treatment_preflight(bundle["treatment_preflight"])
    control_preflight = validate_control_preflight(bundle["control_preflight"])
    parent_capsule = validate_parent_capsule(bundle["parent_capsule"])
    orders = validate_orders(bundle["natural_order"], bundle["selector_order"])
    treatment_pid = validate_pid(
        bundle["treatment_pid"],
        sequence(treatment_preflight["argv"], "audited O1C0213 argv"),
    )
    if (
        bundle["treatment_stderr"]
        or sha256_bytes(bundle["treatment_stderr"]) != EMPTY_SHA256
    ):
        raise CapsuleError("O1C0213 stderr is not empty at the r199 primary boundary")

    full_prefixes = validate_final_prefix_seals(bundle)
    treatment_live, treatment_live_lines = strict_jsonl(
        full_prefixes["treatment_live"],
        "O1C0213 LIVE r0..r223",
        expected_rows=FINAL_ATTEMPT_COUNT + 1,
        canonical_rows=False,
    )
    treatment_commands, _treatment_command_lines = strict_jsonl(
        full_prefixes["treatment_commands"],
        "O1C0213 commands r0..r223",
        expected_rows=FINAL_ATTEMPT_COUNT,
    )
    treatment_acks, treatment_ack_lines = strict_jsonl(
        full_prefixes["treatment_acks"],
        "O1C0213 ACKs r0..r223",
        expected_rows=FINAL_ATTEMPT_COUNT,
    )
    control_live, control_live_lines = strict_jsonl(
        full_prefixes["control_live"],
        "O1C0167 LIVE r0..r223",
        expected_rows=FINAL_ATTEMPT_COUNT + 1,
        canonical_rows=False,
    )
    control_commands, _control_command_lines = strict_jsonl(
        full_prefixes["control_commands"],
        "O1C0167 commands r0..r223",
        expected_rows=FINAL_ATTEMPT_COUNT,
    )
    control_acks, control_ack_lines = strict_jsonl(
        full_prefixes["control_acks"],
        "O1C0167 ACKs r0..r223",
        expected_rows=FINAL_ATTEMPT_COUNT,
    )

    treatment_header = treatment_live[0]
    control_header = control_live[0]
    validate_header(treatment_header, treatment=True)
    validate_header(control_header, treatment=False)
    common_header_fields = (
        "active_generation",
        "cadical_version",
        "candidate_hex",
        "command_contract",
        "conflict_limit_per_query",
        "feed_order_sha256",
        "initial_mask_hex",
        "initial_selector_generation",
        "initial_selector_order_sha256",
        "initial_width",
        "injected_clause_sha256",
        "key_variables",
        "mask_policy",
        "query_limit",
        "sat_contract",
        "scientific_timeout",
        "seed",
        "state_lifecycle",
        "status0_contract",
        "status20_contract",
        "target_or_reveal_consumed",
        "variables",
    )
    for field in common_header_fields:
        require_exact_value(
            treatment_header.get(field),
            control_header.get(field),
            f"matched native header {field}",
        )

    validate_commands(treatment_commands, control_commands)
    treatment_receipts = treatment_live[1:]
    control_receipts = control_live[1:]
    treatment_cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    control_cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    for index, (treatment, control) in enumerate(
        zip(treatment_receipts, control_receipts, strict=True)
    ):
        validate_common_receipt(
            treatment,
            sequence_index=index,
            native_pid=TREATMENT_NATIVE_PID,
            schema=TREATMENT_RECEIPT_SCHEMA,
            command_prefix="O1C0213_M238_",
            policy_label="assumption_crossover_m238",
            cumulative=treatment_cumulative,
        )
        validate_treatment_actuator(treatment, index)
        validate_common_receipt(
            control,
            sequence_index=index,
            native_pid=CONTROL_NATIVE_PID,
            schema=CONTROL_RECEIPT_SCHEMA,
            command_prefix="O1C0167_M238_",
            policy_label="third_pair_cold_successor",
            cumulative=control_cumulative,
        )

    validate_acks(treatment_acks, control_acks)
    validate_line_hashes(
        treatment_live_lines[1:],
        treatment_ack_lines,
        TREATMENT_LINE_HASHES,
        "O1C0213",
    )
    validate_line_hashes(
        treatment_live_lines[1:],
        treatment_ack_lines,
        TREATMENT_PERSISTENCE_LINE_HASHES,
        "O1C0213 persistence",
    )
    validate_line_hashes(
        control_live_lines[1:],
        control_ack_lines,
        CONTROL_LINE_HASHES,
        "O1C0167",
    )
    prehistory_identity = validate_prehistory_identity(
        treatment_receipts,
        control_receipts,
    )
    treatment_attempts, actuator_gate = validate_treatment_checkpoint(
        bundle["treatment_checkpoint_projection"],
        treatment_receipts[:ATTEMPT_COUNT],
        treatment_acks[:ATTEMPT_COUNT],
    )
    validate_cp203_physical_prefix(
        bundle["treatment_cp203_physical_prefix"],
        treatment_attempts,
    )
    treatment_attempts_224, final_actuator_gate = validate_treatment_checkpoint(
        bundle["treatment_checkpoint_projection_224"],
        treatment_receipts,
        treatment_acks,
        expected_count=FINAL_ATTEMPT_COUNT,
    )
    require_exact_value(
        treatment_attempts_224[:ATTEMPT_COUNT],
        treatment_attempts,
        "O1C0213 CP200/CP224 historical attempt prefix",
    )
    require_exact_value(
        final_actuator_gate,
        actuator_gate,
        "O1C0213 CP200/CP224 r192 actuator gate",
    )
    validate_cp224_physical_prefix(
        bundle["treatment_cp224_physical_prefix"],
        treatment_attempts_224,
    )
    treatment_checkpoint_full_224_value = validate_treatment_checkpoint_full_224(
        bundle["treatment_checkpoint_full_224"],
        treatment_attempts_224,
    )
    control_attempts = validate_control_checkpoint(
        bundle["control_checkpoint_projection"],
        control_receipts[:ATTEMPT_COUNT],
        control_live_lines[1 : ATTEMPT_COUNT + 1],
        control_acks[:ATTEMPT_COUNT],
    )
    control_attempts_224 = validate_control_checkpoint(
        bundle["control_checkpoint_projection_224"],
        control_receipts,
        control_live_lines[1:],
        control_acks,
        expected_count=FINAL_ATTEMPT_COUNT,
    )
    require_exact_value(
        control_attempts_224[:ATTEMPT_COUNT],
        control_attempts,
        "O1C0167 CP200/CP224 historical attempt prefix",
    )
    scores = validate_scores(treatment_receipts, control_receipts)
    persistence_scores = validate_persistence_scores(
        treatment_receipts,
        control_receipts,
        scores,
    )

    if (
        treatment_receipts[CROSSOVER_SEQUENCE - 1].get("assumption_order_source")
        != "natural-feed"
        or treatment_receipts[CROSSOVER_SEQUENCE - 1].get("assumption_order_sha256")
        != NATURAL_ORDER_SHA256
        or treatment_receipts[CROSSOVER_SEQUENCE].get("assumption_order_source")
        != "selector"
        or treatment_receipts[CROSSOVER_SEQUENCE].get("assumption_order_sha256")
        != SELECTOR_ORDER_SHA256
        or treatment_receipts[CROSSOVER_SEQUENCE - 1].get("query_mask_hex")
        != treatment_receipts[CROSSOVER_SEQUENCE].get("query_mask_hex")
        or treatment_receipts[CROSSOVER_SEQUENCE - 1].get("query_width")
        != treatment_receipts[CROSSOVER_SEQUENCE].get("query_width")
    ):
        raise CapsuleError("sole r192 assumption-call-order intervention differs")

    return {
        "treatment_preflight": treatment_preflight,
        "control_preflight": control_preflight,
        "parent_capsule": parent_capsule,
        "orders": orders,
        "treatment_pid": treatment_pid,
        "treatment_header": treatment_header,
        "control_header": control_header,
        "treatment_commands": treatment_commands,
        "control_commands": control_commands,
        "treatment_receipts": treatment_receipts,
        "control_receipts": control_receipts,
        "treatment_live_lines": treatment_live_lines,
        "control_live_lines": control_live_lines,
        "treatment_ack_lines": treatment_ack_lines,
        "control_ack_lines": control_ack_lines,
        "treatment_acks": treatment_acks,
        "control_acks": control_acks,
        "treatment_attempts": treatment_attempts,
        "control_attempts": control_attempts,
        "treatment_attempts_224": treatment_attempts_224,
        "control_attempts_224": control_attempts_224,
        "treatment_checkpoint_full_224": treatment_checkpoint_full_224_value,
        "prehistory_identity": prehistory_identity,
        "actuator_gate": actuator_gate,
        "scores": scores,
        "persistence_scores": persistence_scores,
        "treatment_cumulative_r223": treatment_cumulative,
        "control_cumulative_r223": control_cumulative,
    }


def fraction_text(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def score_capsule_record(
    score: WindowScore,
    baseline: tuple[Fraction, Fraction, Fraction],
    document: Mapping[str, object],
    document_raw: bytes,
    totals: Mapping[str, int],
    *,
    includes_trailing_lf: bool,
) -> dict[str, object]:
    return {
        "receipts": f"r{score.sequence_start}..r{score.sequence_end}",
        "baseline_r0_through_r7": {
            "propagations_per_conflict": fraction_text(baseline[0]),
            "decisions_per_conflict": fraction_text(baseline[1]),
            "wall_microseconds_per_propagation": fraction_text(baseline[2]),
        },
        "totals": dict(totals),
        "RP": float(score.rp),
        "RP_fraction": fraction_text(score.rp),
        "RD": float(score.rd),
        "RD_fraction": fraction_text(score.rd),
        "RW": float(score.rw),
        "RW_fraction": fraction_text(score.rw),
        "K": score.k,
        "K_float_hex": score.k.hex(),
        "K_squared": fraction_text(score.score_squared),
        "routing_state": score.routing_state,
        "canonical_score_document": {
            "bytes": len(document_raw),
            "sha256": sha256_bytes(document_raw),
            "serialization": "canonical sorted compact ASCII",
            "includes_trailing_LF": includes_trailing_lf,
            "document": dict(document),
        },
    }


def evidence_record(spec: EvidenceSpec, raw: bytes) -> dict[str, object]:
    return {
        "frozen_path": str(spec.frozen.relative_to(HERE)),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "mode_octal": "0444",
        "provenance": spec.provenance,
    }


def line_seal_record(
    pins: Mapping[int, Mapping[str, object]],
) -> dict[str, object]:
    return {
        f"r{index}": {
            "receipt": {
                "bytes": values["receipt_bytes"],
                "sha256": values["receipt_sha256"],
                "includes_LF": True,
            },
            "ACK": {
                "bytes": values["ack_bytes"],
                "sha256": values["ack_sha256"],
                "includes_LF": True,
            },
        }
        for index, values in pins.items()
    }


def persistence_capsule_records(
    persistence: Mapping[str, Any],
    treatment_baseline: tuple[Fraction, Fraction, Fraction],
    control_baseline: tuple[Fraction, Fraction, Fraction],
) -> dict[str, object]:
    audited_blocks = mapping(persistence["blocks"], "audited persistence blocks")
    records: dict[str, object] = {}
    for start in PERSISTENCE_BLOCK_STARTS:
        key = f"r{start}_r{start + BLOCK_SIZE - 1}"
        block = mapping(audited_blocks[key], f"audited persistence {key}")
        treatment = block["treatment"]
        control = block["control"]
        treatment_raw = block["treatment_document_raw"]
        control_raw = block["control_document_raw"]
        if (
            not isinstance(treatment, WindowScore)
            or not isinstance(control, WindowScore)
            or not isinstance(treatment_raw, bytes)
            or not isinstance(control_raw, bytes)
        ):
            raise CapsuleError(f"audited persistence score types differ: {key}")
        records[key] = {
            "role": "PROSPECTIVE_PERSISTENCE_BLOCK",
            "treatment": score_capsule_record(
                treatment,
                treatment_baseline,
                mapping(block["treatment_document"], f"{key} treatment document"),
                treatment_raw,
                mapping(block["treatment_totals"], f"{key} treatment totals"),
                includes_trailing_lf=False,
            ),
            "matched_natural_control": score_capsule_record(
                control,
                control_baseline,
                mapping(block["control_document"], f"{key} control document"),
                control_raw,
                mapping(block["control_totals"], f"{key} control totals"),
                includes_trailing_lf=False,
            ),
            "treatment_minus_control": dict(
                mapping(block["deltas"], f"{key} treatment minus control")
            ),
            "causal_endpoint_role": False,
            "generalization_test_role": False,
        }
    return records


def build_capsule(bundle: Mapping[str, bytes]) -> dict[str, object]:
    audit = audit_bundle(bundle)
    scores = mapping(audit["scores"], "audited scores")
    treatment_score = scores["treatment"]
    control_score = scores["control"]
    if not isinstance(treatment_score, WindowScore) or not isinstance(
        control_score, WindowScore
    ):
        raise CapsuleError("audited score types differ")
    treatment_baseline = scores["treatment_baseline"]
    control_baseline = scores["control_baseline"]
    if not isinstance(treatment_baseline, tuple) or not isinstance(
        control_baseline, tuple
    ):
        raise CapsuleError("audited baseline types differ")
    treatment_document = mapping(
        scores["treatment_document"], "treatment score document"
    )
    control_document = mapping(scores["control_document"], "control score document")
    treatment_document_raw = scores["treatment_document_raw"]
    control_document_raw = scores["control_document_raw"]
    if not isinstance(treatment_document_raw, bytes) or not isinstance(
        control_document_raw, bytes
    ):
        raise CapsuleError("audited score document bytes differ")
    treatment_totals = mapping(scores["treatment_totals"], "treatment totals")
    control_totals = mapping(scores["control_totals"], "control totals")
    deltas = mapping(scores["deltas"], "block deltas")
    persistence = mapping(audit["persistence_scores"], "audited persistence")
    orders = mapping(audit["orders"], "audited orders")
    prehistory = mapping(audit["prehistory_identity"], "audited prehistory")
    actuator_gate = mapping(audit["actuator_gate"], "audited actuator gate")
    treatment_pid = mapping(audit["treatment_pid"], "audited treatment PID")
    treatment_receipts = sequence(
        audit["treatment_receipts"], "audited treatment receipts"
    )
    control_receipts = sequence(audit["control_receipts"], "audited control receipts")
    generator_raw = read_regular(GENERATOR, "O1C0232 generator")
    persistence_blocks = persistence_capsule_records(
        persistence,
        treatment_baseline,
        control_baseline,
    )
    persistence_aggregate = mapping(
        persistence["aggregate"],
        "audited persistence aggregate",
    )
    full_prefixes = final_prefix_payloads(bundle)

    inventory = {
        spec.name: evidence_record(spec, bundle[spec.name]) for spec in EVIDENCE_SPECS
    }
    primary_endpoint = {
        "classification": PRIMARY_CLASSIFICATION,
        "predeclared_fixed_block": {
            "receipts": "r192..r199",
            "attempt_count": BLOCK_SIZE,
            "first_treated_receipt": CROSSOVER_SEQUENCE,
            "last_treated_receipt": LAST_SEQUENCE,
            "treatment": score_capsule_record(
                treatment_score,
                treatment_baseline,
                treatment_document,
                treatment_document_raw,
                treatment_totals,
                includes_trailing_lf=True,
            ),
            "matched_natural_control": score_capsule_record(
                control_score,
                control_baseline,
                control_document,
                control_document_raw,
                control_totals,
                includes_trailing_lf=True,
            ),
            "treatment_minus_control": dict(deltas),
            "causal_fields": [
                "delta_conflicts",
                "delta_decisions",
                "delta_propagations",
            ],
            "descriptive_load_sensitive_field": "wall_microseconds",
            "result": PRIMARY_CLASSIFICATION,
        },
        "cold_prehistory_identity_gate": dict(prehistory),
        "r192_actuator_gate": dict(actuator_gate),
        "sole_intervention": {
            "sequence": CROSSOVER_SEQUENCE,
            "mechanism": "solver.assume() call order",
            "control": "static natural-feed order",
            "treatment_before_r192": "natural-feed order",
            "treatment_at_and_after_r192": "selector order",
            "CNF_changed": False,
            "candidate_changed": False,
            "injected_parent_clause_changed": False,
            "query_mask_changed": False,
            "selected_variable_set_changed": False,
            "candidate_derived_polarities_changed": False,
            "assumption_count_changed": False,
            "conflict_budget_changed": False,
            "query_budget_changed": False,
            "seed_changed": False,
            "resident_process_restarted_at_crossover": False,
        },
    }
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "record_date": RECORD_DATE,
        "classification": CLASSIFICATION,
        "primary_endpoint": primary_endpoint,
        "persistence_extension": {
            "classification": CLASSIFICATION,
            "receipts": "r200..r223",
            "status": "SEALED_IN_FINAL_R223_PACKAGE",
            "role": "PROSPECTIVE_PERSISTENCE_ONLY",
            "second_primary_endpoint": False,
            "primary_endpoint_replaced_or_reselected": False,
            "generalization_test": False,
            "fixed_eight_receipt_blocks": persistence_blocks,
            "aggregate_r200_through_r223": dict(persistence_aggregate),
            "treatment_r192_through_r223": {
                "consecutive_fixed_block_count": persistence[
                    "treatment_consecutive_green_block_count"
                ],
                "routing_states": ["GREEN", "GREEN", "GREEN", "GREEN"],
                "primary_K": persistence["primary_K"],
                "extension_K_max": persistence["extension_K_max"],
                "new_K_maximum_in_extension": persistence["new_K_maximum_in_extension"],
                "K_maximum_remains_block": "r192..r199",
            },
            "interpretation": (
                "Prospective persistence extension only; it does not replace or "
                "retroactively select the predeclared r192..r199 primary endpoint, "
                "and it is neither a second primary endpoint nor a generalization "
                "test."
            ),
        },
        "experimental_identity": {
            "formula": {
                "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
                "cnf_sha256": CNF_SHA256,
                "variables": VARIABLES,
                "key_variables": KEY_VARIABLES,
            },
            "candidate_hex": CANDIDATE_HEX,
            "parent_exact_clause": {
                "mask_hex": PARENT_MASK_HEX,
                "width": PARENT_WIDTH,
                "sha256": PARENT_CLAUSE_SHA256,
            },
            "attempted_drop": {
                "variables": list(DROP_VARIABLES),
                "mask_hex": DROP_MASK_HEX,
            },
            "query": {
                "mask_hex": QUERY_MASK_HEX,
                "width": QUERY_WIDTH,
                "clause_sha256": QUERY_CLAUSE_SHA256,
            },
            "budgets": {
                "conflicts_per_query": CONFLICT_LIMIT,
                "native_query_limit": QUERY_LIMIT,
                "seed": SEED,
                "scientific_wall_timeout_seconds": None,
            },
            "assumption_domain": dict(orders),
            "same_CNF_candidate_clause_query_masks_variables_polarities_count_budgets_seed": True,
        },
        "process_continuity": {
            "treatment": {
                "attempt_id": TREATMENT_ATTEMPT_ID,
                "native_pid": TREATMENT_NATIVE_PID,
                "controller_pid": treatment_pid.get("controller_pid"),
                "single_cold_native_pid": True,
                "same_native_pid_r0_through_r199": True,
                "same_native_pid_r0_through_r223": True,
                "one_CaDiCaL_instance": True,
                "resident_state_retained_across_r191_to_r192": True,
                "resident_state_retained_through_r223": True,
            },
            "control": {
                "attempt_id": CONTROL_ATTEMPT_ID,
                "native_pid": CONTROL_NATIVE_PID,
                "single_cold_native_pid": True,
                "same_native_pid_r0_through_r199": True,
                "same_native_pid_r0_through_r223": True,
                "one_CaDiCaL_instance": True,
            },
            "PIDs_intentionally_differ_between_independent_cold_arms": True,
        },
        "bounded_provenance": {
            "evidence_inventory": inventory,
            "treatment_streams_r0_through_r199": {
                "commands": {
                    "bytes": len(bundle["treatment_commands"]),
                    "lines": ATTEMPT_COUNT,
                    "sha256": sha256_bytes(bundle["treatment_commands"]),
                },
                "LIVE_header_plus_receipts": {
                    "bytes": len(bundle["treatment_live"]),
                    "lines": ATTEMPT_COUNT + 1,
                    "sha256": sha256_bytes(bundle["treatment_live"]),
                },
                "ACKs": {
                    "bytes": len(bundle["treatment_acks"]),
                    "lines": ATTEMPT_COUNT,
                    "sha256": sha256_bytes(bundle["treatment_acks"]),
                },
                "physical_LF_receipt_ACK_seals": line_seal_record(
                    TREATMENT_LINE_HASHES
                ),
            },
            "control_streams_r0_through_r199": {
                "source": (
                    "matched prefixes from committed O1C0231 frozen artifacts, "
                    "never the mutable historical O1C0167 source directory"
                ),
                "commands": {
                    "bytes": len(bundle["control_commands"]),
                    "lines": ATTEMPT_COUNT,
                    "sha256": sha256_bytes(bundle["control_commands"]),
                },
                "LIVE_header_plus_receipts": {
                    "bytes": len(bundle["control_live"]),
                    "lines": ATTEMPT_COUNT + 1,
                    "sha256": sha256_bytes(bundle["control_live"]),
                },
                "ACKs": {
                    "bytes": len(bundle["control_acks"]),
                    "lines": ATTEMPT_COUNT,
                    "sha256": sha256_bytes(bundle["control_acks"]),
                },
                "physical_LF_receipt_ACK_seals": line_seal_record(CONTROL_LINE_HASHES),
            },
            "persistence_suffixes_r200_through_r223": {
                "treatment": {
                    "commands": {
                        "bytes": len(bundle["treatment_commands_suffix"]),
                        "lines": FINAL_ATTEMPT_COUNT - ATTEMPT_COUNT,
                        "sha256": sha256_bytes(bundle["treatment_commands_suffix"]),
                    },
                    "LIVE_receipts": {
                        "bytes": len(bundle["treatment_live_suffix"]),
                        "lines": FINAL_ATTEMPT_COUNT - ATTEMPT_COUNT,
                        "sha256": sha256_bytes(bundle["treatment_live_suffix"]),
                    },
                    "ACKs": {
                        "bytes": len(bundle["treatment_acks_suffix"]),
                        "lines": FINAL_ATTEMPT_COUNT - ATTEMPT_COUNT,
                        "sha256": sha256_bytes(bundle["treatment_acks_suffix"]),
                    },
                    "physical_LF_receipt_ACK_seals": line_seal_record(
                        TREATMENT_PERSISTENCE_LINE_HASHES
                    ),
                },
                "control": {
                    "source": (
                        "matched suffixes from committed O1C0231 frozen artifacts"
                    ),
                    "commands": {
                        "bytes": len(bundle["control_commands_suffix"]),
                        "lines": FINAL_ATTEMPT_COUNT - ATTEMPT_COUNT,
                        "sha256": sha256_bytes(bundle["control_commands_suffix"]),
                    },
                    "LIVE_receipts": {
                        "bytes": len(bundle["control_live_suffix"]),
                        "lines": FINAL_ATTEMPT_COUNT - ATTEMPT_COUNT,
                        "sha256": sha256_bytes(bundle["control_live_suffix"]),
                    },
                    "ACKs": {
                        "bytes": len(bundle["control_acks_suffix"]),
                        "lines": FINAL_ATTEMPT_COUNT - ATTEMPT_COUNT,
                        "sha256": sha256_bytes(bundle["control_acks_suffix"]),
                    },
                },
            },
            "final_full_prefixes_r0_through_r223": {
                name: {
                    "bytes": len(payload),
                    "lines": len(payload.splitlines(keepends=True)),
                    "sha256": sha256_bytes(payload),
                }
                for name, payload in full_prefixes.items()
            },
            "treatment_checkpoint": {
                "stable_projection_200": {
                    "definition": (
                        "{schema,attempt_id,native_pid,crossover_sequence,"
                        "target_or_reveal_consumed,attempts[:200]}; canonical "
                        "sorted compact ASCII; no LF"
                    ),
                    "bytes": len(bundle["treatment_checkpoint_projection"]),
                    "sha256": sha256_bytes(bundle["treatment_checkpoint_projection"]),
                    "mutable_fields_excluded": [
                        "attempt_count",
                        "recorded_at",
                        "terminal",
                    ],
                },
                "auxiliary_CP203_physical_prefix_through_r199": {
                    "bytes": len(bundle["treatment_cp203_physical_prefix"]),
                    "sha256": sha256_bytes(bundle["treatment_cp203_physical_prefix"]),
                    "outer_attempt_count_in_raw_preamble": 203,
                    "last_complete_attempt_in_prefix": 199,
                    "complete_JSON_document": False,
                    "historical_CP200_image": False,
                    "provenance_warning": (
                        "The mutable pre-attempt header came from outer "
                        "attempt_count=203. This item is auxiliary CP203 physical "
                        "provenance and must never be relabeled as CP200."
                    ),
                },
                "stable_projection_224": {
                    "definition": (
                        "{schema,attempt_id,native_pid,crossover_sequence,"
                        "target_or_reveal_consumed,attempts[:224]}; canonical "
                        "sorted compact ASCII; no LF"
                    ),
                    "bytes": len(bundle["treatment_checkpoint_projection_224"]),
                    "sha256": sha256_bytes(
                        bundle["treatment_checkpoint_projection_224"]
                    ),
                    "mutable_fields_excluded": [
                        "attempt_count",
                        "recorded_at",
                        "terminal",
                    ],
                },
                "historical_full_CP224": {
                    "bytes": len(bundle["treatment_checkpoint_full_224"]),
                    "sha256": sha256_bytes(bundle["treatment_checkpoint_full_224"]),
                    "complete_JSON_document": True,
                    "includes_trailing_LF": True,
                    "attempt_count": FINAL_ATTEMPT_COUNT,
                    "last_attempt_sequence": FINAL_LAST_SEQUENCE,
                    "recorded_at": TREATMENT_CP224_RECORDED_AT,
                    "source_inode_at_capture": 229_144_811,
                    "source_mode_octal_at_capture": "0444",
                    "capture_window": [
                        "2026-07-24T01:03:22.672850+02:00",
                        "2026-07-24T01:03:22.696218+02:00",
                    ],
                    "reconstruction": (
                        "exact attempts[:224] plus the exact captured CP224 "
                        "mutable envelope; byte-identical to the historical capture"
                    ),
                },
                "auxiliary_CP224_physical_prefix_through_r223": {
                    "bytes": len(bundle["treatment_cp224_physical_prefix"]),
                    "sha256": sha256_bytes(bundle["treatment_cp224_physical_prefix"]),
                    "outer_attempt_count_in_raw_preamble": FINAL_ATTEMPT_COUNT,
                    "last_complete_attempt_in_prefix": FINAL_LAST_SEQUENCE,
                    "complete_JSON_document": False,
                },
            },
            "control_checkpoint": {
                "stable_projection_200": {
                    "bytes": len(bundle["control_checkpoint_projection"]),
                    "sha256": sha256_bytes(bundle["control_checkpoint_projection"]),
                },
                "stable_projection_224": {
                    "bytes": len(bundle["control_checkpoint_projection_224"]),
                    "sha256": sha256_bytes(bundle["control_checkpoint_projection_224"]),
                },
                "source": "committed O1C0231 frozen checkpoint",
            },
        },
        "pinned_control_parent": {
            "source_commit": O1C0231_COMMIT,
            "capsule_git_blob_sha1": O1C0231_CAPSULE_GIT_BLOB,
            "capsule_bytes": len(bundle["parent_capsule"]),
            "capsule_sha256": sha256_bytes(bundle["parent_capsule"]),
            "frozen_git_blob_sha1": {
                "LIVE": O1C0167_LIVE_GIT_BLOB,
                "COMMANDS": O1C0167_COMMANDS_GIT_BLOB,
                "ACKS": O1C0167_ACKS_GIT_BLOB,
                "CHECKPOINT": O1C0167_CHECKPOINT_GIT_BLOB,
                "PREFLIGHT": O1C0167_PREFLIGHT_GIT_BLOB,
            },
        },
        "claim_boundary": {
            "causal_claim": (
                "For the predeclared fixed r192..r199 block and this exact "
                "matched O1C0213/O1C0167 identity, changing only assumption "
                "call order caused the recorded conflicts, decisions, and "
                "propagations outcome."
            ),
            "structural_C_D_P_causal_only": True,
            "wall_microseconds_causal": False,
            "wall_microseconds_interpretation": "descriptive and load-sensitive",
            "new_scientific_or_solver_calls_by_capsule": 0,
            "target_or_reveal_consumed_by_capsule": False,
            "processes_started_stopped_signaled_or_inspected_by_capsule": [],
            "runtime_or_existing_artifacts_modified": False,
            "new_exact_core_claimed": False,
            "new_model_claimed": False,
            "key_recovery_claimed": False,
            "bit_recovery_claimed": False,
            "prospective_exact_run_persistence_observed_through_r223": True,
            "second_primary_endpoint_claimed": False,
            "generalization_beyond_exact_fixed_block_claimed": False,
            "negative_scope": (
                "No core, model, key, bit, recovery, second primary endpoint, "
                "or broader assumption-order generalization follows from this "
                "exact-run persistence capsule."
            ),
        },
        "generator": {
            "path": str(GENERATOR.relative_to(ROOT)),
            "bytes": len(generator_raw),
            "sha256": sha256_bytes(generator_raw),
            "dependencies": "Python standard library only",
            "external_process_helpers": [],
        },
        "output_contract": {
            "atomic_bundle_no_replace": True,
            "capsule_mode_octal": "0444",
            "frozen_artifact_mode_octal": "0444",
            "deterministic_regeneration": True,
            "fresh_Git_materialization_requires_hash_validation_before_0444": True,
        },
        "primary_terminal_observations": {
            "treatment_r199_status": treatment_receipts[LAST_SEQUENCE].get("status"),
            "control_r199_status": control_receipts[LAST_SEQUENCE].get("status"),
            "treatment_nonempty_core_count": sum(
                integer(receipt.get("result_core_width"), "treatment core width") > 0
                for receipt in treatment_receipts[:ATTEMPT_COUNT]
            ),
            "control_nonempty_core_count": sum(
                integer(receipt.get("result_core_width"), "control core width") > 0
                for receipt in control_receipts[:ATTEMPT_COUNT]
            ),
            "treatment_nonnull_model_count": sum(
                receipt.get("key_model_hex") is not None
                for receipt in treatment_receipts[:ATTEMPT_COUNT]
            ),
            "control_nonnull_model_count": sum(
                receipt.get("key_model_hex") is not None
                for receipt in control_receipts[:ATTEMPT_COUNT]
            ),
        },
        "persistence_terminal_observations": {
            "treatment_r223_status": treatment_receipts[FINAL_LAST_SEQUENCE].get(
                "status"
            ),
            "control_r223_status": control_receipts[FINAL_LAST_SEQUENCE].get("status"),
            "treatment_r200_through_r223_nonempty_core_count": sum(
                integer(receipt.get("result_core_width"), "treatment core width") > 0
                for receipt in treatment_receipts[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
            ),
            "control_r200_through_r223_nonempty_core_count": sum(
                integer(receipt.get("result_core_width"), "control core width") > 0
                for receipt in control_receipts[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
            ),
            "treatment_r200_through_r223_nonnull_model_count": sum(
                receipt.get("key_model_hex") is not None
                for receipt in treatment_receipts[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
            ),
            "control_r200_through_r223_nonnull_model_count": sum(
                receipt.get("key_model_hex") is not None
                for receipt in control_receipts[ATTEMPT_COUNT:FINAL_ATTEMPT_COUNT]
            ),
        },
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def path_lexists(path: Path) -> bool:
    return os.path.lexists(path)


def require_real_directory(path: Path) -> None:
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or path.is_symlink():
        raise CapsuleError(f"output parent is not a real directory: {path}")


def atomic_write_no_replace(path: Path, payload: bytes) -> None:
    if path.parent == FROZEN and not path.parent.exists():
        require_real_directory(HERE)
        path.parent.mkdir(mode=0o755)
        fsync_directory(HERE)
    require_real_directory(path.parent)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.tmp.",
        dir=path.parent,
    )
    temporary = Path(temporary_name)
    linked = False
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), SEALED_MODE)
        os.link(temporary, path, follow_symlinks=False)
        linked = True
        temporary.unlink()
        fsync_directory(path.parent)
    except BaseException:
        if linked:
            path.unlink(missing_ok=True)
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def write_bundle_no_replace(outputs: Sequence[tuple[Path, bytes]]) -> None:
    paths = [path for path, _ in outputs]
    if len(paths) != len(set(paths)):
        raise CapsuleError("refusing duplicate output path")
    collisions = [path for path in paths if path_lexists(path)]
    if collisions:
        raise FileExistsError(
            "refusing to replace existing output(s): "
            + ", ".join(str(path) for path in collisions)
        )
    created: list[Path] = []
    try:
        for path, payload in outputs:
            atomic_write_no_replace(path, payload)
            created.append(path)
    except BaseException:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        if FROZEN.exists() and not any(FROZEN.iterdir()):
            FROZEN.rmdir()
        raise


def write_capsule() -> str:
    bundle = source_bundle()
    payload = canonical_pretty(build_capsule(bundle))
    outputs = [(spec.frozen, bundle[spec.name]) for spec in EVIDENCE_SPECS]
    outputs.append((CAPSULE, payload))
    write_bundle_no_replace(outputs)
    return sha256_bytes(payload)


def verify_capsule() -> str:
    bundle = frozen_bundle()
    raw = read_regular(CAPSULE, "O1C0232 capsule", allowed_modes=(SEALED_MODE,))
    value = strict_json(raw, "O1C0232 capsule")
    expected = canonical_pretty(build_capsule(bundle))
    if raw != expected or raw != canonical_pretty(value):
        raise CapsuleError("O1C0232 capsule differs from deterministic regeneration")
    return sha256_bytes(raw)


def print_capsule(*, source: bool) -> None:
    bundle = source_bundle() if source else frozen_bundle()
    sys.stdout.buffer.write(canonical_pretty(build_capsule(bundle)))


def status_document() -> dict[str, object]:
    return {
        "attempt_id": ATTEMPT_ID,
        "schema": SCHEMA,
        "primary_boundary": LAST_SEQUENCE,
        "final_boundary": 223,
        "frozen_file_count": len(EVIDENCE_SPECS),
        "capsule_path": str(CAPSULE.relative_to(ROOT)),
        "capsule_exists": path_lexists(CAPSULE),
        "source_runtime_modified_or_process_inspected": False,
        "write_requires_exact_bounded_source_seals": True,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
    actions.add_argument("--print", action="store_true")
    actions.add_argument("--print-source", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        if arguments.write:
            print(f"SEALED {ATTEMPT_ID} {write_capsule()}")
        elif arguments.verify:
            print(f"VERIFIED {ATTEMPT_ID} {verify_capsule()}")
        elif arguments.print:
            print_capsule(source=False)
        elif arguments.print_source:
            print_capsule(source=True)
        else:
            print(json.dumps(status_document(), indent=2, sort_keys=True))
    except (BoundaryNotReady, CapsuleError, FileExistsError, OSError) as exc:
        print(f"O1C0232-ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
