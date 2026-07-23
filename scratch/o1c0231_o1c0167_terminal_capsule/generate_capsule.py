#!/usr/bin/env python3
"""Seal and verify the self-contained O1C-0167 terminal event capsule."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Mapping, NoReturn, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FROZEN = HERE / "frozen"
CAPSULE = HERE / "O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json"
GENERATOR = HERE / "generate_capsule.py"

SOURCE_DIR = ROOT / "scratch/o1c0167_resident_m238_third_pair"
SOURCE_PREFIX = "O1C0167_RESIDENT_M238_THIRD_PAIR_20260722"
RUN_LOCK = SOURCE_DIR / f".{SOURCE_PREFIX}_RUNNING"

SEALED_MODE = 0o444
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
ZERO_MASK_HEX = "0" * 64

ATTEMPT_ID = "O1C-0231"
PRESERVED_ATTEMPT_ID = "O1C-0167"
SCHEMA = "o1c0231-o1c0167-terminal-event-capsule-v1"

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
PARENT_M240_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
)
PARENT_M240_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
DROP_VARIABLES = (200, 18)
DROP_MASK_HEX = "0000020000000000000000000000000000000000000000008000000000000000"
M238_MASK_HEX = "00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f"
M238_CLAUSE_SHA256 = "b1d24bbe7674a4ffb44af016903d64b117c90be53caec99e7b44804da321be8a"

INITIAL_SELECTOR_GENERATION = 1698
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)

HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
COMMAND_SCHEMA = "o1c0156-explicit-mask-resident-command-v1"
RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
FOOTER_SCHEMA = "o1c0156-explicit-mask-resident-footer-v1"
ACK_SCHEMA = "o1c0167-resident-m238-third-pair-selector-ack-v1"
CHECKPOINT_SCHEMA = "o1c0167-resident-m238-third-pair-checkpoint-v1"
PID_SCHEMA = "o1c0167-resident-m238-third-pair-pid-manifest-v1"
RESULT_SCHEMA = "o1c0167-resident-m238-third-pair-result-v1"
PREFLIGHT_SCHEMA = "o1c0167-resident-m238-third-pair-preflight-envelope-v1"

EXPECTED_NATIVE_PID = 50_123
EXPECTED_CONTROLLER_PID = 49_928
MAX_ATTEMPTS = 512
COMMITTED_PREFIX_ATTEMPTS = 480

STATUS0_CLASSIFICATION = "THIRD_PAIR_COLD_SUCCESSOR_512_ATTEMPTS_STATUS0"
STATUS10_CLASSIFICATION = "THIRD_PAIR_COLD_SUCCESSOR_PUBLIC_8_BLOCK_KEY_RECOVERY"
STATUS20_CLASSIFICATION = (
    "THIRD_PAIR_COLD_SUCCESSOR_RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES"
)

PREFLIGHT_BYTES = 20_968
PREFLIGHT_SHA256 = "b8c17244a9efa4e5f701a44e1bd2d9be82b7c29fe09cf4ebf94df011f3303fa4"
PREFLIGHT_PAYLOAD_SHA256 = (
    "2f77d393224cb234f6a623f28681091882b011985a1e5d55a526ccb07efcb9c2"
)
LAUNCH_SPEC_SHA256 = "fdea61ac1f26ea573e57f037e2ab5709e835855db5259599bb35f109e9813bc0"

O1C0230_COMMIT = "02b92dfbe3e93f44b20f8f035f7d0808a3124f50"
O1C0230_PARENT_COMMIT = "02f940ac3ac97dc2ae78b090b86636e7545eb17a"
O1C0230_ROOT_TREE = "e263e1e8c66e9b303c62280e9b0d85db38e841ba"
O1C0230_SCRATCH_TREE = "60c679d76878163ea941e9885b7424ff716189b1"
O1C0230_PACKAGE_TREE = "9e3b4a115f5adf6f2d47510ed5fa5106be86b4dd"
O1C0230_CAPSULE_BLOB = "44ad1de72ae7650782c20a998b2fcd261e1cc22a"
O1C0230_CAPSULE_BYTES = 14_933
O1C0230_CAPSULE_SHA256 = (
    "350a4b950fed5788cbdbb2432bc6f9635844e4000b1f1975e887e4b81c3e7b3a"
)
O1C0230_PACKAGE_ENTRIES = {
    "O1C0230_O1C0167_SEQ479_TAIL_REBOUND_20260723.json": (
        "100644",
        O1C0230_CAPSULE_BLOB,
    ),
}

O1C0230_LIVE_PREFIX_BYTES = 747_525
O1C0230_LIVE_PREFIX_LINES = 481
O1C0230_LIVE_PREFIX_SHA256 = (
    "f6b7702aa56b644224ccd1f0bf3ea4b0fe7f52f8701fd92546d14eba18be5d97"
)
O1C0230_ACK_PREFIX_BYTES = 308_900
O1C0230_ACK_PREFIX_LINES = 480
O1C0230_ACK_PREFIX_SHA256 = (
    "874f8f58b9cc6fd93ef57fe664922267c7e7e34b3479a889402bdf646d25f4c2"
)
O1C0230_CHECKPOINT_PROJECTION_BYTES = 865_675
O1C0230_CHECKPOINT_PROJECTION_SHA256 = (
    "42c2995ab2ed0d8a735b9b08163d88e7ee88412d7ed02c1003bf77d0bd700c49"
)
O1C0230_RECEIPT479_SHA256 = (
    "e7e69e6aaf9f64e46c078a2c8da3cab298487c7449beb1e94bb722e5c2b8f3c1"
)
O1C0230_ACK479_SHA256 = (
    "391ed246a2342f0d999f5a9cd6b7760d8360fb72ecef9c7a6c710edcca08c1b5"
)

LIVE_RECEIPT_PREFIX_BYTES = 797_351
LIVE_RECEIPT_PREFIX_SHA256 = (
    "78f898fbb7fe0bf29fe13633302aa2cdccd0c0605fc7d13c871a503139a10cb4"
)
FOOTER_BYTES = 639
FOOTER_SHA256 = "16431330fae0da2159ec01b2c5dab360bf161da067be5af689970512651ba664"
QUERY_COMMAND_PREFIX_BYTES = 366_044
QUERY_COMMAND_PREFIX_SHA256 = (
    "8a94492480d9b777213f3be7c502fe7f72d4f3bbf37d05e4b35e8473384a2de8"
)
STOP_BYTES = 124
STOP_SHA256 = "76a5f73bfdd20e9e31ac19572cdcccad32743c1c5e7f1aef79164e5611f4cdca"
CHECKPOINT_PHYSICAL_PREFIX_BYTES = 923_547
CHECKPOINT_PHYSICAL_PREFIX_SHA256 = (
    "8bec1ccd7e2da59f04332cec6af6c6a15cf998d9cfc1c8e21db28f5005e10857"
)
CHECKPOINT_PROJECTION_BYTES = 923_495
CHECKPOINT_PROJECTION_SHA256 = (
    "e36a05b8a19e5952d0784ce3f4dd68c10116ce44905e9754217db1ec60f3d80b"
)
RECEIPT511_BYTES = 1_557
RECEIPT511_SHA256 = "deddf7bf99a0f8a1d76456a2940e393413eac1a65f115935d457d8e070943816"
ACK511_BYTES = 644
ACK511_SHA256 = "e14f77bb6b5a1a57705ebade46308569f0511d3fd11804df09b7b425276cceae"

O1C0167_COMMIT = "995e354e4412b384f4257ecb3e4434de7ce2e30e"
O1C0167_ROOT_TREE = "2468cac177e3f3706ef6d90ef4422fa889c4cc32"
O1C0167_PACKAGE_TREE = "c5ea652669091e89dd73ee9331a865ef8878c272"
O1C0167_PREFLIGHT_BLOB = "30e265d34068bccb7d6368ced82e099828790858"
O1C0167_EXECUTOR_BLOB = "677ef02871547791bd69c53c8398dd62b5269275"
O1C0167_PREFLIGHT_SHA256 = (
    "bcd7cee289bfcfb51c64ade460ae0f477a481df81770fda6867b96754e66bbb9"
)
O1C0167_EXECUTOR_SHA256 = (
    "38f854207e6e714a28961511cbaac1b82e658f5203276079131a3051a074c073"
)

PUBLIC_VIEW_SOURCE = ROOT / "scratch/full256_k44_assumption_core_screen.py"
PUBLIC_VIEW_SOURCE_SHA256 = (
    "012e21ab6ffa8907f3501054e36abce16fc117239595958b9e4d1fb450608942"
)
CHACHA_SOURCE = ROOT / "src/o1_crypto_lab/chacha_trace.py"
CHACHA_SOURCE_SHA256 = (
    "58b8272f2cdd6665291158cecc2456258d3cb58f2ab3970d1c4c38e749473b01"
)

BASELINE = (
    Fraction("2396122010321/33562624"),
    Fraction("10759023/2798251"),
    Fraction("6585682903679321/38468672793781252"),
)
RETAINED_R463_K = 2.1388214351741381
RETAINED_R463_K_DECIMAL = "2.1388214351741381"
RETAINED_R463_K_HEX = "0x1.11c4e69a07423p+1"
RETAINED_R463_K_SQUARED = Fraction(
    19_342_273_590_791_788_164_934_964_609_332_608_764_263_476_731_892_934_768_252_267_341_053_164_082_467_946_496,
    4_228_228_664_442_153_291_698_416_370_081_411_217_114_169_913_256_004_047_553_723_315_997_876_935_655_213_275,
)
EXPECTED_ROUTING_STATE_COUNTS = {
    "GREEN": 21,
    "STRUCTURAL_GREEN_COST_CONTENDED": 2,
    "NOT_GREEN": 41,
}
EXPECTED_TAIL_BLOCKS = (
    (
        480,
        "NOT_GREEN",
        1.9109567227261672,
        1.4552080815500970,
        3.3068243549668117,
        1.1479349035092360,
        (True, False, True, True),
    ),
    (
        488,
        "GREEN",
        2.0036902283656692,
        1.5444675928924112,
        3.3180326847954436,
        1.1297937026956308,
        (True, True, True, True),
    ),
    (
        496,
        "GREEN",
        2.0767888646620905,
        1.6454989567746572,
        3.3289509510649280,
        1.1269642963466280,
        (True, True, True, True),
    ),
    (
        504,
        "NOT_GREEN",
        1.7506722808030330,
        1.3473537107997682,
        2.9357351086829047,
        1.1360420040882366,
        (True, False, True, True),
    ),
)


@dataclass(frozen=True)
class EvidenceSpec:
    name: str
    suffix: str
    size: int
    sha256: str

    @property
    def source(self) -> Path:
        return SOURCE_DIR / f"{SOURCE_PREFIX}_{self.suffix}"

    @property
    def frozen(self) -> Path:
        return FROZEN / self.source.name


EVIDENCE_SPECS = (
    EvidenceSpec("preflight", "PREFLIGHT.json", PREFLIGHT_BYTES, PREFLIGHT_SHA256),
    EvidenceSpec(
        "live",
        "LIVE.jsonl",
        797_990,
        "e7c68cca0c00fe6a97340e34f82d0242babe5ee5160ac5f308f75b96812bb8cc",
    ),
    EvidenceSpec(
        "commands",
        "COMMANDS.jsonl",
        366_168,
        "c87a0fd617f18d17f0f22fc43a26c04e9f751853a56bc389b9b7b646f42f65b2",
    ),
    EvidenceSpec(
        "acks",
        "ACKS.jsonl",
        329_508,
        "e349b7e9ac20051614198e7c08a3ea2d1cfcb998cda62a185aeece8fc4b66d58",
    ),
    EvidenceSpec(
        "checkpoint",
        "CHECKPOINT.json",
        928_080,
        "dfed98a360e21e2742f3cb36ba9fc6ca21e67dc0fe97a8ab974dfc586f5dbbc4",
    ),
    EvidenceSpec(
        "pid_manifest",
        "PID.json",
        1_327,
        "3f83a86d7b7e111f19a616cda98fc211a6d16a6bb020d5915ef7c8f56f7a5736",
    ),
    EvidenceSpec(
        "private_order",
        "PRIVATE_SELECTOR_ORDER.txt",
        916,
        SELECTOR_ORDER_SHA256,
    ),
    EvidenceSpec(
        "private_metadata",
        "PRIVATE_SELECTOR_METADATA.json",
        150,
        "ed976e038f9c71b57677753c7702f506f0dec8ae94465b061a076715d6626838",
    ),
    EvidenceSpec("stderr", "STDERR.log", 0, EMPTY_SHA256),
    EvidenceSpec(
        "result",
        "RESULT.json",
        932_480,
        "4be132981fb5775f5c286006a050c14cc04475c609cbe5ba647393a124391718",
    ),
)
SPEC_BY_NAME = {spec.name: spec for spec in EVIDENCE_SPECS}


class CapsuleError(RuntimeError):
    """A source, terminal, branch, immutable-output, or provenance guard failed."""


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
    return (
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def canonical_capsule(value: object) -> bytes:
    return (
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            indent=2,
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CapsuleError(f"{label}: expected object")
    return value


def sequence(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise CapsuleError(f"{label}: expected list")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise CapsuleError(f"{label}: expected integer >= {minimum}")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CapsuleError(f"{label}: expected string")
    return value


def require_keys(
    value: Mapping[str, Any], expected: set[str], label: str, *, exact: bool = True
) -> None:
    keys = set(value)
    if (exact and keys != expected) or (not exact and not expected <= keys):
        raise CapsuleError(f"{label}: field inventory differs")


def read_regular(
    path: Path,
    label: str,
    *,
    allowed_modes: tuple[int, ...] | None = None,
) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise CapsuleError(f"{label}: cannot open regular file {path}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise CapsuleError(f"{label}: not a regular file")
        mode = stat.S_IMODE(before.st_mode)
        if allowed_modes is not None and mode not in allowed_modes:
            wanted = " or ".join(f"{item:04o}" for item in allowed_modes)
            raise CapsuleError(f"{label}: mode {mode:04o}, expected {wanted}")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 1 << 20):
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
        ) or after.st_size != sum(map(len, chunks)):
            raise CapsuleError(f"{label}: file changed while being read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def strict_json_file(payload: bytes, label: str) -> dict[str, Any]:
    value = strict_json(payload, label)
    if payload != canonical_compact(value):
        raise CapsuleError(f"{label}: canonical compact encoding differs")
    return value


def strict_jsonl(
    payload: bytes, label: str, *, canonical_rows: bool
) -> tuple[list[dict[str, Any]], list[bytes]]:
    if not payload.endswith(b"\n"):
        raise CapsuleError(f"{label}: missing final newline")
    rows: list[dict[str, Any]] = []
    raw_rows = payload.splitlines(keepends=True)
    if not raw_rows or any(not row.strip() for row in raw_rows):
        raise CapsuleError(f"{label}: empty row")
    for index, raw in enumerate(raw_rows):
        row = strict_json(raw, f"{label} row {index}")
        if canonical_rows and raw != canonical_compact(row):
            raise CapsuleError(f"{label} row {index}: canonical encoding differs")
        rows.append(row)
    return rows, raw_rows


def load_bundle(*, frozen: bool) -> dict[str, bytes]:
    mode = (SEALED_MODE,)
    return {
        spec.name: read_regular(
            spec.frozen if frozen else spec.source,
            f"{'frozen' if frozen else 'source'} {spec.name}",
            allowed_modes=mode,
        )
        for spec in EVIDENCE_SPECS
    }


def git_command(*arguments: str) -> bytes:
    environment = {
        **os.environ,
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    completed = subprocess.run(
        ["git", "-C", str(ROOT), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
    )
    if completed.returncode:
        detail = completed.stderr.decode("utf-8", "replace").strip()
        raise CapsuleError(f"Git provenance query failed: {detail}")
    return completed.stdout


def git_text(*arguments: str) -> str:
    return git_command(*arguments).decode("ascii").strip()


def parse_ls_tree(payload: bytes) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    for raw_line in payload.decode("utf-8").splitlines():
        left, name = raw_line.split("\t", 1)
        mode, kind, oid = left.split(" ", 2)
        if kind != "blob" or name in entries:
            raise CapsuleError("parent package tree inventory differs")
        entries[name] = (mode, oid)
    return entries


def validate_parent_git() -> dict[str, object]:
    if (
        git_text("rev-parse", f"{O1C0230_COMMIT}^{{tree}}") != O1C0230_ROOT_TREE
        or git_text("rev-parse", f"{O1C0230_COMMIT}:scratch") != O1C0230_SCRATCH_TREE
        or git_text(
            "rev-parse",
            f"{O1C0230_COMMIT}:scratch/o1c0230_o1c0167_seq479_tail_rebound",
        )
        != O1C0230_PACKAGE_TREE
    ):
        raise CapsuleError("O1C-0230 commit/tree identity differs")
    commit = git_command("cat-file", "commit", O1C0230_COMMIT).decode("utf-8", "strict")
    commit_lines = commit.splitlines()
    if (
        not commit_lines
        or commit_lines[0] != f"tree {O1C0230_ROOT_TREE}"
        or f"parent {O1C0230_PARENT_COMMIT}" not in commit_lines
    ):
        raise CapsuleError("O1C-0230 commit parent contract differs")
    listing = parse_ls_tree(
        git_command(
            "ls-tree",
            f"{O1C0230_COMMIT}:scratch/o1c0230_o1c0167_seq479_tail_rebound",
        )
    )
    if listing != O1C0230_PACKAGE_ENTRIES:
        raise CapsuleError("O1C-0230 package blob/mode inventory differs")

    capsule = git_command("cat-file", "blob", O1C0230_CAPSULE_BLOB)
    if (
        len(capsule) != O1C0230_CAPSULE_BYTES
        or sha256_bytes(capsule) != O1C0230_CAPSULE_SHA256
    ):
        raise CapsuleError("O1C-0230 committed parent bytes differ")
    parent = strict_json(capsule, "O1C-0230 capsule")
    boundary = mapping(parent.get("boundary"), "O1C-0230 boundary")
    provenance = mapping(parent.get("bounded_provenance"), "O1C-0230 provenance")
    live_prefix = mapping(
        provenance.get("live_header_and_receipts_0_through_479"),
        "O1C-0230 LIVE prefix",
    )
    ack_prefix = mapping(provenance.get("acks_0_through_479"), "O1C-0230 ACK prefix")
    checkpoint = mapping(
        provenance.get("checkpoint_projection_attempts_0_through_479"),
        "O1C-0230 checkpoint",
    )
    if (
        parent.get("schema") != "o1c0230-o1c0167-seq479-tail-rebound-capsule-v1"
        or parent.get("attempt_id") != "O1C-0230"
        or parent.get("classification")
        != "IMMUTABLE_O1C0167_R479_POST_KMAX_EDGE_GREEN_REBOUND_FIXED_BOUNDARY"
        or boundary.get("receipt_count") != COMMITTED_PREFIX_ATTEMPTS
        or boundary.get("ack_count") != COMMITTED_PREFIX_ATTEMPTS
        or boundary.get("checkpoint_attempt_count") != COMMITTED_PREFIX_ATTEMPTS
        or boundary.get("terminal_event") is not False
        or live_prefix.get("bytes") != O1C0230_LIVE_PREFIX_BYTES
        or live_prefix.get("lines") != O1C0230_LIVE_PREFIX_LINES
        or live_prefix.get("sha256") != O1C0230_LIVE_PREFIX_SHA256
        or ack_prefix.get("bytes") != O1C0230_ACK_PREFIX_BYTES
        or ack_prefix.get("lines") != O1C0230_ACK_PREFIX_LINES
        or ack_prefix.get("sha256") != O1C0230_ACK_PREFIX_SHA256
        or checkpoint.get("attempt_count") != COMMITTED_PREFIX_ATTEMPTS
        or checkpoint.get("bytes") != O1C0230_CHECKPOINT_PROJECTION_BYTES
        or checkpoint.get("sha256") != O1C0230_CHECKPOINT_PROJECTION_SHA256
    ):
        raise CapsuleError("O1C-0230 semantic parent contract differs")
    return {
        "commit": O1C0230_COMMIT,
        "root_tree": O1C0230_ROOT_TREE,
        "scratch_tree": O1C0230_SCRATCH_TREE,
        "package_tree": O1C0230_PACKAGE_TREE,
        "capsule": {
            "bytes": O1C0230_CAPSULE_BYTES,
            "sha256": O1C0230_CAPSULE_SHA256,
            "git_blob": O1C0230_CAPSULE_BLOB,
        },
    }


def validate_o1c0167_implementation_pin() -> dict[str, object]:
    if (
        git_text("rev-parse", f"{O1C0167_COMMIT}^{{tree}}") != O1C0167_ROOT_TREE
        or git_text(
            "rev-parse",
            f"{O1C0167_COMMIT}:scratch/o1c0167_resident_m238_third_pair",
        )
        != O1C0167_PACKAGE_TREE
    ):
        raise CapsuleError("O1C-0167 route commit/tree differs")
    preflight = git_command("cat-file", "blob", O1C0167_PREFLIGHT_BLOB)
    executor = git_command("cat-file", "blob", O1C0167_EXECUTOR_BLOB)
    if (
        sha256_bytes(preflight) != O1C0167_PREFLIGHT_SHA256
        or sha256_bytes(executor) != O1C0167_EXECUTOR_SHA256
    ):
        raise CapsuleError("O1C-0167 route implementation differs")
    return {
        "attempt_id": "O1C-0167",
        "source_commit": O1C0167_COMMIT,
        "root_tree": O1C0167_ROOT_TREE,
        "package_tree": O1C0167_PACKAGE_TREE,
        "preflight_source_sha256": O1C0167_PREFLIGHT_SHA256,
        "executor_sha256": O1C0167_EXECUTOR_SHA256,
        "drop_variables": [200, 18],
        "role": "pinned implementation provenance for the completed O1C-0167 arm",
    }


def validate_preflight(payload: bytes) -> tuple[dict[str, Any], Mapping[str, Any]]:
    if len(payload) != PREFLIGHT_BYTES or sha256_bytes(payload) != PREFLIGHT_SHA256:
        raise CapsuleError("O1C-0167 preflight immutable bytes differ")
    envelope = strict_json_file(payload, "O1C-0167 preflight")
    scientific = mapping(envelope.get("scientific_payload"), "preflight payload")
    query = mapping(scientific.get("query"), "preflight query")
    launch = mapping(scientific.get("launch"), "preflight launch")
    if (
        envelope.get("schema") != PREFLIGHT_SCHEMA
        or envelope.get("attempt_id") != PRESERVED_ATTEMPT_ID
        or envelope.get("decision") != "GO"
        or envelope.get("classification") != "GO_THIRD_PAIR_M238_COLD_SUCCESSOR"
        or envelope.get("scientific_payload_sha256") != PREFLIGHT_PAYLOAD_SHA256
        or sha256_bytes(canonical_compact(scientific).removesuffix(b"\n"))
        != PREFLIGHT_PAYLOAD_SHA256
        or launch.get("launch_spec_sha256") != LAUNCH_SPEC_SHA256
        or query.get("attempted_drop_variables") != list(DROP_VARIABLES)
        or query.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or query.get("query_mask_hex") != M238_MASK_HEX
        or query.get("query_clause_sha256") != M238_CLAUSE_SHA256
        or query.get("query_width") != 238
        or query.get("maximum_attempts") != MAX_ATTEMPTS
        or query.get("conflict_limit_per_attempt") != 4096
        or query.get("seed") != 0
    ):
        raise CapsuleError("O1C-0167 preflight semantic identity differs")
    return envelope, scientific


def bit(value: bytes, variable: int) -> bool:
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def mask_width(mask_hex: object, label: str, *, allow_empty: bool = False) -> int:
    if (
        not isinstance(mask_hex, str)
        or len(mask_hex) != 64
        or any(character not in "0123456789abcdef" for character in mask_hex)
    ):
        raise CapsuleError(f"{label}: expected lowercase 256-bit hex mask")
    width = int(mask_hex, 16).bit_count()
    if width == 0 and not allow_empty:
        raise CapsuleError(f"{label}: empty mask")
    return width


def mask_subset(left_hex: str, right_hex: str) -> bool:
    left = bytes.fromhex(left_hex)
    right = bytes.fromhex(right_hex)
    return all(
        (left_byte & ~right_byte) == 0
        for left_byte, right_byte in zip(left, right, strict=True)
    )


def clause_sha256(mask_hex: str) -> str:
    key = bytes.fromhex(CANDIDATE_HEX)
    mask = bytes.fromhex(mask_hex)
    clause = [
        -variable if bit(key, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    ]
    return sha256_bytes(canonical_compact(clause).removesuffix(b"\n"))


def validate_model_assumptions(model_hex: object) -> str:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise CapsuleError("SAT key model encoding differs")
    model = bytes.fromhex(model_hex)
    candidate = bytes.fromhex(CANDIDATE_HEX)
    query = bytes.fromhex(M238_MASK_HEX)
    if any(
        (left ^ right) & selected
        for left, right, selected in zip(model, candidate, query, strict=True)
    ):
        raise CapsuleError("SAT key model violates the exact M238 assumptions")
    return model_hex


def verify_public_sat(model_hex: object) -> dict[str, object]:
    model = bytes.fromhex(validate_model_assumptions(model_hex))
    if (
        sha256_bytes(read_regular(PUBLIC_VIEW_SOURCE, "public view source"))
        != PUBLIC_VIEW_SOURCE_SHA256
        or sha256_bytes(read_regular(CHACHA_SOURCE, "ChaCha20 source"))
        != CHACHA_SOURCE_SHA256
    ):
        raise CapsuleError("public SAT verifier dependency differs")
    scratch = str(ROOT / "scratch")
    source = str(ROOT / "src")
    if scratch not in sys.path:
        sys.path.insert(0, scratch)
    if source not in sys.path:
        sys.path.insert(0, source)
    public_source = importlib.import_module("full256_k44_assumption_core_screen")
    chacha_source = importlib.import_module("o1_crypto_lab.chacha_trace")
    _, public = public_source._load_public()  # pyright: ignore[reportAttributeAccessIssue]  # noqa: SLF001
    recomputed = chacha_source.chacha20_blocks(
        model,
        public.counter_schedule[0],
        public.nonce,
        public.block_count,
    )
    if recomputed != public.output_blocks:
        raise CapsuleError("SAT model failed independent public eight-block replay")
    return {
        "verification": "PASS",
        "method": "independent public eight-block ChaCha20 recomputation",
        "verified_blocks": public.block_count,
        "public_view_sha256": public.digest(),
        "key_sha256": sha256_bytes(model),
        "historical_reveal_read": False,
    }


SatVerifier = Callable[[object], Mapping[str, object]]


def validate_projection(
    core_hex: str, projection: Mapping[str, Any]
) -> dict[str, object]:
    width = mask_width(core_hex, "status20 core")
    if width > 238 or not mask_subset(core_hex, M238_MASK_HEX):
        raise CapsuleError("status20 core is not M238-or-stronger")
    coverage = 1 << (256 - width)
    current = integer(projection.get("current_attic_keys"), "launch attic keys")
    overlap = integer(projection.get("intersection_keys"), "launch intersection")
    marginal = integer(projection.get("marginal_new_keys"), "launch marginal")
    union = integer(projection.get("projected_union_keys"), "launch union")
    if (
        projection.get("core_mask_hex") != core_hex
        or projection.get("core_width") != width
        or projection.get("direct_clause_sha256") != clause_sha256(core_hex)
        or current != 68_096
        or projection.get("projected_clause_keys") != coverage
        or overlap > min(current, coverage)
        or marginal != coverage - overlap
        or union != current + coverage - overlap
    ):
        raise CapsuleError("status20 launch-time exact projection differs")
    return {
        "core_mask_hex": core_hex,
        "core_width": width,
        "direct_clause_sha256": clause_sha256(core_hex),
        "coverage_closed_form": coverage,
        "launch_time_projection": dict(projection),
        "current_attic_projection": {
            "target_keys": coverage,
            "intersection_keys": None,
            "marginal_new_keys": None,
            "projected_union_keys": None,
            "requires_actual_core_rebase": True,
            "safe_method": (
                "closed-form core coverage plus enumeration only of the bounded "
                "current Attic; never enumerate the full M238-or-stronger subcube"
            ),
        },
    }


def validate_outcome_contract(
    *,
    result: Mapping[str, Any],
    terminal: Mapping[str, Any],
    final_receipt: Mapping[str, Any],
    attempt_count: int,
    sat_verifier: SatVerifier,
) -> dict[str, object]:
    status = integer(result.get("status"), "result status")
    terminal_index = attempt_count - 1
    if (
        attempt_count < COMMITTED_PREFIX_ATTEMPTS + 1
        or attempt_count > MAX_ATTEMPTS
        or terminal.get("attempt_index") != terminal_index
        or terminal.get("attempt_count") != attempt_count
        or terminal.get("status") != status
        or final_receipt.get("status") != status
        or result.get("classification") != terminal.get("classification")
    ):
        raise CapsuleError("terminal horizon/status identity differs")
    claims = mapping(result.get("claim_boundary"), "result claims")

    if status == 0:
        require_keys(
            terminal,
            {
                "classification",
                "status",
                "attempt_index",
                "attempt_count",
                "new_exact_gain",
                "graceful_stop_reason",
            },
            "status0 terminal",
        )
        if (
            attempt_count != MAX_ATTEMPTS
            or terminal_index != 511
            or terminal.get("classification") != STATUS0_CLASSIFICATION
            or terminal.get("new_exact_gain") is not False
            or terminal.get("graceful_stop_reason") != "attempt_limit_512_status0"
            or final_receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
            or final_receipt.get("result_core_width") != 0
            or final_receipt.get("adopted_core") is not False
            or final_receipt.get("key_model_hex") is not None
            or final_receipt.get("public_verification_required") is not False
            or claims.get("new_exact_gain_claimed") is not False
            or claims.get("key_recovery_claimed") is not False
            or claims.get("key_recovery_requires_and_has_public_8_block_PASS")
            is not False
        ):
            raise CapsuleError("natural status0 terminal contract differs")
        return {
            "branch": "NATURAL_512_STATUS0",
            "ledger_state": "UNKNOWN_AT_NATURAL_BUDGET",
            "o1c0167_implementation": validate_o1c0167_implementation_pin(),
            "next_route_authorized": False,
            "key_recovery": False,
        }

    if status == 10:
        require_keys(
            terminal,
            {
                "classification",
                "status",
                "attempt_index",
                "attempt_count",
                "key_model_hex",
                "independent_public_verification",
                "graceful_stop_reason",
            },
            "status10 terminal",
        )
        model = validate_model_assumptions(terminal.get("key_model_hex"))
        embedded = mapping(
            terminal.get("independent_public_verification"), "public verification"
        )
        independently_verified = dict(sat_verifier(model))
        if (
            terminal.get("classification") != STATUS10_CLASSIFICATION
            or terminal.get("graceful_stop_reason") != "sat_public_verified"
            or final_receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
            or final_receipt.get("result_core_width") != 0
            or final_receipt.get("adopted_core") is not False
            or final_receipt.get("key_model_hex") != model
            or final_receipt.get("public_verification_required") is not True
            or embedded != independently_verified
            or embedded.get("verification") != "PASS"
            or embedded.get("verified_blocks") != 8
            or embedded.get("historical_reveal_read") is not False
            or claims.get("new_exact_gain_claimed") is not False
            or claims.get("key_recovery_claimed") is not True
            or claims.get("key_recovery_requires_and_has_public_8_block_PASS")
            is not True
        ):
            raise CapsuleError("status10 public-recovery terminal contract differs")
        return {
            "branch": "PUBLIC_8_BLOCK_KEY_RECOVERY",
            "ledger_state": "PUBLICLY_VERIFIED_RECOVERY",
            "public_verification": independently_verified,
            "o1c0167_implementation": validate_o1c0167_implementation_pin(),
            "next_route_authorized": False,
            "key_recovery": True,
        }

    if status == 20:
        require_keys(
            terminal,
            {
                "classification",
                "status",
                "attempt_index",
                "attempt_count",
                "result_core_mask_hex",
                "result_core_width",
                "exact_projection",
                "graceful_stop_reason",
            },
            "status20 terminal",
        )
        core = string(terminal.get("result_core_mask_hex"), "status20 core")
        width = mask_width(core, "status20 core")
        projection = validate_projection(
            core, mapping(terminal.get("exact_projection"), "status20 projection")
        )
        if (
            terminal.get("classification") != STATUS20_CLASSIFICATION
            or terminal.get("graceful_stop_reason")
            != "status20_exact_M238_or_stronger_core"
            or terminal.get("result_core_width") != width
            or final_receipt.get("result_core_mask_hex") != core
            or final_receipt.get("result_core_width") != width
            or final_receipt.get("adopted_core") is not True
            or final_receipt.get("key_model_hex") is not None
            or final_receipt.get("public_verification_required") is not False
            or claims.get("new_exact_gain_claimed") is not True
            or claims.get("key_recovery_claimed") is not False
            or claims.get("key_recovery_requires_and_has_public_8_block_PASS")
            is not False
        ):
            raise CapsuleError("status20 exact-core terminal contract differs")
        return {
            "branch": "EXACT_M238_OR_STRONGER",
            "ledger_state": "PROVEN_EXACT_CORE",
            "exact_projection": projection,
            "o1c0167_implementation": validate_o1c0167_implementation_pin(),
            "next_route_authorized": False,
            "key_recovery": False,
        }
    raise CapsuleError("unsupported O1C-0167 terminal status")


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    ordered = sorted(values)
    if not ordered:
        raise CapsuleError("cannot take median of empty sequence")
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def fraction_document(value: Fraction) -> dict[str, object]:
    return {"fraction": str(value), "decimal": float(value)}


def receipt_fraction(
    receipt: Mapping[str, Any], numerator: str, denominator: str
) -> Fraction:
    denominator_value = integer(receipt.get(denominator), denominator)
    if denominator_value == 0:
        raise CapsuleError(f"{denominator}: zero denominator")
    return Fraction(integer(receipt.get(numerator), numerator), denominator_value)


def score_window(
    receipts: Sequence[Mapping[str, Any]], start: int
) -> tuple[dict[str, object], Fraction]:
    window = receipts[start : start + 8]
    if len(window) != 8 or any(item.get("status") != 0 for item in window):
        raise CapsuleError(f"status0 score window {start} is incomplete")
    propagations = median_fraction(
        [
            receipt_fraction(item, "delta_propagations", "delta_conflicts")
            for item in window
        ]
    )
    decisions = median_fraction(
        [
            receipt_fraction(item, "delta_decisions", "delta_conflicts")
            for item in window
        ]
    )
    wall = median_fraction(
        [
            receipt_fraction(item, "wall_microseconds", "delta_propagations")
            for item in window
        ]
    )
    if min(propagations, decisions, wall) <= 0:
        raise CapsuleError(f"status0 score window {start} has nonpositive metric")
    baseline_p, baseline_d, baseline_w = BASELINE
    rp = propagations / baseline_p
    rd = baseline_d / decisions
    rw = wall / baseline_w
    structural_squared = rp * rd
    k_squared = structural_squared / max(Fraction(1), rw) ** 2
    k = math.sqrt(float(k_squared))
    guards = (
        k_squared >= Fraction(7, 4) ** 2,
        rp >= Fraction(3, 2),
        rd >= Fraction(2),
        rw <= Fraction(5, 4),
    )
    structural_green = (
        structural_squared >= Fraction(7, 4) ** 2
        and rp >= Fraction(3, 2)
        and rd >= Fraction(2)
    )
    routing_state = (
        "GREEN"
        if all(guards)
        else "STRUCTURAL_GREEN_COST_CONTENDED"
        if structural_green
        else "NOT_GREEN"
    )
    return (
        {
            "sequence_start": start,
            "sequence_end": start + 7,
            "medians": {
                "propagations_per_conflict": fraction_document(propagations),
                "decisions_per_conflict": fraction_document(decisions),
                "wall_microseconds_per_propagation": fraction_document(wall),
            },
            "relative": {
                "RP": fraction_document(rp),
                "RD": fraction_document(rd),
                "RW": fraction_document(rw),
                "K_squared": fraction_document(k_squared),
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
            "qualifies": all(guards),
        },
        k_squared,
    )


def post_r479_trajectory(
    receipts: Sequence[Mapping[str, Any]],
) -> dict[str, object]:
    all_documents = [
        score_window(receipts, start)[0] for start in range(0, len(receipts), 8)
    ]
    routing_counts = Counter(
        string(document.get("routing_state"), "routing state")
        for document in all_documents
    )
    if dict(routing_counts) != EXPECTED_ROUTING_STATE_COUNTS:
        raise CapsuleError("terminal 21G/2SGCC/41NG routing census differs")

    documents: list[dict[str, object]] = []
    strict_maximum_events: list[dict[str, object]] = []
    retained = RETAINED_R463_K_SQUARED
    for start in range(480, len(receipts), 8):
        window = receipts[start : start + 8]
        if len(window) != 8 or any(item.get("status") != 0 for item in window):
            break
        document, squared = score_window(receipts, start)
        is_new = squared > retained
        document["strict_new_K_maximum"] = is_new
        document["K_squared_delta_from_previous_maximum"] = fraction_document(
            squared - retained
        )
        if is_new:
            retained = squared
            strict_maximum_events.append(
                {
                    "sequence_end": start + 7,
                    "K_squared": fraction_document(squared),
                    "K": mapping(document["relative"], "window relative")["K"],
                }
            )
        documents.append(document)
    if len(documents) != len(EXPECTED_TAIL_BLOCKS):
        raise CapsuleError("terminal tail score window count differs")
    for document, expected in zip(documents, EXPECTED_TAIL_BLOCKS, strict=True):
        start, state, k, rp, rd, rw, guards = expected
        relative = mapping(document.get("relative"), "terminal tail relative")
        thresholds = mapping(document.get("thresholds"), "terminal tail thresholds")
        observed_guards = tuple(bool(value) for value in thresholds.values())
        if (
            document.get("sequence_start") != start
            or document.get("routing_state") != state
            or relative.get("K") != k
            or mapping(relative.get("RP"), "tail RP").get("decimal") != rp
            or mapping(relative.get("RD"), "tail RD").get("decimal") != rd
            or mapping(relative.get("RW"), "tail RW").get("decimal") != rw
            or observed_guards != guards
        ):
            raise CapsuleError(f"terminal tail science differs at r{start}")
    return {
        "baseline": {
            "P_per_conflict": str(BASELINE[0]),
            "D_per_conflict": str(BASELINE[1]),
            "wall_microseconds_per_propagation": str(BASELINE[2]),
        },
        "retained_r463_K_maximum": RETAINED_R463_K,
        "retained_r463_K_maximum_decimal": RETAINED_R463_K_DECIMAL,
        "retained_r463_K_maximum_float_hex": RETAINED_R463_K_HEX,
        "retained_r463_K_maximum_squared": fraction_document(RETAINED_R463_K_SQUARED),
        "complete_status0_windows_after_r479": documents,
        "canonical_aligned_block_count": len(all_documents),
        "canonical_routing_state_counts": dict(routing_counts),
        "strict_new_K_maximum_events": strict_maximum_events,
        "resulting_K_maximum_squared": fraction_document(retained),
        "resulting_K_maximum": math.sqrt(float(retained)),
    }


def validate_bundle(
    bundle: Mapping[str, bytes],
    *,
    sat_verifier: SatVerifier = verify_public_sat,
) -> dict[str, object]:
    if set(bundle) != set(SPEC_BY_NAME):
        raise CapsuleError("terminal evidence inventory differs")
    for spec in EVIDENCE_SPECS:
        payload = bundle[spec.name]
        if len(payload) != spec.size or sha256_bytes(payload) != spec.sha256:
            raise CapsuleError(f"terminal evidence bytes differ: {spec.name}")
    _, preflight_payload = validate_preflight(bundle["preflight"])
    if (
        len(bundle["private_order"]) != 916
        or sha256_bytes(bundle["private_order"]) != SELECTOR_ORDER_SHA256
    ):
        raise CapsuleError("runtime private selector order hash differs")
    if bundle["stderr"] or sha256_bytes(bundle["stderr"]) != EMPTY_SHA256:
        raise CapsuleError("O1C-0167 stderr is not empty")

    live, raw_live = strict_jsonl(bundle["live"], "LIVE", canonical_rows=False)
    commands, raw_commands = strict_jsonl(
        bundle["commands"], "COMMANDS", canonical_rows=True
    )
    acks, raw_acks = strict_jsonl(bundle["acks"], "ACKS", canonical_rows=True)
    checkpoint = strict_json_file(bundle["checkpoint"], "checkpoint")
    pid_manifest = strict_json_file(bundle["pid_manifest"], "PID manifest")
    metadata = strict_json_file(bundle["private_metadata"], "private metadata")
    result = strict_json_file(bundle["result"], "result")

    if (
        result.get("schema") != RESULT_SCHEMA
        or result.get("attempt_id") != PRESERVED_ATTEMPT_ID
    ):
        raise CapsuleError("O1C-0167 result identity differs")
    attempts = sequence(result.get("attempts"), "result attempts")
    attempt_count = len(attempts)
    if attempt_count < COMMITTED_PREFIX_ATTEMPTS + 1 or attempt_count > MAX_ATTEMPTS:
        raise CapsuleError("terminal attempt count is outside r480..r511")
    if (
        len(live) != attempt_count + 2
        or len(commands) != attempt_count + 1
        or len(acks) != attempt_count
    ):
        raise CapsuleError("terminal stream cardinalities differ")

    if (
        len(bundle["live"]) < O1C0230_LIVE_PREFIX_BYTES
        or sha256_bytes(bundle["live"][:O1C0230_LIVE_PREFIX_BYTES])
        != O1C0230_LIVE_PREFIX_SHA256
        or len(raw_live[:O1C0230_LIVE_PREFIX_LINES]) != O1C0230_LIVE_PREFIX_LINES
        or b"".join(raw_live[:O1C0230_LIVE_PREFIX_LINES])
        != bundle["live"][:O1C0230_LIVE_PREFIX_BYTES]
        or len(bundle["acks"]) < O1C0230_ACK_PREFIX_BYTES
        or sha256_bytes(bundle["acks"][:O1C0230_ACK_PREFIX_BYTES])
        != O1C0230_ACK_PREFIX_SHA256
        or b"".join(raw_acks[:O1C0230_ACK_PREFIX_LINES])
        != bundle["acks"][:O1C0230_ACK_PREFIX_BYTES]
        or sha256_bytes(raw_live[480]) != O1C0230_RECEIPT479_SHA256
        or sha256_bytes(raw_acks[479]) != O1C0230_ACK479_SHA256
    ):
        raise CapsuleError("committed O1C-0230 r479 prefix boundary differs")
    if (
        len(bundle["live"][:LIVE_RECEIPT_PREFIX_BYTES]) != LIVE_RECEIPT_PREFIX_BYTES
        or sha256_bytes(bundle["live"][:LIVE_RECEIPT_PREFIX_BYTES])
        != LIVE_RECEIPT_PREFIX_SHA256
        or b"".join(raw_live[:-1]) != bundle["live"][:LIVE_RECEIPT_PREFIX_BYTES]
        or len(raw_live[-1]) != FOOTER_BYTES
        or sha256_bytes(raw_live[-1]) != FOOTER_SHA256
        or len(bundle["commands"][:QUERY_COMMAND_PREFIX_BYTES])
        != QUERY_COMMAND_PREFIX_BYTES
        or sha256_bytes(bundle["commands"][:QUERY_COMMAND_PREFIX_BYTES])
        != QUERY_COMMAND_PREFIX_SHA256
        or b"".join(raw_commands[:-1])
        != bundle["commands"][:QUERY_COMMAND_PREFIX_BYTES]
        or len(raw_commands[-1]) != STOP_BYTES
        or sha256_bytes(raw_commands[-1]) != STOP_SHA256
        or len(raw_live[-2]) != RECEIPT511_BYTES
        or sha256_bytes(raw_live[-2]) != RECEIPT511_SHA256
        or len(raw_acks[-1]) != ACK511_BYTES
        or sha256_bytes(raw_acks[-1]) != ACK511_SHA256
        or len(bundle["checkpoint"][:CHECKPOINT_PHYSICAL_PREFIX_BYTES])
        != CHECKPOINT_PHYSICAL_PREFIX_BYTES
        or sha256_bytes(bundle["checkpoint"][:CHECKPOINT_PHYSICAL_PREFIX_BYTES])
        != CHECKPOINT_PHYSICAL_PREFIX_SHA256
    ):
        raise CapsuleError("terminal stream or checkpoint byte boundary differs")

    header = live[0]
    receipts = live[1:-1]
    footer = live[-1]
    native_pid = integer(pid_manifest.get("native_pid"), "native PID", 1)
    controller_pid = integer(pid_manifest.get("controller_pid"), "controller PID", 1)
    launch = mapping(preflight_payload.get("launch"), "preflight launch")
    resident = mapping(result.get("resident_contract"), "result resident contract")
    if (
        native_pid != EXPECTED_NATIVE_PID
        or controller_pid != EXPECTED_CONTROLLER_PID
        or native_pid == controller_pid
        or pid_manifest.get("schema") != PID_SCHEMA
        or pid_manifest.get("attempt_id") != PRESERVED_ATTEMPT_ID
        or pid_manifest.get("single_native_pid") is not True
        or pid_manifest.get("one_cadical_instance") is not True
        or pid_manifest.get("fresh_native_pid_relative_to_O1C0166") is not True
        or pid_manifest.get("O1C0166_in_memory_state_retained") is not False
        or pid_manifest.get("fresh_process_no_retained_o1c0166_state") is not True
        or pid_manifest.get("fresh_native_pid_not_equal_to_O1C0166_recorded_pids")
        is not True
        or pid_manifest.get("scientific_wall_timeout_seconds") is not None
        or pid_manifest.get("semantic_argv") != launch.get("semantic_argv")
        or resident.get("native_pid") != native_pid
        or resident.get("native_pid_count") != 1
        or resident.get("same_solver_instance") is not True
        or resident.get("one_cadical_instance") is not True
        or resident.get("same_M238_query_every_attempt") is not True
        or resident.get("attempted_drop_variables") != list(DROP_VARIABLES)
        or resident.get("maximum_attempts") != MAX_ATTEMPTS
        or resident.get("conflict_limit_per_attempt") != 4096
        or resident.get("scientific_wall_timeout_seconds") is not None
        or resident.get("semantic_argv") != launch.get("semantic_argv")
    ):
        raise CapsuleError("PID/resident/launch contract differs")

    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("native_pid") != native_pid
        or header.get("cadical_version") != "3.0.0"
        or integer(header.get("variables"), "header variables") < 256
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != MAX_ATTEMPTS
        or header.get("seed") != 0
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != PARENT_M240_MASK_HEX
        or header.get("initial_width") != 240
        or header.get("active_generation") != 0
        or header.get("initial_selector_generation") != INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256") != SELECTOR_ORDER_SHA256
        or header.get("injected_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or header.get("command_schema") != COMMAND_SCHEMA
        or header.get("receipt_schema") != RECEIPT_SCHEMA
        or header.get("scientific_timeout") is not None
        or header.get("target_or_reveal_consumed") is not False
    ):
        raise CapsuleError("native header contract differs")

    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    query_wall = 0
    peak_rss = 0
    final_status = integer(result.get("status"), "result status")
    for index, (attempt_raw, receipt, command, ack) in enumerate(
        zip(attempts, receipts, commands[:-1], acks, strict=True)
    ):
        attempt = mapping(attempt_raw, f"attempt {index}")
        controller_ack = mapping(ack.get("controller_ack"), f"ACK {index} controller")
        prior = None if index == 0 else index - 1
        expected_status = final_status if index == attempt_count - 1 else 0
        expected_active_after = 1 if expected_status == 20 else 0
        expected_active_mask_after = (
            receipt.get("result_core_mask_hex")
            if expected_status == 20
            else PARENT_M240_MASK_HEX
        )
        if (
            command.get("schema") != COMMAND_SCHEMA
            or command.get("command") != "query"
            or command.get("sequence") != index
            or command.get("command_id") != f"O1C0167_M238_{index:03d}"
            or command.get("previous_receipt_sequence") != prior
            or command.get("policy_label") != "third_pair_cold_successor"
            or command.get("context_label") != "m238_p200_p18"
            or command.get("phase") != "motif"
            or command.get("attempted_count") != index
            or command.get("expected_active_generation") != 0
            or command.get("expected_active_mask_hex") != PARENT_M240_MASK_HEX
            or command.get("expected_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or command.get("expected_selector_order_sha256") != SELECTOR_ORDER_SHA256
            or command.get("attempted_drop_mask_hex") != DROP_MASK_HEX
            or command.get("mask_attempt_ordinal") != index
            or command.get("retry_of_sequence") != prior
            or receipt.get("schema") != RECEIPT_SCHEMA
            or receipt.get("native_pid") != native_pid
            or receipt.get("command_sequence") != index
            or receipt.get("command_id") != command.get("command_id")
            or receipt.get("previous_receipt_sequence") != prior
            or receipt.get("policy_label") != command.get("policy_label")
            or receipt.get("context_label") != command.get("context_label")
            or receipt.get("phase") != command.get("phase")
            or receipt.get("attempted_count") != index
            or receipt.get("mask_attempt_ordinal") != index
            or receipt.get("retry_of_sequence") != prior
            or receipt.get("expected_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or receipt.get("expected_selector_order_sha256") != SELECTOR_ORDER_SHA256
            or receipt.get("observed_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or receipt.get("observed_selector_order_sha256") != SELECTOR_ORDER_SHA256
            or receipt.get("selector_reload_status")
            != ("unchanged" if index == 0 else "metadata_advanced")
            or receipt.get("attempted_drop_mask_hex") != DROP_MASK_HEX
            or receipt.get("query_mask_hex") != M238_MASK_HEX
            or receipt.get("query_width") != 238
            or receipt.get("status") != expected_status
            or receipt.get("active_generation_before") != 0
            or receipt.get("active_generation_after") != expected_active_after
            or receipt.get("active_mask_before_hex") != PARENT_M240_MASK_HEX
            or receipt.get("active_mask_after_hex") != expected_active_mask_after
            or receipt.get("active_width_after")
            != mask_width(
                string(expected_active_mask_after, "active mask after"),
                "active mask after",
            )
            or attempt.get("attempt_index") != index
            or attempt.get("native_pid") != native_pid
            or attempt.get("same_native_pid") is not True
            or attempt.get("status") != expected_status
            or attempt.get("query_mask_hex") != M238_MASK_HEX
            or attempt.get("query_width") != 238
            or attempt.get("attempted_drop_mask_hex") != DROP_MASK_HEX
            or attempt.get("mask_attempt_ordinal") != index
            or attempt.get("retry_of_sequence") != prior
            or attempt.get("receipt_sha256") != sha256_bytes(raw_live[index + 1])
            or attempt.get("selector_ACK") != ack
            or ack.get("schema") != ACK_SCHEMA
            or ack.get("receipt_sequence") != index
            or ack.get("selector_generation") != INITIAL_SELECTOR_GENERATION + index + 1
            or ack.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
            or ack.get("receipt_fsynced_before_ingest") is not True
            or ack.get("receipt_ingested") is not True
            or ack.get("metadata_fsynced_before_ACK") is not True
            or ack.get("ACK_fsynced_before_next_command") is not True
            or ack.get("order_changed") is not False
            or controller_ack.get("receipt_sequence") != index
            or controller_ack.get("receipt_ingested") is not True
            or controller_ack.get("previous_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or controller_ack.get("selector_generation")
            != INITIAL_SELECTOR_GENERATION + index + 1
            or controller_ack.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
            or controller_ack.get("order_changed") is not False
        ):
            raise CapsuleError(
                f"command/receipt/ACK/attempt contract differs at {index}"
            )

        conflicts = integer(
            receipt.get("delta_conflicts"), f"receipt {index} conflicts"
        )
        if expected_status == 0 and conflicts < 4096:
            raise CapsuleError(f"status0 receipt {index} missed conflict limit")
        for stem in cumulative:
            delta = integer(receipt.get(f"delta_{stem}"), f"receipt {index} {stem}")
            cumulative[stem] += delta
            if (
                receipt.get(f"cumulative_{stem}") != cumulative[stem]
                or attempt.get(f"delta_{stem}") != delta
                or attempt.get(f"cumulative_{stem}") != cumulative[stem]
            ):
                raise CapsuleError(f"cumulative {stem} differs at {index}")
        wall = integer(receipt.get("wall_microseconds"), f"receipt {index} wall")
        query_wall += wall
        rss = integer(attempt.get("rss_bytes_after_receipt"), f"attempt {index} RSS")
        recorded_peak = integer(
            attempt.get("controller_observed_peak_rss_bytes"),
            f"attempt {index} peak RSS",
        )
        expected_peak = max(peak_rss, rss)
        if (index == 0 and recorded_peak < expected_peak) or (
            index > 0 and recorded_peak != expected_peak
        ):
            raise CapsuleError(f"peak RSS differs at {index}")
        peak_rss = recorded_peak
        if attempt.get("native_query_wall_microseconds") != wall:
            raise CapsuleError(f"native query wall differs at {index}")

        if index < attempt_count - 1 or expected_status == 0:
            if (
                receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
                or receipt.get("result_core_width") != 0
                or receipt.get("adopted_core") is not False
                or receipt.get("key_model_hex") is not None
                or receipt.get("public_verification_required") is not False
            ):
                raise CapsuleError(f"preterminal/status0 payload differs at {index}")

    terminal = mapping(result.get("terminal_outcome"), "terminal outcome")
    outcome = validate_outcome_contract(
        result=result,
        terminal=terminal,
        final_receipt=receipts[-1],
        attempt_count=attempt_count,
        sat_verifier=sat_verifier,
    )
    expected_detail = string(terminal.get("graceful_stop_reason"), "stop reason")
    expected_active_generation = 1 if final_status == 20 else 0
    expected_final_mask = (
        string(terminal.get("result_core_mask_hex"), "terminal core")
        if final_status == 20
        else PARENT_M240_MASK_HEX
    )
    status_counts = Counter(
        integer(receipt.get("status"), "receipt status") for receipt in receipts
    )
    expected_counts = {
        0: attempt_count if final_status == 0 else attempt_count - 1,
        10: 1 if final_status == 10 else 0,
        20: 1 if final_status == 20 else 0,
    }
    stop = commands[-1]
    if (
        stop.get("schema") != COMMAND_SCHEMA
        or stop.get("command") != "stop"
        or stop.get("sequence") != attempt_count
        or stop.get("reason") != expected_detail
        or footer.get("schema") != FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != expected_detail
        or footer.get("initial_width") != 240
        or footer.get("query_count") != attempt_count
        or footer.get("next_sequence") != attempt_count + 1
        or footer.get("active_generation") != expected_active_generation
        or footer.get("final_active_mask_hex") != expected_final_mask
        or footer.get("final_width")
        != mask_width(expected_final_mask, "footer final mask")
        or footer.get("sat_count") != expected_counts[10]
        or footer.get("unsat_count") != expected_counts[20]
        or footer.get("unknown_count") != expected_counts[0]
        or footer.get("adopted_core_count") != expected_counts[20]
        or footer.get("injected_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or footer.get("total_conflicts") != cumulative["conflicts"]
        or footer.get("total_decisions") != cumulative["decisions"]
        or footer.get("total_propagations") != cumulative["propagations"]
        or result.get("native_footer") != footer
        or status_counts
        != Counter(
            {status: count for status, count in expected_counts.items() if count}
        )
    ):
        raise CapsuleError("STOP/footer/status-count contract differs")

    normalizer = mapping(result.get("normalizer_state"), "normalizer")
    result_cumulative = mapping(result.get("cumulative"), "result cumulative")
    if (
        checkpoint.get("schema") != CHECKPOINT_SCHEMA
        or checkpoint.get("attempt_id") != PRESERVED_ATTEMPT_ID
        or checkpoint.get("stage") != "complete"
        or checkpoint.get("native_pid") != native_pid
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or checkpoint.get("attempt_count") != attempt_count
        or checkpoint.get("attempts") != attempts
        or checkpoint.get("terminal") != terminal
        or checkpoint.get("active_generation") != expected_active_generation
        or checkpoint.get("active_mask_hex") != expected_final_mask
        or checkpoint.get("selector_generation")
        != INITIAL_SELECTOR_GENERATION + attempt_count
        or checkpoint.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
        or checkpoint.get("controller_observed_peak_rss_bytes") != peak_rss
        or checkpoint.get("normalizer_state") != normalizer
        or checkpoint.get("scientific_wall_timeout_seconds") is not None
        or checkpoint.get("cross_query_transfer_claimed") is not False
        or metadata.get("schema") != SELECTOR_SCHEMA
        or metadata.get("generation") != INITIAL_SELECTOR_GENERATION + attempt_count
        or metadata.get("order_sha256") != SELECTOR_ORDER_SHA256
        or result_cumulative.get("conflicts") != cumulative["conflicts"]
        or result_cumulative.get("decisions") != cumulative["decisions"]
        or result_cumulative.get("propagations") != cumulative["propagations"]
        or result_cumulative.get("native_query_wall_microseconds") != query_wall
        or result_cumulative.get("controller_observed_peak_rss_bytes") != peak_rss
        or result_cumulative.get("total_wall_microseconds") != 39_494_766_780
        or normalizer.get("slot_count") != 64
        or normalizer.get("history_entries") != 0
    ):
        raise CapsuleError("checkpoint/selector/cumulative state differs")

    checkpoint_prefix_projection = {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": PRESERVED_ATTEMPT_ID,
        "native_pid": native_pid,
        "single_native_pid": True,
        "same_solver_instance": True,
        "active_generation": 0,
        "attempts": attempts[:COMMITTED_PREFIX_ATTEMPTS],
    }
    checkpoint_prefix = canonical_compact(checkpoint_prefix_projection).removesuffix(
        b"\n"
    )
    if (
        len(checkpoint_prefix) != O1C0230_CHECKPOINT_PROJECTION_BYTES
        or sha256_bytes(checkpoint_prefix) != O1C0230_CHECKPOINT_PROJECTION_SHA256
    ):
        raise CapsuleError("O1C-0230 checkpoint attempt projection differs")
    checkpoint_projection = canonical_compact(
        {
            **checkpoint_prefix_projection,
            "attempts": attempts,
        }
    ).removesuffix(b"\n")
    if (
        len(checkpoint_projection) != CHECKPOINT_PROJECTION_BYTES
        or sha256_bytes(checkpoint_projection) != CHECKPOINT_PROJECTION_SHA256
    ):
        raise CapsuleError("terminal checkpoint attempt projection differs")

    artifacts = mapping(result.get("artifacts"), "result artifacts")
    artifact_paths = {
        "live_sha256": "live",
        "commands_sha256": "commands",
        "acks_sha256": "acks",
        "stderr_sha256": "stderr",
        "private_order_sha256": "private_order",
        "private_metadata_sha256": "private_metadata",
        "pid_manifest_sha256": "pid_manifest",
        "checkpoint_sha256": "checkpoint",
    }
    if set(artifacts) != {
        "preflight_scientific_payload_sha256",
        "frozen_selector_source_sha256",
        *artifact_paths,
    }:
        raise CapsuleError("result artifact inventory differs")
    if (
        artifacts.get("preflight_scientific_payload_sha256") != PREFLIGHT_PAYLOAD_SHA256
        or artifacts.get("frozen_selector_source_sha256") != SELECTOR_ORDER_SHA256
    ):
        raise CapsuleError("result immutable artifact pins differ")
    for field, name in artifact_paths.items():
        if artifacts.get(field) != sha256_bytes(bundle[name]):
            raise CapsuleError(f"result artifact hash differs: {field}")

    parent = mapping(result.get("parent_exact_clause"), "result M240 parent")
    cold_gate = mapping(result.get("cold_successor_gate"), "result cold gate")
    selector_contract = mapping(result.get("selector_contract"), "selector contract")
    claims = mapping(result.get("claim_boundary"), "claim boundary")
    if (
        parent.get("source_attempt_id") != "O1C-0161"
        or parent.get("proof_classification") != "PROVEN_EXACT_STATUS20_M240"
        or parent.get("parent_mask_hex") != PARENT_M240_MASK_HEX
        or parent.get("parent_width") != 240
        or parent.get("parent_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or parent.get("injected_before_queries") is not True
        or cold_gate.get("source_attempt_id") != "O1C-0166"
        or cold_gate.get("required_classification")
        != "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0"
        or cold_gate.get("required_attempt_count") != 512
        or cold_gate.get("source_status0_promoted_to_clause") is not False
        or cold_gate.get("source_in_memory_state_retained") is not False
        or cold_gate.get("fresh_native_pid") != native_pid
        or selector_contract.get("source_sha256") != SELECTOR_ORDER_SHA256
        or selector_contract.get("initial_generation") != INITIAL_SELECTOR_GENERATION
        or selector_contract.get("mutable_research_selector_read_at_execution")
        is not False
        or claims.get("target_or_reveal_consumed") is not False
        or claims.get("cross_query_transfer_claimed") is not False
        or claims.get("same_query_resident_compounding_tested") is not True
        or claims.get("third_pair_cold_successor_tested") is not True
        or claims.get("O1C0166_status0_reinterpreted_as_proof") is not False
        or claims.get("O1C0166_in_memory_state_retained") is not False
        or claims.get("fresh_process_no_retained_o1c0166_state") is not True
    ):
        raise CapsuleError("parent/gate/selector/claim boundary differs")

    return {
        "preflight": preflight_payload,
        "result": result,
        "attempts": attempts,
        "header": header,
        "receipts": receipts,
        "raw_live": raw_live,
        "raw_commands": raw_commands,
        "raw_acks": raw_acks,
        "checkpoint": checkpoint,
        "pid_manifest": pid_manifest,
        "metadata": metadata,
        "terminal": terminal,
        "footer": footer,
        "outcome": outcome,
        "attempt_count": attempt_count,
        "terminal_index": attempt_count - 1,
        "status_counts": {
            "0": expected_counts[0],
            "10": expected_counts[10],
            "20": expected_counts[20],
        },
        "cumulative": {
            **cumulative,
            "native_query_wall_microseconds": query_wall,
            "controller_observed_peak_rss_bytes": peak_rss,
            "total_wall_microseconds": result_cumulative.get("total_wall_microseconds"),
        },
        "checkpoint_prefix_sha256": sha256_bytes(checkpoint_prefix),
        "checkpoint_projection_sha256": sha256_bytes(checkpoint_projection),
    }


def evidence_record(spec: EvidenceSpec, raw: bytes) -> dict[str, object]:
    return {
        "source_path": str(spec.source.relative_to(ROOT)),
        "frozen_path": str(spec.frozen.relative_to(HERE)),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "mode_octal": "0444",
    }


def build_capsule(
    bundle: Mapping[str, bytes],
    *,
    sat_verifier: SatVerifier = verify_public_sat,
) -> dict[str, object]:
    parent = validate_parent_git()
    audit = validate_bundle(bundle, sat_verifier=sat_verifier)
    result = mapping(audit["result"], "audited result")
    terminal = mapping(audit["terminal"], "audited terminal")
    footer = mapping(audit["footer"], "audited footer")
    receipts = sequence(audit["receipts"], "audited receipts")
    raw_live = sequence(audit["raw_live"], "raw LIVE")
    raw_commands = sequence(audit["raw_commands"], "raw commands")
    raw_acks = sequence(audit["raw_acks"], "raw ACKs")
    attempt_count = integer(audit["attempt_count"], "audited attempts")
    terminal_index = integer(audit["terminal_index"], "terminal index")
    outcome = mapping(audit["outcome"], "audited outcome")
    trajectory = post_r479_trajectory(
        [mapping(item, "trajectory receipt") for item in receipts]
    )
    k_events = sequence(trajectory.get("strict_new_K_maximum_events"), "K events")
    classification_events = [
        {
            "trigger": "NATURAL_TERMINAL",
            "receipt_horizon": terminal_index,
            "terminal_status": result.get("status"),
            "sole_sealing_trigger": not k_events,
        }
    ]
    classification_events.extend(
        {
            "trigger": "STRICT_NEW_K_MAXIMUM_COEVENT",
            "receipt_horizon": event["sequence_end"],
            "terminal_status": result.get("status"),
            "sole_sealing_trigger": False,
        }
        for event in k_events
    )
    inventory = {
        spec.name: evidence_record(spec, bundle[spec.name]) for spec in EVIDENCE_SPECS
    }
    final_receipt_raw = raw_live[terminal_index + 1]
    footer_raw = raw_live[-1]
    stop_raw = raw_commands[-1]
    live_suffix = bundle["live"][O1C0230_LIVE_PREFIX_BYTES:]
    ack_suffix = bundle["acks"][O1C0230_ACK_PREFIX_BYTES:]
    attempt_projection = canonical_compact(audit["attempts"]).removesuffix(b"\n")
    generator_raw = read_regular(GENERATOR, "O1C-0231 generator")
    branch = string(outcome.get("branch"), "outcome branch")
    classification = {
        "NATURAL_512_STATUS0": (
            "IMMUTABLE_ZERO_SCIENCE_O1C0167_NATURAL_512_STATUS0_TERMINAL"
        ),
        "PUBLIC_8_BLOCK_KEY_RECOVERY": (
            "IMMUTABLE_ZERO_SCIENCE_O1C0167_PUBLIC_8_BLOCK_RECOVERY_TERMINAL"
        ),
        "EXACT_M238_OR_STRONGER": (
            "IMMUTABLE_ZERO_SCIENCE_O1C0167_EXACT_M238_OR_STRONGER_TERMINAL"
        ),
    }[branch]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "preserved_attempt_id": PRESERVED_ATTEMPT_ID,
        "recorded_at": result.get("recorded_at"),
        "classification": classification,
        "result": "O1C0167_TERMINAL_EVIDENCE_FROZEN_SELF_CONTAINED",
        "classification_events": classification_events,
        "pinned_O1C0230": parent,
        "o1c0167_identity": {
            "preflight_bytes": PREFLIGHT_BYTES,
            "preflight_sha256": PREFLIGHT_SHA256,
            "scientific_payload_sha256": PREFLIGHT_PAYLOAD_SHA256,
            "launch_spec_sha256": LAUNCH_SPEC_SHA256,
            "candidate_hex": CANDIDATE_HEX,
            "parent_M240_mask_hex": PARENT_M240_MASK_HEX,
            "parent_M240_clause_sha256": PARENT_M240_CLAUSE_SHA256,
            "drop_variables": list(DROP_VARIABLES),
            "drop_mask_hex": DROP_MASK_HEX,
            "query_M238_mask_hex": M238_MASK_HEX,
            "query_M238_clause_sha256": M238_CLAUSE_SHA256,
            "conflict_limit_per_attempt": 4096,
            "maximum_attempts": MAX_ATTEMPTS,
            "seed": 0,
            "scientific_wall_timeout_seconds": None,
        },
        "terminal_identity": {
            "status": result.get("status"),
            "classification": result.get("classification"),
            "terminal_index": terminal_index,
            "attempt_count": attempt_count,
            "prior_status0_count": (
                attempt_count if result.get("status") == 0 else attempt_count - 1
            ),
            "graceful_stop_reason": terminal.get("graceful_stop_reason"),
            "result_bytes": len(bundle["result"]),
            "result_sha256": sha256_bytes(bundle["result"]),
            "run_lock_absent_at_one_time_seal": True,
            "PID_manifest_is_historical_only": True,
            "historical_controller_pid": EXPECTED_CONTROLLER_PID,
            "historical_native_pid": EXPECTED_NATIVE_PID,
            "both_historical_processes_reaped_at_one_time_seal": True,
            "process_liveness_inspected": True,
        },
        "evidence_inventory": inventory,
        "stream_contract": {
            "layout": "header + contiguous receipts r0..terminal + footer",
            "LIVE": {
                "bytes": len(bundle["live"]),
                "lines": len(raw_live),
                "sha256": sha256_bytes(bundle["live"]),
            },
            "LIVE_header_and_512_receipt_prefix": {
                "bytes": LIVE_RECEIPT_PREFIX_BYTES,
                "lines": 513,
                "sha256": LIVE_RECEIPT_PREFIX_SHA256,
            },
            "COMMANDS": {
                "bytes": len(bundle["commands"]),
                "lines": len(raw_commands),
                "sha256": sha256_bytes(bundle["commands"]),
            },
            "COMMANDS_512_query_prefix": {
                "bytes": QUERY_COMMAND_PREFIX_BYTES,
                "lines": 512,
                "sha256": QUERY_COMMAND_PREFIX_SHA256,
            },
            "ACKS": {
                "bytes": len(bundle["acks"]),
                "lines": len(raw_acks),
                "sha256": sha256_bytes(bundle["acks"]),
            },
            "committed_r479_prefix": {
                "LIVE_bytes": O1C0230_LIVE_PREFIX_BYTES,
                "LIVE_lines": O1C0230_LIVE_PREFIX_LINES,
                "LIVE_sha256": O1C0230_LIVE_PREFIX_SHA256,
                "ACK_bytes": O1C0230_ACK_PREFIX_BYTES,
                "ACK_lines": O1C0230_ACK_PREFIX_LINES,
                "ACK_sha256": O1C0230_ACK_PREFIX_SHA256,
                "checkpoint_projection_bytes": (O1C0230_CHECKPOINT_PROJECTION_BYTES),
                "checkpoint_projection_sha256": audit["checkpoint_prefix_sha256"],
            },
            "post_r479_suffix": {
                "LIVE_bytes": len(live_suffix),
                "LIVE_sha256": sha256_bytes(live_suffix),
                "ACK_bytes": len(ack_suffix),
                "ACK_sha256": sha256_bytes(ack_suffix),
            },
            "terminal_receipt": {
                "sequence": terminal_index,
                "bytes": len(final_receipt_raw),
                "sha256": sha256_bytes(final_receipt_raw),
            },
            "stop_command": {
                "sequence": attempt_count,
                "bytes": len(stop_raw),
                "sha256": sha256_bytes(stop_raw),
            },
            "footer": {
                "bytes": len(footer_raw),
                "sha256": sha256_bytes(footer_raw),
            },
            "canonical_attempt_projection": {
                "bytes": len(attempt_projection),
                "sha256": sha256_bytes(attempt_projection),
            },
            "checkpoint_physical_prefix_through_attempt_511": {
                "bytes": CHECKPOINT_PHYSICAL_PREFIX_BYTES,
                "sha256": CHECKPOINT_PHYSICAL_PREFIX_SHA256,
            },
            "checkpoint_projection_through_attempt_511": {
                "bytes": CHECKPOINT_PROJECTION_BYTES,
                "sha256": audit["checkpoint_projection_sha256"],
            },
        },
        "status_counts": audit["status_counts"],
        "aggregate": audit["cumulative"],
        "last_receipt": {
            key: receipts[-1].get(key)
            for key in (
                "command_sequence",
                "status",
                "delta_conflicts",
                "delta_decisions",
                "delta_propagations",
                "cumulative_conflicts",
                "cumulative_decisions",
                "cumulative_propagations",
                "wall_microseconds",
                "result_core_mask_hex",
                "result_core_width",
                "key_model_hex",
                "observed_selector_generation",
            )
        },
        "selector": {
            "initial_generation": INITIAL_SELECTOR_GENERATION,
            "last_receipt_expected_generation": (
                INITIAL_SELECTOR_GENERATION + terminal_index
            ),
            "generation_after_last_ACK": (INITIAL_SELECTOR_GENERATION + attempt_count),
            "single_frozen_order_sha256": SELECTOR_ORDER_SHA256,
        },
        "native_footer": dict(footer),
        "terminal_outcome": dict(terminal),
        "branch_outcome": dict(outcome),
        "post_r479_trajectory": trajectory,
        "routing": {
            "status0_ledger_state": (
                "UNKNOWN_AT_NATURAL_BUDGET" if branch == "NATURAL_512_STATUS0" else None
            ),
            "next_route_authorized": False,
            "status10_ends_ladder": branch == "PUBLIC_8_BLOCK_KEY_RECOVERY",
            "process_action_performed_by_capsule": False,
        },
        "claim_boundary": {
            "new_scientific_calls": 0,
            "new_solver_calls": 0,
            "target_or_reveal_consumed": False,
            "resident_or_scientific_processes_started_stopped_or_signaled": [],
            "read_only_process_reap_check_performed_once_before_seal": True,
            "read_only_git_helper_used_for_committed_provenance": True,
            "source_files_modified": False,
            "terminal_result_preserved_not_replayed": True,
            "cross_query_transfer_claimed": False,
            "causal_or_endpoint_predictive_claimed": False,
            "self_contained_evidence_after_seal": True,
        },
        "source_boundary": {
            "one_time_source_directory": str(SOURCE_DIR.relative_to(ROOT)),
            "one_time_source_files": [
                str(spec.source.relative_to(ROOT)) for spec in EVIDENCE_SPECS
            ],
            "post_seal_live_source_required": False,
            "verification_uses_frozen_bundle": True,
            "run_lock_checked_by_path_only": True,
            "PID_or_process_table_access": True,
            "process_access_scope": (
                "one read-only os.kill(pid, 0) liveness check for the two "
                "historical PIDs before one-time publication"
            ),
        },
        "generator": {
            "path": str(GENERATOR.relative_to(ROOT)),
            "bytes": len(generator_raw),
            "sha256": sha256_bytes(generator_raw),
            "python_dependencies": "standard library only",
            "external_read_only_helper": "git",
        },
        "output_contract": {
            "atomic_bundle_no_replace": True,
            "capsule_mode_octal": "0444",
            "frozen_copy_mode_octal": "0444",
            "frozen_copies_are_byte_exact": True,
            "fresh_Git_materialization_validates_before_mode_seal": True,
            "deterministic_regeneration": True,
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


def pid_is_live(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def atomic_write_no_replace(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not stat.S_ISDIR(path.parent.lstat().st_mode):
        raise CapsuleError(f"output parent is not a real directory: {path.parent}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.tmp.", dir=path.parent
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
    if len(set(paths)) != len(paths):
        raise CapsuleError("refusing duplicate output path")
    collisions = [path for path, _ in outputs if path_lexists(path)]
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
        raise


def require_source_ready() -> None:
    if path_lexists(RUN_LOCK):
        raise CapsuleError("O1C-0167 run lock still exists")
    if pid_is_live(EXPECTED_CONTROLLER_PID) or pid_is_live(EXPECTED_NATIVE_PID):
        raise CapsuleError("O1C-0167 controller or native process is not reaped")
    if path_lexists(CAPSULE) or any(
        path_lexists(spec.frozen) for spec in EVIDENCE_SPECS
    ):
        raise FileExistsError("O1C-0231 output already exists")


def write_capsule() -> str:
    require_source_ready()
    bundle = load_bundle(frozen=False)
    capsule = build_capsule(bundle)
    payload = canonical_capsule(capsule)
    outputs = [(spec.frozen, bundle[spec.name]) for spec in EVIDENCE_SPECS]
    outputs.append((CAPSULE, payload))
    write_bundle_no_replace(outputs)
    return sha256_bytes(payload)


def verify_capsule() -> str:
    bundle = load_bundle(frozen=True)
    capsule_raw = read_regular(
        CAPSULE, "O1C-0231 capsule", allowed_modes=(SEALED_MODE,)
    )
    capsule = strict_json(capsule_raw, "O1C-0231 capsule")
    expected = canonical_capsule(build_capsule(bundle))
    if capsule_raw != expected or capsule_raw != canonical_capsule(capsule):
        raise CapsuleError("O1C-0231 capsule differs from deterministic regeneration")
    return sha256_bytes(capsule_raw)


def print_capsule() -> None:
    bundle = load_bundle(frozen=True)
    sys.stdout.buffer.write(canonical_capsule(build_capsule(bundle)))


def status_document() -> dict[str, object]:
    return {
        "attempt_id": ATTEMPT_ID,
        "schema": SCHEMA,
        "source_result": str(SPEC_BY_NAME["result"].source.relative_to(ROOT)),
        "source_run_lock": str(RUN_LOCK.relative_to(ROOT)),
        "source_run_lock_state_inspected": False,
        "PID_or_process_state_inspected": False,
        "write_requires_absent_run_lock_reaped_PIDs_and_exact_terminal_result": True,
        "frozen_file_count": len(EVIDENCE_SPECS),
        "capsule_exists": path_lexists(CAPSULE),
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Seal or verify the self-contained O1C-0167 terminal capsule."
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
    actions.add_argument("--print", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        if arguments.write:
            print(f"SEALED {ATTEMPT_ID} {write_capsule()}")
        elif arguments.verify:
            print(f"VERIFIED {ATTEMPT_ID} {verify_capsule()}")
        elif arguments.print:
            print_capsule()
        else:
            print(json.dumps(status_document(), indent=2, sort_keys=True))
    except (CapsuleError, FileExistsError, OSError) as exc:
        print(f"O1C0231-ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
