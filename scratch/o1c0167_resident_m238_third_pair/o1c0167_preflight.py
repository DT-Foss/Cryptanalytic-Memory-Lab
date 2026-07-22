#!/usr/bin/env python3
"""Seal the conditional O1C-0167 third-pair cold successor."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import types
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
O1C0156 = ROOT / "scratch/o1c0156_explicit_mask_resident"
if str(O1C0156) not in sys.path:
    sys.path.insert(0, str(O1C0156))

import explicit_mask_controller_v2 as controller  # noqa: E402  # pyright: ignore[reportMissingImports]


ATTEMPT_ID = "O1C-0167"
RUN_DATE = "20260722"
MAX_ATTEMPTS = 512
O1C0161_MAX_ATTEMPTS = 128
O1C0166_TERMINAL_ATTEMPTS = 512
INITIAL_SELECTOR_GENERATION = 1698
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
EXACT_M242_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
EXACT_M242_CLAUSE_SHA256 = (
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
)
PARENT_M240_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
)
PARENT_M240_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
PARENT_M240_FREE = (*range(1, 11), 34, 110, 225, 244, 246, 256)
O1C0161_DROP_MASK_HEX = (
    "0000000000000000000000000000000000000000000000000000000001002000"
)
DROP_VARIABLES = (200, 18)
DROP_MASK_HEX = "0000020000000000000000000000000000000000000000008000000000000000"
M238_MASK_HEX = "00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f"
M238_CLAUSE_SHA256 = "b1d24bbe7674a4ffb44af016903d64b117c90be53caec99e7b44804da321be8a"
M238_FREE = (*range(1, 11), 18, 34, 110, 200, 225, 244, 246, 256)
EXPECTED_COMBINED_FREE_VARIABLES = (
    *range(1, 11),
    11,
    18,
    33,
    34,
    65,
    94,
    110,
    122,
    143,
    159,
    200,
    225,
    244,
    246,
    255,
    256,
)

CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
FEED_ORDER = ROOT / "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"

NATIVE_SOURCE = O1C0156 / "explicit_mask_resident_v2.cpp"
NATIVE_BINARY = O1C0156 / "explicit-mask-resident-v2"
CONTROLLER_SOURCE = O1C0156 / "explicit_mask_controller_v2.py"
O1C0156_V2_PREFLIGHT = O1C0156 / "O1C0156_EXPLICIT_MASK_PREFLIGHT_V2.json"
NATIVE_SOURCE_SHA256 = (
    "8d3ae527a43c61a02e8e096048528022acb5d40b9307148ba588447b3d2d8281"
)
NATIVE_BINARY_SHA256 = (
    "4748f08a1c90140f252b25b509a38ef95ce99afea1cec785b75a0176b16e7fb9"
)
CONTROLLER_SOURCE_SHA256 = (
    "a4627ce7a6ef785a3d1b3df30a5cb62bf90b2bcf5287b6a7c86ff2d9d0c880a9"
)
O1C0156_V2_PREFLIGHT_SHA256 = (
    "21a66445bf05a3c22d09215cfaccb309c2c78c594480eea84f0fa920621cbb50"
)
O1C0156_V2_PAYLOAD_SHA256 = (
    "3c2406d4efe9e5a145ac2d8161344aaba07819a46d8a06119771dcd1dbb03bfd"
)
EMBEDDED_NATIVE_SOURCE = (
    ROOT / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
PUBLIC_VIEW_SOURCE = ROOT / "scratch/full256_k44_assumption_core_screen.py"
CHACHA_SOURCE = ROOT / "src/o1_crypto_lab/chacha_trace.py"

O1C0161_DIR = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0161_RESULT = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json"
O1C0161_PREFLIGHT = (
    O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_PREFLIGHT.json"
)
O1C0161_PREFLIGHT_SHA256 = (
    "0abb1e7162d7a6544d768d0cca1612e015bb380fb41a3eaee55ad2045be9f0e4"
)

O1C0166_DIR = ROOT / "scratch/o1c0166_resident_m238_extended"
O1C0166_PREFIX = f"O1C0166_RESIDENT_M238_EXTENDED_{RUN_DATE}"
O1C0166_PREFLIGHT = O1C0166_DIR / f"{O1C0166_PREFIX}_PREFLIGHT.json"
O1C0166_PREFLIGHT_SHA256 = (
    "5e978393ece0017007f0275287530b605972b768cdb5a08a96c4cc29a8a32018"
)
O1C0166_RESULT = O1C0166_DIR / f"{O1C0166_PREFIX}_RESULT.json"
O1C0166_LIVE = O1C0166_DIR / f"{O1C0166_PREFIX}_LIVE.jsonl"
O1C0166_COMMANDS = O1C0166_DIR / f"{O1C0166_PREFIX}_COMMANDS.jsonl"
O1C0166_ACKS = O1C0166_DIR / f"{O1C0166_PREFIX}_ACKS.jsonl"
O1C0166_STDERR = O1C0166_DIR / f"{O1C0166_PREFIX}_STDERR.log"
O1C0166_CHECKPOINT = O1C0166_DIR / f"{O1C0166_PREFIX}_CHECKPOINT.json"
O1C0166_PID_MANIFEST = O1C0166_DIR / f"{O1C0166_PREFIX}_PID.json"
O1C0166_PRIVATE_ORDER = O1C0166_DIR / f"{O1C0166_PREFIX}_PRIVATE_SELECTOR_ORDER.txt"
O1C0166_PRIVATE_METADATA = (
    O1C0166_DIR / f"{O1C0166_PREFIX}_PRIVATE_SELECTOR_METADATA.json"
)
O1C0166_RUN_LOCK = O1C0166_DIR / f".{O1C0166_PREFIX}_RUNNING"
O1C0162_DIR = ROOT / "scratch/o1c0162_resident_m238_compounding"
O1C0162_PREFIX = f"O1C0162_RESIDENT_M238_COMPOUNDING_{RUN_DATE}"
O1C0162_PREFLIGHT = O1C0162_DIR / f"{O1C0162_PREFIX}_PREFLIGHT.json"
O1C0162_RESULT = O1C0162_DIR / f"{O1C0162_PREFIX}_RESULT.json"
O1C0162_LIVE = O1C0162_DIR / f"{O1C0162_PREFIX}_LIVE.jsonl"
O1C0162_COMMANDS = O1C0162_DIR / f"{O1C0162_PREFIX}_COMMANDS.jsonl"
O1C0162_ACKS = O1C0162_DIR / f"{O1C0162_PREFIX}_ACKS.jsonl"
O1C0162_STDERR = O1C0162_DIR / f"{O1C0162_PREFIX}_STDERR.log"
O1C0162_CHECKPOINT = O1C0162_DIR / f"{O1C0162_PREFIX}_CHECKPOINT.json"
O1C0162_PID_MANIFEST = O1C0162_DIR / f"{O1C0162_PREFIX}_PID.json"
O1C0162_PRIVATE_ORDER = O1C0162_DIR / f"{O1C0162_PREFIX}_PRIVATE_SELECTOR_ORDER.txt"
O1C0162_PRIVATE_METADATA = (
    O1C0162_DIR / f"{O1C0162_PREFIX}_PRIVATE_SELECTOR_METADATA.json"
)
O1C0162_DROP_VARIABLES = (251, 252)
O1C0166_DROP_VARIABLES = (25, 235)
O1C0166_DROP_MASK_HEX = (
    "0000000100000000000000000000000000000000000000000000000000040000"
)
O1C0166_M238_MASK_HEX = (
    "00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd77f"
)
O1C0166_M238_CLAUSE_SHA256 = (
    "a79dd7b20e4ef232df1baa9b9b94692850f7af0fb7a9721ea64705812d68592d"
)
O1C0166_EXPECTED_COORDINATES = (
    *range(1, 11),
    25,
    34,
    110,
    143,
    159,
    225,
    235,
    244,
    246,
    256,
)
O1C0166_PROJECTION_FINGERPRINTS = {
    "current_attic_ordinals_sha256": "11a2157bef0d207db704f33dc3ab1ea506548596ed65c2e0cbbaf25ec7b62108",
    "current_attic_full_keys_sha256": "4c22815082e5e42d9d12893312d81d6f503bad7cf94f0da49d332adbace294a0",
    "target_clause_ordinals_sha256": "f33408ed7fea1b390d28d5bc564198b0987986fa95f349723dc7aa7230c651d3",
    "target_clause_full_keys_sha256": "5ef275dc456bdf8fe8069c5af64dc28771a2504d283de067a64fa8733144e620",
    "intersection_ordinals_sha256": "a4e501256f3ee4eabff6363df19885622a7019af9ec6f690faee24219c226205",
    "intersection_full_keys_sha256": "4984a1440268823653ad2f51baca206dfaca542a2b917bb3c4930754ac2e3e23",
    "marginal_ordinals_sha256": "42d54261aba6bf602ea6cb8fb2406477ad45454ffc1d96b1ad44d468ea2bef4f",
    "marginal_full_keys_sha256": "6fbd663dafbebc006976f1f01d59b1c444cf8c1528e8b890f16b70227e2c7152",
    "combined_ordinals_sha256": "a4e9ed1821cdfbb6b33bbdb094870cd2fb65be9bff8894af4d2e7085543dfaa0",
    "combined_full_keys_sha256": "16a52cf11c0d5212657ba03aa6d5121ca501b63eaf96124c619818d9812839fd",
}

O1C0160_DIR = ROOT / "scratch/o1c0160_m242_union_promotion"
O1C0160_CAPSULE = O1C0160_DIR / "O1C0160_M242_UNION_PROMOTION_20260722.json"
O1C0160_CAPSULE_SHA256 = (
    "7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb"
)
O1C0160_GENERATOR = O1C0160_DIR / "generate_capsule.py"
O1C0160_GENERATOR_SHA256 = (
    "fd2ff6e3fd8736075c7b6c661ac7c2f2adfe1c562c27ae0b38131b0f7ef675f4"
)

O1C0171_DIR = ROOT / "scratch/o1c0171_live_m244_union_promotion"
O1C0171_CAPSULE = O1C0171_DIR / "O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json"
O1C0171_CAPSULE_SHA256 = (
    "60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f"
)
O1C0171_GENERATOR = O1C0171_DIR / "generate_capsule.py"
O1C0171_GENERATOR_SHA256 = (
    "621ea61f9b200d82aa439df23a4548dbe333906b169cc1f01c428313ee9b5c03"
)
O1C0171_SOURCE_COMMIT = "2628e53"
O1C0171_SOURCE_COMMIT_FULL = "2628e53be92a6b5b368f424cb80388b39a6d3372"
CURRENT_ATTIC_KEYS = 85_504
CURRENT_ATTIC_FULL_KEYS_SHA256 = (
    "b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b"
)

Q062_MILESTONE = (
    ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q062_20260722.json"
)
Q062_MILESTONE_SHA256 = (
    "5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111"
)
Q062_ATTEMPTED_DROP_MASK_HEX = (
    "0003000000000000000000000000000000000000000000000000000001002000"
)
FROZEN_SELECTOR_ORDER = O1C0161_DIR / "O1C0161_FROZEN_SELECTOR_ORDER_20260722.txt"
FROZEN_SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
FROZEN_SELECTOR_CAPTURE = O1C0161_DIR / "O1C0161_FROZEN_SELECTOR_CAPTURE_20260722.json"
FROZEN_SELECTOR_CAPTURE_SHA256 = (
    "f77d855ed0093276ca2264035527ad1b0beeebf729ad61defa0143071fd00045"
)

EXECUTOR = HERE / "execute_o1c0167.py"
TEST_SOURCE = HERE / "test_o1c0167_resident.py"
TOY_SOURCE = HERE / "toy_explicit_mask_resident.py"
README = HERE / "README.md"
MAKEFILE = HERE / "Makefile"
PREFLIGHT_SOURCE = Path(__file__)

PREFIX = f"O1C0167_RESIDENT_M238_THIRD_PAIR_{RUN_DATE}"
PREFLIGHT_RESULT = HERE / f"{PREFIX}_PREFLIGHT.json"
LIVE_RESULT = HERE / f"{PREFIX}_LIVE.jsonl"
COMMAND_LOG = HERE / f"{PREFIX}_COMMANDS.jsonl"
ACK_LOG = HERE / f"{PREFIX}_ACKS.jsonl"
STDERR_RESULT = HERE / f"{PREFIX}_STDERR.log"
CHECKPOINT_RESULT = HERE / f"{PREFIX}_CHECKPOINT.json"
FINAL_RESULT = HERE / f"{PREFIX}_RESULT.json"
PID_MANIFEST = HERE / f"{PREFIX}_PID.json"
PRIVATE_ORDER = HERE / f"{PREFIX}_PRIVATE_SELECTOR_ORDER.txt"
PRIVATE_METADATA = HERE / f"{PREFIX}_PRIVATE_SELECTOR_METADATA.json"
RUN_LOCK = HERE / f".{PREFIX}_RUNNING"

EXPECTED_PROJECTION_FINGERPRINTS = {
    "current_attic_full_keys_sha256": CURRENT_ATTIC_FULL_KEYS_SHA256,
    "target_clause_full_keys_sha256": "1b4b47258b6d1b5649e1b84df81797276cfacbd2ba4fd3f6fdb10cb95dafb290",
    "intersection_full_keys_sha256": "4984a1440268823653ad2f51baca206dfaca542a2b917bb3c4930754ac2e3e23",
    "marginal_full_keys_sha256": "1f3ebe9b1bc1c57de79781096802fc0411ef81e1be3f6fa3dd52bd9e4181b336",
    "combined_full_keys_sha256": "f2366b8e37b00b1ee4a88095a3a0be7df6d780f1be6a7a3ce1cd03c9679e6659",
}


class PreflightError(RuntimeError):
    """A sealed dependency, exact identity, or claim boundary differs."""


class ParentNotReady(PreflightError):
    """O1C-0166 has not naturally reached its sole authorizing terminal."""


class ParentTerminalRejected(PreflightError):
    """O1C-0166 terminated on a path that forbids the cold successor."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def object_(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PreflightError(f"{label} is not an object")
    return value


def artifact(path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"sealed artifact differs: {path}")
    return {
        "path": str(path.relative_to(ROOT)),
        "bytes": path.stat().st_size,
        "sha256": sha256_path(path),
    }


def strict_json(path: Path, label: str) -> Mapping[str, Any]:
    try:
        payload = path.read_bytes()
        value = json.loads(payload)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PreflightError(f"{label} is unavailable or invalid") from error
    return object_(value, label)


def strict_canonical_json(path: Path, label: str) -> Mapping[str, Any]:
    result = strict_json(path, label)
    if path.read_bytes() != canonical(result) + b"\n":
        raise PreflightError(f"{label} is not canonical JSON")
    return result


def strict_jsonl(
    path: Path, label: str, *, canonical_rows: bool
) -> tuple[list[Mapping[str, Any]], list[bytes]]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"{label} is absent or not a regular file")
    try:
        payload = path.read_bytes()
    except OSError as error:
        raise PreflightError(f"{label} is unavailable") from error
    if not payload or not payload.endswith(b"\n"):
        raise PreflightError(f"{label} is empty or has an incomplete final row")
    rows: list[Mapping[str, Any]] = []
    raw_rows = payload.splitlines(keepends=True)
    for index, raw in enumerate(raw_rows):
        try:
            row = object_(json.loads(raw), f"{label} row {index}")
        except (UnicodeError, json.JSONDecodeError) as error:
            raise PreflightError(f"{label} row {index} is invalid") from error
        expected = (
            json.dumps(
                row,
                sort_keys=canonical_rows,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
            + b"\n"
        )
        if raw != expected:
            raise PreflightError(f"{label} row {index} is not compact JSONL")
        rows.append(row)
    return rows, raw_rows


def nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PreflightError(f"{label} is not a nonnegative integer")
    return value


def is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def process_is_alive(pid: int) -> bool:
    """Read process-table liveness without sending any signal."""
    try:
        probe = subprocess.run(
            ["/bin/ps", "-p", str(pid), "-o", "pid="],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return True
    if probe.returncode == 0:
        # Unexpected successful output is ambiguous, so fail closed as live.
        return True
    if probe.returncode == 1 and not probe.stdout.strip():
        return False
    return True


def validate_artifact_record(raw: object, label: str) -> Path:
    record = object_(raw, label)
    relative = record.get("path")
    if not isinstance(relative, str):
        raise PreflightError(f"{label} path differs")
    path = ROOT / relative
    try:
        path.resolve().relative_to(ROOT.resolve())
    except ValueError as error:
        raise PreflightError(f"{label} escapes the repository root") from error
    if (
        not path.is_file()
        or path.is_symlink()
        or path.stat().st_size != record.get("bytes")
        or not is_sha256(record.get("sha256"))
        or sha256_path(path) != record.get("sha256")
    ):
        raise PreflightError(f"{label} seal differs")
    return path


def sealed_json(path: Path, expected_sha256: str, label: str) -> Mapping[str, Any]:
    if not path.is_file() or path.is_symlink() or sha256_path(path) != expected_sha256:
        raise PreflightError(f"{label} seal differs")
    return strict_json(path, label)


def bit(value: bytes, variable: int) -> bool:
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def clause_from_key(candidate_hex: str, mask_hex: str) -> tuple[int, ...]:
    key = bytes.fromhex(candidate_hex)
    mask = bytes.fromhex(mask_hex)
    if len(key) != 32 or len(mask) != 32:
        raise PreflightError("candidate or mask is not 256 bits")
    return tuple(
        -variable if bit(key, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def clause_sha256(candidate_hex: str, mask_hex: str) -> str:
    return sha256_bytes(canonical(list(clause_from_key(candidate_hex, mask_hex))))


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    if len(fixed) != len(value):
        raise PreflightError("clause repeats a variable")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def compile_clause(value: Sequence[int]) -> tuple[int, int]:
    fixed_mask = 0
    required = 0
    for literal in value:
        flag = 1 << (abs(literal) - 1)
        if fixed_mask & flag:
            raise PreflightError("clause repeats a variable")
        fixed_mask |= flag
        if literal < 0:
            required |= flag
    return fixed_mask, required


def falsifies(compiled: tuple[int, int], assignment: bytes) -> bool:
    fixed_mask, required = compiled
    return int.from_bytes(assignment, "little") & fixed_mask == required


def key_for_ordinal(anchor: bytes, coordinates: Sequence[int], ordinal: int) -> bytes:
    output = bytearray(anchor)
    for offset, variable in enumerate(coordinates):
        index = variable - 1
        if (ordinal >> offset) & 1:
            output[index // 8] |= 1 << (index % 8)
        else:
            output[index // 8] &= ~(1 << (index % 8))
    return bytes(output)


def verify_o1c0171_source_commit() -> dict[str, object]:
    revision = subprocess.run(
        [
            "/usr/bin/git",
            "-C",
            str(ROOT),
            "rev-parse",
            "--verify",
            f"{O1C0171_SOURCE_COMMIT}^{{commit}}",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if (
        revision.returncode != 0
        or revision.stderr
        or revision.stdout.decode("ascii", errors="replace").strip()
        != O1C0171_SOURCE_COMMIT_FULL
    ):
        raise PreflightError("O1C-0171 source commit identity differs")
    committed: dict[str, str] = {}
    for path, expected, label in (
        (O1C0171_CAPSULE, O1C0171_CAPSULE_SHA256, "capsule"),
        (O1C0171_GENERATOR, O1C0171_GENERATOR_SHA256, "generator"),
    ):
        relative = str(path.relative_to(ROOT))
        blob = subprocess.run(
            [
                "/usr/bin/git",
                "-C",
                str(ROOT),
                "show",
                f"{O1C0171_SOURCE_COMMIT_FULL}:{relative}",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        actual = sha256_bytes(blob.stdout)
        if blob.returncode != 0 or blob.stderr or actual != expected:
            raise PreflightError(f"O1C-0171 committed {label} identity differs")
        committed[label] = actual
    return {
        "abbreviated": O1C0171_SOURCE_COMMIT,
        "full": O1C0171_SOURCE_COMMIT_FULL,
        "committed_blob_sha256": committed,
    }


def load_o1c0171_module() -> types.ModuleType:
    if (
        not O1C0171_GENERATOR.is_file()
        or O1C0171_GENERATOR.is_symlink()
        or sha256_path(O1C0171_GENERATOR) != O1C0171_GENERATOR_SHA256
    ):
        raise PreflightError("O1C-0171 generator seal differs")
    payload = O1C0171_GENERATOR.read_bytes()
    name = "_o1c0167_pinned_o1c0171_generator"
    module = types.ModuleType(name)
    module.__file__ = str(O1C0171_GENERATOR)
    module.__package__ = ""
    sys.modules[name] = module
    try:
        exec(compile(payload, str(O1C0171_GENERATOR), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def current_attic_clauses() -> tuple[
    dict[str, tuple[int, ...]], Mapping[str, Any], types.ModuleType, set[bytes]
]:
    capsule = sealed_json(O1C0171_CAPSULE, O1C0171_CAPSULE_SHA256, "O1C-0171 capsule")
    exact = object_(capsule.get("exact_union"), "O1C-0171 exact union")
    promotion = object_(capsule.get("promotion"), "O1C-0171 promotion")
    generator = object_(capsule.get("generator"), "O1C-0171 generator")
    if (
        capsule.get("schema") != "o1-256-live-m244-union-promotion-v1"
        or capsule.get("attempt_id") != "O1C-0171"
        or capsule.get("classification") != "PROVEN"
        or capsule.get("scientific_gate") != "SUPPORTED"
        or exact.get("baseline_exact_clause_count") != 18
        or exact.get("promoted_exact_clause_count") != 6
        or exact.get("combined_exact_union_keys") != CURRENT_ATTIC_KEYS
        or exact.get("combined_full_keys_sha256") != CURRENT_ATTIC_FULL_KEYS_SHA256
        or promotion.get("width") != 244
        or promotion.get("total_exact_marginal_keys") != 13_824
        or generator.get("sha256") != O1C0171_GENERATOR_SHA256
    ):
        raise PreflightError("O1C-0171 exact Attic contract differs")
    verify_o1c0171_source_commit()
    module = load_o1c0171_module()
    try:
        current, _baseline = module.load_o1c0170_baseline()
        module.verify_identity_files()
        for spec in module.PAID_ROWS:
            header, row, _prefix = module.verify_pinned_prefix(
                ROOT / "research" / spec.transcript, spec
            )
            if spec.label in current:
                raise PreflightError("O1C-0171 promoted label collides with baseline")
            current[spec.label] = tuple(
                module.validate_header_and_row(spec, header, row)
            )
        current_keys = set().union(
            *(module.complete_key_set(value) for value in current.values())
        )
    except module.VerificationError as error:
        raise PreflightError("O1C-0171 source reconstruction failed") from error
    expected_labels = tuple(spec.label for spec in module.PAID_ROWS)
    if (
        len(current) != 24
        or len(set(current.values())) != 24
        or tuple(promotion.get("sequential_order", ())) != expected_labels
        or len(current_keys) != CURRENT_ATTIC_KEYS
        or module.full_key_fingerprint(current_keys) != CURRENT_ATTIC_FULL_KEYS_SHA256
    ):
        raise PreflightError("O1C-0171 current clause/key-set inventory differs")
    return current, capsule, module, current_keys


def exact_projection(core_mask_hex: str) -> dict[str, object]:
    try:
        core = controller.mask_bytes(core_mask_hex, "status20 core", nonempty=True)
        query = controller.mask_bytes(M238_MASK_HEX, "M238 query", nonempty=True)
    except controller.ControllerError as error:
        raise PreflightError("status20 core encoding differs") from error
    if not controller.mask_subset(core, query):
        raise PreflightError("status20 core is not a subset of the M238 query")
    current, _capsule, module, current_set = current_attic_clauses()
    core_clause = clause_from_key(CANDIDATE_HEX, core_mask_hex)
    core_compiled = compile_clause(core_clause)
    current_count = len(current_set)
    intersection_count = sum(1 for key in current_set if falsifies(core_compiled, key))
    if (
        current_count != CURRENT_ATTIC_KEYS
        or module.full_key_fingerprint(current_set) != CURRENT_ATTIC_FULL_KEYS_SHA256
    ):
        raise PreflightError("independently enumerated O1C-0171 Attic differs")
    width = controller.mask_width(core_mask_hex, "status20 core")
    coverage = 1 << (256 - width)
    result: dict[str, object] = {
        "core_mask_hex": core_mask_hex,
        "core_width": width,
        "direct_clause_sha256": sha256_bytes(canonical(list(core_clause))),
        "current_attic_keys": current_count,
        "projected_clause_keys": coverage,
        "intersection_keys": intersection_count,
        "marginal_new_keys": coverage - intersection_count,
        "projected_union_keys": current_count + coverage - intersection_count,
        "current_exact_clause_count": len(current),
        "current_attic_complete_keys_enumerated": current_count,
        "current_attic_full_keys_sha256": CURRENT_ATTIC_FULL_KEYS_SHA256,
        "method": "closed-form exact clause cardinality plus complete O1C-0171 Attic key-set membership",
    }
    if core_mask_hex != M238_MASK_HEX:
        return result

    coordinates = tuple(
        sorted(
            {
                variable
                for value in (*current.values(), core_clause)
                for variable in free_variables(value)
            }
        )
    )
    if coordinates != EXPECTED_COMBINED_FREE_VARIABLES:
        raise PreflightError("M238/O1C-0171 combined free-variable universe differs")
    try:
        target_set = module.complete_key_set(core_clause)
    except module.VerificationError as error:
        raise PreflightError("M238 complete-key reconstruction failed") from error
    intersection = current_set & target_set
    marginal = target_set - current_set
    combined = current_set | target_set
    counts = (
        len(current_set),
        len(target_set),
        len(intersection),
        len(marginal),
        len(combined),
    )
    if counts != (85_504, 262_144, 65_536, 196_608, 282_112):
        raise PreflightError(f"independent M238 projection counts differ: {counts}")
    fingerprints: dict[str, str] = {}
    for label, values in (
        ("current_attic", current_set),
        ("target_clause", target_set),
        ("intersection", intersection),
        ("marginal", marginal),
        ("combined", combined),
    ):
        fingerprints[f"{label}_full_keys_sha256"] = module.full_key_fingerprint(values)
    if fingerprints != EXPECTED_PROJECTION_FINGERPRINTS:
        raise PreflightError("independent M238 projection fingerprints differ")
    result.update(
        {
            "method": "complete enumeration of all 24 exact Attic clauses and the target clause into literal complete-key sets",
            "combined_free_variable_universe": list(coordinates),
            "combined_free_variable_space_not_enumerated": 1 << len(coordinates),
            "target_clause_complete_keys_enumerated": len(target_set),
            "combined_complete_keys_materialized": len(combined),
            "membership_fingerprints": fingerprints,
        }
    )
    return result


def initial_metadata() -> dict[str, object]:
    return {
        "schema": SELECTOR_SCHEMA,
        "generation": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
    }


def validate_o1c0156_v2() -> dict[str, object]:
    expected = {
        "native_source_v2": (NATIVE_SOURCE, NATIVE_SOURCE_SHA256),
        "native_binary_v2": (NATIVE_BINARY, NATIVE_BINARY_SHA256),
        "controller_v2": (CONTROLLER_SOURCE, CONTROLLER_SOURCE_SHA256),
        "immutable_preflight_v2": (O1C0156_V2_PREFLIGHT, O1C0156_V2_PREFLIGHT_SHA256),
    }
    for name, (path, seal) in expected.items():
        if not path.is_file() or path.is_symlink() or sha256_path(path) != seal:
            raise PreflightError(f"immutable O1C-0156 V2 artifact differs: {name}")
    envelope = strict_json(O1C0156_V2_PREFLIGHT, "O1C-0156 V2 preflight")
    payload = object_(envelope.get("scientific_payload"), "O1C-0156 V2 payload")
    launch = object_(payload.get("launch_spec"), "O1C-0156 V2 launch")
    retry = object_(launch.get("same_pid_retry_contract"), "O1C-0156 V2 retry")
    if (
        envelope.get("decision") != "GO"
        or envelope.get("scientific_payload_sha256") != O1C0156_V2_PAYLOAD_SHA256
        or sha256_bytes(canonical(payload)) != O1C0156_V2_PAYLOAD_SHA256
        or retry.get("prior_status_must_equal") != 0
        or retry.get("active_generation_must_match_prior_attempt") is not True
        or retry.get("active_mask_must_match_prior_attempt") is not True
        or retry.get("exact_query_mask_must_match_prior_attempt") is not True
        or retry.get("intervening_status20_invalidates_retry") is not True
    ):
        raise PreflightError("O1C-0156 V2 retry contract differs")
    return {
        "preflight": artifact(O1C0156_V2_PREFLIGHT),
        "scientific_payload_sha256": O1C0156_V2_PAYLOAD_SHA256,
        "wire_command_schema": controller.COMMAND_SCHEMA,
        "wire_receipt_schema": controller.RECEIPT_SCHEMA,
        "immediate_prior_status0_retry_same_identity_required": True,
    }


def validate_proven_m240_parent() -> dict[str, object]:
    if not O1C0161_RESULT.exists():
        raise ParentNotReady(
            "O1C-0161 exact-M240 result is still absent; O1C-0167 remains unsealed"
        )
    if not O1C0161_RESULT.is_file() or O1C0161_RESULT.is_symlink():
        raise PreflightError("O1C-0161 parent result is not a regular file")
    result = strict_canonical_json(O1C0161_RESULT, "O1C-0161 result")
    terminal = object_(result.get("terminal_outcome"), "O1C-0161 terminal")
    projection = object_(terminal.get("exact_projection"), "O1C-0161 projection")
    resident = object_(result.get("resident_contract"), "O1C-0161 resident")
    artifacts = object_(result.get("artifacts"), "O1C-0161 result artifacts")
    parent = object_(result.get("parent_exact_clause"), "O1C-0161 injected parent")
    attempts = result.get("attempts")
    preflight = sealed_json(
        O1C0161_PREFLIGHT,
        O1C0161_PREFLIGHT_SHA256,
        "O1C-0161 preflight",
    )
    preflight_payload_sha256 = preflight.get("scientific_payload_sha256")
    attempt_count = terminal.get("attempt_count")
    if (
        isinstance(attempt_count, bool)
        or not isinstance(attempt_count, int)
        or attempt_count < 1
        or attempt_count > O1C0161_MAX_ATTEMPTS
    ):
        raise PreflightError("O1C-0161 parent attempt count differs")
    if (
        result.get("schema") != "o1c0161-resident-m240-compounding-result-v1"
        or result.get("attempt_id") != "O1C-0161"
        or result.get("classification")
        not in {
            "DIRECT_EXACT_M240_FIRST_ATTEMPT",
            "RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
        }
        or result.get("status") != 20
        or not isinstance(attempts, list)
        or not attempts
        or attempt_count != len(attempts)
        or terminal.get("status") != 20
        or terminal.get("result_core_mask_hex") != PARENT_M240_MASK_HEX
        or terminal.get("result_core_width") != 240
        or projection.get("core_mask_hex") != PARENT_M240_MASK_HEX
        or projection.get("core_width") != 240
        or projection.get("direct_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or projection.get("current_attic_keys") != 18_944
        or projection.get("projected_clause_keys") != 65_536
        or projection.get("intersection_keys") != 16_384
        or projection.get("marginal_new_keys") != 49_152
        or projection.get("projected_union_keys") != 68_096
        or resident.get("native_pid_count") != 1
        or resident.get("same_solver_instance") is not True
        or resident.get("one_cadical_instance") is not True
        or resident.get("scientific_wall_timeout_seconds") is not None
        or parent.get("source_attempt_id") != "O1C-0158"
        or parent.get("parent_mask_hex") != EXACT_M242_MASK_HEX
        or parent.get("parent_clause_sha256") != EXACT_M242_CLAUSE_SHA256
        or artifacts.get("preflight_scientific_payload_sha256")
        != preflight_payload_sha256
    ):
        raise PreflightError("O1C-0161 result is not the required PROVEN exact M240")
    return {
        "result": artifact(O1C0161_RESULT),
        "preflight": artifact(O1C0161_PREFLIGHT),
        "proof_classification": "PROVEN_EXACT_STATUS20_M240",
        "classification": result.get("classification"),
        "attempt_count": attempt_count,
        "terminal_status": 20,
        "parent_mask_hex": PARENT_M240_MASK_HEX,
        "parent_clause_sha256": PARENT_M240_CLAUSE_SHA256,
    }


def o1c0166_semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        PARENT_M240_MASK_HEX,
        "--inject-proven-clause-sha256",
        PARENT_M240_CLAUSE_SHA256,
        "--feed-order",
        str(FEED_ORDER.relative_to(ROOT)),
        "--live-order",
        str(O1C0166_PRIVATE_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(O1C0166_PRIVATE_METADATA.relative_to(ROOT)),
        "--conflict-limit",
        "4096",
        "--query-limit",
        "512",
        "--seed",
        "0",
    ]


def validate_o1c0166_preflight() -> tuple[
    Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]
]:
    if (
        not O1C0166_PREFLIGHT.is_file()
        or O1C0166_PREFLIGHT.is_symlink()
        or sha256_path(O1C0166_PREFLIGHT) != O1C0166_PREFLIGHT_SHA256
    ):
        raise PreflightError("canonical O1C-0166 preflight seal differs")
    envelope = strict_canonical_json(O1C0166_PREFLIGHT, "O1C-0166 preflight")
    payload = object_(envelope.get("scientific_payload"), "O1C-0166 payload")
    query = object_(payload.get("query"), "O1C-0166 query")
    direct = object_(payload.get("direct_continuation"), "O1C-0166 continuation")
    projection = object_(
        direct.get("conditional_exact_M238_projection"),
        "O1C-0166 exact M238 projection",
    )
    parent = object_(direct.get("parent"), "O1C-0166 M240 parent")
    parent_result = object_(parent.get("result"), "O1C-0166 M240 parent result")
    selector = object_(payload.get("selector"), "O1C-0166 selector")
    launch = object_(payload.get("launch"), "O1C-0166 launch")
    launch_outputs = object_(launch.get("outputs"), "O1C-0166 launch outputs")
    predecessor_gate = object_(
        payload.get("o1c0162_terminal_gate"), "O1C-0166 predecessor gate"
    )
    predecessor_result = object_(
        predecessor_gate.get("result"), "O1C-0166 predecessor result"
    )
    predecessor_preflight = object_(
        predecessor_gate.get("preflight"), "O1C-0166 predecessor preflight"
    )
    unhashed_launch = dict(launch)
    launch_sha256 = unhashed_launch.pop("launch_spec_sha256", None)
    fingerprints = object_(
        projection.get("membership_fingerprints"),
        "O1C-0166 projection fingerprints",
    )
    if (
        envelope.get("schema") != "o1c0166-resident-m238-extended-preflight-envelope-v1"
        or envelope.get("attempt_id") != "O1C-0166"
        or envelope.get("decision") != "GO"
        or payload.get("schema") != "o1c0166-resident-m238-extended-preflight-v1"
        or payload.get("attempt_id") != "O1C-0166"
        or payload.get("decision") != "GO"
        or payload.get("classification")
        != "GO_ALTERNATIVE_COORDINATE_M238_COLD_SUCCESSOR"
        or envelope.get("scientific_payload_sha256") != sha256_bytes(canonical(payload))
        or query.get("injected_exact_clause_mask_hex") != PARENT_M240_MASK_HEX
        or query.get("injected_exact_clause_width") != 240
        or query.get("injected_exact_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or query.get("attempted_drop_variables") != list(O1C0166_DROP_VARIABLES)
        or query.get("attempted_drop_mask_hex") != O1C0166_DROP_MASK_HEX
        or query.get("query_mask_hex") != O1C0166_M238_MASK_HEX
        or query.get("query_width") != 238
        or query.get("query_clause_sha256") != O1C0166_M238_CLAUSE_SHA256
        or query.get("conflict_limit_per_attempt") != 4096
        or query.get("maximum_attempts") != O1C0166_TERMINAL_ATTEMPTS
        or selector.get("initial_order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or parent.get("proof_classification") != "PROVEN_EXACT_STATUS20_M240"
        or parent.get("terminal_status") != 20
        or parent.get("parent_mask_hex") != PARENT_M240_MASK_HEX
        or parent.get("parent_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or not is_sha256(parent_result.get("sha256"))
        or launch.get("semantic_argv") != o1c0166_semantic_argv()
        or sha256_bytes(canonical(unhashed_launch)) != launch_sha256
        or launch.get("scientific_wall_timeout_seconds") is not None
        or launch.get("controller_max_attempts") != O1C0166_TERMINAL_ATTEMPTS
        or launch.get("native_query_limit") != 512
        or launch.get("one_native_pid") is not True
        or launch.get("one_cadical_instance") is not True
        or launch.get("same_query_every_attempt") != O1C0166_M238_MASK_HEX
        or launch.get("same_attempted_drop_every_attempt") != O1C0166_DROP_MASK_HEX
        or launch.get("retry_requires_exact_prior_status0_receipt") is not True
        or launch.get("working_directory") != str(ROOT)
        or launch.get(
            "surviving_learned_clause_DB_and_heuristics_retained_between_attempts"
        )
        is not True
        or launch.get("fresh_native_pid_relative_to_o1c0162") is not True
        or launch.get("o1c0162_in_memory_state_retained") is not False
        or launch.get("cold_restart_initial_state")
        != "proven O1C-0161 M240 clause only"
        or launch.get("attempt0_role")
        != (
            "cold M238 {25,235} observation in a fresh native process with no "
            "O1C-0162 in-memory state"
        )
        or launch.get("overwrite_policy")
        != "O_EXCL refusal for every first-owned output"
        or dict(launch_outputs)
        != {
            "live_append_only": str(O1C0166_LIVE.relative_to(ROOT)),
            "commands_append_only": str(O1C0166_COMMANDS.relative_to(ROOT)),
            "acks_append_only": str(O1C0166_ACKS.relative_to(ROOT)),
            "stderr_append_only": str(O1C0166_STDERR.relative_to(ROOT)),
            "checkpoint_atomic": str(O1C0166_CHECKPOINT.relative_to(ROOT)),
            "result_atomic": str(O1C0166_RESULT.relative_to(ROOT)),
            "pid_manifest": str(O1C0166_PID_MANIFEST.relative_to(ROOT)),
            "private_selector_order_runtime_copy": str(
                O1C0166_PRIVATE_ORDER.relative_to(ROOT)
            ),
            "private_selector_metadata_runtime": str(
                O1C0166_PRIVATE_METADATA.relative_to(ROOT)
            ),
            "run_lock": str(O1C0166_RUN_LOCK.relative_to(ROOT)),
        }
        or predecessor_gate.get("gate_classification")
        != "NATURAL_RESIDENT_128_STATUS0_COLD_SUCCESSOR_GATE"
        or predecessor_gate.get("classification") != "RESIDENT_128_ATTEMPTS_STATUS0"
        or predecessor_gate.get("terminal_status") != 0
        or predecessor_gate.get("attempt_count") != 128
        or predecessor_gate.get("alternative_coordinate_cold_successor_authorized")
        is not True
        or predecessor_gate.get("retained_in_memory_state") is not False
        or not is_sha256(predecessor_result.get("sha256"))
        or not is_sha256(predecessor_preflight.get("sha256"))
    ):
        raise PreflightError("O1C-0166 sealed preflight contract differs")
    if (
        projection.get("core_mask_hex") != O1C0166_M238_MASK_HEX
        or projection.get("core_width") != 238
        or projection.get("direct_clause_sha256") != O1C0166_M238_CLAUSE_SHA256
        or projection.get("current_attic_keys") != 68_096
        or projection.get("projected_clause_keys") != 262_144
        or projection.get("intersection_keys") != 65_536
        or projection.get("marginal_new_keys") != 196_608
        or projection.get("projected_union_keys") != 264_704
        or projection.get("combined_coordinate_universe")
        != list(O1C0166_EXPECTED_COORDINATES)
        or projection.get("combined_assignments_enumerated") != 1_048_576
        or dict(fingerprints) != O1C0166_PROJECTION_FINGERPRINTS
    ):
        raise PreflightError("O1C-0166 sealed projection differs")
    expected_groups = {
        "implementation": {
            "executor": O1C0166_DIR / "execute_o1c0166.py",
            "preflight_source": O1C0166_DIR / "o1c0166_preflight.py",
            "tests": O1C0166_DIR / "test_o1c0166_resident.py",
            "protocol_only_toy": O1C0166_DIR / "toy_explicit_mask_resident.py",
            "readme": O1C0166_DIR / "README.md",
            "makefile": O1C0166_DIR / "Makefile",
        },
        "sealed_dependencies": {
            "o1c0156_native_source": NATIVE_SOURCE,
            "o1c0156_native_binary": NATIVE_BINARY,
            "o1c0156_controller": CONTROLLER_SOURCE,
            "o1c0156_v2_preflight": O1C0156_V2_PREFLIGHT,
            "o1c0132_embedded_native_source": EMBEDDED_NATIVE_SOURCE,
            "o1c0161_parent_result": O1C0161_RESULT,
            "o1c0161_parent_preflight": O1C0161_PREFLIGHT,
            "o1c0162_terminal_result": O1C0162_RESULT,
            "o1c0162_preflight": O1C0162_PREFLIGHT,
            "o1c0162_live": O1C0162_LIVE,
            "o1c0162_commands": O1C0162_COMMANDS,
            "o1c0162_acks": O1C0162_ACKS,
            "o1c0162_stderr": O1C0162_STDERR,
            "o1c0162_checkpoint": O1C0162_CHECKPOINT,
            "o1c0162_pid_manifest": O1C0162_PID_MANIFEST,
            "o1c0162_private_order": O1C0162_PRIVATE_ORDER,
            "o1c0162_private_metadata": O1C0162_PRIVATE_METADATA,
            "o1c0160_attic_capsule": O1C0160_CAPSULE,
            "o1c0160_attic_generator": O1C0160_GENERATOR,
            "o1c0155_q062_milestone": Q062_MILESTONE,
            "frozen_selector_capture": FROZEN_SELECTOR_CAPTURE,
            "frozen_selector_order": FROZEN_SELECTOR_ORDER,
            "natural_feed_order": FEED_ORDER,
            "full_round_cnf": CNF,
            "public_view_loader": PUBLIC_VIEW_SOURCE,
            "independent_chacha20": CHACHA_SOURCE,
        },
    }
    for group_name, expected_paths in expected_groups.items():
        group = object_(payload.get(group_name), f"O1C-0166 {group_name}")
        if set(group) != set(expected_paths):
            raise PreflightError(f"O1C-0166 {group_name} inventory differs")
        for name, expected_path in expected_paths.items():
            actual_path = validate_artifact_record(
                group[name], f"O1C-0166 {group_name} {name}"
            )
            if actual_path.resolve() != expected_path.resolve():
                raise PreflightError(
                    f"O1C-0166 {group_name} {name} path identity differs"
                )
    if (
        validate_artifact_record(
            predecessor_result, "O1C-0166 predecessor result"
        ).resolve()
        != O1C0162_RESULT.resolve()
    ):
        raise PreflightError("O1C-0166 predecessor result path identity differs")
    if (
        validate_artifact_record(
            predecessor_preflight, "O1C-0166 predecessor preflight"
        ).resolve()
        != O1C0162_PREFLIGHT.resolve()
    ):
        raise PreflightError("O1C-0166 predecessor preflight path identity differs")
    if (
        validate_artifact_record(parent_result, "O1C-0166 M240 parent result").resolve()
        != O1C0161_RESULT.resolve()
    ):
        raise PreflightError("O1C-0166 M240 parent result path identity differs")
    return envelope, payload, parent_result


def validate_o1c0166_terminal_evidence(
    result: Mapping[str, Any],
    payload: Mapping[str, Any],
    attempts: Sequence[object],
    terminal: Mapping[str, Any],
) -> dict[str, object]:
    artifacts = object_(result.get("artifacts"), "O1C-0166 artifacts")
    evidence_paths = {
        "live_sha256": O1C0166_LIVE,
        "commands_sha256": O1C0166_COMMANDS,
        "acks_sha256": O1C0166_ACKS,
        "stderr_sha256": O1C0166_STDERR,
        "frozen_selector_source_sha256": FROZEN_SELECTOR_ORDER,
        "private_order_sha256": O1C0166_PRIVATE_ORDER,
        "private_metadata_sha256": O1C0166_PRIVATE_METADATA,
        "pid_manifest_sha256": O1C0166_PID_MANIFEST,
        "checkpoint_sha256": O1C0166_CHECKPOINT,
    }
    if set(artifacts) != {
        "preflight_scientific_payload_sha256",
        *evidence_paths,
    }:
        raise PreflightError("O1C-0166 result artifact inventory differs")
    for field, path in evidence_paths.items():
        if (
            not path.is_file()
            or path.is_symlink()
            or not is_sha256(artifacts.get(field))
            or sha256_path(path) != artifacts.get(field)
        ):
            raise PreflightError(f"O1C-0166 result evidence differs: {field}")
    if O1C0166_STDERR.stat().st_size != 0:
        raise PreflightError("O1C-0166 stderr is not empty")
    if O1C0166_PRIVATE_ORDER.read_bytes() != FROZEN_SELECTOR_ORDER.read_bytes():
        raise PreflightError("O1C-0166 private selector copy differs")

    live, raw_live = strict_jsonl(O1C0166_LIVE, "O1C-0166 LIVE", canonical_rows=False)
    commands, _ = strict_jsonl(
        O1C0166_COMMANDS, "O1C-0166 COMMANDS", canonical_rows=True
    )
    acks, _ = strict_jsonl(O1C0166_ACKS, "O1C-0166 ACKS", canonical_rows=True)
    if (
        len(live) != O1C0166_TERMINAL_ATTEMPTS + 2
        or len(commands) != O1C0166_TERMINAL_ATTEMPTS + 1
        or len(acks) != O1C0166_TERMINAL_ATTEMPTS
    ):
        raise PreflightError("O1C-0166 terminal evidence cardinalities differ")
    header = live[0]
    receipts = live[1:-1]
    footer = live[-1]
    pid_manifest = strict_canonical_json(O1C0166_PID_MANIFEST, "O1C-0166 PID")
    controller_pid = nonnegative_integer(
        pid_manifest.get("controller_pid"), "O1C-0166 controller PID"
    )
    native_pid = nonnegative_integer(
        pid_manifest.get("native_pid"), "O1C-0166 native PID"
    )
    launch = object_(payload.get("launch"), "O1C-0166 launch")
    resident = object_(result.get("resident_contract"), "O1C-0166 resident")
    if (
        controller_pid < 1
        or native_pid < 1
        or controller_pid == native_pid
        or pid_manifest.get("schema")
        != "o1c0166-resident-m238-extended-pid-manifest-v1"
        or pid_manifest.get("attempt_id") != "O1C-0166"
        or pid_manifest.get("single_native_pid") is not True
        or pid_manifest.get("one_cadical_instance") is not True
        or pid_manifest.get("scientific_wall_timeout_seconds") is not None
        or pid_manifest.get("semantic_argv") != launch.get("semantic_argv")
        or resident.get("native_pid") != native_pid
        or resident.get("semantic_argv") != launch.get("semantic_argv")
    ):
        raise PreflightError("O1C-0166 PID/launch evidence differs")
    if (
        header.get("schema") != controller.HEADER_SCHEMA
        or header.get("native_pid") != native_pid
        or header.get("cadical_version") != "3.0.0"
        or nonnegative_integer(header.get("variables"), "O1C-0166 variables") < 256
        or header.get("key_variables") != 256
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != PARENT_M240_MASK_HEX
        or header.get("initial_width") != 240
        or header.get("active_generation") != 0
        or header.get("feed_order_sha256") != FEED_ORDER_SHA256
        or header.get("initial_selector_generation") != INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or header.get("injected_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("command_schema") != controller.COMMAND_SCHEMA
        or header.get("receipt_schema") != controller.RECEIPT_SCHEMA
        or header.get("scientific_timeout") is not None
        or header.get("target_or_reveal_consumed") is not False
    ):
        raise PreflightError("O1C-0166 native header evidence differs")

    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    query_wall = 0
    peak_rss = 0
    zero_mask = "00" * 32
    for index, (raw_attempt, receipt, command, ack) in enumerate(
        zip(attempts, receipts, commands[:-1], acks, strict=True)
    ):
        attempt = object_(raw_attempt, f"O1C-0166 attempt {index}")
        controller_ack = object_(ack.get("controller_ack"), f"O1C-0166 ACK {index}")
        prior = None if index == 0 else index - 1
        if (
            command.get("schema") != controller.COMMAND_SCHEMA
            or command.get("command") != "query"
            or command.get("sequence") != index
            or command.get("command_id") != f"O1C0166_M238_{index:03d}"
            or command.get("previous_receipt_sequence") != prior
            or command.get("policy_label") != "alternative_coordinate_cold_successor"
            or command.get("context_label") != "m238_p25_p235"
            or command.get("phase") != "motif"
            or command.get("attempted_count") != index
            or command.get("expected_active_generation") != 0
            or command.get("expected_active_mask_hex") != PARENT_M240_MASK_HEX
            or command.get("expected_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or command.get("expected_selector_order_sha256")
            != FROZEN_SELECTOR_ORDER_SHA256
            or command.get("attempted_drop_mask_hex") != O1C0166_DROP_MASK_HEX
            or command.get("mask_attempt_ordinal") != index
            or command.get("retry_of_sequence") != prior
            or receipt.get("schema") != controller.RECEIPT_SCHEMA
            or receipt.get("native_pid") != native_pid
            or receipt.get("command_sequence") != index
            or receipt.get("command_id") != command.get("command_id")
            or receipt.get("previous_receipt_sequence") != prior
            or receipt.get("policy_label") != "alternative_coordinate_cold_successor"
            or receipt.get("context_label") != "m238_p25_p235"
            or receipt.get("phase") != "motif"
            or receipt.get("attempted_count") != index
            or receipt.get("mask_attempt_ordinal") != index
            or receipt.get("retry_of_sequence") != prior
            or receipt.get("expected_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or receipt.get("expected_selector_order_sha256")
            != FROZEN_SELECTOR_ORDER_SHA256
            or receipt.get("observed_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or receipt.get("observed_selector_order_sha256")
            != FROZEN_SELECTOR_ORDER_SHA256
            or receipt.get("selector_reload_status")
            != ("unchanged" if index == 0 else "metadata_advanced")
            or receipt.get("attempted_drop_mask_hex") != O1C0166_DROP_MASK_HEX
            or receipt.get("query_mask_hex") != O1C0166_M238_MASK_HEX
            or receipt.get("query_width") != 238
            or receipt.get("status") != 0
            or receipt.get("active_generation_before") != 0
            or receipt.get("active_generation_after") != 0
            or receipt.get("active_mask_before_hex") != PARENT_M240_MASK_HEX
            or receipt.get("active_mask_after_hex") != PARENT_M240_MASK_HEX
            or receipt.get("active_width_after") != 240
            or receipt.get("adopted_core") is not False
            or receipt.get("result_core_mask_hex") != zero_mask
            or receipt.get("result_core_width") != 0
            or receipt.get("key_model_hex") is not None
            or receipt.get("public_verification_required") is not False
            or attempt.get("attempt_index") != index
            or attempt.get("native_pid") != native_pid
            or attempt.get("same_native_pid") is not True
            or attempt.get("status") != 0
            or attempt.get("query_mask_hex") != O1C0166_M238_MASK_HEX
            or attempt.get("query_width") != 238
            or attempt.get("attempted_drop_mask_hex") != O1C0166_DROP_MASK_HEX
            or attempt.get("mask_attempt_ordinal") != index
            or attempt.get("retry_of_sequence") != prior
            or attempt.get("receipt_sha256") != sha256_bytes(raw_live[index + 1])
            or attempt.get("selector_ACK") != ack
            or ack.get("schema") != "o1c0166-resident-m238-extended-selector-ack-v1"
            or ack.get("receipt_sequence") != index
            or ack.get("selector_generation") != INITIAL_SELECTOR_GENERATION + index + 1
            or ack.get("selector_order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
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
            or controller_ack.get("selector_order_sha256")
            != FROZEN_SELECTOR_ORDER_SHA256
            or controller_ack.get("order_changed") is not False
        ):
            raise PreflightError(f"O1C-0166 status-0 evidence differs at {index}")
        conflicts = nonnegative_integer(
            receipt.get("delta_conflicts"), f"O1C-0166 receipt {index} conflicts"
        )
        if conflicts < 4096:
            raise PreflightError(f"O1C-0166 receipt {index} missed conflict budget")
        for stem in cumulative:
            delta = nonnegative_integer(
                receipt.get(f"delta_{stem}"), f"O1C-0166 receipt {index} {stem}"
            )
            cumulative[stem] += delta
            if (
                receipt.get(f"cumulative_{stem}") != cumulative[stem]
                or attempt.get(f"delta_{stem}") != delta
                or attempt.get(f"cumulative_{stem}") != cumulative[stem]
            ):
                raise PreflightError(f"O1C-0166 cumulative {stem} differs at {index}")
        wall = nonnegative_integer(
            receipt.get("wall_microseconds"), f"O1C-0166 receipt {index} wall"
        )
        rss = nonnegative_integer(
            attempt.get("rss_bytes_after_receipt"), f"O1C-0166 attempt {index} RSS"
        )
        recorded_peak = nonnegative_integer(
            attempt.get("controller_observed_peak_rss_bytes"),
            f"O1C-0166 attempt {index} peak RSS",
        )
        expected_peak = max(peak_rss, rss)
        if (index == 0 and recorded_peak < expected_peak) or (
            index > 0 and recorded_peak != expected_peak
        ):
            raise PreflightError(f"O1C-0166 peak RSS bound differs at {index}")
        peak_rss = recorded_peak
        if attempt.get("native_query_wall_microseconds") != wall:
            raise PreflightError(f"O1C-0166 query wall differs at {index}")
        query_wall += wall

    stop = commands[-1]
    if (
        stop.get("schema") != controller.COMMAND_SCHEMA
        or stop.get("command") != "stop"
        or stop.get("sequence") != O1C0166_TERMINAL_ATTEMPTS
        or stop.get("reason") != "attempt_limit_512_status0"
        or footer.get("schema") != controller.FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != "attempt_limit_512_status0"
        or footer.get("initial_width") != 240
        or footer.get("query_count") != O1C0166_TERMINAL_ATTEMPTS
        or footer.get("next_sequence") != O1C0166_TERMINAL_ATTEMPTS + 1
        or footer.get("active_generation") != 0
        or footer.get("final_active_mask_hex") != PARENT_M240_MASK_HEX
        or footer.get("final_width") != 240
        or footer.get("sat_count") != 0
        or footer.get("unsat_count") != 0
        or footer.get("unknown_count") != O1C0166_TERMINAL_ATTEMPTS
        or footer.get("adopted_core_count") != 0
        or footer.get("injected_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or footer.get("total_conflicts") != cumulative["conflicts"]
        or footer.get("total_decisions") != cumulative["decisions"]
        or footer.get("total_propagations") != cumulative["propagations"]
        or result.get("native_footer") != footer
    ):
        raise PreflightError("O1C-0166 graceful terminal evidence differs")

    checkpoint = strict_canonical_json(O1C0166_CHECKPOINT, "O1C-0166 checkpoint")
    metadata = strict_canonical_json(
        O1C0166_PRIVATE_METADATA, "O1C-0166 selector metadata"
    )
    result_cumulative = object_(result.get("cumulative"), "O1C-0166 cumulative")
    normalizer = object_(result.get("normalizer_state"), "O1C-0166 normalizer")
    selector_contract = object_(
        result.get("selector_contract"), "O1C-0166 selector contract"
    )
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("stage") != "complete"
        or checkpoint.get("native_pid") != native_pid
        or checkpoint.get("attempt_count") != O1C0166_TERMINAL_ATTEMPTS
        or checkpoint.get("attempts") != list(attempts)
        or checkpoint.get("terminal") != terminal
        or checkpoint.get("active_generation") != 0
        or checkpoint.get("active_mask_hex") != PARENT_M240_MASK_HEX
        or checkpoint.get("selector_generation")
        != INITIAL_SELECTOR_GENERATION + O1C0166_TERMINAL_ATTEMPTS
        or checkpoint.get("controller_observed_peak_rss_bytes") != peak_rss
        or checkpoint.get("normalizer_state") != normalizer
        or checkpoint.get("scientific_wall_timeout_seconds") is not None
        or metadata.get("schema") != SELECTOR_SCHEMA
        or metadata.get("generation")
        != INITIAL_SELECTOR_GENERATION + O1C0166_TERMINAL_ATTEMPTS
        or metadata.get("order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or result_cumulative.get("conflicts") != cumulative["conflicts"]
        or result_cumulative.get("decisions") != cumulative["decisions"]
        or result_cumulative.get("propagations") != cumulative["propagations"]
        or result_cumulative.get("native_query_wall_microseconds") != query_wall
        or result_cumulative.get("controller_observed_peak_rss_bytes") != peak_rss
        or normalizer.get("slot_count") != controller.CONTEXT_SLOT_COUNT
        or normalizer.get("history_entries") != 0
        or selector_contract.get("source_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or selector_contract.get("initial_generation") != INITIAL_SELECTOR_GENERATION
        or selector_contract.get("mutable_research_selector_read_at_execution")
        is not False
    ):
        raise PreflightError("O1C-0166 checkpoint/state evidence differs")
    if process_is_alive(controller_pid) or process_is_alive(native_pid):
        raise ParentNotReady("O1C-0166 recorded controller/native PID is still live")
    return {
        "live": artifact(O1C0166_LIVE),
        "commands": artifact(O1C0166_COMMANDS),
        "acks": artifact(O1C0166_ACKS),
        "stderr": artifact(O1C0166_STDERR),
        "checkpoint": artifact(O1C0166_CHECKPOINT),
        "pid_manifest": artifact(O1C0166_PID_MANIFEST),
        "private_order": artifact(O1C0166_PRIVATE_ORDER),
        "private_metadata": artifact(O1C0166_PRIVATE_METADATA),
        "controller_pid": controller_pid,
        "native_pid": native_pid,
        "recorded_processes_dead": True,
        "receipt_count": O1C0166_TERMINAL_ATTEMPTS,
        "max_rss_bytes": peak_rss,
    }


def validate_o1c0166_terminal_gate() -> dict[str, object]:
    """Accept only O1C-0166's natural 512-attempt all-status-0 terminal."""
    if O1C0166_RUN_LOCK.exists() or O1C0166_RUN_LOCK.is_symlink():
        raise ParentNotReady("O1C-0166 is live or has not completed cleanup")
    if not O1C0166_RESULT.exists():
        raise ParentNotReady("O1C-0166 terminal result is absent")
    if not O1C0166_RESULT.is_file() or O1C0166_RESULT.is_symlink():
        raise PreflightError("O1C-0166 result is not a regular file")
    preflight, payload, sealed_m240_result = validate_o1c0166_preflight()
    result = strict_canonical_json(O1C0166_RESULT, "O1C-0166 result")
    classification = result.get("classification")
    status = result.get("status")
    if classification != "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0" or status != 0:
        raise ParentTerminalRejected(
            "O1C-0166 status10, status20, operational failure, or other "
            "non-COLD_SUCCESSOR_512_ATTEMPTS_STATUS0 terminal forbids O1C-0167"
        )
    terminal = object_(result.get("terminal_outcome"), "O1C-0166 terminal")
    resident = object_(result.get("resident_contract"), "O1C-0166 resident")
    parent = object_(result.get("parent_exact_clause"), "O1C-0166 parent")
    claims = object_(result.get("claim_boundary"), "O1C-0166 claims")
    predecessor_gate = object_(
        result.get("cold_successor_gate"), "O1C-0166 cold-successor gate"
    )
    sealed_predecessor_gate = object_(
        payload.get("o1c0162_terminal_gate"), "sealed O1C-0166 predecessor gate"
    )
    sealed_predecessor_result = object_(
        sealed_predecessor_gate.get("result"), "sealed O1C-0162 terminal result"
    )
    artifacts = object_(result.get("artifacts"), "O1C-0166 artifacts")
    attempts = result.get("attempts")
    if (
        result.get("schema") != "o1c0166-resident-m238-extended-result-v1"
        or result.get("attempt_id") != "O1C-0166"
        or not isinstance(attempts, list)
        or len(attempts) != O1C0166_TERMINAL_ATTEMPTS
        or terminal.get("classification") != "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0"
        or terminal.get("status") != 0
        or terminal.get("attempt_index") != O1C0166_TERMINAL_ATTEMPTS - 1
        or terminal.get("attempt_count") != O1C0166_TERMINAL_ATTEMPTS
        or terminal.get("new_exact_gain") is not False
        or terminal.get("graceful_stop_reason") != "attempt_limit_512_status0"
        or resident.get("native_pid_count") != 1
        or resident.get("same_solver_instance") is not True
        or resident.get("one_cadical_instance") is not True
        or resident.get("same_M238_query_every_attempt") is not True
        or resident.get("fresh_native_pid_relative_to_O1C0162") is not True
        or resident.get("O1C0162_in_memory_state_retained") is not False
        or resident.get("cold_restart_from_proven_O1C0161_M240_only") is not True
        or resident.get("attempted_drop_variables") != list(O1C0166_DROP_VARIABLES)
        or resident.get("maximum_attempts") != O1C0166_TERMINAL_ATTEMPTS
        or resident.get("conflict_limit_per_attempt") != 4096
        or resident.get("scientific_wall_timeout_seconds") is not None
        or parent.get("source_attempt_id") != "O1C-0161"
        or parent.get("source_result_sha256") != sealed_m240_result.get("sha256")
        or parent.get("proof_classification") != "PROVEN_EXACT_STATUS20_M240"
        or parent.get("parent_mask_hex") != PARENT_M240_MASK_HEX
        or parent.get("parent_width") != 240
        or parent.get("parent_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or parent.get("injected_before_queries") is not True
        or predecessor_gate.get("source_attempt_id") != "O1C-0162"
        or not is_sha256(predecessor_gate.get("source_result_sha256"))
        or predecessor_gate.get("source_result_sha256")
        != sealed_predecessor_result.get("sha256")
        or predecessor_gate.get("required_classification")
        != "RESIDENT_128_ATTEMPTS_STATUS0"
        or predecessor_gate.get("required_attempt_count") != 128
        or predecessor_gate.get("source_status0_promoted_to_clause") is not False
        or predecessor_gate.get("source_in_memory_state_retained") is not False
        or predecessor_gate.get("fresh_native_pid") != resident.get("native_pid")
        or artifacts.get("preflight_scientific_payload_sha256")
        != preflight.get("scientific_payload_sha256")
        or claims.get("target_or_reveal_consumed") is not False
        or claims.get("new_exact_gain_claimed") is not False
        or claims.get("key_recovery_claimed") is not False
        or claims.get("same_query_resident_compounding_tested") is not True
        or claims.get("alternative_coordinate_cold_successor_tested") is not True
        or claims.get("O1C0162_status0_reinterpreted_as_proof") is not False
        or claims.get("O1C0162_in_memory_state_retained") is not False
    ):
        raise PreflightError("O1C-0166 natural status-0 result contract differs")
    evidence = validate_o1c0166_terminal_evidence(result, payload, attempts, terminal)
    return {
        "result": artifact(O1C0166_RESULT),
        "preflight": artifact(O1C0166_PREFLIGHT),
        "gate_classification": "NATURAL_COLD_SUCCESSOR_512_STATUS0_THIRD_PAIR_GATE",
        "classification": classification,
        "terminal_status": 0,
        "attempt_count": O1C0166_TERMINAL_ATTEMPTS,
        "third_pair_cold_successor_authorized": True,
        "retained_in_memory_state": False,
        "terminal_evidence": evidence,
    }


def validate_selection() -> dict[str, object]:
    milestone = sealed_json(Q062_MILESTONE, Q062_MILESTONE_SHA256, "O1C-0155 Q062")
    last = object_(milestone.get("last_query"), "O1C-0155 Q062 last query")
    if (
        milestone.get("attempt_id") != "O1C-0155"
        or milestone.get("milestone_query_ordinal") != 62
        or milestone.get("native_pid_alive_at_snapshot") is not True
        or last.get("status") != 0
        or last.get("query_mask_hex") != PARENT_M240_MASK_HEX
        or last.get("query_width") != 240
        or last.get("attempted_drop_mask_hex") != Q062_ATTEMPTED_DROP_MASK_HEX
        or last.get("delta_conflicts") != 4097
    ):
        raise PreflightError("O1C-0155 Q062 selection breadcrumb differs")
    capture = sealed_json(
        FROZEN_SELECTOR_CAPTURE,
        FROZEN_SELECTOR_CAPTURE_SHA256,
        "O1C-0161 selector capture",
    )
    frozen = object_(capture.get("frozen_order"), "frozen selector order")
    breadcrumb = object_(capture.get("selection_breadcrumb"), "selector breadcrumb")
    selection = object_(capture.get("o1c0161_selection"), "O1C-0161 selection")
    raw_order = FROZEN_SELECTOR_ORDER.read_bytes()
    try:
        order = [int(value) for value in raw_order.decode("ascii").splitlines()]
    except (UnicodeError, ValueError) as error:
        raise PreflightError("frozen selector order encoding differs") from error
    if (
        sha256_bytes(raw_order) != FROZEN_SELECTOR_ORDER_SHA256
        or len(raw_order) != 916
        or len(order) != 256
        or set(order) != set(range(1, 257))
        or frozen.get("generation") != INITIAL_SELECTOR_GENERATION
        or frozen.get("sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or breadcrumb.get("milestone_sha256") != Q062_MILESTONE_SHA256
        or breadcrumb.get("query_ordinal") != 62
        or breadcrumb.get("status") != 0
        or breadcrumb.get("query_mask_hex") != PARENT_M240_MASK_HEX
        or breadcrumb.get("query_width") != 240
        or breadcrumb.get("attempted_drop_variables") != [9, 10, 225, 246]
        or breadcrumb.get("attempted_drop_mask_hex") != Q062_ATTEMPTED_DROP_MASK_HEX
        or breadcrumb.get("rank_in_frozen_order_at_capture")
        != {"9": 1, "10": 2, "225": 3, "246": 5}
        or selection.get("injected_parent_mask_hex") != EXACT_M242_MASK_HEX
        or selection.get("drop_variables") != [225, 246]
        or selection.get("drop_mask_hex") != O1C0161_DROP_MASK_HEX
        or selection.get("target_mask_hex") != PARENT_M240_MASK_HEX
        or selection.get("rank_in_frozen_order") != {"225": 3, "246": 5}
        or order[:10] != [9, 10, 225, 251, 246, 252, 25, 235, 200, 18]
        or any(variable not in PARENT_M240_FREE for variable in order[:3])
        or order[4] not in PARENT_M240_FREE
        or (order[3], order[5]) != O1C0162_DROP_VARIABLES
        or (order[6], order[7]) != O1C0166_DROP_VARIABLES
        or (order[8], order[9]) != DROP_VARIABLES
        or not set(DROP_VARIABLES).isdisjoint(O1C0162_DROP_VARIABLES)
        or not set(DROP_VARIABLES).isdisjoint(O1C0166_DROP_VARIABLES)
        or any(variable in PARENT_M240_FREE for variable in DROP_VARIABLES)
        or capture.get("mutable_source_required_at_execution") is not False
    ):
        raise PreflightError("immutable selector freeze differs")
    return {
        "capture": artifact(FROZEN_SELECTOR_CAPTURE),
        "frozen_order": artifact(FROZEN_SELECTOR_ORDER),
        "source_generation_at_capture": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
        "order_head32": order[:32],
        "selected_variables": list(DROP_VARIABLES),
        "selected_ranks": {"200": 9, "18": 10},
        "exhausted_o1c0162_variables": list(O1C0162_DROP_VARIABLES),
        "exhausted_o1c0166_variables": list(O1C0166_DROP_VARIABLES),
        "selection_rule": (
            "first fresh active frozen-order pair after O1C-0162 exhausted "
            "ranks 4/6 and O1C-0166 exhausted ranks 7/8 without proof"
        ),
        "q062_breadcrumb": artifact(Q062_MILESTONE),
        "mutable_live_selector_read_at_execution": False,
    }


def validate_static_inputs() -> dict[str, object]:
    for path, seal, label in (
        (CNF, CNF_SHA256, "CNF"),
        (FEED_ORDER, FEED_ORDER_SHA256, "feed order"),
        (O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256, "O1C-0160 capsule"),
        (O1C0160_GENERATOR, O1C0160_GENERATOR_SHA256, "O1C-0160 generator"),
        (O1C0171_CAPSULE, O1C0171_CAPSULE_SHA256, "O1C-0171 capsule"),
        (O1C0171_GENERATOR, O1C0171_GENERATOR_SHA256, "O1C-0171 generator"),
        (O1C0161_PREFLIGHT, O1C0161_PREFLIGHT_SHA256, "O1C-0161 preflight"),
    ):
        if not path.is_file() or path.is_symlink() or sha256_path(path) != seal:
            raise PreflightError(f"sealed {label} differs")
    try:
        drop = controller.mask_from_variables(DROP_VARIABLES)
        target_mask = controller.mask_difference(
            bytes.fromhex(PARENT_M240_MASK_HEX), bytes.fromhex(DROP_MASK_HEX)
        ).hex()
    except controller.ControllerError as error:
        raise PreflightError("M240-minus-{200,18} mask construction failed") from error
    if (
        drop != DROP_MASK_HEX
        or target_mask != M238_MASK_HEX
        or controller.mask_width(PARENT_M240_MASK_HEX, "M240") != 240
        or controller.mask_width(M238_MASK_HEX, "M238") != 238
        or clause_sha256(CANDIDATE_HEX, PARENT_M240_MASK_HEX)
        != PARENT_M240_CLAUSE_SHA256
        or clause_sha256(CANDIDATE_HEX, M238_MASK_HEX) != M238_CLAUSE_SHA256
        or free_variables(clause_from_key(CANDIDATE_HEX, M238_MASK_HEX)) != M238_FREE
    ):
        raise PreflightError("sealed M240-minus-{200,18}=M238 identity differs")
    projection = exact_projection(M238_MASK_HEX)
    expected = (85_504, 262_144, 65_536, 196_608, 282_112, 24)
    actual = (
        projection.get("current_attic_keys"),
        projection.get("projected_clause_keys"),
        projection.get("intersection_keys"),
        projection.get("marginal_new_keys"),
        projection.get("projected_union_keys"),
        projection.get("current_exact_clause_count"),
    )
    if actual != expected:
        raise PreflightError(f"independent expected M238 projection differs: {actual}")
    return {
        "current_exact_attic": artifact(O1C0171_CAPSULE),
        "current_exact_attic_generator": artifact(O1C0171_GENERATOR),
        "current_exact_attic_source_commit": verify_o1c0171_source_commit(),
        "conditional_parent_clause_mask_hex": PARENT_M240_MASK_HEX,
        "conditional_current_exact_attic_clause_count": 24,
        "conditional_current_exact_attic_keys": CURRENT_ATTIC_KEYS,
        "conditional_current_exact_attic_full_keys_sha256": (
            CURRENT_ATTIC_FULL_KEYS_SHA256
        ),
        "selection": validate_selection(),
        "conditional_exact_M238_projection": projection,
    }


def validate_inputs(parent: Mapping[str, object]) -> dict[str, object]:
    result = validate_static_inputs()
    result["parent"] = dict(parent)
    return result


def semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        PARENT_M240_MASK_HEX,
        "--inject-proven-clause-sha256",
        PARENT_M240_CLAUSE_SHA256,
        "--feed-order",
        str(FEED_ORDER.relative_to(ROOT)),
        "--live-order",
        str(PRIVATE_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(PRIVATE_METADATA.relative_to(ROOT)),
        "--conflict-limit",
        "4096",
        "--query-limit",
        "512",
        "--seed",
        "0",
    ]


def build_payload() -> dict[str, object]:
    parent = validate_proven_m240_parent()
    gate = validate_o1c0166_terminal_gate()
    resident_v2 = validate_o1c0156_v2()
    inputs = validate_inputs(parent)
    implementation_paths = {
        "executor": EXECUTOR,
        "preflight_source": PREFLIGHT_SOURCE,
        "tests": TEST_SOURCE,
        "protocol_only_toy": TOY_SOURCE,
        "readme": README,
        "makefile": MAKEFILE,
    }
    dependencies = {
        "o1c0156_native_source": NATIVE_SOURCE,
        "o1c0156_native_binary": NATIVE_BINARY,
        "o1c0156_controller": CONTROLLER_SOURCE,
        "o1c0156_v2_preflight": O1C0156_V2_PREFLIGHT,
        "o1c0132_embedded_native_source": EMBEDDED_NATIVE_SOURCE,
        "o1c0161_parent_result": O1C0161_RESULT,
        "o1c0161_parent_preflight": O1C0161_PREFLIGHT,
        "o1c0166_terminal_result": O1C0166_RESULT,
        "o1c0166_preflight": O1C0166_PREFLIGHT,
        "o1c0166_live": O1C0166_LIVE,
        "o1c0166_commands": O1C0166_COMMANDS,
        "o1c0166_acks": O1C0166_ACKS,
        "o1c0166_stderr": O1C0166_STDERR,
        "o1c0166_checkpoint": O1C0166_CHECKPOINT,
        "o1c0166_pid_manifest": O1C0166_PID_MANIFEST,
        "o1c0166_private_order": O1C0166_PRIVATE_ORDER,
        "o1c0166_private_metadata": O1C0166_PRIVATE_METADATA,
        "o1c0160_attic_capsule": O1C0160_CAPSULE,
        "o1c0160_attic_generator": O1C0160_GENERATOR,
        "o1c0171_attic_capsule": O1C0171_CAPSULE,
        "o1c0171_attic_generator": O1C0171_GENERATOR,
        "o1c0155_q062_milestone": Q062_MILESTONE,
        "frozen_selector_capture": FROZEN_SELECTOR_CAPTURE,
        "frozen_selector_order": FROZEN_SELECTOR_ORDER,
        "natural_feed_order": FEED_ORDER,
        "full_round_cnf": CNF,
        "public_view_loader": PUBLIC_VIEW_SOURCE,
        "independent_chacha20": CHACHA_SOURCE,
    }
    outputs = {
        "live_append_only": LIVE_RESULT,
        "commands_append_only": COMMAND_LOG,
        "acks_append_only": ACK_LOG,
        "stderr_append_only": STDERR_RESULT,
        "checkpoint_atomic": CHECKPOINT_RESULT,
        "result_atomic": FINAL_RESULT,
        "pid_manifest": PID_MANIFEST,
        "private_selector_order_runtime_copy": PRIVATE_ORDER,
        "private_selector_metadata_runtime": PRIVATE_METADATA,
        "run_lock": RUN_LOCK,
    }
    metadata_bytes = canonical(initial_metadata()) + b"\n"
    launch: dict[str, object] = {
        "working_directory": str(ROOT),
        "semantic_argv": semantic_argv(),
        "scientific_wall_timeout_seconds": None,
        "controller_max_attempts": MAX_ATTEMPTS,
        "native_query_limit": 512,
        "one_native_pid": True,
        "one_cadical_instance": True,
        "surviving_learned_clause_DB_and_heuristics_retained_between_attempts": True,
        "fresh_native_pid_relative_to_o1c0166": True,
        "fresh_process_no_retained_o1c0166_state": True,
        "o1c0166_in_memory_state_retained": False,
        "cold_restart_initial_state": "proven O1C-0161 M240 clause only",
        "same_query_every_attempt": M238_MASK_HEX,
        "same_attempted_drop_every_attempt": DROP_MASK_HEX,
        "retry_requires_exact_prior_status0_receipt": True,
        "attempt0_role": (
            "cold M238 {200,18} observation in a fresh native process with no "
            "O1C-0166 in-memory state"
        ),
        "outputs": {
            name: str(path.relative_to(ROOT)) for name, path in outputs.items()
        },
        "overwrite_policy": "O_EXCL refusal for every first-owned output",
    }
    launch["launch_spec_sha256"] = sha256_bytes(canonical(launch))
    return {
        "schema": "o1c0167-resident-m238-third-pair-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_THIRD_PAIR_M238_COLD_SUCCESSOR",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
            "seed": 0,
        },
        "query": {
            "injected_exact_clause_mask_hex": PARENT_M240_MASK_HEX,
            "injected_exact_clause_width": 240,
            "injected_exact_clause_sha256": PARENT_M240_CLAUSE_SHA256,
            "attempted_drop_variables": list(DROP_VARIABLES),
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M238_MASK_HEX,
            "query_width": 238,
            "query_clause_sha256": M238_CLAUSE_SHA256,
            "conflict_limit_per_attempt": 4096,
            "maximum_attempts": MAX_ATTEMPTS,
            "seed": 0,
        },
        "direct_continuation": inputs,
        "o1c0166_terminal_gate": gate,
        "resident_dependency": resident_v2,
        "selector": {
            "frozen_source": str(FROZEN_SELECTOR_ORDER.relative_to(ROOT)),
            "frozen_capture": str(FROZEN_SELECTOR_CAPTURE.relative_to(ROOT)),
            "initial_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "initial_metadata": initial_metadata(),
            "initial_metadata_sha256": sha256_bytes(metadata_bytes),
            "mutable_live_selector_read_at_execution": False,
            "receipt_fsync_before_ingest": True,
            "metadata_generation_advances_after_every_ingested_receipt": True,
            "ACK_fsync_before_next_command": True,
            "order_change_required_for_ACK": False,
        },
        "implementation": {
            name: artifact(path) for name, path in implementation_paths.items()
        },
        "sealed_dependencies": {
            name: artifact(path) for name, path in dependencies.items()
        },
        "launch": launch,
        "telemetry_contract": {
            "per_attempt": [
                "delta_conflicts",
                "delta_decisions",
                "delta_propagations",
                "cumulative_conflicts",
                "cumulative_decisions",
                "cumulative_propagations",
                "native_query_wall_microseconds",
                "query_roundtrip_wall_microseconds",
                "post_receipt_control_wall_microseconds",
                "rss_bytes_after_receipt",
                "controller_observed_peak_rss_bytes",
                "conditional_normalization",
            ],
            "separate_load_query_control_wall": True,
            "bounded_normalizer_slots": controller.CONTEXT_SLOT_COUNT,
            "event_history_inside_normalizer": 0,
        },
        "terminal_contract": {
            "status20_attempt0": "direct exact M238-or-stronger, project against sealed O1C-0171 85,504-key conditional Attic, ACK then graceful stop",
            "status20_after_status0": "resident same-query compounding, exact projection, ACK then graceful stop",
            "status10": "ACK, independent public eight-block ChaCha20 recomputation, graceful stop only on PASS",
            "status0_before_512": "ACK then immediate identical same-mask retry in the fresh PID",
            "status0_at_512": "ACK then graceful controller stop",
        },
        "claim_boundary": {
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "cross_query_transfer_claimed": False,
            "o1c0166_status0_reinterpreted_as_proof": False,
            "fresh_process_no_retained_o1c0166_state": True,
            "o1c0166_in_memory_state_retained": False,
            "only_hypothesis_under_test": (
                "third-pair {200,18} M238 resident compounding in a fresh cold "
                "process after O1C-0166 naturally exhausts {25,235}"
            ),
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0167-resident-m238-third-pair-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": sha256_bytes(canonical(payload)),
        "scientific_payload": payload,
    }


def conditional_readiness() -> dict[str, object]:
    """Validate zero-science preparation while keeping an absent parent fail-closed."""
    try:
        envelope = build_preflight()
    except ParentNotReady as error:
        resident = validate_o1c0156_v2()
        static = validate_static_inputs()
        return {
            "schema": "o1c0167-resident-m238-third-pair-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "WAITING_FOR_O1C0166_NATURAL_512_STATUS0_TERMINAL",
            "classification": "CONDITIONAL_UNSEALED_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_parent_result": str(O1C0166_RESULT.relative_to(ROOT)),
            "required_o1c0166_classification": "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
            "required_o1c0166_attempts": O1C0166_TERMINAL_ATTEMPTS,
            "proven_m240_parent_mask_hex": PARENT_M240_MASK_HEX,
            "proven_m240_parent_clause_sha256": PARENT_M240_CLAUSE_SHA256,
            "target_mask_hex": M238_MASK_HEX,
            "target_clause_sha256": M238_CLAUSE_SHA256,
            "zero_science_static_validation": "PASS",
            "resident_dependency": resident,
            "conditional_inputs": static,
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    except ParentTerminalRejected as error:
        return {
            "schema": "o1c0167-resident-m238-third-pair-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "REFUSED_O1C0166_NON_STATUS0_TERMINAL",
            "classification": "TERMINAL_PATH_DISQUALIFIED_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_o1c0166_classification": "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    except PreflightError as error:
        return {
            "schema": "o1c0167-resident-m238-third-pair-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "REFUSED_O1C0166_INVALID_TERMINAL_EVIDENCE",
            "classification": "INVALID_TERMINAL_EVIDENCE_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_o1c0166_classification": ("COLD_SUCCESSOR_512_ATTEMPTS_STATUS0"),
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    return {
        "schema": "o1c0167-resident-m238-third-pair-conditional-readiness-v1",
        "attempt_id": ATTEMPT_ID,
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": "READY_TO_SEAL",
        "classification": "O1C0166_NATURAL_STATUS0_GATE_VALIDATED_NO_LAUNCH",
        "launchable": False,
        "scientific_payload_sha256": envelope["scientific_payload_sha256"],
        "o1c0166_terminal_result": artifact(O1C0166_RESULT),
        "next_action": "run --write-preflight explicitly; this validation never launches",
        "scientific_native_solver_calls": 0,
        "full_round_calls": 0,
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes, mode: int = 0o444) -> None:
    if path.parent.resolve() != HERE:
        raise PreflightError("preflight output escaped its owned directory")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    if arguments.write_preflight:
        try:
            result = build_preflight()
        except PreflightError as error:
            refusal = {
                "schema": "o1c0167-resident-m238-preflight-refusal-v1",
                "attempt_id": ATTEMPT_ID,
                "decision": "REFUSE_UNSATISFIED_O1C0166_TERMINAL_GATE",
                "preflight_created": False,
                "native_process_started": False,
                "reason": str(error),
            }
            print(json.dumps(refusal, sort_keys=True, separators=(",", ":")))
            return 2
        atomic_create(PREFLIGHT_RESULT, canonical(result) + b"\n")
    else:
        result = conditional_readiness()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
