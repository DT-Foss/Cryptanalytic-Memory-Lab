"""Exact full-256 backbone sweep over the immutable O1C-0110 registry.

The attacker-side phase reconstructs all 3,426 chronological threshold
no-goods, appends them only to a temporary APPLE8 CNF, and probes both
polarities of every key bit in fresh COW CaDiCaL children.  All statuses and
models are durably frozen before the sealed reveal is read.  The reveal is
used only to prove that the target remains in the conditioned domain and to
label already-frozen consequences.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence

from o1_crypto_lab.chacha_trace import chacha20_blocks
from o1_crypto_lab.criticality_potential import (
    CriticalityPotentialField,
    score_potential_assignment,
)
from o1_crypto_lab.full256_broker import (
    public_view_from_publication,
    verify_reveal,
)
from o1_crypto_lab.full256_cnf import load_full256_template_map
from o1_crypto_lab.full256_forward_assignment import (
    compile_full256_forward_read_plan,
)
from o1_crypto_lab.full256_multiblock_cnf import (
    BLOCK_VARIABLE_STRIDE,
    SHARED_KEY_VARIABLE_COUNT,
    SINGLE_BLOCK_VARIABLE_COUNT,
    remap_full256_variable,
)
from o1_crypto_lab.living_inverse import PublicTargetView
from o1_crypto_lab.o1_relational_search import build_native_guided_search
from o1_crypto_lab import o1c110_page23_type_safe_causal_rollover_prepare as o1c110
from o1_crypto_lab.threshold_no_good_vault_v1 import (
    ThresholdNoGoodClause,
    ThresholdNoGoodVault,
    parse_threshold_no_good_vault,
)


ATTEMPT_ID = "SCRATCH-FULL256-CAUSAL-REGISTRY-BACKBONE-A"
SCHEMA = "o1-256-causal-registry-backbone-screen-v1"
FREEZE_SCHEMA = "o1-256-causal-registry-backbone-freeze-v1"
HEADER_SCHEMA = "o1-256-causal-registry-backbone-header-v1"
PROBE_SCHEMA = "o1-256-causal-registry-backbone-probe-v1"
VERIFY_SCHEMA = "o1-256-causal-registry-target-survival-v1"
FOOTER_SCHEMA = "o1-256-causal-registry-resource-footer-v1"
ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "scratch/cadical_full256_causal_registry_backbone.cpp"
APPLE_CAPSULE = (
    ROOT
    / "runs/20260719_095509_APPLE-VIEW-0008-MATCHED_crossblock-consequence-sieve-v1"
)
BASE_CNF = APPLE_CAPSULE / "artifacts/cnf/full256-eight-block-apple-view-0008.cnf"
POTENTIAL_PATH = APPLE_CAPSULE / "artifacts/potential/primary-eight-block.potential"
GROUPING_PATH = (
    ROOT
    / "runs/20260719_215617_O1C-0073_apple8-vault-release-contrast-v1"
    / "apple8-width6.grouping"
)
SEMANTIC_MAP_PATH = (
    ROOT
    / "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1"
    / "artifacts/cnf/full256_chacha20.map.json"
)
TARGET_CAPSULE = (
    ROOT / "runs/20260719_062932_O1C-0057_multiblock-parent-criticality-rank-v1"
)
PUBLICATION_PATH = TARGET_CAPSULE / "publication.json"
REVEAL_PATH = TARGET_CAPSULE / "reveal.json"
PAGE23_BUNDLE = ROOT / "research/o1c110_page23_type_safe_causal_rollover_seed_20260721"
PAGE23_MANIFEST = PAGE23_BUNDLE / "causal-rollover-preparation-manifest.json"

BASE_CNF_SHA256 = "e1fc0ac93724004291c960ea06e5584c598853b9ea8370552be09f29e73e2432"
POTENTIAL_SHA256 = "8c6101b49c7050caf895bd9c496c05bcea9f43a2b27f378d7306be38b00d5390"
GROUPING_SHA256 = "3da85bae132d829252a68f0e3fd99220ea7d1ef365042806af810ff02f75f636"
SEMANTIC_MAP_SHA256 = "7f7438a6277086787ff2cf9b6d7468367b4edd82a65b9cfc4f9249f7ecda3318"
PUBLICATION_FILE_SHA256 = (
    "637b2447ba03d450fd90384462bb577dcf2f32e5feac2241502c62545da8a765"
)
PUBLICATION_SHA256 = "7b737e6d8de95ee14a7d20a9be083e18faa9e0eab7536d27739fe0e9cbc3cfc7"
PUBLIC_VIEW_SHA256 = "8c786b7a71425119a90089e4173b05f3628352b1ef9f1e4b4e3b66ab19686cfe"
REVEAL_FILE_SHA256 = "63706f65c9e355711621e2188494514d1c201306d2b6a5c6928833aedfd77efd"
REVEAL_SHA256 = "e935acf5284f7d7f5997e022de5959458e814456ad884217bb98e7ca0c1c480f"
HISTORICAL_FREEZE_ARTIFACT_SHA256 = (
    "dbedad689271bbcc3758f633800e1040d0da1710fb846a9f9e6ee49a1802c30c"
)
HISTORICAL_FREEZE_RECEIPT_SHA256 = (
    "5873234675ab9f5422bb7d34529de6bc9f177177d23898961abf28f3d210099c"
)
PAGE23_MANIFEST_SHA256 = (
    "f1b9bd7f3040d03b969d5d62cb5d15c34764ce211b528f53a524ff41e3b72e56"
)
OBSERVED_VARIABLES_SHA256 = (
    "86b80faf204a81015a16e14ce695f3becdb6b06967b5a987c1537d03711e9fc5"
)
BOUND_RULE_SHA256 = "0683778d9c5a447f415f5de962e2f92f76263d96187339e1af5e4a7495da48d2"
THRESHOLD = 14.606178797892962
THRESHOLD_F64LE_HEX = "2ef540115d362d40"

BASE_VARIABLE_COUNT = 257_024
BASE_CLAUSE_COUNT = 1_518_472
REGISTRY_CLAUSE_COUNT = 3_426
REGISTRY_LITERAL_COUNT = 9_687_641
REGISTRY_SERIALIZED_BYTES = 38_764_459
REGISTRY_SHA256 = "1a7ac7a4c8b5289d30e185d7eabe9c2829412f4742c3fbdcc0149e8f5b1197db"
REGISTRY_AGGREGATE_SHA256 = (
    "265dd870cc7c076947b4a13bc9a380b54c2542cf8a99b947bedcfab859d2bdeb"
)
REGISTRY_INVENTORY_SHA256 = (
    "8efb74a693e52256a0fb5707d445d0e4eaa3ab1a47f8dd009b84dd9530dcaa27"
)
OBSERVED_VARIABLE_COUNT = 2_981
OBSERVED_VARIABLE_MAXIMUM = 255_104
KEY_BITS = 256
BLOCK_COUNT = 8
CONFLICT_LIMIT = 2_048
SEED = 0
PROBE_COUNT = 512

SETUP_TIMEOUT_SECONDS = 120.0
CHILD_TIMEOUT_SECONDS = 30
SWEEP_TIMEOUT_SECONDS = 7_200.0
VERIFY_TIMEOUT_SECONDS = 180.0
MAXIMUM_PARENT_RSS_BYTES = 805_306_368
MAXIMUM_PARENT_AND_CHILD_RSS_BYTES = 1_610_612_736
MAXIMUM_NATIVE_OUTPUT_BYTES = 4 * 1024 * 1024
MAXIMUM_TEMP_CNF_BYTES = 512 * 1024 * 1024
MINIMUM_TEMP_FREE_BYTES = 1 * 1024 * 1024 * 1024


class CausalRegistryBackboneError(RuntimeError):
    """A frozen source, exact solver result, or truth boundary differs."""


@dataclass(frozen=True)
class AugmentedCNF:
    path: Path
    sha256: str
    serialized_bytes: int
    variable_count: int
    base_clause_count: int
    appended_clause_count: int
    clause_count: int

    def describe(self) -> dict[str, object]:
        return {
            "sha256": self.sha256,
            "serialized_bytes": self.serialized_bytes,
            "variable_count": self.variable_count,
            "base_clause_count": self.base_clause_count,
            "appended_clause_count": self.appended_clause_count,
            "clause_count": self.clause_count,
            "lifecycle": "temporary-copy-only",
        }


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _strict_json_bytes(payload: bytes, name: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise CausalRegistryBackboneError(f"duplicate JSON key in {name}")
            result[key] = value
        return result

    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CausalRegistryBackboneError(f"invalid JSON in {name}") from exc
    if not isinstance(value, dict):
        raise CausalRegistryBackboneError(f"JSON root differs in {name}")
    return value


def _read_strict_json(path: Path) -> dict[str, object]:
    try:
        payload = path.resolve(strict=True).read_bytes()
    except OSError as exc:
        raise CausalRegistryBackboneError(f"cannot read {path}") from exc
    return _strict_json_bytes(payload, path.as_posix())


def _mapping(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise CausalRegistryBackboneError(f"{name} must be an object")
    return value


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CausalRegistryBackboneError(f"{name} must be an integer")
    return value


def _exact_keys(value: Mapping[str, object], expected: set[str], name: str) -> None:
    if set(value) != expected:
        raise CausalRegistryBackboneError(f"{name} fields differ")


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def _tree_snapshot(directory: Path) -> dict[str, dict[str, object]]:
    root = directory.resolve(strict=True)
    if not root.is_dir() or root.is_symlink():
        raise CausalRegistryBackboneError("Page-23 bundle path differs")
    paths = sorted(path for path in root.iterdir())
    if len(paths) != 23 or any(
        not path.is_file() or path.is_symlink() for path in paths
    ):
        raise CausalRegistryBackboneError("Page-23 bundle inventory differs")
    return {
        path.name: {
            "serialized_bytes": path.stat().st_size,
            "sha256": _sha256_file(path),
        }
        for path in paths
    }


def _assert_file_seal(path: Path, expected: str, name: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha256_file(path) != expected:
        raise CausalRegistryBackboneError(f"{name} seal differs")


def _load_publication() -> tuple[dict[str, object], PublicTargetView]:
    _assert_file_seal(PUBLICATION_PATH, PUBLICATION_FILE_SHA256, "publication")
    publication = _read_strict_json(PUBLICATION_PATH)
    public = public_view_from_publication(publication)
    if (
        publication.get("publication_sha256") != PUBLICATION_SHA256
        or public.digest() != PUBLIC_VIEW_SHA256
        or public.block_count != BLOCK_COUNT
    ):
        raise CausalRegistryBackboneError("public target seal differs")
    return publication, public


def _reconstruct_registry() -> ThresholdNoGoodVault:
    prepared = o1c110.prepare_o1c110_page23_type_safe_causal_rollover()
    observed = prepared.state.attic.union_vault.observed_variables
    prior = o1c110._prior_logical_clauses(  # noqa: SLF001
        prepared.state.attic, prepared.artifacts
    )
    try:
        chunk = parse_threshold_no_good_vault(
            prepared.artifacts[o1c110.NEW_CHUNK_NAME],
            observed_variables=observed,
            caps=o1c110.O1C66_VAULT_CAPS,
        )
        closure = parse_threshold_no_good_vault(
            prepared.artifacts[o1c110.DERIVED_CLOSURE_NAME],
            observed_variables=observed,
            caps=o1c110.O1C66_VAULT_CAPS,
        )
        logical = ThresholdNoGoodVault(
            chunk.identity,
            observed,
            (*prior, *chunk.clauses, *closure.clauses),
        )
    except (KeyError, ValueError) as exc:
        raise CausalRegistryBackboneError(
            "logical registry reconstruction failed"
        ) from exc
    _inventory, inventory_sha = o1c110._inventory(logical.clauses)  # noqa: SLF001
    identity = logical.identity
    if (
        len(prior) != o1c110.PRIOR_LOGICAL_CLAUSE_COUNT
        or chunk.clause_count != o1c110.NEW_CHUNK_CLAUSE_COUNT
        or closure.clause_count != o1c110.DERIVED_CLOSURE_CLAUSE_COUNT
        or logical.clause_count != REGISTRY_CLAUSE_COUNT
        or logical.literal_count != REGISTRY_LITERAL_COUNT
        or logical.serialized_bytes != REGISTRY_SERIALIZED_BYTES
        or logical.sha256 != REGISTRY_SHA256
        or logical.clause_aggregate_sha256 != REGISTRY_AGGREGATE_SHA256
        or inventory_sha != REGISTRY_INVENTORY_SHA256
        or identity.cnf_sha256 != BASE_CNF_SHA256
        or identity.potential_sha256 != POTENTIAL_SHA256
        or identity.grouping_sha256 != GROUPING_SHA256
        or identity.observed_variables_sha256 != OBSERVED_VARIABLES_SHA256
        or identity.bound_rule_sha256 != BOUND_RULE_SHA256
        or identity.threshold != THRESHOLD
        or identity.threshold_f64le_hex != THRESHOLD_F64LE_HEX
        or len(observed) != OBSERVED_VARIABLE_COUNT
        or observed[0] != 1
        or observed[-1] != OBSERVED_VARIABLE_MAXIMUM
        or any(
            abs(literal) > OBSERVED_VARIABLE_MAXIMUM
            for clause in logical.clauses
            for literal in clause.literals
        )
    ):
        raise CausalRegistryBackboneError("logical registry seal or inventory differs")
    return logical


def _write_augmented_cnf(
    source: Path,
    destination: Path,
    clauses: Sequence[ThresholdNoGoodClause],
    *,
    expected_source_sha256: str,
    expected_variables: int,
    expected_base_clauses: int,
) -> AugmentedCNF:
    if destination.exists() or destination.is_symlink():
        raise CausalRegistryBackboneError("temporary CNF destination already exists")
    if _sha256_file(source) != expected_source_sha256:
        raise CausalRegistryBackboneError("source CNF changed before augmentation")
    clause_count = 0
    header_count = 0
    last_had_newline = True
    try:
        with source.open("rb") as input_handle, destination.open("xb") as output_handle:
            for raw in input_handle:
                stripped = raw.strip()
                if stripped.startswith(b"p "):
                    header_count += 1
                    fields = stripped.split()
                    if header_count != 1 or fields != [
                        b"p",
                        b"cnf",
                        str(expected_variables).encode("ascii"),
                        str(expected_base_clauses).encode("ascii"),
                    ]:
                        raise CausalRegistryBackboneError(
                            "source DIMACS header differs"
                        )
                    total = expected_base_clauses + len(clauses)
                    output_handle.write(
                        f"p cnf {expected_variables} {total}\n".encode("ascii")
                    )
                elif not stripped or stripped.startswith(b"c"):
                    output_handle.write(raw)
                else:
                    if header_count != 1:
                        raise CausalRegistryBackboneError(
                            "DIMACS clause precedes header"
                        )
                    tokens = stripped.split()
                    if not tokens or tokens[-1] != b"0" or b"0" in tokens[:-1]:
                        raise CausalRegistryBackboneError(
                            "source DIMACS clause differs"
                        )
                    try:
                        literals = tuple(int(token) for token in tokens[:-1])
                    except ValueError as exc:
                        raise CausalRegistryBackboneError(
                            "source DIMACS token differs"
                        ) from exc
                    if not literals or any(
                        literal == 0 or abs(literal) > expected_variables
                        for literal in literals
                    ):
                        raise CausalRegistryBackboneError(
                            "source DIMACS literal differs"
                        )
                    clause_count += 1
                    output_handle.write(raw)
                last_had_newline = raw.endswith(b"\n")
                if output_handle.tell() > MAXIMUM_TEMP_CNF_BYTES:
                    raise CausalRegistryBackboneError("temporary CNF byte cap exceeded")
            if header_count != 1 or clause_count != expected_base_clauses:
                raise CausalRegistryBackboneError("source DIMACS inventory differs")
            if not last_had_newline:
                output_handle.write(b"\n")
            for clause in clauses:
                row = " ".join(str(literal) for literal in clause.literals)
                output_handle.write(f"{row} 0\n".encode("ascii"))
                if output_handle.tell() > MAXIMUM_TEMP_CNF_BYTES:
                    raise CausalRegistryBackboneError("temporary CNF byte cap exceeded")
            output_handle.flush()
            os.fsync(output_handle.fileno())
    except OSError as exc:
        raise CausalRegistryBackboneError("temporary CNF construction failed") from exc
    if _sha256_file(source) != expected_source_sha256:
        raise CausalRegistryBackboneError("source CNF changed during augmentation")
    size = destination.stat().st_size
    return AugmentedCNF(
        path=destination,
        sha256=_sha256_file(destination),
        serialized_bytes=size,
        variable_count=expected_variables,
        base_clause_count=expected_base_clauses,
        appended_clause_count=len(clauses),
        clause_count=expected_base_clauses + len(clauses),
    )


def _process_group_rss(pgid: int) -> tuple[int, int]:
    try:
        completed = subprocess.run(
            ["ps", "-axo", "pid=,pgid=,rss="],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0, 0
    if completed.returncode:
        return 0, 0
    parent = 0
    total = 0
    for line in completed.stdout.splitlines():
        fields = line.split()
        if len(fields) != 3:
            continue
        try:
            pid, group, rss_kib = (int(field) for field in fields)
        except ValueError:
            continue
        if group == pgid:
            rss = rss_kib * 1024
            total += rss
            if pid == pgid:
                parent = rss
    return parent, total


def _watch_resources(
    pid: int,
    stop: threading.Event,
    violation: list[str],
) -> None:
    while not stop.wait(0.2):
        parent, total = _process_group_rss(pid)
        if parent > MAXIMUM_PARENT_RSS_BYTES:
            violation.append("native pristine parent exceeded 768 MiB")
        elif total > MAXIMUM_PARENT_AND_CHILD_RSS_BYTES:
            violation.append("native parent plus child exceeded 1.5 GiB")
        if violation:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return


def _read_native_line(
    process: subprocess.Popen[bytes],
    *,
    deadline: float,
    violation: list[str],
) -> bytes:
    if process.stdout is None:
        raise CausalRegistryBackboneError("native stdout pipe is absent")
    while True:
        if violation:
            raise CausalRegistryBackboneError(violation[0])
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise CausalRegistryBackboneError("native output deadline expired")
        ready, _, _ = select.select([process.stdout], [], [], min(0.25, remaining))
        if ready:
            return process.stdout.readline()
        if process.poll() is not None:
            return process.stdout.readline()


def _run_native_jsonl(
    executable: Path,
    command_tail: Sequence[str],
    *,
    expected_rows: int,
    timeout_seconds: float,
    progress: bool,
) -> list[dict[str, object]]:
    command = [str(executable), *command_tail]
    with tempfile.TemporaryFile(mode="w+b") as stderr_handle:
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=stderr_handle,
                start_new_session=True,
            )
        except OSError as exc:
            raise CausalRegistryBackboneError("native helper failed to start") from exc
        stop = threading.Event()
        violation: list[str] = []
        watcher = threading.Thread(
            target=_watch_resources,
            args=(process.pid, stop, violation),
            daemon=True,
        )
        watcher.start()
        started = time.monotonic()
        rows: list[dict[str, object]] = []
        byte_count = 0
        try:
            for index in range(expected_rows):
                deadline = (
                    started + SETUP_TIMEOUT_SECONDS
                    if index == 0
                    else started + timeout_seconds
                )
                raw = _read_native_line(process, deadline=deadline, violation=violation)
                if not raw:
                    raise CausalRegistryBackboneError("native JSONL ended early")
                byte_count += len(raw)
                if byte_count > MAXIMUM_NATIVE_OUTPUT_BYTES:
                    raise CausalRegistryBackboneError("native output byte cap exceeded")
                rows.append(_strict_json_bytes(raw, f"native row {index}"))
                if progress and 0 < index < expected_rows - 1 and index % 32 == 0:
                    print(
                        f"backbone progress: {index}/{expected_rows - 2} probes",
                        file=sys.stderr,
                        flush=True,
                    )
            remaining = max(0.0, started + timeout_seconds - time.monotonic())
            try:
                return_code = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired as exc:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise CausalRegistryBackboneError(
                    "native whole-run timeout expired"
                ) from exc
            if process.stdout is None:
                raise CausalRegistryBackboneError("native stdout pipe is absent")
            trailing = process.stdout.read()
            byte_count += len(trailing)
            if trailing.strip() or byte_count > MAXIMUM_NATIVE_OUTPUT_BYTES:
                raise CausalRegistryBackboneError("native output contains extra rows")
        finally:
            stop.set()
            watcher.join(timeout=3.0)
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
        stderr_handle.seek(0)
        stderr = stderr_handle.read().decode("utf-8", errors="replace").strip()
        if violation:
            raise CausalRegistryBackboneError(violation[0])
        if return_code != 0 or stderr:
            detail = stderr or f"exit status {return_code}"
            raise CausalRegistryBackboneError(f"native helper failed: {detail}")
    return rows


def _validate_header(
    value: Mapping[str, object],
    *,
    mode: str,
    variables: int,
    first_bit: int | None = None,
    last_bit: int | None = None,
) -> dict[str, object]:
    common = {
        "schema",
        "mode",
        "cadical_version",
        "variables",
        "conflict_limit",
        "seed",
        "child_timeout_seconds",
        "parent_peak_rss_bytes",
        "branch_isolation",
    }
    _exact_keys(
        value,
        common
        | (
            {"first_bit", "last_bit", "probe_count"}
            if mode == "sweep"
            else {"assumption_count"}
        ),
        "native header",
    )
    if (
        value.get("schema") != HEADER_SCHEMA
        or value.get("mode") != mode
        or value.get("cadical_version") != "3.0.0"
        or value.get("variables") != variables
        or value.get("conflict_limit") != CONFLICT_LIMIT
        or value.get("seed") != SEED
        or value.get("child_timeout_seconds") != CHILD_TIMEOUT_SECONDS
        or value.get("branch_isolation") != "single-threaded-posix-fork-cow"
    ):
        raise CausalRegistryBackboneError("native header contract differs")
    parent_rss = _integer(value.get("parent_peak_rss_bytes"), "parent_peak_rss_bytes")
    if parent_rss < 0 or parent_rss > MAXIMUM_PARENT_RSS_BYTES:
        raise CausalRegistryBackboneError("native parent memory boundary differs")
    if mode == "sweep":
        if (
            value.get("first_bit") != first_bit
            or value.get("last_bit") != last_bit
            or value.get("probe_count")
            != 2
            * (_integer(last_bit, "last_bit") - _integer(first_bit, "first_bit") + 1)
        ):
            raise CausalRegistryBackboneError("native sweep header differs")
    elif value.get("assumption_count") != KEY_BITS:
        raise CausalRegistryBackboneError("native verification header differs")
    return dict(value)


def _validate_footer(value: Mapping[str, object], *, mode: str) -> dict[str, object]:
    _exact_keys(value, {"schema", "mode", "parent_peak_rss_bytes"}, "native footer")
    parent_rss = _integer(
        value.get("parent_peak_rss_bytes"), "footer.parent_peak_rss_bytes"
    )
    if (
        value.get("schema") != FOOTER_SCHEMA
        or value.get("mode") != mode
        or parent_rss < 0
        or parent_rss > MAXIMUM_PARENT_RSS_BYTES
    ):
        raise CausalRegistryBackboneError("native resource footer differs")
    return dict(value)


def _parse_sweep(
    values: Sequence[Mapping[str, object]],
    *,
    public: PublicTargetView,
    variables: int,
    first_bit: int,
    last_bit: int,
) -> tuple[
    dict[str, object],
    dict[str, object],
    list[dict[str, object]],
    list[dict[str, int]],
]:
    expected = 2 + 2 * (last_bit - first_bit + 1)
    if len(values) != expected:
        raise CausalRegistryBackboneError("native sweep row count differs")
    header = _validate_header(
        values[0],
        mode="sweep",
        variables=variables,
        first_bit=first_bit,
        last_bit=last_bit,
    )
    footer = _validate_footer(values[-1], mode="sweep")
    parent_peak = max(
        _integer(header["parent_peak_rss_bytes"], "header parent RSS"),
        _integer(footer["parent_peak_rss_bytes"], "footer parent RSS"),
    )
    rows: list[dict[str, object]] = []
    recovery_candidates: list[dict[str, int]] = []
    for offset, raw in enumerate(values[1:-1]):
        bit = first_bit + offset // 2
        polarity = offset % 2
        literal = bit + 1 if polarity else -(bit + 1)
        row = dict(raw)
        _exact_keys(
            row,
            {
                "schema",
                "bit",
                "value",
                "literal",
                "status",
                "conflicts",
                "decisions",
                "propagations",
                "wall_microseconds",
                "cpu_microseconds",
                "peak_rss_bytes",
                "key_model_hex",
            },
            f"probe[{offset}]",
        )
        if (
            row.get("schema") != PROBE_SCHEMA
            or row.get("bit") != bit
            or row.get("value") != polarity
            or row.get("literal") != literal
            or row.get("status") not in (0, 10, 20)
        ):
            raise CausalRegistryBackboneError(f"native probe row {offset} differs")
        for name in (
            "conflicts",
            "decisions",
            "propagations",
            "wall_microseconds",
            "cpu_microseconds",
            "peak_rss_bytes",
        ):
            metric = _integer(row.get(name), f"probe[{offset}].{name}")
            if metric < 0:
                raise CausalRegistryBackboneError(f"probe[{offset}].{name} is negative")
        if (
            parent_peak + _integer(row["peak_rss_bytes"], "peak_rss_bytes")
            > MAXIMUM_PARENT_AND_CHILD_RSS_BYTES
        ):
            raise CausalRegistryBackboneError(
                "conservative native parent-plus-child memory boundary exceeded"
            )
        status = _integer(row["status"], "status")
        if status == 0 and _integer(row["conflicts"], "conflicts") < CONFLICT_LIMIT:
            raise CausalRegistryBackboneError("UNKNOWN stopped before fixed horizon")
        model_hex = row.get("key_model_hex")
        if status == 10:
            if not isinstance(model_hex, str) or len(model_hex) != 64:
                raise CausalRegistryBackboneError("SAT probe lacks a 256-bit model")
            try:
                model = bytes.fromhex(model_hex)
            except ValueError as exc:
                raise CausalRegistryBackboneError("SAT model hex differs") from exc
            if ((model[bit // 8] >> (bit % 8)) & 1) != polarity:
                raise CausalRegistryBackboneError("SAT model violates probe polarity")
            if (
                chacha20_blocks(
                    model,
                    public.counter_schedule[0],
                    public.nonce,
                    public.block_count,
                )
                != public.output_blocks
            ):
                raise CausalRegistryBackboneError("SAT model fails eight public blocks")
        elif model_hex is not None:
            raise CausalRegistryBackboneError("non-SAT probe contains a model")
        rows.append(row)
    for bit in range(first_bit, last_bit + 1):
        negative = _integer(rows[2 * (bit - first_bit)]["status"], "negative status")
        positive = _integer(
            rows[2 * (bit - first_bit) + 1]["status"], "positive status"
        )
        if negative == positive == 20:
            raise CausalRegistryBackboneError(f"both polarities UNSAT at bit {bit}")
        if (negative == 20) != (positive == 20):
            recovery_candidates.append(
                {"bit": bit, "value": 1 if negative == 20 else 0}
            )
    return header, footer, rows, recovery_candidates


def _run_sweep(
    executable: Path,
    cnf: Path,
    public: PublicTargetView,
    *,
    variables: int,
    first_bit: int = 0,
    last_bit: int = KEY_BITS - 1,
    progress: bool = True,
) -> tuple[
    dict[str, object],
    dict[str, object],
    list[dict[str, object]],
    list[dict[str, int]],
]:
    values = _run_native_jsonl(
        executable,
        (
            "--cnf",
            str(cnf),
            "--mode",
            "sweep",
            "--first-bit",
            str(first_bit),
            "--last-bit",
            str(last_bit),
            "--conflict-limit",
            str(CONFLICT_LIMIT),
            "--seed",
            str(SEED),
        ),
        expected_rows=2 + 2 * (last_bit - first_bit + 1),
        timeout_seconds=SWEEP_TIMEOUT_SECONDS,
        progress=progress,
    )
    return _parse_sweep(
        values,
        public=public,
        variables=variables,
        first_bit=first_bit,
        last_bit=last_bit,
    )


def _run_target_survival(
    executable: Path,
    cnf: Path,
    key: bytes,
    public: PublicTargetView,
    *,
    variables: int,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    values = _run_native_jsonl(
        executable,
        (
            "--cnf",
            str(cnf),
            "--mode",
            "verify",
            "--key-hex",
            key.hex(),
            "--conflict-limit",
            str(CONFLICT_LIMIT),
            "--seed",
            str(SEED),
        ),
        expected_rows=3,
        timeout_seconds=VERIFY_TIMEOUT_SECONDS,
        progress=False,
    )
    header = _validate_header(values[0], mode="verify", variables=variables)
    row = dict(values[1])
    footer = _validate_footer(values[2], mode="verify")
    _exact_keys(
        row,
        {
            "schema",
            "status",
            "assumption_count",
            "conflicts",
            "decisions",
            "propagations",
            "wall_microseconds",
            "cpu_microseconds",
            "peak_rss_bytes",
            "key_model_hex",
        },
        "target-survival row",
    )
    if (
        row.get("schema") != VERIFY_SCHEMA
        or row.get("status") != 10
        or row.get("assumption_count") != KEY_BITS
        or row.get("key_model_hex") != key.hex()
    ):
        raise CausalRegistryBackboneError("target does not survive augmented CNF")
    for name in (
        "conflicts",
        "decisions",
        "propagations",
        "wall_microseconds",
        "cpu_microseconds",
        "peak_rss_bytes",
    ):
        metric = _integer(row.get(name), f"target_survival.{name}")
        if metric < 0:
            raise CausalRegistryBackboneError("target-survival metric differs")
    parent_peak = max(
        _integer(header["parent_peak_rss_bytes"], "header parent RSS"),
        _integer(footer["parent_peak_rss_bytes"], "footer parent RSS"),
    )
    if (
        parent_peak + _integer(row["peak_rss_bytes"], "target peak RSS")
        > MAXIMUM_PARENT_AND_CHILD_RSS_BYTES
    ):
        raise CausalRegistryBackboneError(
            "target-survival parent-plus-child memory boundary exceeded"
        )
    if (
        chacha20_blocks(
            key,
            public.counter_schedule[0],
            public.nonce,
            public.block_count,
        )
        != public.output_blocks
    ):
        raise CausalRegistryBackboneError("target key fails public verification")
    return header, row, footer


def _write_freeze(
    workspace: Path, document: Mapping[str, object]
) -> tuple[Path, str, int]:
    payload = _canonical_bytes(document) + b"\n"
    path = workspace / "attacker-status-freeze.json"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        directory_fd = os.open(workspace, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as exc:
        raise CausalRegistryBackboneError("attacker freeze write failed") from exc
    if path.read_bytes() != payload:
        raise CausalRegistryBackboneError("attacker freeze readback differs")
    return path, _sha256_bytes(payload), len(payload)


def _load_reveal_after_freeze(
    publication: Mapping[str, object],
    freeze_path: Path,
    freeze_sha256: str,
) -> tuple[dict[str, object], bytes]:
    if not freeze_path.is_file() or _sha256_file(freeze_path) != freeze_sha256:
        raise CausalRegistryBackboneError("attacker freeze is not durable")
    _assert_file_seal(REVEAL_PATH, REVEAL_FILE_SHA256, "reveal")
    reveal = _read_strict_json(REVEAL_PATH)
    verified = verify_reveal(reveal)
    if (
        verified.get("reveal_sha256") != REVEAL_SHA256
        or verified.get("publication") != publication
    ):
        raise CausalRegistryBackboneError("sealed reveal differs")
    historical_receipt = _mapping(
        verified.get("freeze_receipt"), "historical freeze_receipt"
    )
    _validate_historical_receipt(historical_receipt, freeze_sha256)
    preimage = _mapping(verified.get("commitment_preimage"), "commitment_preimage")
    key_hex = preimage.get("key_hex")
    if not isinstance(key_hex, str):
        raise CausalRegistryBackboneError("reveal key is absent")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise CausalRegistryBackboneError("reveal key hex differs") from exc
    if len(key) != 32:
        raise CausalRegistryBackboneError("reveal key length differs")
    return verified, key


def _validate_historical_receipt(
    historical_receipt: Mapping[str, object], current_freeze_sha256: str
) -> None:
    if (
        historical_receipt.get("frozen_artifact_sha256")
        != HISTORICAL_FREEZE_ARTIFACT_SHA256
        or historical_receipt.get("receipt_sha256") != HISTORICAL_FREEZE_RECEIPT_SHA256
        or historical_receipt.get("frozen_artifact_sha256") == current_freeze_sha256
    ):
        raise CausalRegistryBackboneError("historical reveal receipt boundary differs")


def _truth_assignment(
    key: bytes,
    public: PublicTargetView,
    observed: Sequence[int],
) -> dict[int, int]:
    requests: list[set[int]] = [set() for _ in range(BLOCK_COUNT)]
    for variable in observed:
        if variable <= SHARED_KEY_VARIABLE_COUNT:
            requests[0].add(variable)
            continue
        block_index = (
            variable - (SHARED_KEY_VARIABLE_COUNT + 1)
        ) // BLOCK_VARIABLE_STRIDE
        local = variable - block_index * BLOCK_VARIABLE_STRIDE
        if (
            not 0 <= block_index < BLOCK_COUNT
            or not SHARED_KEY_VARIABLE_COUNT < local <= SINGLE_BLOCK_VARIABLE_COUNT
            or remap_full256_variable(local, block_index) != variable
        ):
            raise CausalRegistryBackboneError("observed multiblock variable differs")
        requests[block_index].add(local)
    semantic_map = load_full256_template_map(SEMANTIC_MAP_PATH)
    assignment: dict[int, int] = {}
    for block_index, requested in enumerate(requests):
        if not requested:
            continue
        plan = compile_full256_forward_read_plan(semantic_map, tuple(sorted(requested)))
        local_assignment = plan.evaluate(
            key=key,
            counter=public.counter_schedule[block_index],
            nonce=public.nonce,
        )
        for local, spin in local_assignment.items():
            variable = remap_full256_variable(local, block_index)
            previous = assignment.setdefault(variable, spin)
            if previous != spin:
                raise CausalRegistryBackboneError("shared-key assignment disagrees")
    if set(assignment) != set(observed) or any(
        spin not in (-1, 1) for spin in assignment.values()
    ):
        raise CausalRegistryBackboneError("truth assignment inventory differs")
    return assignment


def _verify_conditioned_truth(
    registry: ThresholdNoGoodVault,
    field: CriticalityPotentialField,
    assignment: Mapping[int, int],
) -> dict[str, object]:
    score = score_potential_assignment(field, assignment)
    if not math.isfinite(score) or score < registry.identity.threshold:
        raise CausalRegistryBackboneError("target is outside score-threshold domain")
    satisfied = 0
    for clause in registry.clauses:
        if not any(
            (literal > 0) == (assignment[abs(literal)] > 0)
            for literal in clause.literals
        ):
            raise CausalRegistryBackboneError(
                f"target violates registry clause {satisfied}"
            )
        satisfied += 1
    if satisfied != REGISTRY_CLAUSE_COUNT:
        raise CausalRegistryBackboneError("target registry traversal differs")
    return {
        "score": score,
        "threshold": registry.identity.threshold,
        "score_at_or_above_threshold": True,
        "registry_clauses_satisfied": satisfied,
    }


def _atomic_output(path: Path, document: Mapping[str, object]) -> None:
    destination = path.resolve()
    if destination.exists() or destination.is_symlink():
        raise CausalRegistryBackboneError("output already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = _canonical_bytes(document) + b"\n"
    with tempfile.NamedTemporaryFile(
        mode="wb", prefix=f".{destination.name}.", dir=destination.parent, delete=False
    ) as handle:
        temporary = Path(handle.name)
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.link(temporary, destination)
        directory_fd = os.open(destination.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        if destination.read_bytes() != payload:
            raise CausalRegistryBackboneError("atomic output readback differs")
    except OSError as exc:
        raise CausalRegistryBackboneError("atomic output publication failed") from exc
    finally:
        temporary.unlink(missing_ok=True)


def _validated_output_path(path: Path) -> Path:
    destination = path.resolve()
    protected = (
        PAGE23_BUNDLE.resolve(strict=True),
        APPLE_CAPSULE.resolve(strict=True),
        TARGET_CAPSULE.resolve(strict=True),
        GROUPING_PATH.parent.resolve(strict=True),
        SEMANTIC_MAP_PATH.parents[2].resolve(strict=True),
    )
    if any(destination.is_relative_to(directory) for directory in protected):
        raise CausalRegistryBackboneError("output may not enter an immutable source")
    return destination


def _science(output: Path) -> dict[str, object]:
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    output = _validated_output_path(output)
    if output.exists() or output.is_symlink():
        raise CausalRegistryBackboneError("output already exists")
    if shutil.disk_usage(ROOT).free < MINIMUM_TEMP_FREE_BYTES:
        raise CausalRegistryBackboneError("insufficient disk for bounded temporary CNF")
    _assert_file_seal(BASE_CNF, BASE_CNF_SHA256, "APPLE8 CNF")
    _assert_file_seal(POTENTIAL_PATH, POTENTIAL_SHA256, "potential")
    _assert_file_seal(GROUPING_PATH, GROUPING_SHA256, "grouping")
    _assert_file_seal(SEMANTIC_MAP_PATH, SEMANTIC_MAP_SHA256, "semantic map")
    _assert_file_seal(PAGE23_MANIFEST, PAGE23_MANIFEST_SHA256, "Page-23 manifest")
    page23_before = _tree_snapshot(PAGE23_BUNDLE)
    publication, public = _load_publication()
    field = CriticalityPotentialField.from_bytes(POTENTIAL_PATH.read_bytes())
    registry = _reconstruct_registry()
    if field.observed_variables != registry.observed_variables:
        raise CausalRegistryBackboneError("potential and registry variables differ")

    with tempfile.TemporaryDirectory(
        prefix="o1-full256-registry-backbone-"
    ) as temporary:
        workspace = Path(temporary)
        build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-causal-registry-backbone",
        )
        augmented = _write_augmented_cnf(
            BASE_CNF,
            workspace / "apple8-plus-o1c110-registry.cnf",
            registry.clauses,
            expected_source_sha256=BASE_CNF_SHA256,
            expected_variables=BASE_VARIABLE_COUNT,
            expected_base_clauses=BASE_CLAUSE_COUNT,
        )
        print("backbone sweep: 512 fresh polarity probes", file=sys.stderr, flush=True)
        header, footer, rows, candidates = _run_sweep(
            build.executable,
            augmented.path,
            public,
            variables=BASE_VARIABLE_COUNT,
        )
        if len(rows) != PROBE_COUNT:
            raise CausalRegistryBackboneError("full sweep did not return 512 probes")
        sat_models = sorted(
            {str(row["key_model_hex"]) for row in rows if row.get("status") == 10}
        )
        freeze_document: dict[str, object] = {
            "schema": FREEZE_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "public_view_sha256": public.digest(),
            "augmented_cnf_sha256": augmented.sha256,
            "registry_sha256": registry.sha256,
            "conflict_limit": CONFLICT_LIMIT,
            "seed": SEED,
            "native_header": header,
            "native_resource_footer": footer,
            "probes": rows,
            "conditioned_recovery_candidates": candidates,
            "publicly_verified_sat_models": sat_models,
            "truth_or_reveal_read": False,
        }
        freeze_path, freeze_sha, freeze_bytes = _write_freeze(
            workspace, freeze_document
        )

        # This is the first reveal/truth read in the process.
        _reveal, truth_key = _load_reveal_after_freeze(
            publication, freeze_path, freeze_sha
        )
        survival_header, survival_row, survival_footer = _run_target_survival(
            build.executable,
            augmented.path,
            truth_key,
            public,
            variables=BASE_VARIABLE_COUNT,
        )
        assignment = _truth_assignment(truth_key, public, registry.observed_variables)
        conditioned = _verify_conditioned_truth(registry, field, assignment)

        retrospective_candidates = []
        for candidate in candidates:
            bit = candidate["bit"]
            value = candidate["value"]
            truth_value = (truth_key[bit // 8] >> (bit % 8)) & 1
            if truth_value != value:
                raise CausalRegistryBackboneError("frozen recovered bit is false")
            retrospective_candidates.append(
                {
                    **candidate,
                    "matches_late_truth": True,
                    "promotion_status": "pending_hit_only_checked_proof_reproduction",
                }
            )
        sweep_parent_peak = max(
            _integer(header["parent_peak_rss_bytes"], "header parent RSS"),
            _integer(footer["parent_peak_rss_bytes"], "footer parent RSS"),
        )
        conservative_sweep_peak = sweep_parent_peak + max(
            _integer(row["peak_rss_bytes"], "probe peak RSS") for row in rows
        )
        verified_models = [
            {
                "key_hex": model_hex,
                "key_sha256": hashlib.sha256(bytes.fromhex(model_hex)).hexdigest(),
                "matches_late_truth": bytes.fromhex(model_hex) == truth_key,
            }
            for model_hex in sat_models
        ]
        if verified_models:
            classification = "RETROSPECTIVE_EXACT_PUBLIC_FULL256_PREIMAGE"
        elif retrospective_candidates:
            classification = (
                "RETROSPECTIVE_CONDITIONAL_BIT_CANDIDATE_PENDING_CHECKED_PROOF"
            )
        else:
            classification = "RETROSPECTIVE_NO_BACKBONE_AT_FIXED_HORIZON"

        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": classification,
            "started_at": started_at,
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "claim_boundary": {
                "attacker_only_before_freeze": True,
                "all_512_statuses_and_models_frozen_before_historical_reveal_file_read_in_this_process": True,
                "retrospective_experiment": True,
                "blind_fresh_recovery_claimed": False,
                "historical_reveal_exists_in_repository": True,
                "fresh_freeze_cryptographically_bound_to_historical_reveal": False,
                "freeze_reveal_relationship": (
                    "local_process_read_order_only;historical_reveal_receipt_binds_"
                    "the_historical_O1C57_score_freeze_not_this_experiment"
                ),
                "formula_relation": (
                    "C_and_G_is_a_relaxation_of_D_equals_C_and_score_at_least_tau"
                ),
                "unsat_polarity_claim": (
                    "UNSAT(C_and_G_and_polarity)_is_sound_for_D_after_target_survival"
                ),
                "sat_model_claim": (
                    "SAT_in_C_and_G_need_not_meet_tau;only_public_8_block_valid_models_"
                    "are_reported_as_ChaCha_preimages"
                ),
                "fixed_horizon": True,
                "proof_tracing": False,
                "unsat_hit_promotion_requires_checked_proof_reproduction": True,
                "unsat_hit_promoted_without_checked_proof": False,
                "page23_or_prior_runs_modified": False,
            },
            "sources": {
                "base_cnf": {
                    "sha256": BASE_CNF_SHA256,
                    "path": BASE_CNF.relative_to(ROOT).as_posix(),
                },
                "potential": {
                    "sha256": POTENTIAL_SHA256,
                    "path": POTENTIAL_PATH.relative_to(ROOT).as_posix(),
                },
                "grouping": {
                    "sha256": GROUPING_SHA256,
                    "path": GROUPING_PATH.relative_to(ROOT).as_posix(),
                },
                "semantic_map": {
                    "sha256": SEMANTIC_MAP_SHA256,
                    "path": SEMANTIC_MAP_PATH.relative_to(ROOT).as_posix(),
                },
                "publication_file_sha256": PUBLICATION_FILE_SHA256,
                "publication_sha256": PUBLICATION_SHA256,
                "public_view_sha256": PUBLIC_VIEW_SHA256,
                "page23_manifest_sha256": PAGE23_MANIFEST_SHA256,
                "runner_sha256": _sha256_file(Path(__file__)),
                "native_source_sha256": _sha256_file(NATIVE_SOURCE),
            },
            "registry": {
                **registry.describe(),
                "inventory_sha256": REGISTRY_INVENTORY_SHA256,
                "chronological": True,
                "source": "read-only O1C-0110 reconstruction",
            },
            "augmented_cnf": augmented.describe(),
            "native_build": build.describe(),
            "attacker_status_freeze": {
                "sha256": freeze_sha,
                "serialized_bytes": freeze_bytes,
                "probe_count": len(rows),
                "sat_count": sum(row["status"] == 10 for row in rows),
                "unsat_count": sum(row["status"] == 20 for row in rows),
                "unknown_count": sum(row["status"] == 0 for row in rows),
                "conditioned_recovery_candidate_count": len(candidates),
                "document": freeze_document,
            },
            "science": {
                "retrospective_solver_certified_conditioned_bit_candidates": (
                    retrospective_candidates
                ),
                "retrospective_conditioned_bit_candidate_count": len(
                    retrospective_candidates
                ),
                "promoted_exact_conditioned_recovered_bits": [],
                "promoted_exact_conditioned_recovered_bit_count": 0,
                "attacker_valid_entropy_gain_bits": 0.0,
                "publicly_verified_sat_models": verified_models,
                "public_preimage_count": len(verified_models),
            },
            "late_target_survival": {
                "reveal_file_sha256": REVEAL_FILE_SHA256,
                "reveal_sha256": REVEAL_SHA256,
                "historical_freeze_artifact_sha256": (
                    HISTORICAL_FREEZE_ARTIFACT_SHA256
                ),
                "historical_freeze_receipt_sha256": (HISTORICAL_FREEZE_RECEIPT_SHA256),
                "current_attacker_freeze_sha256": freeze_sha,
                "current_freeze_is_historical_receipt_artifact": False,
                "native_header": survival_header,
                "native_result": survival_row,
                "native_resource_footer": survival_footer,
                "truth_key_sha256": hashlib.sha256(truth_key).hexdigest(),
                "public_8_of_8_verified": True,
                "conditioned_domain": conditioned,
            },
            "resources": {
                "wall_seconds": time.perf_counter() - started,
                "process_peak_rss_bytes": _peak_rss_bytes(),
                "solver_parent_limit_bytes": MAXIMUM_PARENT_RSS_BYTES,
                "solver_parent_plus_child_limit_bytes": MAXIMUM_PARENT_AND_CHILD_RSS_BYTES,
                "conservative_solver_parent_plus_child_peak_bytes": (
                    conservative_sweep_peak
                ),
                "peak_accounting": (
                    "native_parent_ru_maxrss_plus_max_child_ru_maxrss;conservative_"
                    "upper_bound_with_COW_double_counting"
                ),
                "external_watchdog_sampling_seconds": 0.2,
                "setup_timeout_seconds": SETUP_TIMEOUT_SECONDS,
                "child_timeout_seconds": CHILD_TIMEOUT_SECONDS,
                "whole_sweep_timeout_seconds": SWEEP_TIMEOUT_SECONDS,
                "temporary_cnf_byte_limit": MAXIMUM_TEMP_CNF_BYTES,
            },
        }
        if _tree_snapshot(PAGE23_BUNDLE) != page23_before:
            raise CausalRegistryBackboneError("Page-23 bundle changed during screen")
        embedded_freeze = _mapping(
            _mapping(result["attacker_status_freeze"], "attacker_status_freeze").get(
                "document"
            ),
            "embedded freeze",
        )
        if _sha256_bytes(_canonical_bytes(embedded_freeze) + b"\n") != freeze_sha:
            raise CausalRegistryBackboneError("embedded freeze bytes differ")
        _assert_file_seal(BASE_CNF, BASE_CNF_SHA256, "APPLE8 CNF post-run")
        _atomic_output(output, result)
        return result


def _native_self_test() -> dict[str, object]:
    """Exercise native UNSAT/SAT contracts without any science artifacts."""

    with tempfile.TemporaryDirectory(prefix="o1-backbone-self-test-") as temporary:
        workspace = Path(temporary)
        build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-full256-causal-registry-backbone",
        )
        cnf = workspace / "synthetic.cnf"
        cnf.write_bytes(b"p cnf 256 2\n1 0\n-2 0\n")
        values = _run_native_jsonl(
            build.executable,
            (
                "--cnf",
                str(cnf),
                "--mode",
                "sweep",
                "--first-bit",
                "0",
                "--last-bit",
                "1",
                "--conflict-limit",
                str(CONFLICT_LIMIT),
                "--seed",
                str(SEED),
            ),
            expected_rows=6,
            timeout_seconds=60.0,
            progress=False,
        )
        _validate_header(
            values[0], mode="sweep", variables=256, first_bit=0, last_bit=1
        )
        _validate_footer(values[-1], mode="sweep")
        statuses = [row.get("status") for row in values[1:-1]]
        if statuses != [20, 10, 10, 20]:
            raise CausalRegistryBackboneError("synthetic polarity statuses differ")
        for index, row in enumerate(values[1:-1]):
            _exact_keys(
                row,
                {
                    "schema",
                    "bit",
                    "value",
                    "literal",
                    "status",
                    "conflicts",
                    "decisions",
                    "propagations",
                    "wall_microseconds",
                    "cpu_microseconds",
                    "peak_rss_bytes",
                    "key_model_hex",
                },
                f"synthetic probe[{index}]",
            )
            status = row.get("status")
            model = row.get("key_model_hex")
            if status == 10:
                if not isinstance(model, str) or len(model) != 64:
                    raise CausalRegistryBackboneError("synthetic SAT model differs")
            elif model is not None:
                raise CausalRegistryBackboneError("synthetic UNSAT model differs")
            if row.get("bit") != index // 2 or row.get("value") != index % 2:
                raise CausalRegistryBackboneError("synthetic row ordering differs")
        key = bytearray(32)
        key[0] = 1
        verify_values = _run_native_jsonl(
            build.executable,
            (
                "--cnf",
                str(cnf),
                "--mode",
                "verify",
                "--key-hex",
                bytes(key).hex(),
                "--conflict-limit",
                str(CONFLICT_LIMIT),
                "--seed",
                str(SEED),
            ),
            expected_rows=3,
            timeout_seconds=60.0,
            progress=False,
        )
        _validate_header(verify_values[0], mode="verify", variables=256)
        _validate_footer(verify_values[2], mode="verify")
        _exact_keys(
            verify_values[1],
            {
                "schema",
                "status",
                "assumption_count",
                "conflicts",
                "decisions",
                "propagations",
                "wall_microseconds",
                "cpu_microseconds",
                "peak_rss_bytes",
                "key_model_hex",
            },
            "synthetic target-survival row",
        )
        if (
            verify_values[1].get("schema") != VERIFY_SCHEMA
            or verify_values[1].get("status") != 10
            or verify_values[1].get("key_model_hex") != bytes(key).hex()
        ):
            raise CausalRegistryBackboneError("synthetic target survival differs")
        source = workspace / "augmentation-source.cnf"
        source.write_bytes(b"p cnf 256 1\n1 -2 0\n")
        source_sha = _sha256_file(source)
        augmented = _write_augmented_cnf(
            source,
            workspace / "augmentation-output.cnf",
            (ThresholdNoGoodClause((-3,)),),
            expected_source_sha256=source_sha,
            expected_variables=256,
            expected_base_clauses=1,
        )
        if (
            augmented.clause_count != 2
            or _sha256_file(source) != source_sha
            or b"p cnf 256 2\n" not in augmented.path.read_bytes()
        ):
            raise CausalRegistryBackboneError("synthetic CNF augmentation differs")
        synthetic_freeze = {
            "schema": FREEZE_SCHEMA,
            "native_header": values[0],
            "native_resource_footer": values[-1],
            "probes": values[1:-1],
            "truth_or_reveal_read": False,
        }
        freeze_path, freeze_sha, freeze_size = _write_freeze(
            workspace, synthetic_freeze
        )
        expected_freeze = _canonical_bytes(synthetic_freeze) + b"\n"
        if (
            freeze_path.read_bytes() != expected_freeze
            or _sha256_file(freeze_path) != freeze_sha
            or freeze_size != len(expected_freeze)
        ):
            raise CausalRegistryBackboneError("synthetic durable freeze differs")
        valid_historical_receipt = {
            "frozen_artifact_sha256": HISTORICAL_FREEZE_ARTIFACT_SHA256,
            "receipt_sha256": HISTORICAL_FREEZE_RECEIPT_SHA256,
        }
        _validate_historical_receipt(valid_historical_receipt, freeze_sha)
        invalid_receipts = (
            ({**valid_historical_receipt, "receipt_sha256": "0" * 64}, freeze_sha),
            (valid_historical_receipt, HISTORICAL_FREEZE_ARTIFACT_SHA256),
        )
        for receipt, current_sha in invalid_receipts:
            try:
                _validate_historical_receipt(receipt, current_sha)
            except CausalRegistryBackboneError:
                pass
            else:
                raise CausalRegistryBackboneError(
                    "synthetic historical receipt boundary accepted drift"
                )
        try:
            _canonical_bytes({"invalid": math.nan})
        except ValueError:
            pass
        else:
            raise CausalRegistryBackboneError("canonical JSON accepted NaN")
        return {
            "schema": "o1-256-causal-registry-backbone-self-test-v1",
            "passed": True,
            "science_artifacts_read": False,
            "historical_reveal_read": False,
            "native_source_sha256": _sha256_file(NATIVE_SOURCE),
            "native_executable_sha256": build.executable_sha256,
            "checks": [
                "fresh polarity UNSAT/SAT ordering",
                "SAT 256-bit model serialization",
                "full-key target-survival mode",
                "temporary CNF augmentation and source stability",
                "durable pre-reveal freeze and canonical hash",
                "historical receipt identity and distinct-freeze boundary",
                "canonical JSON rejects nonfinite values",
            ],
        }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sweep all 256 key-bit polarities over immutable O1C-0110 clauses."
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    try:
        if arguments.self_test:
            if arguments.output is not None:
                raise CausalRegistryBackboneError("--self-test forbids --output")
            print(
                (_canonical_bytes(_native_self_test()) + b"\n").decode("ascii"), end=""
            )
        else:
            if arguments.output is None:
                raise CausalRegistryBackboneError("science mode requires --output")
            result = _science(arguments.output)
            print(_canonical_bytes(result).decode("ascii"))
        return 0
    except (CausalRegistryBackboneError, OSError, ValueError) as exc:
        print(f"full256_causal_registry_backbone_screen: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
