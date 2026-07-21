#!/usr/bin/env python3
"""One-shot public Full20 ARX-graph inverse screen.

The deployment surface accepts only ``PublicTargetView`` objects.  Known keys
and exact SSA word labels exist solely in the deterministic BUILD training and
post-freeze scoring wrappers.  This file deliberately remains a scratch-stage
experiment: one architecture, one destroyed-graph control, and no rescue sweep.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import math
import resource
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Mapping, Sequence

import numpy as np
import torch
from torch import nn

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from o1_crypto_lab.chacha_trace import (  # noqa: E402
    UINT32_MASK,
    chacha20_blocks,
)
from o1_crypto_lab.living_inverse import (  # noqa: E402
    PublicTargetView,
    bits_to_key,
    key_bits,
)
from o1_crypto_lab.o1_streaming_core import (  # noqa: E402
    O1StreamingCoreConfig,
    StreamingO1KeyReader,
)


ATTEMPT_ID: Final = "SCRATCH-PUBLIC-ARX-GRAPH-INVERSE-A"
SCHEMA: Final = "o1-256-public-arx-graph-inverse-screen-v1"
BLOCKS: Final = 8
ROUNDS: Final = 20
KEY_BITS: Final = 256
KEY_WORDS: Final = 8
LANES: Final = 16
FACTORS_PER_BLOCK: Final = 656
TOTAL_FACTORS: Final = BLOCKS * FACTORS_PER_BLOCK
CONSTANTS: Final = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
COLUMN_QRS: Final = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
DIAGONAL_QRS: Final = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
ROTATIONS: Final = (0, 7, 8, 12, 16)
ALPHAS: Final = (0.0, 0.25, 0.5, 1.0, 2.0, 4.0)
SCIENCE_TRAIN: Final = 1024
SCIENCE_CAL: Final = 128
SCIENCE_HOLDOUT: Final = 256
SCIENCE_EPOCHS: Final = 4
SCIENCE_BATCH: Final = 4
SCIENCE_HIDDEN: Final = 24
SCIENCE_TOP_K: Final = 256
CPU_THREADS: Final = 2
MODEL_SEED: Final = 0xA12C2026
DATA_DOMAIN: Final = b"O1-256-PUBLIC-ARX-GRAPH-INVERSE-A-V1"

OP_ADD: Final = 0
OP_XOR_ROT: Final = 1
OP_FEEDFORWARD: Final = 2

NODE_KEY: Final = 0
NODE_CONSTANT: Final = 1
NODE_COUNTER: Final = 2
NODE_NONCE: Final = 3
NODE_INTERNAL: Final = 4
NODE_OUTPUT: Final = 5


class ARXGraphError(RuntimeError):
    """The frozen graph, lifecycle, or numeric contract differs."""


def _progress(message: str) -> None:
    """Emit lifecycle progress without contaminating canonical JSON stdout."""

    print(f"[{ATTEMPT_ID}] {message}", file=sys.stderr, flush=True)


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256(path.read_bytes())


def _rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _word_bits_np(words: np.ndarray) -> np.ndarray:
    values = np.asarray(words, dtype=np.uint32)
    shifts = np.arange(32, dtype=np.uint32)
    return ((values[..., None] >> shifts) & 1).astype(np.float32)


def _word_bits_torch(words: torch.Tensor) -> torch.Tensor:
    shifts = torch.arange(32, dtype=torch.int64, device=words.device)
    return ((words.to(torch.int64).unsqueeze(-1) >> shifts) & 1).to(torch.float32)


def _rotl32_np(value: np.ndarray, distance: int) -> np.ndarray:
    item = np.asarray(value, dtype=np.uint32)
    return ((item << np.uint32(distance)) | (item >> np.uint32(32 - distance))).astype(
        np.uint32
    )


@dataclass(frozen=True)
class Factor:
    left: int
    right: int
    output: int
    operation: int
    rotation: int


@dataclass(frozen=True)
class Layer:
    factors: tuple[Factor, ...]

    def validate(self) -> None:
        if not self.factors:
            raise ARXGraphError("graph layer is empty")
        outputs = [factor.output for factor in self.factors]
        if len(outputs) != len(set(outputs)):
            raise ARXGraphError("parallel graph layer writes one output twice")


@dataclass(frozen=True)
class PublicSource:
    node: int
    kind: int
    block: int
    lane: int


@dataclass(frozen=True)
class GraphPlan:
    name: str
    node_count: int
    key_nodes: tuple[int, ...]
    public_sources: tuple[PublicSource, ...]
    forward_layers: tuple[Layer, ...]
    feedforward_layer: Layer
    node_types: np.ndarray
    node_lanes: np.ndarray
    node_rounds: np.ndarray
    node_blocks: np.ndarray
    auxiliary_nodes: tuple[int, ...]
    plan_sha256: str

    def validate(self) -> None:
        if self.name not in {"primary", "destroyed"}:
            raise ARXGraphError("graph arm differs")
        if len(self.key_nodes) != KEY_WORDS or self.key_nodes != tuple(
            range(KEY_WORDS)
        ):
            raise ARXGraphError("shared key nodes differ")
        if len(self.forward_layers) != ROUNDS * 8:
            raise ARXGraphError("forward graph depth differs")
        if any(len(layer.factors) != BLOCKS * 4 for layer in self.forward_layers):
            raise ARXGraphError("quarter-round parallelism differs")
        if len(self.feedforward_layer.factors) != BLOCKS * LANES:
            raise ARXGraphError("feedforward factor count differs")
        count = sum(len(layer.factors) for layer in self.forward_layers)
        count += len(self.feedforward_layer.factors)
        if count != TOTAL_FACTORS:
            raise ARXGraphError("exact factor count differs")
        for layer in (*self.forward_layers, self.feedforward_layer):
            layer.validate()
            for factor in layer.factors:
                if not all(
                    0 <= node < self.node_count
                    for node in (factor.left, factor.right, factor.output)
                ):
                    raise ARXGraphError("factor node is outside graph")
                if factor.operation not in {OP_ADD, OP_XOR_ROT, OP_FEEDFORWARD}:
                    raise ARXGraphError("factor operation differs")
                if factor.rotation not in ROTATIONS:
                    raise ARXGraphError("factor rotation differs")
        for array in (
            self.node_types,
            self.node_lanes,
            self.node_rounds,
            self.node_blocks,
        ):
            if array.shape != (self.node_count,):
                raise ARXGraphError("node metadata shape differs")
        if not self.auxiliary_nodes or any(
            not 0 <= node < self.node_count for node in self.auxiliary_nodes
        ):
            raise ARXGraphError("auxiliary-node panel differs")


class _PlanBuilder:
    def __init__(self, name: str) -> None:
        self.name = name
        self.node_types: list[int] = [NODE_KEY] * KEY_WORDS
        self.node_lanes: list[int] = list(range(4, 12))
        self.node_rounds: list[int] = [-1] * KEY_WORDS
        self.node_blocks: list[int] = [BLOCKS] * KEY_WORDS
        self.public_sources: list[PublicSource] = []
        self.layers: list[list[Factor]] = [[] for _ in range(ROUNDS * 8)]
        self.feedforward: list[Factor] = []
        self.auxiliary: set[int] = set(range(KEY_WORDS))

    def node(self, node_type: int, lane: int, round_index: int, block: int) -> int:
        result = len(self.node_types)
        self.node_types.append(node_type)
        self.node_lanes.append(lane)
        self.node_rounds.append(round_index)
        self.node_blocks.append(block)
        return result

    def permutation(self, block: int, round_index: int) -> tuple[int, ...]:
        if self.name == "primary":
            return tuple(range(LANES))
        material = hashlib.shake_256(
            DATA_DOMAIN + b"\0DERANGE\0" + struct.pack("<II", block, round_index)
        ).digest(2)
        offset = 1 + int.from_bytes(material, "little") % (LANES - 1)
        result = tuple((lane + offset) % LANES for lane in range(LANES))
        if any(result[lane] == lane for lane in range(LANES)):
            raise AssertionError("lane derangement has a fixed point")
        return result

    def build(self) -> GraphPlan:
        for block in range(BLOCKS):
            initial: list[int] = []
            for lane in range(LANES):
                if 4 <= lane < 12:
                    initial.append(lane - 4)
                    continue
                kind = (
                    NODE_CONSTANT
                    if lane < 4
                    else NODE_COUNTER
                    if lane == 12
                    else NODE_NONCE
                )
                node = self.node(kind, lane, -1, block)
                initial.append(node)
                self.public_sources.append(PublicSource(node, kind, block, lane))
            current = initial.copy()
            for round_index in range(ROUNDS):
                permutation = self.permutation(block, round_index)
                if self.name == "destroyed":
                    current = [current[permutation[lane]] for lane in range(LANES)]
                qrs = COLUMN_QRS if round_index % 2 == 0 else DIAGONAL_QRS
                for step in range(8):
                    for a, b, c, d in qrs:
                        if step == 0:
                            target, other, operation, rotation = a, b, OP_ADD, 0
                        elif step == 1:
                            target, other, operation, rotation = d, a, OP_XOR_ROT, 16
                        elif step == 2:
                            target, other, operation, rotation = c, d, OP_ADD, 0
                        elif step == 3:
                            target, other, operation, rotation = b, c, OP_XOR_ROT, 12
                        elif step == 4:
                            target, other, operation, rotation = a, b, OP_ADD, 0
                        elif step == 5:
                            target, other, operation, rotation = d, a, OP_XOR_ROT, 8
                        elif step == 6:
                            target, other, operation, rotation = c, d, OP_ADD, 0
                        else:
                            target, other, operation, rotation = b, c, OP_XOR_ROT, 7
                        output = self.node(NODE_INTERNAL, target, round_index, block)
                        self.layers[round_index * 8 + step].append(
                            Factor(
                                current[target],
                                current[other],
                                output,
                                operation,
                                rotation,
                            )
                        )
                        current[target] = output
                        if step == 7:
                            self.auxiliary.add(output)
            for lane in range(LANES):
                output = self.node(NODE_OUTPUT, lane, ROUNDS, block)
                self.public_sources.append(
                    PublicSource(output, NODE_OUTPUT, block, lane)
                )
                self.feedforward.append(
                    Factor(current[lane], initial[lane], output, OP_FEEDFORWARD, 0)
                )
        layers = tuple(Layer(tuple(rows)) for rows in self.layers)
        feedforward = Layer(tuple(self.feedforward))
        payload = bytearray()
        for layer in (*layers, feedforward):
            for factor in layer.factors:
                payload.extend(
                    struct.pack(
                        "<IIIBB",
                        factor.left,
                        factor.right,
                        factor.output,
                        factor.operation,
                        factor.rotation,
                    )
                )
        plan = GraphPlan(
            name=self.name,
            node_count=len(self.node_types),
            key_nodes=tuple(range(KEY_WORDS)),
            public_sources=tuple(self.public_sources),
            forward_layers=layers,
            feedforward_layer=feedforward,
            node_types=np.asarray(self.node_types, dtype=np.int64),
            node_lanes=np.asarray(self.node_lanes, dtype=np.int64),
            node_rounds=np.asarray(self.node_rounds, dtype=np.int64),
            node_blocks=np.asarray(self.node_blocks, dtype=np.int64),
            auxiliary_nodes=tuple(sorted(self.auxiliary)),
            plan_sha256=_sha256(bytes(payload)),
        )
        plan.validate()
        return plan


def build_plan(name: str) -> GraphPlan:
    if name not in {"primary", "destroyed"}:
        raise ARXGraphError("unknown graph plan")
    return _PlanBuilder(name).build()


@dataclass(frozen=True)
class LabeledExample:
    public: PublicTargetView
    key: bytes
    example_id: str

    def validate(self) -> None:
        self.public.validate()
        if self.public.block_count != BLOCKS:
            raise ARXGraphError("example block count differs")
        if not isinstance(self.key, bytes) or len(self.key) != 32:
            raise ARXGraphError("example key differs")
        if not self.example_id:
            raise ARXGraphError("example id is empty")
        if (
            chacha20_blocks(
                self.key,
                self.public.counter_schedule[0],
                self.public.nonce,
                BLOCKS,
            )
            != self.public.output_blocks
        ):
            raise ARXGraphError("example public relation differs")


def _domain_material(split: str, index: int, size: int) -> bytes:
    if split not in {"train-structured", "train-uniform", "calibration", "holdout"}:
        raise ARXGraphError("corpus split differs")
    return hashlib.shake_256(
        DATA_DOMAIN
        + b"\0CORPUS\0"
        + split.encode("ascii")
        + b"\0"
        + struct.pack("<Q", index)
    ).digest(size)


def _example(split: str, index: int) -> LabeledExample:
    material = _domain_material(split, index, 48)
    if split == "train-structured":
        if not 0 <= index < KEY_BITS:
            raise ARXGraphError("structured coordinate differs")
        bits = np.zeros(KEY_BITS, dtype=np.uint8)
        bits[index] = 1
        key = bits_to_key(bits)
    else:
        key = material[:32]
    counter = int.from_bytes(material[32:36], "little") % (UINT32_MASK - BLOCKS + 2)
    nonce = material[36:48]
    public = PublicTargetView(
        counter_schedule=tuple(counter + offset for offset in range(BLOCKS)),
        nonce=nonce,
        output_blocks=chacha20_blocks(key, counter, nonce, BLOCKS),
    )
    row = LabeledExample(public=public, key=key, example_id=f"{split}-{index:06d}")
    row.validate()
    return row


def build_corpus(
    train_count: int,
    calibration_count: int,
    holdout_count: int,
) -> tuple[
    tuple[LabeledExample, ...], tuple[LabeledExample, ...], tuple[LabeledExample, ...]
]:
    if train_count < 2 or calibration_count < 1 or holdout_count < 4:
        raise ARXGraphError("corpus sizes differ")
    structured = min(KEY_BITS, train_count // 4)
    train = tuple(_example("train-structured", index) for index in range(structured))
    train += tuple(
        _example("train-uniform", index) for index in range(train_count - structured)
    )
    calibration = tuple(
        _example("calibration", index) for index in range(calibration_count)
    )
    holdout = tuple(_example("holdout", index) for index in range(holdout_count))
    all_ids = [row.example_id for row in (*train, *calibration, *holdout)]
    if len(all_ids) != len(set(all_ids)):
        raise ARXGraphError("corpus identities overlap")
    return train, calibration, holdout


def public_words(
    plan: GraphPlan,
    public_views: Sequence[PublicTargetView],
) -> np.ndarray:
    if not public_views:
        raise ARXGraphError("public encoder requires examples")
    result = np.zeros((len(public_views), plan.node_count), dtype=np.uint32)
    for row_index, public in enumerate(public_views):
        if type(public) is not PublicTargetView:  # exact deployment surface
            raise ARXGraphError("deployment input is not PublicTargetView")
        public.validate()
        if public.block_count != BLOCKS:
            raise ARXGraphError("deployment block count differs")
        nonce_words = struct.unpack("<3I", public.nonce)
        output_words = [struct.unpack("<16I", block) for block in public.output_blocks]
        for source in plan.public_sources:
            if source.kind == NODE_CONSTANT:
                value = CONSTANTS[source.lane]
            elif source.kind == NODE_COUNTER:
                value = public.counter_schedule[source.block]
            elif source.kind == NODE_NONCE:
                value = nonce_words[source.lane - 13]
            elif source.kind == NODE_OUTPUT:
                value = output_words[source.block][source.lane]
            else:
                raise ARXGraphError("public source kind differs")
            result[row_index, source.node] = np.uint32(value)
    return result


def teacher_words(plan: GraphPlan, examples: Sequence[LabeledExample]) -> np.ndarray:
    """Training-only exact SSA labels; never called for CAL/HOLDOUT."""

    if plan.name != "primary":
        raise ARXGraphError("teacher labels require exact primary graph")
    words = public_words(plan, [row.public for row in examples])
    for row_index, row in enumerate(examples):
        words[row_index, list(plan.key_nodes)] = np.asarray(
            struct.unpack("<8I", row.key), dtype=np.uint32
        )
    for layer in plan.forward_layers:
        for factor in layer.factors:
            left = words[:, factor.left]
            right = words[:, factor.right]
            if factor.operation == OP_ADD:
                value = (left.astype(np.uint64) + right.astype(np.uint64)).astype(
                    np.uint32
                )
            elif factor.operation == OP_XOR_ROT:
                value = _rotl32_np(left ^ right, factor.rotation)
            else:
                raise ARXGraphError("non-round factor in forward layers")
            words[:, factor.output] = value
    for factor in plan.feedforward_layer.factors:
        value = (
            words[:, factor.left].astype(np.uint64)
            + words[:, factor.right].astype(np.uint64)
        ).astype(np.uint32)
        if not np.array_equal(value, words[:, factor.output]):
            raise ARXGraphError("teacher SSA does not reproduce public output")
    return words


@dataclass(frozen=True)
class PreparedLayer:
    nodes: torch.Tensor
    left: torch.Tensor
    right: torch.Tensor
    output: torch.Tensor
    operation: torch.Tensor
    rotation: torch.Tensor


def _prepare_layer(layer: Layer) -> PreparedLayer:
    nodes = sorted(
        {
            node
            for factor in layer.factors
            for node in (factor.left, factor.right, factor.output)
        }
    )
    positions = {node: index for index, node in enumerate(nodes)}
    return PreparedLayer(
        nodes=torch.tensor(nodes, dtype=torch.long),
        left=torch.tensor(
            [positions[row.left] for row in layer.factors], dtype=torch.long
        ),
        right=torch.tensor(
            [positions[row.right] for row in layer.factors], dtype=torch.long
        ),
        output=torch.tensor(
            [positions[row.output] for row in layer.factors], dtype=torch.long
        ),
        operation=torch.tensor(
            [row.operation for row in layer.factors], dtype=torch.long
        ),
        rotation=torch.tensor(
            [ROTATIONS.index(row.rotation) for row in layer.factors], dtype=torch.long
        ),
    )


class TiedFactorCell(nn.Module):
    def __init__(self, hidden: int) -> None:
        super().__init__()
        self.hidden = hidden
        self.operation = nn.Embedding(3, 8)
        self.rotation = nn.Embedding(len(ROTATIONS), 8)
        self.messages = nn.Sequential(
            nn.Linear(3 * hidden + 16, 3 * hidden),
            nn.GELU(),
            nn.Linear(3 * hidden, 3 * hidden),
        )
        self.update = nn.GRUCell(hidden, hidden)

    def forward(self, states: list[torch.Tensor], layer: PreparedLayer) -> None:
        local = torch.stack([states[int(node)] for node in layer.nodes.tolist()], dim=1)
        left = local.index_select(1, layer.left)
        right = local.index_select(1, layer.right)
        output = local.index_select(1, layer.output)
        typed = torch.cat(
            (
                left,
                right,
                output,
                self.operation(layer.operation)
                .unsqueeze(0)
                .expand(left.shape[0], -1, -1),
                self.rotation(layer.rotation)
                .unsqueeze(0)
                .expand(left.shape[0], -1, -1),
            ),
            dim=-1,
        )
        factor_messages = self.messages(typed).view(
            left.shape[0], left.shape[1], 3, self.hidden
        )
        aggregate = torch.zeros_like(local)
        counts = torch.zeros(local.shape[1], dtype=local.dtype, device=local.device)
        for role, index in enumerate((layer.left, layer.right, layer.output)):
            aggregate.index_add_(1, index, factor_messages[:, :, role, :])
            counts.index_add_(0, index, torch.ones_like(index, dtype=local.dtype))
        aggregate = aggregate / counts.clamp_min(1.0).view(1, -1, 1)
        updated = self.update(
            aggregate.reshape(-1, self.hidden), local.reshape(-1, self.hidden)
        ).view_as(local)
        for local_index, node in enumerate(layer.nodes.tolist()):
            states[int(node)] = updated[:, local_index, :]


def _coordinate_arrays(
    hidden: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    update_extra = np.zeros((KEY_BITS, 8), dtype=np.float32)
    query_extra = np.zeros((KEY_BITS, 8), dtype=np.float32)
    update_addresses = np.zeros((KEY_BITS, 12), dtype=np.float32)
    query_addresses = np.zeros((KEY_BITS, 12), dtype=np.float32)
    for coordinate in range(KEY_BITS):
        word = coordinate // 32
        bit = coordinate % 32
        angle = 2.0 * math.pi * coordinate / KEY_BITS
        values = np.asarray(
            (
                2.0 * coordinate / (KEY_BITS - 1) - 1.0,
                2.0 * word / (KEY_WORDS - 1) - 1.0,
                2.0 * bit / 31.0 - 1.0,
                math.sin(angle),
                math.cos(angle),
                math.sin(3.0 * angle),
                math.cos(3.0 * angle),
                0.0,
            ),
            dtype=np.float32,
        )
        update_extra[coordinate] = values
        query_extra[coordinate] = values
        query_extra[coordinate, 7] = 1.0
        update_addresses[coordinate, 0] = 1.0
        query_addresses[coordinate, 3] = 1.0
        update_addresses[coordinate, 4:] = values
        query_addresses[coordinate, 4:] = query_extra[coordinate]
    if update_extra.shape != (KEY_BITS, 8) or hidden < 1:
        raise AssertionError("coordinate arrays differ")
    return update_extra, query_extra, update_addresses, query_addresses


class ARXGraphInverse(nn.Module):
    """Exact-topology tied reverse/forward/reverse graph reasoner plus O1 readout."""

    def __init__(self, plan: GraphPlan, hidden: int, seed: int) -> None:
        super().__init__()
        plan.validate()
        if hidden < 8:
            raise ARXGraphError("hidden width is too small")
        self.plan = plan
        self.hidden = hidden
        self.seed = seed
        self.word_encoder = nn.Linear(32, hidden, bias=False)
        self.unknown = nn.Parameter(torch.zeros(hidden))
        self.type_embedding = nn.Embedding(6, hidden)
        self.lane_embedding = nn.Embedding(LANES, hidden)
        self.round_embedding = nn.Embedding(ROUNDS + 2, hidden)
        self.block_embedding = nn.Embedding(BLOCKS + 1, hidden)
        self.factor_cell = TiedFactorCell(hidden)
        self.word_head = nn.Linear(hidden, 32)
        core_config = O1StreamingCoreConfig(
            event_dimension=hidden + 8,
            address_dimension=12,
            model_dimension=32,
            heads=3,
            head_dimension=8,
            holographic_slots=4,
            feedforward_dimension=64,
            seed=seed ^ 0x0110,
        )
        self.o1_reader = StreamingO1KeyReader(core_config)
        self.core_config = core_config
        self.forward_layers = tuple(
            _prepare_layer(layer) for layer in plan.forward_layers
        )
        self.feedforward_layer = _prepare_layer(plan.feedforward_layer)
        known = np.zeros(plan.node_count, dtype=np.bool_)
        known[[source.node for source in plan.public_sources]] = True
        self.register_buffer("known_mask", torch.from_numpy(known), persistent=False)
        self.register_buffer(
            "node_types", torch.from_numpy(plan.node_types.copy()), persistent=False
        )
        self.register_buffer(
            "node_lanes", torch.from_numpy(plan.node_lanes.copy()), persistent=False
        )
        self.register_buffer(
            "node_rounds",
            torch.from_numpy(plan.node_rounds.copy() + 1),
            persistent=False,
        )
        self.register_buffer(
            "node_blocks", torch.from_numpy(plan.node_blocks.copy()), persistent=False
        )
        self.register_buffer(
            "auxiliary_nodes",
            torch.tensor(plan.auxiliary_nodes, dtype=torch.long),
            persistent=False,
        )
        update_extra, query_extra, update_address, query_address = _coordinate_arrays(
            hidden
        )
        self.register_buffer(
            "update_extra", torch.from_numpy(update_extra), persistent=False
        )
        self.register_buffer(
            "query_extra", torch.from_numpy(query_extra), persistent=False
        )
        self.register_buffer(
            "update_address", torch.from_numpy(update_address), persistent=False
        )
        self.register_buffer(
            "query_address", torch.from_numpy(query_address), persistent=False
        )
        self._reset_parameters()

    def _reset_parameters(self) -> None:
        with torch.random.fork_rng(devices=[]):
            torch.manual_seed(self.seed)
            for module in self.modules():
                if isinstance(module, nn.Linear):
                    nn.init.xavier_uniform_(module.weight, gain=0.5)
                    if module.bias is not None:
                        nn.init.zeros_(module.bias)
                elif isinstance(module, nn.Embedding):
                    nn.init.normal_(module.weight, mean=0.0, std=0.05)
            nn.init.normal_(self.unknown, mean=0.0, std=0.05)

    def _initial_states(self, words: torch.Tensor) -> list[torch.Tensor]:
        if words.ndim != 2 or words.shape[1] != self.plan.node_count:
            raise ARXGraphError("public word tensor shape differs")
        bits = _word_bits_torch(words) * 2.0 - 1.0
        metadata = (
            self.type_embedding(self.node_types)  # pyright: ignore[reportCallIssue]
            + self.lane_embedding(self.node_lanes)  # pyright: ignore[reportCallIssue]
            + self.round_embedding(self.node_rounds)  # pyright: ignore[reportCallIssue]
            + self.block_embedding(self.node_blocks)  # pyright: ignore[reportCallIssue]
        )
        base = metadata.unsqueeze(0).expand(words.shape[0], -1, -1)
        known = base + self.word_encoder(bits)  # pyright: ignore[reportCallIssue]
        unknown = base + self.unknown.view(1, 1, -1)
        initialized = torch.where(  # pyright: ignore[reportCallIssue]
            self.known_mask.view(1, -1, 1),  # pyright: ignore[reportCallIssue]
            known,
            unknown,
        )
        return [initialized[:, node, :] for node in range(self.plan.node_count)]

    def forward(
        self, public_word_tensor: torch.Tensor
    ) -> tuple[torch.Tensor, torch.Tensor]:
        if public_word_tensor.dtype not in {torch.int64, torch.int32}:
            raise ARXGraphError("public words must be integer tensors")
        states = self._initial_states(public_word_tensor)
        # Full output-to-key traversal, one key-to-output broadcast, then a
        # final output-to-key collection.  Every factor uses the same cell.
        self.factor_cell(states, self.feedforward_layer)
        for layer in reversed(self.forward_layers):
            self.factor_cell(states, layer)
        for layer in self.forward_layers:
            self.factor_cell(states, layer)
        self.factor_cell(states, self.feedforward_layer)
        self.factor_cell(states, self.feedforward_layer)
        for layer in reversed(self.forward_layers):
            self.factor_cell(states, layer)

        key_words = torch.stack([states[node] for node in self.plan.key_nodes], dim=1)
        coordinate_hidden = key_words.repeat_interleave(32, dim=1)
        update_events = torch.cat(
            (
                coordinate_hidden,
                self.update_extra.unsqueeze(0).expand(  # pyright: ignore[reportCallIssue]
                    key_words.shape[0], -1, -1
                ),
            ),
            dim=-1,
        )
        addresses = self.update_address.unsqueeze(0).expand(  # pyright: ignore[reportCallIssue]
            key_words.shape[0], -1, -1
        )
        updates = torch.ones(
            (key_words.shape[0], KEY_BITS), dtype=torch.bool, device=key_words.device
        )
        _encoded, state = self.o1_reader.core(  # pyright: ignore[reportAttributeAccessIssue]
            update_events, addresses, updates
        )
        query_events = torch.cat(
            (
                torch.zeros_like(coordinate_hidden),
                self.query_extra.unsqueeze(0).expand(  # pyright: ignore[reportCallIssue]
                    key_words.shape[0], -1, -1
                ),
            ),
            dim=-1,
        )
        query_addresses = self.query_address.unsqueeze(0).expand(  # pyright: ignore[reportCallIssue]
            key_words.shape[0], -1, -1
        )
        query_mask = torch.zeros_like(updates)
        key_logits, held = self.o1_reader(  # pyright: ignore[reportCallIssue]
            query_events, query_addresses, query_mask, state
        )
        if held is not state:
            raise ARXGraphError("O1 query mutated the bounded state")
        auxiliary_hidden = torch.stack(
            [
                states[int(node)]
                for node in self.auxiliary_nodes.tolist()  # pyright: ignore[reportCallIssue]
            ],
            dim=1,
        )
        auxiliary_logits = self.word_head(  # pyright: ignore[reportCallIssue]
            auxiliary_hidden
        )
        if key_logits.shape != (public_word_tensor.shape[0], KEY_BITS):
            raise ARXGraphError("key logit shape differs")
        return key_logits, auxiliary_logits


def _model_sha256(model: nn.Module) -> str:
    digest = hashlib.sha256()
    for name, tensor in sorted(model.state_dict().items()):
        encoded = name.encode("utf-8")
        payload = (
            tensor.detach()
            .cpu()
            .contiguous()
            .numpy()
            .astype("<f4", copy=False)
            .tobytes()
        )
        digest.update(struct.pack(">I", len(encoded)))
        digest.update(encoded)
        digest.update(struct.pack(">Q", len(payload)))
        digest.update(payload)
    return digest.hexdigest()


def _array_sha256(array: np.ndarray) -> str:
    value = np.asarray(array)
    header = _canonical_bytes({"dtype": str(value.dtype), "shape": list(value.shape)})
    return _sha256(header + b"\0" + value.tobytes(order="C"))


@dataclass(frozen=True)
class TrainedArm:
    name: str
    model: ARXGraphInverse
    losses: tuple[float, ...]
    model_sha256: str
    parameter_count: int
    training_wall_seconds: float


def train_arm(
    name: str,
    plan: GraphPlan,
    train_rows: Sequence[LabeledExample],
    exact_teacher_words: np.ndarray,
    *,
    hidden: int,
    epochs: int,
    batch_size: int,
) -> TrainedArm:
    if name != plan.name or exact_teacher_words.shape != (
        len(train_rows),
        plan.node_count,
    ):
        raise ARXGraphError("training arm inputs differ")
    torch.manual_seed(MODEL_SEED)
    model = ARXGraphInverse(plan, hidden, MODEL_SEED)
    optimizer = torch.optim.AdamW(model.parameters(), lr=1.5e-3, weight_decay=1e-4)
    loss_fn = nn.BCEWithLogitsLoss()
    generator = torch.Generator(device="cpu").manual_seed(MODEL_SEED ^ 0xBADC0DE)
    public_matrix = public_words(plan, [row.public for row in train_rows]).astype(
        np.int64
    )
    key_matrix = np.stack([key_bits(row.key) for row in train_rows]).astype(np.float32)
    aux_matrix = _word_bits_np(exact_teacher_words[:, list(plan.auxiliary_nodes)])
    losses: list[float] = []
    started = time.monotonic()
    for epoch in range(epochs):
        model.train()
        ordering = torch.randperm(len(train_rows), generator=generator).tolist()
        total = 0.0
        seen = 0
        for start in range(0, len(ordering), batch_size):
            indexes = ordering[start : start + batch_size]
            optimizer.zero_grad(set_to_none=True)
            key_logits, auxiliary_logits = model(
                torch.from_numpy(public_matrix[indexes])
            )
            key_loss = loss_fn(key_logits, torch.from_numpy(key_matrix[indexes]))
            auxiliary_loss = loss_fn(
                auxiliary_logits, torch.from_numpy(aux_matrix[indexes])
            )
            loss = key_loss + 0.25 * auxiliary_loss
            if not bool(torch.isfinite(loss)):
                raise ARXGraphError("training loss is not finite")
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), max_norm=5.0)
            optimizer.step()
            total += float(loss.detach()) * len(indexes)
            seen += len(indexes)
        losses.append(total / seen)
        _progress(
            f"{name} epoch {epoch + 1}/{epochs} complete; mean_loss={losses[-1]:.9f}"
        )
    model.eval()
    return TrainedArm(
        name=name,
        model=model,
        losses=tuple(losses),
        model_sha256=_model_sha256(model),
        parameter_count=sum(parameter.numel() for parameter in model.parameters()),
        training_wall_seconds=time.monotonic() - started,
    )


def predict_public_logits(
    arm: TrainedArm,
    plan: GraphPlan,
    public_views: Sequence[PublicTargetView],
    *,
    batch_size: int,
) -> np.ndarray:
    """The only deployment inference function; its type excludes labels/traces."""

    if arm.name != plan.name:
        raise ARXGraphError("prediction arm differs")
    matrix = public_words(plan, public_views).astype(np.int64)
    rows: list[np.ndarray] = []
    arm.model.eval()
    with torch.no_grad():
        for start in range(0, len(public_views), batch_size):
            logits, _auxiliary = arm.model(
                torch.from_numpy(matrix[start : start + batch_size])
            )
            rows.append(logits.cpu().numpy().astype(np.float64))
    result = np.concatenate(rows, axis=0)
    if result.shape != (len(public_views), KEY_BITS) or not np.isfinite(result).all():
        raise ARXGraphError("deployment logits differ")
    return result


def _labels(keys: Sequence[bytes]) -> np.ndarray:
    return np.stack([key_bits(key) for key in keys]).astype(np.float64)


def _nll_bits(logits: np.ndarray, labels: np.ndarray) -> np.ndarray:
    if logits.shape != labels.shape or logits.ndim != 2:
        raise ARXGraphError("NLL arrays differ")
    nats = np.logaddexp(0.0, logits) - labels * logits
    return nats.sum(axis=1) / math.log(2.0)


def choose_alpha(
    logits: np.ndarray, labels: np.ndarray
) -> tuple[float, list[dict[str, float]]]:
    rows = []
    best: tuple[float, float] | None = None
    for alpha in ALPHAS:
        code_length = float(_nll_bits(alpha * logits, labels).mean())
        rows.append({"alpha": alpha, "mean_code_length_bits": code_length})
        candidate = (code_length, alpha)
        if best is None or candidate < best:
            best = candidate
    if best is None:
        raise AssertionError("calibration grid is empty")
    return best[1], rows


def _tie_order(public: PublicTargetView, byte_index: int, value: int) -> bytes:
    return hashlib.shake_256(
        DATA_DOMAIN
        + b"\0BYTE-ORDER\0"
        + bytes.fromhex(public.digest())
        + struct.pack("<HB", byte_index, value)
    ).digest(16)


def _byte_rank_row(
    logits: np.ndarray, key: bytes, public: PublicTargetView
) -> list[int]:
    ranks: list[int] = []
    for byte_index in range(32):
        local = logits[8 * byte_index : 8 * (byte_index + 1)]
        values = np.arange(256, dtype=np.uint16)
        bits = ((values[:, None] >> np.arange(8, dtype=np.uint16)) & 1).astype(
            np.float64
        )
        scores = (bits * local + -np.logaddexp(0.0, local)).sum(axis=1)
        truth = key[byte_index]
        truth_score = float(scores[truth])
        truth_order = _tie_order(public, byte_index, truth)
        rank = 1
        for value in range(256):
            if scores[value] > truth_score or (
                scores[value] == truth_score
                and _tie_order(public, byte_index, value) < truth_order
            ):
                rank += 1
        ranks.append(rank)
    return ranks


def _top_k_keys(logits: np.ndarray, limit: int) -> tuple[bytes, ...]:
    if logits.shape != (KEY_BITS,) or not 1 <= limit <= 4096:
        raise ARXGraphError("top-K request differs")
    logp1 = -np.logaddexp(0.0, -logits)
    logp0 = -np.logaddexp(0.0, logits)
    beam: list[tuple[float, int]] = [(0.0, 0)]
    for coordinate in range(KEY_BITS):
        candidates: list[tuple[float, int]] = []
        bit_mask = 1 << coordinate
        for score, value in beam:
            candidates.append((score + float(logp0[coordinate]), value))
            candidates.append((score + float(logp1[coordinate]), value | bit_mask))
        beam = heapq.nlargest(limit, candidates, key=lambda row: (row[0], -row[1]))
    return tuple(value.to_bytes(32, "little") for _score, value in beam)


def score_arm(
    name: str,
    scaled_logits: np.ndarray,
    holdout: Sequence[LabeledExample],
    *,
    top_k: int,
) -> dict[str, object]:
    labels = _labels([row.key for row in holdout])
    code_lengths = _nll_bits(scaled_logits, labels)
    compressions = KEY_BITS - code_lengths
    predictions = (scaled_logits >= 0.0).astype(np.uint8)
    correct_bits = (predictions == labels).sum(axis=1)
    byte_ranks = [
        _byte_rank_row(scaled_logits[index], row.key, row.public)
        for index, row in enumerate(holdout)
    ]
    byte_log_gains = [math.log2(256.0 / rank) for ranks in byte_ranks for rank in ranks]
    exact_map = 0
    top_k_hits = 0
    verified = 0
    for index, row in enumerate(holdout):
        target_verified = False
        map_key = bits_to_key(predictions[index])
        if map_key == row.key:
            exact_map += 1
            if (
                chacha20_blocks(
                    map_key,
                    row.public.counter_schedule[0],
                    row.public.nonce,
                    BLOCKS,
                )
                == row.public.output_blocks
            ):
                target_verified = True
        beam = _top_k_keys(scaled_logits[index], top_k)
        if row.key in beam:
            top_k_hits += 1
            if (
                chacha20_blocks(
                    row.key,
                    row.public.counter_schedule[0],
                    row.public.nonce,
                    BLOCKS,
                )
                == row.public.output_blocks
            ):
                target_verified = True
        verified += int(target_verified)
    fold_size = len(holdout) // 4
    if fold_size * 4 != len(holdout):
        raise ARXGraphError("holdout is not four equal folds")
    folds = []
    for fold in range(4):
        start = fold * fold_size
        stop = start + fold_size
        local_ranks = [rank for ranks in byte_ranks[start:stop] for rank in ranks]
        folds.append(
            {
                "fold": fold,
                "targets": fold_size,
                "mean_compression_bits_per_key": float(compressions[start:stop].mean()),
                "mean_correct_bits": float(correct_bits[start:stop].mean()),
                "mean_byte_log_rank_gain_bits": float(
                    np.mean([math.log2(256.0 / rank) for rank in local_ranks])
                ),
            }
        )
    return {
        "name": name,
        "targets": len(holdout),
        "mean_code_length_bits": float(code_lengths.mean()),
        "mean_compression_bits_per_key": float(compressions.mean()),
        "median_compression_bits_per_key": float(np.median(compressions)),
        "mean_correct_bits": float(correct_bits.mean()),
        "minimum_correct_bits": int(correct_bits.min()),
        "maximum_correct_bits": int(correct_bits.max()),
        "mean_byte_log_rank_gain_bits": float(np.mean(byte_log_gains)),
        "geometric_byte_rank": float(2.0 ** np.mean(np.log2(np.asarray(byte_ranks)))),
        "rank1_bytes": int(sum(rank == 1 for ranks in byte_ranks for rank in ranks)),
        "map_exact_keys": exact_map,
        "top_k": top_k,
        "top_k_hits": top_k_hits,
        "independently_verified_hits": verified,
        "folds": folds,
    }


def _public_panel_sha256(rows: Sequence[LabeledExample]) -> str:
    return _sha256(_canonical_bytes([row.public.describe() for row in rows]))


def _label_panel_sha256(rows: Sequence[LabeledExample]) -> str:
    return _sha256(b"".join(row.key for row in rows))


def _scientific_payload(result: Mapping[str, object]) -> dict[str, object]:
    excluded = {"recorded_at", "completed_at", "resources", "source", "reproducibility"}
    return {key: value for key, value in result.items() if key not in excluded}


def _metric_float(score: Mapping[str, object], key: str) -> float:
    value = score.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ARXGraphError(f"metric {key} is not numeric")
    return float(value)


def _metric_int(score: Mapping[str, object], key: str) -> int:
    value = score.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ARXGraphError(f"metric {key} is not integral")
    return value


def _folds(score: Mapping[str, object]) -> list[Mapping[str, object]]:
    value = score.get("folds")
    if not isinstance(value, list) or any(
        not isinstance(row, Mapping) for row in value
    ):
        raise ARXGraphError("fold metrics differ")
    return value


def run(*, smoke: bool) -> dict[str, object]:
    recorded_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    wall_start = time.monotonic()
    cpu_start = time.process_time()
    torch.set_num_threads(CPU_THREADS)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass
    torch.use_deterministic_algorithms(True)
    torch.manual_seed(MODEL_SEED)

    train_count = 8 if smoke else SCIENCE_TRAIN
    calibration_count = 4 if smoke else SCIENCE_CAL
    holdout_count = 8 if smoke else SCIENCE_HOLDOUT
    epochs = 1 if smoke else SCIENCE_EPOCHS
    batch_size = 2 if smoke else SCIENCE_BATCH
    hidden = 8 if smoke else SCIENCE_HIDDEN
    top_k = 16 if smoke else SCIENCE_TOP_K

    primary_plan = build_plan("primary")
    destroyed_plan = build_plan("destroyed")
    if (
        primary_plan.node_count != destroyed_plan.node_count
        or primary_plan.key_nodes != destroyed_plan.key_nodes
        or primary_plan.auxiliary_nodes != destroyed_plan.auxiliary_nodes
        or [
            (row.node, row.kind, row.block, row.lane)
            for row in primary_plan.public_sources
        ]
        != [
            (row.node, row.kind, row.block, row.lane)
            for row in destroyed_plan.public_sources
        ]
        or primary_plan.plan_sha256 == destroyed_plan.plan_sha256
    ):
        raise ARXGraphError("destroyed graph is not matched and distinct")

    train_rows, calibration_rows, holdout_rows = build_corpus(
        train_count, calibration_count, holdout_count
    )
    exact_teacher = teacher_words(primary_plan, train_rows)
    _progress(
        f"{'smoke' if smoke else 'science'} corpus and exact training labels ready; "
        f"train={train_count} calibration={calibration_count} holdout={holdout_count}"
    )

    _progress("primary arm training started")
    primary = train_arm(
        "primary",
        primary_plan,
        train_rows,
        exact_teacher,
        hidden=hidden,
        epochs=epochs,
        batch_size=batch_size,
    )
    primary_cal_logits = predict_public_logits(
        primary,
        primary_plan,
        [row.public for row in calibration_rows],
        batch_size=batch_size,
    )
    calibration_labels = _labels([row.key for row in calibration_rows])
    primary_alpha, primary_calibration = choose_alpha(
        primary_cal_logits, calibration_labels
    )
    primary_holdout_logits = predict_public_logits(
        primary,
        primary_plan,
        [row.public for row in holdout_rows],
        batch_size=batch_size,
    )
    _progress("primary public-only calibration and holdout inference frozen")

    _progress("destroyed-control arm training started")
    destroyed = train_arm(
        "destroyed",
        destroyed_plan,
        train_rows,
        exact_teacher,
        hidden=hidden,
        epochs=epochs,
        batch_size=batch_size,
    )
    destroyed_cal_logits = predict_public_logits(
        destroyed,
        destroyed_plan,
        [row.public for row in calibration_rows],
        batch_size=batch_size,
    )
    destroyed_alpha, destroyed_calibration = choose_alpha(
        destroyed_cal_logits, calibration_labels
    )
    destroyed_holdout_logits = predict_public_logits(
        destroyed,
        destroyed_plan,
        [row.public for row in holdout_rows],
        batch_size=batch_size,
    )
    _progress("destroyed-control calibration and holdout inference frozen")

    # Both complete public-only holdout fields freeze before this function is
    # permitted to score against the separately retained holdout labels.
    logit_freeze = {
        "primary_model_sha256": primary.model_sha256,
        "destroyed_model_sha256": destroyed.model_sha256,
        "primary_holdout_logits_sha256": _array_sha256(primary_holdout_logits),
        "destroyed_holdout_logits_sha256": _array_sha256(destroyed_holdout_logits),
        "holdout_public_panel_sha256": _public_panel_sha256(holdout_rows),
    }
    logit_freeze_sha256 = _sha256(_canonical_bytes(logit_freeze))
    _progress(f"both holdout fields frozen; logit_freeze={logit_freeze_sha256}")

    primary_score = score_arm(
        "primary", primary_alpha * primary_holdout_logits, holdout_rows, top_k=top_k
    )
    destroyed_score = score_arm(
        "destroyed",
        destroyed_alpha * destroyed_holdout_logits,
        holdout_rows,
        top_k=top_k,
    )
    prior_score = score_arm(
        "public_prior",
        np.zeros_like(primary_holdout_logits),
        holdout_rows,
        top_k=top_k,
    )
    primary_compression = _metric_float(primary_score, "mean_compression_bits_per_key")
    destroyed_compression = _metric_float(
        destroyed_score, "mean_compression_bits_per_key"
    )
    prior_compression = _metric_float(prior_score, "mean_compression_bits_per_key")
    primary_byte_gain = _metric_float(primary_score, "mean_byte_log_rank_gain_bits")
    destroyed_byte_gain = _metric_float(destroyed_score, "mean_byte_log_rank_gain_bits")
    prior_byte_gain = _metric_float(prior_score, "mean_byte_log_rank_gain_bits")
    fold_passes = sum(
        _metric_float(primary_row, "mean_compression_bits_per_key") > 0.0
        and _metric_float(primary_row, "mean_compression_bits_per_key")
        > _metric_float(destroyed_row, "mean_compression_bits_per_key")
        for primary_row, destroyed_row in zip(
            _folds(primary_score), _folds(destroyed_score), strict=True
        )
    )
    exact = _metric_int(primary_score, "independently_verified_hits") > 0
    gate_passed = exact or (
        primary_compression >= 0.5
        and primary_compression - destroyed_compression >= 0.5
        and primary_compression - prior_compression >= 0.5
        and fold_passes >= 3
        and primary_byte_gain > destroyed_byte_gain
        and primary_byte_gain > prior_byte_gain
    )
    if smoke:
        classification = "SMOKE_ONLY"
    elif exact:
        classification = "PUBLIC_ARX_GRAPH_EXACT_OR_TOPK_RECOVERY"
    elif gate_passed:
        classification = "PUBLIC_ARX_GRAPH_BLIND_SIGNAL"
    else:
        classification = "NO_PUBLIC_ARX_GRAPH_INVERSE_SIGNAL"
    _progress(f"post-freeze scoring complete; classification={classification}")

    result: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": classification,
        "scope": "SMOKE_NON_SCIENCE" if smoke else "BUILD_FULL256_PUBLIC_GRAPH",
        "hypothesis": (
            "exact Full20 ARX connectivity plus shared-key cross-block messages "
            "lets bounded O1 recover blind key information absent from raw tokens"
        ),
        "recorded_at": recorded_at,
        "completed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mechanism": {
            "blocks": BLOCKS,
            "rounds": ROUNDS,
            "unknown_key_bits": KEY_BITS,
            "node_count": primary_plan.node_count,
            "factors_per_block": FACTORS_PER_BLOCK,
            "total_factors": TOTAL_FACTORS,
            "sequential_graph_layers": 2 * (ROUNDS * 8 + 1) + (ROUNDS * 8 + 1),
            "schedule": "reverse-forward-reverse",
            "hidden": hidden,
            "o1_fast_state_bytes_batch1": primary.model.core_config.fast_state_bytes(),
            "primary_plan_sha256": primary_plan.plan_sha256,
            "destroyed_plan_sha256": destroyed_plan.plan_sha256,
            "destroyed_control": "independent deterministic lane derangement at each round boundary",
            "deployment_input_type": "PublicTargetView-only",
            "target_key_or_trace_fields_in_forward": 0,
        },
        "dataset": {
            "train": train_count,
            "structured_one_hot_train": min(KEY_BITS, train_count // 4),
            "uniform_train": train_count - min(KEY_BITS, train_count // 4),
            "calibration": calibration_count,
            "holdout": holdout_count,
            "holdout_folds": 4,
            "train_public_sha256": _public_panel_sha256(train_rows),
            "calibration_public_sha256": _public_panel_sha256(calibration_rows),
            "holdout_public_sha256": _public_panel_sha256(holdout_rows),
            "holdout_label_sha256_post_freeze": _label_panel_sha256(holdout_rows),
        },
        "training": {
            "epochs": epochs,
            "batch_size": batch_size,
            "cpu_threads": CPU_THREADS,
            "primary_losses": list(primary.losses),
            "destroyed_losses": list(destroyed.losses),
            "primary_parameters": primary.parameter_count,
            "destroyed_parameters": destroyed.parameter_count,
            "primary_model_sha256": primary.model_sha256,
            "destroyed_model_sha256": destroyed.model_sha256,
            "primary_calibration_alpha": primary_alpha,
            "destroyed_calibration_alpha": destroyed_alpha,
            "primary_calibration_grid": primary_calibration,
            "destroyed_calibration_grid": destroyed_calibration,
        },
        "invariants": {
            "logit_freeze": logit_freeze,
            "logit_freeze_sha256": logit_freeze_sha256,
            "truth_scored_after_both_holdout_fields_froze": True,
            "calibration_only_selected_nonnegative_shrinkage": True,
            "primary_and_control_initialization_work_matched": True,
            "full_depth_graph": True,
        },
        "metrics": {
            "primary": primary_score,
            "destroyed": destroyed_score,
            "public_prior": prior_score,
            "primary_minus_destroyed_compression_bits": primary_compression
            - destroyed_compression,
            "primary_minus_prior_compression_bits": primary_compression
            - prior_compression,
            "primary_minus_destroyed_byte_gain_bits": primary_byte_gain
            - destroyed_byte_gain,
            "primary_minus_prior_byte_gain_bits": primary_byte_gain - prior_byte_gain,
            "positive_primary_and_control_margin_folds": fold_passes,
            "promotion_gate_passed": gate_passed,
            "recovered_key_bits_claimed": 256 if exact else 0,
            "exact_key_recovery_claimed": exact,
        },
        "claim_boundary": {
            "all_256_key_bits_unknown_at_deployment": True,
            "deployment_uses_only_counter_nonce_output": True,
            "training_internal_labels_never_deployment_inputs": True,
            "build_only": True,
            "fresh_target_claimed": False,
            "page_burns": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "mps_or_gpu": False,
            "no_hyperparameter_sweep_after_null": True,
        },
        "resources": {
            "wall_seconds": time.monotonic() - wall_start,
            "cpu_seconds": time.process_time() - cpu_start,
            "peak_rss_bytes": _rss_bytes(),
            "primary_training_wall_seconds": primary.training_wall_seconds,
            "destroyed_training_wall_seconds": destroyed.training_wall_seconds,
            "maximum_concurrent_training_arms": 1,
            "cpu_threads": CPU_THREADS,
            "gpu_or_mps": False,
        },
        "source": {
            "screen_path": str(Path(__file__).resolve().relative_to(ROOT)),
            "screen_sha256": _sha256_file(Path(__file__).resolve()),
            "chacha_trace_sha256": _sha256_file(SRC / "o1_crypto_lab/chacha_trace.py"),
            "living_inverse_sha256": _sha256_file(
                SRC / "o1_crypto_lab/living_inverse.py"
            ),
            "o1_streaming_core_sha256": _sha256_file(
                SRC / "o1_crypto_lab/o1_streaming_core.py"
            ),
        },
    }
    scientific_sha = _sha256(_canonical_bytes(_scientific_payload(result)))
    result["reproducibility"] = {
        "canonical_json": "UTF-8; sorted keys; compact separators; no NaN",
        "scientific_payload_sha256": scientific_sha,
        "dynamic_timestamps_resources_and_source_hashes_excluded": True,
    }
    if _sha256(_canonical_bytes(_scientific_payload(result))) != scientific_sha:
        raise ARXGraphError("scientific payload hash differs")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="run a tiny explicitly non-scientific lifecycle smoke",
    )
    arguments = parser.parse_args()
    result = run(smoke=arguments.smoke)
    sys.stdout.buffer.write(_canonical_bytes(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
