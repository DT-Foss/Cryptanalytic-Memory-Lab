from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from typing import cast
from unittest import mock

import numpy as np

from o1_crypto_lab.chacha_round_conveyor import (
    ADDRESS_DIMENSION,
    CHECKPOINT_DIGEST_BYTES,
    CHECKPOINT_MAGIC,
    CHECKPOINT_SCHEMA_SHA256,
    CONVEYOR_SCHEMA_SHA256,
    ENCODING_SCHEMA_SHA256,
    EVENT_DIMENSION,
    ChaChaEventKind,
    ChaChaRoundAddress,
    ChaChaRoundConveyor,
    ChaChaRoundConveyorConfig,
    ChaChaRoundConveyorError,
    ChaChaRoundEvent,
    chacha_u32_payload,
    encode_chacha_address,
    encode_chacha_event,
)
from o1_crypto_lab.o1_streaming_core import torch


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _checkpoint_parts(value: bytes) -> tuple[dict[str, object], bytes]:
    header_length = struct.unpack(
        ">Q", value[len(CHECKPOINT_MAGIC) : len(CHECKPOINT_MAGIC) + 8]
    )[0]
    header_start = len(CHECKPOINT_MAGIC) + 8
    header_end = header_start + header_length
    header = json.loads(value[header_start:header_end].decode("ascii"))
    assert isinstance(header, dict)
    return header, value[header_end:-CHECKPOINT_DIGEST_BYTES]


def _reseal(header: dict[str, object], payload: bytes) -> bytes:
    rendered = _canonical_json(header)
    prefix = CHECKPOINT_MAGIC + struct.pack(">Q", len(rendered)) + rendered + payload
    return prefix + hashlib.sha256(prefix).digest()


@unittest.skipUnless(torch is not None, "optional torch training dependency is absent")
class ChaChaRoundConveyorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ChaChaRoundConveyorConfig(
            model_dimension=8,
            heads=1,
            head_dimension=4,
            holographic_slots=2,
            feedforward_dimension=12,
            seed=8128,
        )

    def _events(
        self,
        stream_id: str,
        count: int,
        *,
        start: int = 0,
        block_index: int = 9,
    ) -> tuple[ChaChaRoundEvent, ...]:
        return tuple(
            ChaChaRoundEvent.word(
                stream_id=stream_id,
                block_index=block_index,
                round_index=(ordinal + 3) % 21,
                word_index=(ordinal * 5 + 1) % 16,
                ordinal=ordinal,
                value=(0x9E3779B9 * (ordinal + 1)) & 0xFFFFFFFF,
                event_kind=(
                    ChaChaEventKind.ROUND_CARRY
                    if ordinal % 3 == 1
                    else ChaChaEventKind.ROUND_STATE
                ),
            )
            for ordinal in range(start, start + count)
        )

    def test_fixed_float32_schema_is_typed_and_deterministic(self) -> None:
        address = ChaChaRoundAddress.bit(
            stream_id="typed-stream",
            block_index=17,
            round_index=8,
            bit_index=255,
            event_kind=ChaChaEventKind.EXACT_SEARCH_RECEIPT,
        )
        event = ChaChaRoundEvent(
            address=address,
            ordinal=0,
            payload=(-0.0, 0.25, -0.75),
        )

        encoded_address = encode_chacha_address(address)
        encoded_event = encode_chacha_event(event)
        query_event = encode_chacha_event(address, query=True)

        self.assertEqual(encoded_address.shape, (ADDRESS_DIMENSION,))
        self.assertEqual(encoded_event.shape, (EVENT_DIMENSION,))
        self.assertEqual(encoded_address.dtype, np.float32)
        self.assertEqual(encoded_event.dtype, np.float32)
        self.assertTrue(np.all(np.isfinite(encoded_address)))
        self.assertTrue(np.all(np.isfinite(encoded_event)))
        np.testing.assert_array_equal(encoded_address, encode_chacha_address(address))
        np.testing.assert_array_equal(encoded_event, encode_chacha_event(event))
        self.assertFalse(np.array_equal(encoded_event, query_event))
        self.assertFalse(
            np.array_equal(
                encoded_address,
                encode_chacha_address(
                    ChaChaRoundAddress.bit(
                        stream_id="other-stream",
                        block_index=17,
                        round_index=8,
                        bit_index=255,
                        event_kind=ChaChaEventKind.EXACT_SEARCH_RECEIPT,
                    )
                ),
            )
        )
        self.assertEqual(len(chacha_u32_payload(0xFFFFFFFF)), 8)
        with self.assertRaisesRegex(
            ChaChaRoundConveyorError, "exactly one of word_index or bit_index"
        ):
            ChaChaRoundAddress(
                stream_id="bad",
                block_index=0,
                round_index=0,
                event_kind=ChaChaEventKind.CONTROL,
            )

    def test_chunked_ingest_is_byte_exact_to_one_shot(self) -> None:
        records = self._events("chunk-stream", 8)
        one_shot = ChaChaRoundConveyor(self.config, causal_index_generation=11)
        chunked = ChaChaRoundConveyor(self.config, causal_index_generation=11)

        expected = one_shot.ingest(records)
        pieces = (
            chunked.ingest(records[:1]),
            chunked.ingest(records[1:4]),
            chunked.ingest(records[4:6]),
            chunked.ingest(records[6:]),
        )
        actual = np.concatenate(pieces)

        np.testing.assert_array_equal(actual, expected)
        self.assertEqual(
            chunked.fast_state_bytes("chunk-stream"),
            one_shot.fast_state_bytes("chunk-stream"),
        )
        self.assertEqual(
            chunked.stream_cursor("chunk-stream"),
            one_shot.stream_cursor("chunk-stream"),
        )
        self.assertEqual(chunked.checkpoint_bytes(), one_shot.checkpoint_bytes())

    def test_checkpoint_restart_continues_exactly(self) -> None:
        first_records = self._events("restart-stream", 4)
        later_records = self._events("restart-stream", 5, start=4)
        uninterrupted = ChaChaRoundConveyor(self.config, causal_index_generation=23)
        restarting = ChaChaRoundConveyor(self.config, causal_index_generation=23)
        uninterrupted.ingest(first_records)
        restarting.ingest(first_records)

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "conveyor.ckpt"
            restarting.save_checkpoint(path)
            restored = ChaChaRoundConveyor.from_checkpoint(
                path,
                config=self.config,
                causal_index_generation=23,
            )
            self.assertEqual(
                restored.stream_cursor("restart-stream"),
                restarting.stream_cursor("restart-stream"),
            )
            with self.assertRaisesRegex(
                ChaChaRoundConveyorError, "causal-index generation"
            ):
                ChaChaRoundConveyor.from_checkpoint(
                    path,
                    config=self.config,
                    causal_index_generation=24,
                )

            expected = uninterrupted.ingest(later_records)
            actual = restored.ingest(later_records)

        np.testing.assert_array_equal(actual, expected)
        self.assertEqual(
            restored.fast_state_bytes("restart-stream"),
            uninterrupted.fast_state_bytes("restart-stream"),
        )
        self.assertEqual(
            restored.stream_cursor("restart-stream"),
            uninterrupted.stream_cursor("restart-stream"),
        )

    def test_recall_is_nonmutating_even_for_an_unknown_stream(self) -> None:
        conveyor = ChaChaRoundConveyor(self.config, causal_index_generation=31)
        conveyor.ingest(self._events("known", 3))
        before_envelope = conveyor.checkpoint_bytes()
        before_cursor = conveyor.stream_cursor("known")
        before_state = conveyor.fast_state_bytes("known")
        unknown_cursor = conveyor.stream_cursor("not-registered")
        self.assertEqual(unknown_cursor.next_ordinal, 0)
        self.assertEqual(conveyor.stream_count, 1)

        queries = (
            ChaChaRoundAddress.word(
                stream_id="known",
                block_index=9,
                round_index=20,
                word_index=7,
                event_kind=ChaChaEventKind.OUTPUT_WORD,
            ),
            ChaChaRoundAddress.bit(
                stream_id="known",
                block_index=9,
                round_index=20,
                bit_index=73,
                event_kind=ChaChaEventKind.CAUSAL_RECEIPT,
            ),
            ChaChaRoundAddress.bit(
                stream_id="not-registered",
                block_index=10,
                round_index=4,
                bit_index=11,
                event_kind=ChaChaEventKind.EXACT_SEARCH_RECEIPT,
            ),
        )
        first = conveyor.recall(queries)
        second = conveyor.recall(queries)

        np.testing.assert_array_equal(first, second)
        self.assertTrue(np.all(np.isfinite(first)))
        self.assertEqual(conveyor.stream_count, 1)
        self.assertEqual(conveyor.stream_cursor("known"), before_cursor)
        self.assertEqual(conveyor.fast_state_bytes("known"), before_state)
        self.assertEqual(conveyor.checkpoint_bytes(), before_envelope)

    def test_interleaved_streams_are_isolated(self) -> None:
        a = self._events("stream-a", 5, block_index=101)
        b = self._events("stream-b", 4, block_index=202)
        reference_a = ChaChaRoundConveyor(self.config, causal_index_generation=41)
        reference_b = ChaChaRoundConveyor(self.config, causal_index_generation=41)
        mixed = ChaChaRoundConveyor(self.config, causal_index_generation=41)

        expected_a = reference_a.ingest(a)
        reference_b.ingest(b)
        order = (a[0], b[0], b[1], a[1], a[2], b[2], a[3], b[3], a[4])
        mixed_outputs = mixed.ingest(order)
        actual_a = mixed_outputs[[0, 3, 4, 6, 8]]

        np.testing.assert_array_equal(actual_a, expected_a)
        self.assertEqual(
            mixed.fast_state_bytes("stream-a"),
            reference_a.fast_state_bytes("stream-a"),
        )
        self.assertEqual(
            mixed.fast_state_bytes("stream-b"),
            reference_b.fast_state_bytes("stream-b"),
        )
        self.assertNotEqual(
            mixed.stream_cursor("stream-a").previous_record_digest,
            mixed.stream_cursor("stream-b").previous_record_digest,
        )
        self.assertEqual(mixed.stream_ids, ("stream-a", "stream-b"))

    def test_reorder_stream_reuse_and_live_rollback_are_rejected(self) -> None:
        conveyor = ChaChaRoundConveyor(self.config, causal_index_generation=53)
        with self.assertRaisesRegex(ChaChaRoundConveyorError, "expected ordinal 0"):
            conveyor.ingest(self._events("ordered", 1, start=1))
        self.assertEqual(conveyor.stream_count, 0)

        first = self._events("ordered", 1)
        conveyor.ingest(first)
        before = conveyor.checkpoint_bytes()
        before_state = conveyor.fast_state_bytes("ordered")
        with self.assertRaisesRegex(ChaChaRoundConveyorError, "expected ordinal 1"):
            conveyor.ingest(first)
        with self.assertRaisesRegex(ChaChaRoundConveyorError, "expected ordinal 1"):
            conveyor.ingest(
                (
                    self._events("ordered", 1, start=2)[0],
                    self._events("ordered", 1, start=1)[0],
                )
            )
        self.assertEqual(conveyor.fast_state_bytes("ordered"), before_state)
        self.assertEqual(conveyor.checkpoint_bytes(), before)

        with tempfile.TemporaryDirectory() as temporary:
            stale = Path(temporary) / "stale.ckpt"
            conveyor.save_checkpoint(stale)
            conveyor.ingest(self._events("ordered", 1, start=1))
            live = conveyor.checkpoint_bytes()
            with self.assertRaisesRegex(
                ChaChaRoundConveyorError, "reorder or replace live stream"
            ):
                conveyor.load_checkpoint(stale)
            self.assertEqual(conveyor.checkpoint_bytes(), live)

    def test_checkpoint_corruption_and_schema_mismatch_fail_closed(self) -> None:
        conveyor = ChaChaRoundConveyor(self.config, causal_index_generation=67)
        conveyor.ingest(self._events("durable", 3))
        envelope = conveyor.checkpoint_bytes()
        header, payload = _checkpoint_parts(envelope)

        self.assertEqual(header["checkpoint_schema_sha256"], CHECKPOINT_SCHEMA_SHA256)
        self.assertEqual(header["conveyor_schema_sha256"], CONVEYOR_SCHEMA_SHA256)
        self.assertEqual(header["encoding_schema_sha256"], ENCODING_SCHEMA_SHA256)
        self.assertEqual(header["slow_state_sha256"], conveyor.slow_state_sha256)
        self.assertEqual(header["causal_index_generation"], 67)
        stream_row = cast(list[dict[str, object]], header["streams"])[0]
        self.assertEqual(stream_row["next_ordinal"], 3)
        self.assertEqual(
            stream_row["previous_record_digest"],
            conveyor.stream_cursor("durable").previous_record_digest,
        )

        corrupt = bytearray(envelope)
        corrupt[-CHECKPOINT_DIGEST_BYTES - 1] ^= 0x80
        bad_schema_header = dict(header)
        bad_schema_header["conveyor_schema_sha256"] = "00" * 32
        bad_slow_header = dict(header)
        bad_slow_header["slow_state_sha256"] = "11" * 32

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            corrupt_path = root / "corrupt.ckpt"
            schema_path = root / "schema.ckpt"
            slow_path = root / "slow.ckpt"
            valid_path = root / "valid.ckpt"
            corrupt_path.write_bytes(corrupt)
            schema_path.write_bytes(_reseal(bad_schema_header, payload))
            slow_path.write_bytes(_reseal(bad_slow_header, payload))
            valid_path.write_bytes(envelope)

            with self.assertRaisesRegex(ChaChaRoundConveyorError, "envelope digest"):
                ChaChaRoundConveyor.from_checkpoint(
                    corrupt_path,
                    config=self.config,
                    causal_index_generation=67,
                )
            with self.assertRaisesRegex(
                ChaChaRoundConveyorError, "schema/version hash"
            ):
                ChaChaRoundConveyor.from_checkpoint(
                    schema_path,
                    config=self.config,
                    causal_index_generation=67,
                )
            with self.assertRaisesRegex(ChaChaRoundConveyorError, "slow-state hash"):
                ChaChaRoundConveyor.from_checkpoint(
                    slow_path,
                    config=self.config,
                    causal_index_generation=67,
                )
            changed = ChaChaRoundConveyorConfig(
                model_dimension=8,
                heads=1,
                head_dimension=4,
                holographic_slots=2,
                feedforward_dimension=12,
                seed=self.config.seed + 1,
            )
            with self.assertRaisesRegex(ChaChaRoundConveyorError, "configuration hash"):
                ChaChaRoundConveyor.from_checkpoint(
                    valid_path,
                    config=changed,
                    causal_index_generation=67,
                )

    def test_atomic_overwrite_preserves_old_checkpoint_on_replace_failure(self) -> None:
        conveyor = ChaChaRoundConveyor(self.config, causal_index_generation=79)
        conveyor.ingest(self._events("atomic", 1))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "state.ckpt"
            conveyor.save_checkpoint(path)
            old = path.read_bytes()
            conveyor.ingest(self._events("atomic", 1, start=1))

            with mock.patch(
                "o1_crypto_lab.chacha_round_conveyor.os.replace",
                side_effect=OSError("injected replace failure"),
            ):
                with self.assertRaisesRegex(OSError, "injected replace failure"):
                    conveyor.save_checkpoint(path)
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(tuple(root.glob(".state.ckpt.*")), ())

            real_fsync = os.fsync
            directory_failure_injected = False

            def fail_first_directory_fsync(descriptor: int) -> None:
                nonlocal directory_failure_injected
                is_directory = stat.S_ISDIR(os.fstat(descriptor).st_mode)
                if is_directory and not directory_failure_injected:
                    directory_failure_injected = True
                    raise OSError("injected directory fsync failure")
                real_fsync(descriptor)

            with mock.patch(
                "o1_crypto_lab.chacha_round_conveyor.os.fsync",
                side_effect=fail_first_directory_fsync,
            ):
                with self.assertRaisesRegex(
                    OSError, "injected directory fsync failure"
                ):
                    conveyor.save_checkpoint(path)
            self.assertTrue(directory_failure_injected)
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(tuple(root.glob(".state.ckpt.*")), ())

            fsync_targets: list[bool] = []

            def recording_fsync(descriptor: int) -> None:
                fsync_targets.append(stat.S_ISDIR(os.fstat(descriptor).st_mode))
                real_fsync(descriptor)

            with (
                mock.patch(
                    "o1_crypto_lab.chacha_round_conveyor.os.link",
                    side_effect=OSError("hard links unavailable"),
                ),
                mock.patch(
                    "o1_crypto_lab.chacha_round_conveyor.os.fsync",
                    side_effect=recording_fsync,
                ),
            ):
                conveyor.save_checkpoint(path)
            current = path.read_bytes()
            self.assertNotEqual(current, old)
            self.assertIn(False, fsync_targets)
            self.assertIn(True, fsync_targets)
            self.assertEqual(tuple(root.glob(".state.ckpt.*")), ())

            restored = ChaChaRoundConveyor.from_checkpoint(
                path,
                config=self.config,
                causal_index_generation=79,
            )
            self.assertEqual(restored.stream_cursor("atomic").next_ordinal, 2)
            self.assertEqual(
                restored.fast_state_bytes("atomic"),
                conveyor.fast_state_bytes("atomic"),
            )


if __name__ == "__main__":
    unittest.main()
