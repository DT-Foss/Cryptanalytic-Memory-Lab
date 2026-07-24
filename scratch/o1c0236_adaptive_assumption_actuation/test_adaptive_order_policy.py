from __future__ import annotations

import hashlib
from typing import cast
import unittest

import adaptive_order_policy as policy_module


def make_policy() -> policy_module.AdaptiveOrderPolicy:
    return policy_module.AdaptiveOrderPolicy(
        tuple(range(1, 257)),
        tuple(range(1, 239)),
    )


def make_interspersed_policy() -> policy_module.AdaptiveOrderPolicy:
    base_order: list[int] = []
    for index in range(18):
        base_order.append(index + 1)
        base_order.append(239 + index)
    base_order.extend(range(19, 239))
    return policy_module.AdaptiveOrderPolicy(tuple(base_order), tuple(range(1, 239)))


def status0_receipt(
    policy: policy_module.AdaptiveOrderPolicy,
    sequence: int,
    *,
    conflicts: int | None = None,
    decisions: int | None = None,
    propagations: int | None = None,
) -> dict[str, object]:
    receipt: dict[str, object] = {
        "status": 0,
        "assumption_count": 238,
        "assumption_order_sha256": policy.order_sha256(sequence),
    }
    if conflicts is not None:
        receipt["delta_conflicts"] = conflicts
    if decisions is not None:
        receipt["delta_decisions"] = decisions
    if propagations is not None:
        receipt["delta_propagations"] = propagations
    return receipt


def terminal_receipt(
    policy: policy_module.AdaptiveOrderPolicy, sequence: int, status: int
) -> dict[str, object]:
    return {
        "status": status,
        "assumption_count": 238,
        "assumption_order_sha256": policy.order_sha256(sequence),
    }


class AdaptiveOrderPolicyTests(unittest.TestCase):
    def test_validation_rejects_malformed_inputs(self) -> None:
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy_module.AdaptiveOrderPolicy(tuple(range(1, 256)), (1, 2))
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy_module.AdaptiveOrderPolicy(
                tuple(list(range(1, 256)) + [255]),
                (1, 2),
            )
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy_module.AdaptiveOrderPolicy(tuple(range(1, 257)), ())
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy_module.AdaptiveOrderPolicy(tuple(range(1, 257)), (1, 1))
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy_module.AdaptiveOrderPolicy(tuple(range(1, 257)), (1, 257))
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy_module.AdaptiveOrderPolicy(tuple(range(1, 257)), (1, 2, 3))

    def test_static_boundaries_and_permutations_are_exact(self) -> None:
        policy = make_policy()
        base = tuple(range(1, 257))
        self.assertEqual(policy.order_for_sequence(0), base)
        self.assertEqual(policy.order_for_sequence(191), base)
        self.assertEqual(policy.order_for_sequence(192), base)
        self.assertEqual(policy.order_for_sequence(199), base)
        for sequence in (0, 191, 192, 199, 200, 208, 504, 511):
            order = policy.order_for_sequence(sequence)
            self.assertEqual(len(order), 256)
            self.assertEqual(set(order), set(range(1, 257)))
        self.assertNotEqual(policy.order_for_sequence(200)[:238], base[:238])
        self.assertNotEqual(policy.order_for_sequence(208)[:238], policy.order_for_sequence(200)[:238])

    def test_exact_base_bytes_hold_through_r199_with_interspersed_nonquery(self) -> None:
        policy = make_interspersed_policy()
        base_order = policy.order_for_sequence(0)
        base_bytes = policy.order_bytes(0)
        base_sha = hashlib.sha256(base_bytes).hexdigest()
        self.assertEqual(base_order, policy.order_for_sequence(192))
        self.assertEqual(base_order, policy.order_for_sequence(199))
        self.assertEqual(base_bytes, policy.order_bytes(192))
        self.assertEqual(base_bytes, policy.order_bytes(199))
        self.assertEqual(base_sha, policy.order_sha256(192))
        self.assertEqual(base_sha, policy.order_sha256(199))
        self.assertNotEqual(base_order, policy.order_for_sequence(200))

    def test_balanced_phase_and_alternating_pairs(self) -> None:
        policy = make_policy()
        phase0 = policy._phase_vectors[0]  # noqa: SLF001
        phase1 = policy._phase_vectors[1]  # noqa: SLF001
        self.assertEqual(phase0.count(1), 119)
        self.assertEqual(phase0.count(-1), 119)
        self.assertEqual(phase1.count(1), 119)
        self.assertEqual(phase1.count(-1), 119)

        query0_plus = policy.order_for_sequence(200)[:238]
        query0_minus = policy.order_for_sequence(208)[:238]
        query1_first = policy.order_for_sequence(216)[:238]

        phase0_plus = {
            variable
            for variable, phase in zip(policy._query_variables, phase0, strict=True)  # noqa: SLF001
            if phase == 1
        }
        phase0_minus = set(policy._query_variables) - phase0_plus  # noqa: SLF001
        phase1_minus = {
            variable
            for variable, phase in zip(policy._query_variables, phase1, strict=True)  # noqa: SLF001
            if phase == -1
        }

        self.assertEqual(set(query0_plus[:119]), phase0_plus)
        self.assertEqual(set(query0_minus[:119]), phase0_minus)
        self.assertEqual(set(query1_first[:119]), phase1_minus)

    def test_exact_median_contrast_and_carrier_update(self) -> None:
        policy = make_policy()
        for sequence in range(192):
            policy.ingest(sequence, {"status": 0})

        event: dict[str, object] | None = None
        for sequence in range(192, 200):
            event = policy.ingest(
                sequence,
                status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=20,
                    propagations=30,
                ),
            )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertTrue(event["block_complete"])
        self.assertEqual(event["block_kind"], "baseline")
        self.assertEqual(event["block_score"], "3/2")

        for sequence in range(200, 208):
            event = policy.ingest(
                sequence,
                status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=20,
                ),
            )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertTrue(event["block_complete"])
        self.assertFalse(event["pair_complete"])
        self.assertEqual(event["block_score"], "2/1")

        for sequence in range(208, 216):
            event = policy.ingest(
                sequence,
                status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=10,
                ),
            )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertTrue(event["pair_complete"])
        self.assertEqual(event["pair_plus_score"], "2/1")
        self.assertEqual(event["pair_minus_score"], "1/1")
        self.assertEqual(event["contrast"], "1/3")
        self.assertEqual(event["contrast_ppm"], 333333)
        self.assertEqual(event["completed_pairs"], 1)
        carriers = cast(list[int], policy.describe()["carriers"])
        expected = [
            phase * 333333 for phase in policy._phase_vectors[0]  # noqa: SLF001
        ]
        self.assertEqual(carriers, expected)

    def test_terminal_statuses_do_not_require_telemetry(self) -> None:
        policy = make_policy()
        for sequence in range(200):
            receipt = {"status": 0}
            if sequence >= 192:
                receipt = status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=10,
                )
            policy.ingest(sequence, receipt)
        event = policy.ingest(200, terminal_receipt(policy, 200, 10))
        self.assertEqual(event["terminal"], "public-key-recovery")
        self.assertEqual(policy.describe()["terminal_status"], 10)

    def test_no_history_growth_after_full_status0_horizon(self) -> None:
        policy = make_policy()
        for sequence in range(512):
            if sequence < 192:
                receipt = {"status": 0}
            elif sequence < 200:
                receipt = status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=20,
                    propagations=30,
                )
            elif sequence < 504:
                block = ((sequence - 200) // 8) % 2
                if block == 0:
                    receipt = status0_receipt(
                        policy,
                        sequence,
                        conflicts=10,
                        decisions=10,
                        propagations=20,
                    )
                else:
                    receipt = status0_receipt(
                        policy,
                        sequence,
                        conflicts=10,
                        decisions=10,
                        propagations=20,
                    )
            else:
                receipt = status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=10,
                )
            policy.ingest(sequence, receipt)
        state = policy.describe()
        self.assertEqual(state["next_sequence"], 512)
        self.assertEqual(state["completed_pairs"], 19)
        self.assertEqual(state["current_block_row_count"], 0)
        self.assertLessEqual(len(cast(list[str], state["failure_hashes"])), 8)
        self.assertEqual(len(cast(list[int], state["carriers"])), 238)

    def test_failure_ring_caps_at_eight_and_avoids_repeats(self) -> None:
        policy = make_policy()
        for value in range(10):
            policy._remember_failed_order_hash(f"{value:064x}")  # noqa: SLF001
        self.assertEqual(len(policy.failure_hashes), 8)
        self.assertEqual(policy.failure_hashes[0], f"{2:064x}")
        candidate = policy.order_sha256(200)
        policy._remember_failed_order_hash(candidate)  # noqa: SLF001
        rotated_order = policy.order_for_sequence(200)
        self.assertNotEqual(
            rotated_order[:238],
            policy._candidate_query_order(200),  # noqa: SLF001
        )
        self.assertNotIn(
            hashlib_sha256_order(rotated_order),
            set(policy.failure_hashes),
        )

    def test_deterministic_replay_and_describe(self) -> None:
        left = make_policy()
        right = make_policy()
        for sequence in range(216):
            if sequence < 192:
                receipt = {"status": 0}
            elif sequence < 200:
                receipt = status0_receipt(
                    left,
                    sequence,
                    conflicts=10,
                    decisions=20,
                    propagations=30,
                )
            elif sequence < 208:
                receipt = status0_receipt(
                    left,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=20,
                )
            else:
                receipt = status0_receipt(
                    left,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=10,
                )
            left_event = left.ingest(sequence, dict(receipt))
            right_event = right.ingest(sequence, dict(receipt))
            self.assertEqual(left_event, right_event)
        self.assertEqual(left.describe(), right.describe())

    def test_fail_closed_on_gap_and_malformed_receipts(self) -> None:
        policy = make_policy()
        policy.ingest(0, {"status": 0})
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            policy.ingest(2, {"status": 0})

        preselector_hash = make_interspersed_policy()
        for sequence in range(191):
            preselector_hash.ingest(sequence, {"status": 0, "assumption_order_sha256": "0" * 64})
        preselector_hash.ingest(191, {"status": 0, "assumption_order_sha256": "0" * 64})
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            preselector_hash.ingest(
                192,
                {
                    "status": 0,
                    "assumption_order_sha256": "0" * 64,
                    "assumption_count": 238,
                    "delta_conflicts": 10,
                    "delta_decisions": 10,
                    "delta_propagations": 10,
                },
            )

        malformed = make_policy()
        for sequence in range(192):
            malformed.ingest(sequence, {"status": 0})
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            malformed.ingest(192, status0_receipt(malformed, 192, conflicts=10))

        wrong_hash = make_policy()
        for sequence in range(200):
            receipt = {"status": 0}
            if sequence >= 192:
                receipt = status0_receipt(
                    wrong_hash,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=10,
                )
            wrong_hash.ingest(sequence, receipt)
        with self.assertRaises(policy_module.AdaptiveOrderPolicyError):
            wrong_hash.ingest(
                200,
                {
                    "status": 0,
                    "assumption_count": 238,
                    "assumption_order_sha256": "0" * 64,
                    "delta_conflicts": 10,
                    "delta_decisions": 10,
                    "delta_propagations": 10,
                },
            )

    def test_query_assumption_order_changes_and_exploit_uses_carriers(self) -> None:
        policy = make_policy()
        for sequence in range(216):
            if sequence < 192:
                receipt = {"status": 0}
            elif sequence < 200:
                receipt = status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=20,
                    propagations=30,
                )
            elif sequence < 208:
                receipt = status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=20,
                )
            else:
                receipt = status0_receipt(
                    policy,
                    sequence,
                    conflicts=10,
                    decisions=10,
                    propagations=10,
                )
            policy.ingest(sequence, receipt)

        query_200 = policy.order_for_sequence(200)[:238]
        query_208 = policy.order_for_sequence(208)[:238]
        query_504 = policy.order_for_sequence(504)[:238]
        self.assertNotEqual(query_200, tuple(range(1, 239)))
        self.assertNotEqual(query_208, query_200)
        positive_variables = [
            variable
            for variable, carrier in zip(
                policy._query_variables,
                cast(list[int], policy.describe()["carriers"]),
                strict=True,
            )  # noqa: SLF001
            if carrier > 0
        ]
        self.assertEqual(list(query_504[: len(positive_variables)]), positive_variables)


def hashlib_sha256_order(order: tuple[int, ...]) -> str:
    return hashlib.sha256(
        "".join(f"{variable}\n" for variable in order).encode("ascii")
    ).hexdigest()


if __name__ == "__main__":
    unittest.main()
