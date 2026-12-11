"""Unit tests for micro-USD Pay-Per-Event (PPE) BillingLedger."""

from __future__ import annotations

import math
import unittest

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_API_QUERY,
    EVENT_PROFILE_EMITTED,
    BillingLedger,
    get_pricing_plan_dict,
    normalize_budget_micro_usd,
)


class BillingLedgerTests(unittest.TestCase):
    def test_infinite_and_nan_budgets_stay_unlimited(self) -> None:
        self.assertIsNone(normalize_budget_micro_usd(None))
        self.assertIsNone(normalize_budget_micro_usd(float("inf")))
        self.assertIsNone(normalize_budget_micro_usd(float("nan")))

        ledger = BillingLedger(max_budget_usd=float("inf"))
        self.assertTrue(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))
        self.assertTrue(ledger.charge(EVENT_API_QUERY, 10))
        self.assertTrue(ledger.charge(EVENT_PROFILE_EMITTED, 5))
        self.assertEqual(ledger.total_micro_usd, 5000 + 40000 + 25000)
        self.assertEqual(ledger.total_usd, 0.07)
        self.assertFalse(ledger.budget_stopped)

    def test_finite_budget_soft_stops_cleanly(self) -> None:
        ledger = BillingLedger(max_budget_usd=0.014)
        self.assertFalse(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))      # $0.005
        self.assertTrue(ledger.charge(EVENT_API_QUERY, 2))        # +$0.008 = $0.013
        self.assertFalse(ledger.charge(EVENT_PROFILE_EMITTED, 1)) # +$0.005 would exceed $0.014
        self.assertTrue(ledger.budget_stopped)
        self.assertEqual(ledger.total_usd, 0.013)
        self.assertEqual(ledger.remaining_micro_usd(), 1000)

    def test_pricing_plan_matches_constants(self) -> None:
        plan = get_pricing_plan_dict()
        self.assertEqual(plan["pricingModel"], "PAY_PER_EVENT")
        events = {e["eventName"]: e["priceMicroUsd"] for e in plan["events"]}
        self.assertEqual(events[EVENT_ACTOR_START], 5000)
        self.assertEqual(events[EVENT_API_QUERY], 4000)
        self.assertEqual(events[EVENT_PROFILE_EMITTED], 5000)
        self.assertTrue(math.isfinite(plan["events"][0]["priceUsd"]))


if __name__ == "__main__":
    unittest.main()
