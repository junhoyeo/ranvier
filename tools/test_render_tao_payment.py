"""Offline formatting tests. All inputs below are synthetic, not execution evidence."""
import unittest

from render_tao_payment import render


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.tx = dict(status="success", provider_alpha_before_raw=5, provider_alpha_raw=22,
                       sponsor_before_rao=2**64-1, sponsor_after_rao=2**64-2, net_fee_rao=1,
                       gas_used=1, gas_unit_price_rao=2, storage_refund_rao=1)
        self.report = dict(version=1, chain_id=79, gas_type="0x1::tao_coin::TaoCoin",
                           execution_spec_id="11" * 32, fee_policy_id="22" * 32,
                           gas_metadata="0xa", gas_decimals=9, owner="0x1", agent="0x2",
                           provider="0x3", sponsor="0x4", alpha_type="0x1::fixture_alpha::Alpha",
                           alpha_decimals=2, transactions=[self.tx])

    def test_assets_and_payers_are_separate(self):
        text = render(self.report)
        for part in ["Gas payer (sponsor): 0x4", "Transaction sender: 0x2", "0.17 Alpha (17 raw)",
                     "1 rao (0.000000001 test TAO)", "18446744073709551615 -> 18446744073709551614 rao"]:
            self.assertIn(part, text)
        self.tx.update(status="kept_abort", provider_alpha_raw=5)
        self.assertIn("0.00 Alpha (0 raw)", render(self.report))

    def test_excess_storage_refund_is_a_credit(self):
        self.tx.update(sponsor_before_rao=0, sponsor_after_rao=1, net_fee_rao=-1, storage_refund_rao=3)
        self.assertIn("Net gas refund: 1 rao (0.000000001 test TAO)", render(self.report))

    def test_does_not_relabel_legacy_or_accept_inconsistent_charges(self):
        self.report["gas_type"] = "0x1::aptos_coin::AptosCoin"
        with self.assertRaises(ValueError):
            render(self.report)
        self.report["gas_type"] = "0x1::tao_coin::TaoCoin"
        self.tx["net_fee_rao"] = 0
        with self.assertRaises(ValueError):
            render(self.report)
