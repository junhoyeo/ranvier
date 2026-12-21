# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wallet and oracle boundaries independent of a local VM or proof artifact."""

import copy
import importlib.util
import unittest

if importlib.util.find_spec("eth_account") is None:
    raise unittest.SkipTest("Use the pinned eth-account environment")

from eth_account import Account
from native_policy import (
    Invalid,
    mandate,
    signed_request,
    test_reports as reports,
    verified_reports,
    withdrawal,
)


class NativeAuthority(unittest.TestCase):
    def test_signatures_bind_terms_instance_and_replay_window(self):
        a = Account.create()
        s = dict(
            owner=a.address.lower(),
            instance="0x" + "11" * 32,
            agent="0x" + "22" * 32,
            nonce=1,
            withdrawNonce=2,
            usdc=500_000000,
            btc=21,
        )
        terms = dict(owner=s["owner"], budget=300, cap=50, daily=150, slippageBps=20, action="Grant")
        for typed, exit_ in [
            (mandate(s, terms, 200, 100), False),
            (withdrawal(s, dict(usdc=20, btc=17), 200, 100), True),
        ]:
            body = dict(
                typedData=typed, signature="0x" + a.sign_typed_data(full_message=typed).signature.hex()
            )
            self.assertEqual(signed_request(s, body, 199, withdraw=exit_)["nonce"], 2 if exit_ else 1)
            for field in ("salt", "chainId", "owner", "nonce", "expiresAt", "usdc" if exit_ else "dailyUSDC"):
                changed = copy.deepcopy(body)
                data = changed["typedData"]["domain" if field in ("salt", "chainId") else "message"]
                data[field] = (
                    data[field] + 1
                    if type(data[field]) is int
                    else data[field][:-2] + "99"
                    if data[field][-2:] != "99"
                    else data[field][:-2] + "11"
                )
                with self.subTest(field=field), self.assertRaises(Invalid):
                    signed_request(s, changed, 100, withdraw=exit_)
            with self.assertRaises(Invalid):
                signed_request(s, body, 200, withdraw=exit_)

    def test_quorum_excludes_old_future_repeated_and_divergent_votes(self):
        voters = [Account.create() for _ in range(3)]
        who = [w.address.lower() for w in voters]
        instance = "0x" + "55" * 32

        def quote(at=100, prices=(79999, 80001), signers=voters):
            votes = [reports([a.key], instance, 4, at, p) for a, p in zip(signers, prices)]
            return dict(
                round=4, observed=at, prices=list(prices), signatures=[v["signatures"][0] for v in votes]
            )

        self.assertEqual(verified_reports(quote(), instance, who, 3, 160), 80000)
        for sample in (
            quote(99),
            quote(161),
            quote(prices=(80000,)),
            quote(prices=(80000, 80801)),
            quote(signers=[voters[0]] * 2),
        ):
            with self.assertRaises(Invalid):
                verified_reports(sample, instance, who, 3, 160)
