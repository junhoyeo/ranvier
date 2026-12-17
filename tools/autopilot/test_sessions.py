# SPDX-License-Identifier: AGPL-3.0-or-later
"""EIP-712 sign-in lifecycle tests with an ephemeral ethers wallet."""

import json
import subprocess
import unittest

from engine import Invalid, ROOT
from sessions import Sessions

SIGN = """
import { Wallet } from 'ethers';
const input = JSON.parse(await new Response(process.stdin).text());
const wallet = new Wallet('0x' + '0'.repeat(63) + '1');
const types = { ...input.types };
delete types.EIP712Domain;
process.stdout.write(await wallet.signTypedData(input.domain, types, input.message));
"""
OWNER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"


def signature(challenge):
    return subprocess.check_output(
        ["node", "--input-type=module", "-e", SIGN],
        input=json.dumps(challenge["typedData"]),
        cwd=ROOT / "examples/typed-actions",
        text=True,
    )


class SessionsTest(unittest.TestCase):
    def setUp(self):
        self.clock = 1_700_000_000
        self.sessions = Sessions("https://app.example", "ranvier.example", now=lambda: self.clock)

    def test_authentication_is_single_use_and_owner_bound(self):
        challenge = self.sessions.challenge("0x" + OWNER[2:].upper())
        typed = challenge["typedData"]
        self.assertEqual(typed["primaryType"], "SignIn")
        self.assertEqual(typed["domain"], {"name": "Ranvier Sign In", "version": "1", "chainId": 1})
        self.assertIn("EIP712Domain", typed["types"])
        self.assertEqual(
            [item["name"] for item in typed["types"]["SignIn"]],
            ["owner", "origin", "audience", "nonce", "issuedAt", "expiresAt"],
        )
        response = self.sessions.authenticate(OWNER, typed["message"]["nonce"], signature(challenge))
        self.assertRegex(response["token"], r"^[a-f0-9]{64}$")
        self.assertEqual(self.sessions.owner(response["token"]), OWNER)
        with self.assertRaises(Invalid):
            self.sessions.authenticate(OWNER, typed["message"]["nonce"], signature(challenge))
        self.sessions.logout(response["token"])
        with self.assertRaises(Invalid):
            self.sessions.owner(response["token"])

    def test_domain_owner_and_expiry_rejections(self):
        challenge = self.sessions.challenge(OWNER)
        altered = {"typedData": dict(challenge["typedData"])}
        altered["typedData"]["domain"] = dict(challenge["typedData"]["domain"], name="Other")
        bad_signature = signature(altered)
        with self.assertRaises(Invalid):
            self.sessions.authenticate(OWNER, challenge["typedData"]["message"]["nonce"], bad_signature)
        challenge = self.sessions.challenge(OWNER)
        with self.assertRaises(Invalid):
            self.sessions.authenticate(
                "0x0000000000000000000000000000000000000001",
                challenge["typedData"]["message"]["nonce"],
                signature(challenge),
            )
        challenge = self.sessions.challenge(OWNER)
        self.clock += 301
        with self.assertRaises(Invalid):
            self.sessions.authenticate(
                OWNER, challenge["typedData"]["message"]["nonce"], signature(challenge)
            )

    def test_session_expiry_and_invalid_inputs(self):
        challenge = self.sessions.challenge(OWNER)
        session = self.sessions.authenticate(
            OWNER, challenge["typedData"]["message"]["nonce"], signature(challenge)
        )
        self.clock += 1801
        with self.assertRaises(Invalid):
            self.sessions.owner(session["token"])
        for value in ("", "0x1", "not-address"):
            with self.assertRaises(Invalid):
                self.sessions.challenge(value)


if __name__ == "__main__":
    unittest.main()
