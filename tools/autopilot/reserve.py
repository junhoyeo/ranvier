# SPDX-License-Identifier: AGPL-3.0-or-later
"""One fixed-supply Anvil reserve for a private, single-owner Move vault."""

import json
from pathlib import Path
import re

from engine import ROOT, require
from policy import anvil_client, run
from proof_worker import atomic_json

TOKEN_IN = 20_000_000_000
TOKEN_OUT = 6_000_000
LIQUIDITY = 30_000_000
ZERO = "0x" + "00" * 32
PROVER = ROOT / "target/autopilot-execution"


class Reserve:
    def __init__(self, data: Path, rpc: str, runner=None, elf=None):
        self.rpc = rpc
        self.path = data / "anvil-execution.json"
        self.started = data / "reserve-deploying.json"
        self.sender, self.call, self.send, self.deploy = anvil_client(rpc)
        self.key = run(
            runner or PROVER / "autopilot-execution", "--vkey", elf or PROVER / "ranvier-autopilot-execution"
        )
        require(re.fullmatch(r"0x[0-9a-f]{64}", self.key), "Invalid VM execution key")

    def _create(self, state):
        require(not self.started.exists(), "Interrupted reserve deployment: reconcile before resuming")
        require(
            state["usdc"] == TOKEN_IN
            and state["btc"] == TOKEN_OUT
            and not state["used"]
            and not state["actionNonce"],
            "Use a fresh vault to fund an execution reserve",
        )
        owner = state["owner"]
        accounts = json.loads(run("cast", "rpc", "--rpc-url", self.rpc, "eth_accounts"))
        maker = next(a.lower() for a in accounts if a.lower() not in (owner, self.sender.lower()))
        require(self.sender.lower() != owner, "Use a wallet separate from the chain operator")
        atomic_json(self.started, {"instance": state["instance"], "owner": owner, "rpc": self.rpc})

        def create(name, signature, *values):
            encoded = run("cast", "abi-encode", "params(" + signature + ")", *map(str, values))
            return self.deploy(name, name, encoded[2:]).lower()

        verifier = self.deploy("SP1VerifierGroth16", "SP1Verifier")
        market = create(
            "AutopilotExecution",
            "address,bytes32,bytes32,bytes32,address,uint8,bytes32,uint64,uint64,uint64,uint64",
            verifier,
            self.key,
            state["vault"],
            state["agent"],
            owner,
            4,
            ZERO,
            TOKEN_IN,
            TOKEN_OUT,
            0,
            0,
        )
        usdc, btc = [create("AutopilotTestToken", "address,address,uint8", owner, maker, d) for d in (6, 8)]
        reserve = create(
            "AutopilotReserve", "address,address,address,address,uint256", market, usdc, btc, maker, LIQUIDITY
        )
        self.send(market, "bindReserve(address)", reserve)
        self.send(btc, "approve(address,uint256)", reserve, str(LIQUIDITY), account=maker)
        self.send(reserve, "fundMaker()", account=maker)
        # Pay only for the owner's local test transactions. Never sign for them.
        self.send(owner, "--value", "0.1ether")
        atomic_json(
            self.path,
            dict(
                instance=state["instance"],
                rpc=self.rpc,
                market=market,
                verifier=verifier,
                reserve=reserve,
                maker=maker,
                usdc=usdc,
                btc=btc,
            ),
        )
        self.started.unlink()

    def state(self, state, *, provision=False):
        if not state["owner"]:
            return {"chainId": 31337, "stage": "awaiting-mandate"}
        if not self.path.exists():
            if not provision:
                return {"chainId": 31337, "stage": "deploying"}
            self._create(state)
        cfg = json.loads(self.path.read_text())
        require(
            cfg["rpc"] == self.rpc and cfg["instance"] == state["instance"] and cfg.get("reserve"),
            "Wrong reserve deployment",
        )
        market, reserve = cfg["market"], cfg["reserve"]
        for method, value in (
            ("owner()(address)", state["owner"]),
            ("vaultId()(bytes32)", state["vault"]),
            ("agent()(bytes32)", state["agent"]),
            ("programKey()(bytes32)", self.key),
            ("reserve()(address)", reserve),
        ):
            require(self.call(market, method) == value, "Reserve identity mismatch")

        def flag(addr, field):
            return self.call(addr, field + "()(bool)") == "true"

        def allowed(token, amount):
            return (
                int(self.call(token, "allowance(address,address)(uint256)", state["owner"], reserve), 0)
                == amount
            )

        frozen = flag(market, "frozen")
        funded = flag(reserve, "ownerFunded")
        maker = flag(reserve, "makerFunded")
        exited = flag(reserve, "ownerExited")
        settled = {name: int(self.call(market, name + "()(uint64)"), 0) for name in ("usdc", "btc")}
        approved_usdc = allowed(cfg["usdc"], TOKEN_IN)
        approved_btc = allowed(cfg["btc"], TOKEN_OUT)
        stage = "active"
        if frozen:
            stage = "closed" if exited or not funded else "withdraw"
        elif not maker:
            stage = "unavailable"
        elif not funded:
            stage = "approveUsdc" if not approved_usdc else "approveBtc" if not approved_btc else "deposit"
        return dict(
            chainId=31337,
            stage=stage,
            execution=market,
            reserve=reserve,
            maker=cfg["maker"],
            usdc=cfg["usdc"],
            btc=cfg["btc"],
            frozen=frozen,
            ownerFunded=funded,
            makerFunded=maker,
            ownerExited=exited,
            balances=settled,
            pending=any(state[k] != settled[k] for k in ("usdc", "btc")),
        )

    def require_active(self, state):
        status = self.state(state)
        require(status["stage"] == "active", "An active, funded Anvil reserve is required")
        require(not status["pending"], "Wait for the previous trade to settle")
