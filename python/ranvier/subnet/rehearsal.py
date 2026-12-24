"""Rehearse the whole subnet on a local Bittensor chain: real registrations, weights and pay, but no GPUs.

    docker run -d -p 127.0.0.1:9944:9944 ghcr.io/raofoundation/subtensor-localnet:testnet False
    python -m ranvier.subnet.rehearsal --chain ws://127.0.0.1:9944

Miners A, B and C work at speeds 1 : 2 : 4. "copier" hands in other miners' proofs, "late" is too slow for the deadline.
Two validators replay the board's log, check every proof and set weights. One of them is the subnet owner's hotkey: it
collects the owner's cut as stake, and while the holder of most of the stake sets no weights, the chain pays nobody.

The proofs are stand-ins, so this refuses any chain that is not on this machine. `False` gives the chain real 12-second
blocks.
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlparse

from bittensor import calls
from bittensor._generated.storage import SubtensorModule as st
from bittensor.intents import AddStake, BurnedRegister, RegisterSubnet, StartCall
from bittensor.sp_core import Keypair

from . import beacon
from .board import Board, Server
from .chain import Chain
from .client import Client
from .ledger import FILES, Ledger, Rules, nonce_value
from .miner import Miner
from .proofs import Checker, pretend, pretended
from .simulate import statement
from .validator import Validator

SPEEDS = {"A": 1, "B": 2, "C": 4}
MINERS, VALIDATORS = [*SPEEDS, "copier", "late"], ["owner", "second"]


def keys(name: str) -> SimpleNamespace:
    """A wallet made of the chain's development keys. The chain burns what a subnet owner would earn as a miner, so the
    miners belong to somebody else."""
    account = {"owner": "//Alice", "second": "//Charlie"}.get(name, "//Bob")
    coldkey, hotkey = (Keypair.create_from_uri(uri) for uri in (account, f"//Ranvier//{name}"))
    return SimpleNamespace(coldkey=coldkey, coldkeypub=coldkey, hotkey=hotkey, hotkeypub=hotkey)


def open_subnet(network: str, blocks: int, say) -> Chain:
    """Create a subnet with an epoch of `blocks`, register everybody and give the validators stake."""
    chain = Chain(network, 0)

    def subnets():
        return {int(netuid) for netuid, _ in chain.wait(chain.client.query_map(st.NetworksAdded))}

    before, owner = subnets(), keys("owner")
    chain.execute(RegisterSubnet(), owner)
    [chain.netuid] = subnets() - before
    chain.execute(StartCall(netuid=chain.netuid), owner)
    # Only the administrator may set an epoch this short, and on a development chain that is //Alice.
    admin = calls.AdminUtils
    for call in (admin.sudo_set_tempo(chain.netuid, blocks), admin.sudo_set_weights_set_rate_limit(chain.netuid, 0)):
        call = chain.wait(chain.client.compose(call))
        chain.wait(chain.client.submit_call(calls.Sudo.sudo(call), owner)).raise_for_failure()
    say(
        "subnet",
        netuid=chain.netuid,
        spec=chain.wait(chain.client.spec_version()),
        tempo=chain.query(st.Tempo, chain.netuid),
    )
    for name in [*MINERS, "second"]:  # the owner is registered already
        chain.execute(BurnedRegister(netuid=chain.netuid), keys(name))
        say("registered", name=name)
    for name in VALIDATORS:
        hotkey = keys(name).hotkey.ss58_address
        chain.execute(AddStake(hotkey_ss58=hotkey, netuid=chain.netuid, amount_tao=10), keys(name))
    say("staked")
    return chain


def pretend_prover(seconds: float):
    """Takes as long as a GPU of that speed would, then hands in a stand-in."""

    def prove(folder, task, stop):
        stop.wait(seconds)
        return pretend((folder / "statement").read_bytes(), nonce_value(task["nonce"]))

    return prove


def copying_prover(board: Client):
    """Has no GPU. Waits for somebody else's proof of the same batch and hands that in."""

    def prove(folder, task, stop):
        while not stop.wait(3):
            proof = board.proof(task["job"])
            if proof:
                return proof
        raise RuntimeError("nothing to copy")

    return prove


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--chain", default="ws://127.0.0.1:9944")
    parser.add_argument("--epochs", type=int, default=6)
    parser.add_argument("--blocks", type=int, default=20, help="length of an epoch in blocks")
    parser.add_argument("--out", type=Path, help="write the log and the result here")
    args = parser.parse_args()
    if urlparse(args.chain).hostname not in ("127.0.0.1", "localhost", "::1"):
        parser.error("stand-in proofs are only for a chain on this machine")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    started, folder = time.time(), args.out or Path(tempfile.mkdtemp(prefix="ranvier-subnet-"))
    folder.mkdir(parents=True, exist_ok=True)

    def say(what, **more):
        print(json.dumps(dict(at=round(time.time() - started), what=what, **more)), flush=True)

    chain = open_subnet(args.chain, args.blocks, say)
    # The real rules with everything shorter: C needs 1/40 of an epoch for a proof, A needs 4/40, the deadline is 6/40.
    epoch = args.blocks * 12
    unit = epoch / 40
    rules = Rules(epoch=epoch, grace=unit, speed=int(Rules().work(10) / (5 * unit)))
    names = {keys(name).hotkey.ss58_address: name for name in [*MINERS, *VALIDATORS]}
    app, signer = Keypair.create_from_uri("//Ranvier//app"), keys("owner").hotkey
    ledger = Ledger(rules, Checker(pretended), beacon.randomness)
    server = Server(Board(ledger, folder / "board"), signer, chain.members, apps=[app.ss58_address]).start()
    stopping, threads = threading.Event(), []

    def start(target, *arguments):
        threads.append(threading.Thread(target=target, args=arguments, daemon=True))
        threads[-1].start()

    class Rehearsing(Miner):
        """Also keeps the statement, which a real prover works out by running the batch."""

        def _work(self, task, stop):
            (self.folder / task["job"]).mkdir(exist_ok=True)
            (self.folder / task["job"] / "statement").write_bytes(ledger.jobs[task["job"]].statement)
            super()._work(task, stop)

    for name in MINERS:
        client = Client(server.url, signer.ss58_address, keys(name).hotkey)
        if name == "copier":
            prove = copying_prover(client)
        else:
            prove = pretend_prover(4 * unit / SPEEDS[name] if name in SPEEDS else 8 * unit)
        start(Rehearsing(client, prove, folder / name).run, stopping)
    judges = []
    for name in VALIDATORS:
        # Each has its own connection, its own copy of the rules and its own look at the randomness.
        judges.append(Validator(Client(server.url, signer.ss58_address), rules, Checker(pretended)))
        start(judges[-1].run, Chain(args.chain, chain.netuid), keys(name), stopping, 5)

    def neurons():
        graph = chain.wait(chain.client.subnets.metagraph(chain.netuid))
        return {names[neuron.hotkey]: neuron for neuron in graph.neurons if neuron.hotkey in names}

    def incentive():
        return {name: round(neuron.incentive, 3) for name, neuron in neurons().items() if neuron.incentive}

    def scores():
        """Of the last whole epoch. The chain applies them one epoch later, when it can decrypt the weights."""
        return {names[h]: round(share, 3) for h, share in ledger.scores(judges[0].last_epoch(time.time())).items()}

    customer = Client(server.url, signer.ss58_address, app)
    posted, stop_at = [], time.time() + args.epochs * epoch
    while time.time() < stop_at:
        tag = f"batch {len(posted)}"
        posted.append(customer.post(statement(tag), {name: f"{name} of {tag}".encode() for name in FILES}))
        time.sleep(4 * unit)
        if len(posted) % 10 == 0:
            say("running", batches=len(posted), events=ledger.n, scores=scores(), incentive_on_chain=incentive())
    stopping.set()
    for thread in threads:
        thread.join(timeout=120)
    for judge in judges:
        judge.follow(time.time())  # up to the last event
    server.stop()

    jobs = [ledger.jobs[job] for job in posted]
    done = {
        name: [task.done is not None for task in ledger.tasks.get(h, ()) if task.cancelled is None]
        for h, name in names.items()
    }
    result = dict(
        netuid=chain.netuid,
        validators_broken=[judge.broken for judge in judges],
        validators_agree=len({judge.ledger.head for judge in judges} | {ledger.head}) == 1,
        scores=scores(),
        incentive_on_chain=incentive(),
        earned_on_chain={name: str(neuron.alpha_stake) for name, neuron in neurons().items() if name in MINERS},
        tasks={name: f"{sum(done[name])} of {len(done[name])}" for name in MINERS},
        batches=len(posted),
        batches_proved=sum(job.proven is not None for job in jobs),
        seconds_to_proof=sorted(round(job.proven - job.posted) for job in jobs if job.proven is not None),
        unit_seconds=unit,
        events=ledger.n,
    )
    (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    say("result", folder=str(folder), **result)


if __name__ == "__main__":
    main()
