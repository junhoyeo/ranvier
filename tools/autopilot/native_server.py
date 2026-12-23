# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serve one local shared Move market through origin-bound authenticated wallets."""

import argparse
from functools import partial
import os
from pathlib import Path
import signal
import threading

from engine import NATIVE, require
from native_engine import MAKER, MAX_WAITING, PACKAGES, SEED, Market
from server import app_origin, serve
from sessions import Sessions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=NATIVE)
    parser.add_argument("--packages", type=Path, default=PACKAGES)
    parser.add_argument("--port", type=int, default=29817)
    parser.add_argument("--wallet-origin", type=app_origin, default="http://127.0.0.1:4321")
    parser.add_argument("--capacity", type=int, default=8)
    parser.add_argument("--allow-wallet", action="append", default=[])
    parser.add_argument("--reporter", action="append", default=[])
    parser.add_argument("--prices", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--rpc", help="Loopback Anvil 31337 only")
    group.add_argument("--chain", type=Path, help="Supervised local Subtensor 42 directory")
    parser.add_argument(
        "--deploy", action="store_true", help="Deploy a fresh, test-only escrow for this genesis"
    )
    proofs = parser.add_mutually_exclusive_group()
    proofs.add_argument(
        "--prove", action="store_true", help="Prove sealed windows and submit them to the bound test escrow"
    )
    proofs.add_argument(
        "--await-proofs",
        action="store_true",
        help="Settle with proofs that another program puts into the batch folders, such as the subnet's app",
    )
    parser.add_argument(
        "--window", type=int, default=60, help="Seconds to collect actions before anchoring a batch"
    )
    args = parser.parse_args()
    os.umask(0o077)
    funded = bool(args.rpc or args.chain)
    maker = MAKER
    if (args.deploy or args.prove or args.await_proofs) and not funded:
        parser.error("Select one test settlement network")
    if not 1 <= args.window <= 480:
        parser.error("Window must be 1..480 seconds")
    if funded:
        from native_escrow import ALITH, Escrow, deploy

        maker = ALITH.address.lower() if args.chain else "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        if not args.allow_wallet:
            parser.error("Use --allow-wallet for each test owner before deploying")
    data = args.data.resolve()
    market = Market(
        data,
        args.binary,
        args.packages,
        capacity=args.capacity,
        maker=maker,
        owners=args.allow_wallet,
        escrow=funded,
        reporter_addresses=args.reporter,
        prices=args.prices,
    )
    stopping = threading.Event()
    threads = []

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    try:
        if funded:
            from native_worker import await_proof, program_key, publishing, serve_worker

            key = program_key()
            if args.deploy and not (data / "native-escrow.json").exists():
                with publishing(args.chain):
                    deploy(
                        data,
                        rpc=args.rpc,
                        chain=args.chain,
                        instance=market.instance,
                        genesis_root=market.config["genesisRoot"],
                        genesis_version=market.config["genesisVersion"],
                        program_key=key,
                        maker=maker,
                        owners=list(market.allow),
                        seed_usdc=SEED[0],
                        seed_btc=SEED[1],
                    )
            escrow = Escrow(data, rpc=args.rpc, chain=args.chain)
            require(escrow.info["programKey"] == key, "Deployment program key mismatch")
            market.attach(escrow)
            if args.prove or args.await_proofs:
                elsewhere = dict(prove=await_proof, parallel=MAX_WAITING, waiting=MAX_WAITING)
                worker = partial(serve_worker, **elsewhere) if args.await_proofs else serve_worker
                threads.append(
                    threading.Thread(target=worker, args=(market, stopping, args.window), daemon=True)
                )
        audience = f"http://127.0.0.1:{args.port}"
        sessions = Sessions(args.wallet_origin, audience)
        with serve(market, args.port, {args.wallet_origin}, args.wallet_origin, sessions=sessions) as api:
            threads.append(threading.Thread(target=market.schedule, args=(stopping,), daemon=True))
            for thread in threads:
                thread.start()
            print(
                f"Native Market ({market.mode} test assets): {args.wallet_origin}/app/?wallet&native · {audience}",
                flush=True,
            )
            api.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stopping.set()
        for thread in threads:
            if thread.is_alive():
                thread.join()
        market.close()


if __name__ == "__main__":
    main()
