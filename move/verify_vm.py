#!/usr/bin/env python3
"""Execute build/agent_pay.mv on Aptos CLI 7.11.1 local genesis; retain raw evidence.

First run `aptos move compile-script --package-dir move --output-file move/build/agent_pay.mv`.
No REST endpoint, faucet, CLI profile, or existing signing key is needed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


COIN = "0x1::aptos_coin::AptosCoin"
MODULE = "0xa11ce::payment_vault"
SUPPLY_KEY = "resource_group::0xa::0x1::object::ObjectGroup"
PUBLISHER = "0x" + f"{0xa11ce:064x}"


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def digest(blob):
    return hashlib.sha3_256(blob).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def install_publisher(session, auth_key):
    # The production bytecode embeds 0xa11ce, not a generated key's address.
    # Provision *only* its local genesis Account with that key. Copy the pinned
    # genesis 0x2 Account layout, rebinding the auth key and both event GUIDs.
    delta_path = session / "delta.json"
    delta = read(delta_path)
    template = delta["resource::0x2::0x1::account::Account"]
    prefix, handles, second, end = template.split(f"{2:064x}")
    check(prefix == "00930120" and end == "0000", "unexpected genesis Account encoding")
    key = f"resource::{PUBLISHER}::0x1::account::Account"
    check(key not in delta and read(session / "config.json") == {"base": "Empty", "ops": 0},
          "publisher provisioning requires fresh local genesis")
    delta[key] = prefix + auth_key[2:] + handles + PUBLISHER[2:] + second + PUBLISHER[2:] + end
    write(delta_path, delta)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aptos", default="aptos")
    parser.add_argument("--package", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--evidence", type=Path, help="new directory; defaults to a retained temporary directory")
    parser.add_argument("--skip-fetch-latest-git-deps", action="store_true", help="use an existing pinned dependency cache")
    parser.add_argument("--require-disjoint", action="store_true", help="fail when any raw key is shared")
    args = parser.parse_args()
    aptos = shutil.which(args.aptos)
    if not aptos:
        parser.error("aptos CLI not found")
    package = args.package.resolve()
    script = package / "build/agent_pay.mv"
    script_hash = digest(script.read_bytes())
    out = args.evidence.resolve() if args.evidence else Path(tempfile.mkdtemp(prefix="ranvier-vm-"))
    if args.evidence:
        out.mkdir(parents=True, exist_ok=False)
    print(f"Evidence: {out}", flush=True)
    session = out / "setup"
    signers = {}
    report = {"script_sha3_256": script_hash, "transactions": {}, "payments": {}, "rejections": {}}

    def cli(*argv):
        cmd = [aptos, *map(str, argv)]
        p = subprocess.run(cmd, cwd=out, capture_output=True, text=True)
        with (out / "commands.log").open("a") as log:
            log.write(f"$ {shlex.join(cmd)}\n{p.stdout}{p.stderr}[exit {p.returncode}]\n")
        if p.returncode:
            raise RuntimeError(f"{shlex.join(cmd)}: {p.stderr} {p.stdout}")
        return p.stdout

    def tx(label, account, *argv, abort=None):
        idx = read(session / "config.json")["ops"]
        keyfile, sender = signers[account]
        output = cli("move", *argv, "--session", session, "--private-key-file", keyfile,
                     "--sender-account", sender)
        # `publish` prefixes the JSON with the package size.
        result = json.loads(output[output.index("{"):])["Result"]
        directory, = (p for p in session.iterdir() if p.name.startswith(f"[{idx}] execute "))
        status = read(directory / "summary.json")["execute_transaction"]["status"]
        if abort is None:
            check(status == {"Keep": "Success"} and result.get("success"), f"{label}: {status}")
        else:
            detail = status.get("Keep", {}).get("MoveAbort", {}) if isinstance(status.get("Keep"), dict) else {}
            check(detail.get("code") == abort and detail.get("location", {}).get("Module") ==
                  {"address": PUBLISHER[2:], "name": "payment_vault"}, f"{label}: {status}")
        report["transactions"][label] = {**result, "artifacts": str(directory.relative_to(out))}
        return directory

    def entry(label, account, function, *values):
        return tx(label, account, "run", "--function-id", f"{MODULE}::{function}", "--type-args", COIN,
                  *(["--args", *values] if values else []))

    def view(function, *values):
        return json.loads(cli("move", "view", "--session", session, "--function-id", function,
                              "--type-args", COIN, "--args", *values))["Result"][0]

    def addr(role):
        return "address:" + signers[role][1]

    def pay(label, lane, *, signer=None, grant=1, nonce=1, recipient=None, amount=120, abort=None):
        return tx(label, signer or f"agent_{lane}", "run-script", "--compiled-script-path", script,
                  "--args", addr(f"owner_{lane}"), f"u64:{grant}", f"u64:{nonce}",
                  recipient or addr(f"recipient_{lane}"), f"u64:{amount}", "hex:abcd", abort=abort)

    def policy_state():
        owner, agent = addr("owner_a"), addr("agent_a")
        return {
            "custody": view(f"{MODULE}::vault_balance", owner),
            "budget_remaining": view(f"{MODULE}::capability_budget_remaining", owner, agent),
            "capability_exists": view(f"{MODULE}::capability_exists", owner, agent),
            "nonce_1_used": view(f"{MODULE}::is_nonce_used", owner, agent, "u64:1"),
            "nonce_2_used": view(f"{MODULE}::is_nonce_used", owner, agent, "u64:2"),
            "receipt_count": view(f"{MODULE}::receipts_issued", owner),
            "recipient_balance": view("0x1::coin::balance", addr("recipient_a")),
        }

    def supply(writes):
        return writes[SUPPLY_KEY]["modify"]["data"]["0x1::fungible_asset::ConcurrentSupply"]["current"]["value"]

    version = cli("--version").strip()
    check(version == "aptos 7.11.1", f"unexpected CLI version: {version}")
    report["cli_version"] = version
    with tempfile.TemporaryDirectory(prefix="ranvier-local-keys-") as keydir:
        for role in ("publisher", "owner_a", "agent_a", "recipient_a", "owner_b", "agent_b", "recipient_b"):
            key = Path(keydir) / role
            cli("key", "generate", "--output-file", key)
            public = bytes.fromhex(key.with_suffix(".pub").read_text().strip().removeprefix("0x"))
            signers[role] = (key, "0x" + digest(public + b"\x00"))
        cli("move", "sim", "init", "--path", session)
        install_publisher(session, signers["publisher"][1])
        signers["publisher"] = (signers["publisher"][0], PUBLISHER)
        cli("move", "sim", "fund", "--session", session, "--account", PUBLISHER, "--amount", "1000000000")
        # Publish an unmodified copy. Verify that the generated script supplied
        # by the user matches the compilation used for this publication.
        local = out / "package"
        local.mkdir()
        shutil.copy2(package / "Move.toml", local)
        for sub in ("sources", "scripts"):
            shutil.copytree(package / sub, local / sub)
        tx("publish", "publisher", "publish", "--package-dir", local,
           *(["--skip-fetch-latest-git-deps"] if args.skip_fetch_latest_git_deps else []))
        built = local / "build/Ranvier/bytecode_scripts/agent_pay.mv"
        check(built.read_bytes() == script.read_bytes(), "build/agent_pay.mv is stale; recompile it")
        # Real transfers create complete primary stores (sim fund alone does not).
        for lane in ("a", "b"):
            owner, agent, recipient = (f"{role}_{lane}" for role in ("owner", "agent", "recipient"))
            for role in (owner, agent, recipient):
                tx(f"seed_{role}", "publisher", "run", "--function-id", "0x1::aptos_account::transfer",
                   "--args", addr(role), "u64:10000000")
            entry(f"create_{lane}", owner, "create_vault")
            funded = entry(f"fund_{lane}", owner, "fund_vault", "u64:1000")
            last = entry(f"issue_{lane}", owner, "issue_capability", addr(agent), "u64:300", "u64:2000",
                         "u64:0", "u64:100", "address:" + json.dumps([signers[recipient][1]]))
        info = json.loads(cli("move", "sim", "view-resource", "--session", session, "--account", "0x1",
                              "--resource", f"0x1::coin::CoinInfo<{COIN}>"))["Result"]
        agg = info["supply"]["vec"][0]["aggregator"]["vec"][0]
        legacy_key = f"table_item::0x{int(agg['handle'], 16):064x}::{int(agg['key'], 16):064x}"

        def legacy_supply(changes):
            return int.from_bytes(bytes.fromhex(changes[legacy_key]["modify"]["data"]), "little")

        base_legacy = legacy_supply(read(funded / "write_set.json"))
        base_supply = supply(read(last / "write_set.json"))
        setup = session
        report["parent_delta_sha3_256"] = digest((setup / "delta.json").read_bytes())
        writes = {}
        for lane in ("a", "b"):
            session = out / f"lane_{lane}"
            session.mkdir()
            for name in ("config.json", "delta.json"):
                shutil.copy2(setup / name, session)
            label = f"pay_{lane}"
            directory = pay(label, lane)
            writes[lane] = read(directory / "write_set.json")
            events = [e["V2"] for e in read(directory / "events.json") if "V2" in e]
            receipt, = (e["event_data"] for e in events if e["type_tag"] == f"{MODULE}::PaymentExecuted")
            expected = {"amount": 120, "budget_remaining": 180, "budget_spent": 120,
                        "capability_id": 1, "nonce": 1, "statement_digest": "abcd",
                        **{r: signers[f"{r}_{lane}"][1][2:] for r in ("agent", "owner", "recipient")}}
            check(all(receipt[k] == v for k, v in expected.items()), f"{label}: {receipt}")
            result = report["transactions"][label]
            report["payments"][lane] = {"receipt_event": receipt, "write_keys": sorted(writes[lane]),
                "fa_supply_decrease_octas": base_supply - supply(writes[lane]),
                "coin_supply_decrease_octas": base_legacy - legacy_supply(writes[lane]),
                "fee_octas": result["gas_used"] * result["gas_unit_price"]}
        shared = sorted(writes["a"].keys() & writes["b"].keys())
        report["whole_transaction_shared_keys"] = shared
        session = out / "lane_a"
        before = policy_state()
        check(before == {"custody": "880", "budget_remaining": "180", "capability_exists": True,
                         "nonce_1_used": True, "nonce_2_used": False, "receipt_count": "1",
                         "recipient_balance": "10000120"}, f"unexpected post-payment state: {before}")
        for reason, code, options in [
            ("replay", 205, {"nonce": 1}), ("out_of_window", 206, {"nonce": 100}),
            ("recipient", 202, {"recipient": addr("recipient_b")}), ("budget", 204, {"amount": 181}),
            ("stale_id", 201, {"grant": 2}), ("wrong_agent", 201, {"signer": "agent_b"}),
            ("zero", 1, {"amount": 0}), ("revoked", 207, {}),
        ]:
            if reason == "revoked":
                entry("revoke", "owner_a", "revoke_capability", addr("agent_a"))
                before = policy_state()
            directory = pay(reason, "a", abort=code, **{"nonce": 2, **options})
            after = policy_state()
            check(before == after, f"{reason}: policy or recipient balance changed")
            aborted_writes = read(directory / "write_set.json")
            sender = bytes.fromhex(signers[options.get("signer", "agent_a")][1][2:])
            primary = digest(sender + (10).to_bytes(32, "big") + b"\xfc")
            fee_keys = {SUPPLY_KEY, f"resource::0x{sender.hex()}::0x1::account::Account",
                        f"resource_group::0x{primary}::0x1::object::ObjectGroup"}
            check(set(aborted_writes) == fee_keys, f"{reason}: unexpected writes: {aborted_writes.keys()}")
            check(not any(MODULE in str(e) for e in read(directory / "events.json")), f"{reason}: payment event survived")
            report["rejections"][reason] = {"abort_code": code, "before": before, "after": after,
                                            "write_keys": sorted(aborted_writes)}
    write(out / "report.json", report)
    print(json.dumps({"script_sha3_256": script_hash, "shared_keys": shared,
                      "payments": report["payments"], "rejections": list(report["rejections"])}, indent=2))
    check(set(shared) == {SUPPLY_KEY, legacy_key}, "unexpected whole-transaction overlap; inspect report.json")
    for payment in report["payments"].values():
        amount = payment["receipt_event"]["amount"]
        check(payment["coin_supply_decrease_octas"] == amount, "unexpected legacy coin supply change")
        check(payment["fa_supply_decrease_octas"] == payment["fee_octas"] - amount,
              "unexpected fungible-asset supply change")
    print("Full write sets are NOT disjoint. Both payments change the same legacy Coin supply and APT FA supply.")
    if args.require_disjoint:
        check(not shared, f"write-set independence gate failed; {len(shared)} shared keys")


if __name__ == "__main__":
    main()
