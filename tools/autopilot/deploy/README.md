# Wallet-session gateway: Linux service recipe

This recipe serves the wallet-session API for a **private test-asset** Ranvier
environment. It is not a custody service and it must not be represented as a
production-money deployment. The Python stack's local Anvil/reserve RPC stays
on loopback and is never reverse-proxied.

## Prerequisites and identities

Prepare these resources before enabling the service:

- a dedicated unprivileged `ranvier` user and group;
- a read-only (except for normal checkout updates) checkout at `/opt/ranvier`;
- Python 3.11+ at `/opt/ranvier/.venv/bin/python3` and Node 22.18+, `anvil` and `cast` in `/opt/ranvier/bin` or the system PATH;
- the locked ethers install (`npm ci --prefix examples/typed-actions`), built Move packages, native executor, Solidity artifacts, SP1 policy runner, guest and matching Gnark artifacts from [the build guide](../README.md); stage the prover's cache under the service account, never a developer's home directory;
- an owner-only data directory: `/var/lib/ranvier`, owned by `ranvier:ranvier`
  with mode `0700`;
- Caddy already installed and permitted to bind 80/443; and
- DNS for `engine.example` resolving to this host. Replace `site.example` and
  `engine.example` with canonical HTTPS origins before use.

No pair file, pair secret, query-string credential, or raw wallet signature is
part of this recipe. Do not add one to a systemd environment file, Caddyfile,
shell history, ticket, or log.

The base unit deliberately launches:

```text
python3 tools/autopilot/stack.py --wallet-origin https://site.example --audience https://engine.example --data /var/lib/ranvier --api-port 29815 --rpc-port 18547 --capacity 8
```

The supplied `ExecStart` uses the checkout's prebuilt interpreter in place of
`python3`. It has no reserve-mode flag and Caddy exposes only `/api/v1/*`.

Set `RANVIER_WALLET_API=https://engine.example` at website build time. Use the exact deployed web origin for `--wallet-origin` and the engine origin for `--audience`. Do not use an alias that redirects the API. Pairing and Anvil withdrawals are a separate single-owner mode.

## Install

Copy `ranvier-wallet-gateway.service` to `/etc/systemd/system/` and copy the
site block from `Caddyfile` into the host's Caddy configuration. Do not expose
ports `29815` or `18547` through a firewall, load balancer, Docker publish
rule, or a second proxy.

If a limited set of wallet owners is needed, create this root-owned drop-in,
mode `0640`, rather than editing the vendor unit:

```ini
# /etc/systemd/system/ranvier-wallet-gateway.service.d/allow-wallets.conf
[Service]
ExecStart=
ExecStart=/opt/ranvier/.venv/bin/python3 tools/autopilot/stack.py --wallet-origin https://site.example --audience https://engine.example --data /var/lib/ranvier --api-port 29815 --rpc-port 18547 --capacity 8 --allow-wallet 0x0123456789abcdef0123456789abcdef01234567
```

Repeat `--allow-wallet` only with additional explicit 20-byte EVM addresses.
Keep secrets out of the unit and drop-ins.

## Validate before enabling

Run all commands as an operator with the necessary local permissions; do not
paste credentials into commands.

```sh
systemd-analyze verify /etc/systemd/system/ranvier-wallet-gateway.service
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo -u ranvier test -w /var/lib/ranvier
systemctl daemon-reload
systemctl enable --now ranvier-wallet-gateway.service
systemctl status ranvier-wallet-gateway.service --no-pager
curl --silent --show-error --output /dev/null --write-out '%{http_code}\n' https://engine.example/api/v1/state
curl --silent --show-error --output /dev/null --write-out '%{http_code}\n' https://engine.example/not-api
```

An unauthenticated request to the API must return `401`. The final command must return `404`. On the host, confirm loopback listeners
only: `ss -ltnp` should show `127.0.0.1:29815` and `127.0.0.1:18547`; neither
may be reachable from another machine. The health check must never carry a
token in its URL or send a signature.

## Operations and recovery

Use `systemctl restart ranvier-wallet-gateway` for an intentional restart;
systemd restarts unexpected failures after five seconds. The stack preserves
its journal in `/var/lib/ranvier`; do not delete, copy to public storage, or
roll it back during recovery. Inspect only sanitized unit output with
`journalctl -u ranvier-wallet-gateway --since -15m --no-pager`; do not enable
Caddy request logging or debug logging because clients can submit bearer tokens
and raw wallet signatures.

For a failed start, first check the unit's prebuilt runtime path, ownership and
mode of `/var/lib/ranvier`, Caddy syntax, the two exact HTTPS origins, and port
conflicts. After correcting the local condition, run the validation sequence
again and restart the unit. If data integrity is in doubt, stop the service and
preserve `/var/lib/ranvier` for review rather than deleting it or minting a
replacement reserve.
