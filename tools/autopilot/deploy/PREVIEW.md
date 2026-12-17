# Protected Vercel wallet preview

`preview.py` is a local-only, temporary launcher for a wallet-gated **Vercel
preview deployment**. It refuses any website checkout whose `.vercel/project.json`
does not contain the pinned Ranvier project ID, and it never uses `--prod`.

[Build the lab with its policy prover](../README.md#start-a-lab), install the locked ethers dependency, and link the sibling `ranvier-website` checkout to the Ranvier Vercel project. The launcher uses ports 29820 (wallet API) and 18550 (test RPC), configurable with `--api-port` and `--rpc-port`. Run only one CPU prover on the machine at a time.

Before use, protect preview deployments in Vercel so an unauthenticated visitor cannot
reach the wallet relay. This is mandatory: a preview URL is public routing metadata,
not an access-control boundary.

```sh
python3 tools/autopilot/deploy/preview.py --check
python3 tools/autopilot/deploy/preview.py
```

The launcher creates a fresh mode-0700 state directory and mode-0600 relay key, starts
a Cloudflare quick tunnel to **only** the new loopback API port, deploys one preview,
and then launches a fresh wallet-session stack with that exact deployment URL as both
wallet origin and audience. Relay key and tunnel URL are supplied only to child
processes and are never printed. The launcher verifies that unauthenticated access to the preview requires Vercel authentication, then checks a one-time sign-in challenge through the deployed gateway before printing the app link. Anvil stays on loopback. Only use test wallets: both Vercel and the tunnel provider terminate TLS. The relay signs the method, path, origin, authorization, request ID, body digest, time and a single-use random nonce. That signature does not hide traffic from either provider.

The quick tunnel and local stack live only while this process is running. Ctrl-C stops
both. A host restart invalidates the in-memory wallet sessions and the quick tunnel;
start a fresh preview rather than attempting to reuse its URL or state directory.

The Vercel CLI account must already be authenticated and Cloudflare quick tunnels must
be permitted on the host. The script does not create production deployments, aliases,
or persistent Vercel environment variables.
