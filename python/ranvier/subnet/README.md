# The proof subnet

Miners sell SP1 proofs of the market's batches. The market runs Move transactions off chain, and its settlement contract
accepts a batch only with a proof that the Move VM really produced that result. Making the proof takes a GPU several
minutes. Checking it takes 3 milliseconds with SP1's own verifier and about a second with the Python one in this package.

That is why it fits a subnet: the work is expensive, anybody can check it, and nobody can fake it.

## How a batch gets proved

1. The market closes a batch of up to 16 orders, fixes the order on chain and posts the batch to the job board. It keeps
   taking orders. Up to 16 batches can wait at once.
2. The board logs a **draw**: the miners that asked for work in the last 20 seconds. Then it waits for the next
   [drand](https://drand.love) round. That public random number decides who proves which batch. Nobody knows it when the
   draw is logged, not even the board.
3. Different miners prove different batches at the same time. Spare miners get a batch that somebody is already proving,
   so one crash costs no time.
4. The miner downloads the inputs (about 1.3 MB), proves them on its GPU and hands in 356 bytes.
5. The board checks the proof and the market settles with it.
6. Validators replay the board's log, check every proof themselves and set the weights.

A miner without a new batch proves one of the last 64 again. That keeps its record up to date, and it is paid half.

## The rules

They are all in [`ledger.py`](ledger.py), and the same code runs in the board, the validators, the simulation and the
tests.

| Rule | Value |
| --- | --- |
| Work of a batch | 277.5 million instructions, plus 17.4 million for each order. Fixed, so a miner cannot claim more |
| Deadline | 120 seconds, plus 1 second for every million instructions. 9 minutes 32 seconds for 10 orders |
| Miners for a new batch | 2 if there are enough of them, otherwise 1 |
| A miner that stops answering | is replaced after 45 seconds, not at its deadline |
| Who gets new batches | miners that finished at least 80% of their work in the last 5 epochs. Faster ones are drawn more often |
| A batch that fails 10 times in an epoch | has to wait. Failing at a batch that nobody could prove does not count |

```
worth of a proof = work of the batch × (1 + 0.25 × time left ÷ deadline)
pay of a miner   = (worth of its proofs, old ones counted half) ÷ (worth of all proofs) × (share of its work it finished)²
```

The rest is burned: the other half of the old batches, and what a miner loses by not finishing its work. Taking work and
failing at it never lowers anybody else's pay.

**A proof belongs to one miner.** SP1 lets the prover put a number into the proof, and changing it afterwards breaks the
proof. Every task has its own number, made from the random round, the batch and the miner's hotkey. A copied proof has
the wrong number, and nobody can start before the draw.

**Validators do not take the board's word for the result.** Its log is a hash chain with a signed head. A validator
recomputes every assignment from the public randomness and checks every proof. At the first event that breaks a rule it
stops counting anything from that board. What the board can still get away with is listed [below](#what-is-still-open).

## What the simulation says

`python -m ranvier.subnet.simulate` runs the real rules and the real board against simulated miners.

Shares of the whole reward, with a new batch every 5 minutes. A, B and C have 14%, 29% and 57% of the hardware.

| | A | B | C | Burned |
| --- | --- | --- | --- | --- |
| All honest | 10% | 25% | 43% | 22% |
| C splits its GPU over four hotkeys | 11% | 24% | 43% together | 22% |
| A fourth miner without a GPU copies proofs and gets 0% | 10% | 25% | 43% | 22% |
| A fourth miner takes work with 20 hotkeys, never finishes it and gets 0% | 10% | 25% | 43% | 22% |
| B gives up on half of its batches | 16% | 2% | 54% | 29% |
| C only works on new batches | 15% | 37% | 40% | 8% |
| All honest, but no new batches | 7% | 14% | 29% | 50% |

| Miners | 1 | 2 | 4 | 8 | 16 |
| --- | --- | --- | --- | --- | --- |
| Batches proved in an hour, 10 orders each | 15 | 30 | 60 | 120 | 208 |

The second table assumes GPUs that prove 10 orders in 3 minutes 46 seconds, and 16 batches that are always waiting, which
is as many as the settlement contract holds. With 16 miners, 37% of the work is then a second copy of a batch that somebody
else is proving. With 48 batches waiting, 16 miners prove 239 an hour.

| Six miners, and 10% of the proofs crash | Half within | 95% within | Slowest |
| --- | --- | --- | --- |
| One miner, replaced at its deadline | 240 s | 820 s | 1,990 s |
| One miner, replaced after 45 seconds of silence | 240 s | 300 s | 420 s |
| Two miners, replaced after 45 seconds of silence | 230 s | 250 s | 500 s |

## Rehearse it on a local Bittensor chain

This registers a subnet, five miners and two validators on a chain on your machine, runs everything above except the
proofs themselves, and reads the pay back from the chain. It takes about 35 minutes.

```sh
docker run -d -p 127.0.0.1:9944:9944 ghcr.io/raofoundation/subtensor-localnet:testnet False
pip install -e "python[subnet]"
python -m ranvier.subnet.rehearsal --chain ws://127.0.0.1:9944
```

We ran it on December 24, 2026, with epochs of 4 minutes. All 59 batches were proved. Both validators set the same
weights in every epoch, and the chain paid exactly those shares one epoch later. The last epoch it paid:

| | A | B | C | Copier | Too slow | Burned |
| --- | --- | --- | --- | --- | --- | --- |
| Speed | 1 | 2 | 4 | no GPU | misses every deadline | |
| Tasks finished in the whole run | 36 of 37 | 58 of 59 | 94 of 95 | 0 of 36 | 0 of 35 | |
| Share of the miners' reward on chain | 12.6% | 28.6% | 37.5% | 0% | 0% | 21.4% |

## Run it for real

The subnet's owner runs the board and a validator, both with the owner's hotkey. That hotkey collects the owner's cut as
stake, and while the holder of most of the stake sets no weights, the chain pays no miner. `--guest` is the program from
`tools/autopilot/build_native_prover.py`, and `--app` is the hotkey that the market posts with.

```sh
python -m ranvier.subnet.board --network test --netuid N --wallet W --hotkey H --app ADDRESS --guest target/native-market/ranvier-native-market --host 0.0.0.0
python -m ranvier.subnet.validator --board http://HOST:8791 --board-hotkey ADDRESS --network test --netuid N --wallet W --hotkey H
```

A miner needs Linux on x86_64 with CUDA 12, 32 GB of memory and 40 GB of disk. SP1 asks for an NVIDIA GPU with at least
24 GB, RTX 30 series or newer. We have only used one with 48 GB so far. The miner opens no port, and the first proof
downloads 6.2 GB of SP1 files.

```sh
cargo build --release --locked --manifest-path proofs/subnet-prover/Cargo.toml
python -m ranvier.subnet.miner --board http://HOST:8791 --board-hotkey ADDRESS --wallet W --hotkey H --prover proofs/subnet-prover/target/release/ranvier-subnet-prover
```

The market settles with the subnet's proofs when it runs with `--await-proofs` instead of `--prove`.

```sh
uv run tools/autopilot/native_server.py --data DATA --rpc http://127.0.0.1:18549 --allow-wallet "$TEST_OWNER" --deploy --await-proofs
python -m ranvier.subnet.app --market DATA --board http://HOST:8791 --board-hotkey ADDRESS --wallet W --hotkey H
```

## What is still open

- There is no testnet NetUID yet, see [issue #4](https://github.com/junhoyeo/ranvier/issues/4).
- The miner's own prover has run on one rented A40 against a local board: a 10-order batch produced a 356-byte
  proof, the board accepted it, and the local Anvil settlement replay passed. A public testnet run has not happened
  yet.
- One board serves the subnet, and if it stops, so does the subnet. Validators also take its word for who asked for work
  and when, within two minutes. So it could favour a miner by leaving others out of a draw, or lose somebody's proof, and
  only the miners it wrongs would notice.
- The market can post any batch it has run, so it could make up orders to turn old work into new work. Before mainnet,
  a new batch has to come with a paid fee.
- A new validator replays the whole log and asks for every random round in it, which gets slow after some weeks.
