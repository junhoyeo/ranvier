"""Pure scoring and eligibility checks; no wallet, chain, RPC doubles or receipts."""

from dataclasses import replace

import pytest

from ranvier.models import CheckpointEntry, CheckpointManifest, ZERO_DIGEST
from ranvier.testnet_weights import (
    _address,
    _check_timelock_mode,
    _check_update_window,
    _cipher_hash,
    _row,
    _totals,
)


def entry(miner, score, batch):
    return CheckpointEntry(f"{batch:064x}", ZERO_DIGEST, miner, "01" * 32, score, ZERO_DIGEST)


def checkpoint(*entries):
    return CheckpointManifest(1, 1, 1, ZERO_DIGEST, ZERO_DIGEST, entries, len(entries))


def test_totals_coalesce_raw_and_ss58_and_sum_accepted_utilities():
    pytest.importorskip("bittensor.sp_core")
    miner = _address("02" * 32)
    cp = checkpoint(entry("02" * 32, 200_000, 1), entry(miner, 400_000, 2), entry("03" * 32, 0, 1))
    assert _totals(cp, _address("01" * 32)) == {miner: 600_000}


@pytest.mark.parametrize(
    "entries,error",
    [
        ((entry("02" * 32, 0, 1),), "no positive"),
        ((entry("02" * 32, 1000001, 1),), "bounded utility"),
        ((entry("02" * 32, 1, 1), entry("02" * 32, 2, 1)), "duplicate miner/batch"),
        ((replace(entry("02" * 32, 1, 1), validator_hotkey="03" * 32),), "another validator"),
    ],
)
def test_no_duplicate_or_misattributed_score(entries, error):
    pytest.importorskip("bittensor.sp_core")
    with pytest.raises(ValueError, match=error):
        _totals(checkpoint(*entries), _address("01" * 32))


def test_sparse_uid_order_and_sdk_max_quantization():
    pytest.importorskip("bittensor.intents.weights")
    assert _row(0, {2: 400, 1: 100}, 2, 65535, 3, 3) == ([1, 2], [16384, 65535])


@pytest.mark.parametrize(
    "scores,minimum,limit,cap,n,error",
    [
        ({1: 3, 2: 1}, 3, 65535, 3, 3, "weight count"),
        ({1: 3, 2: 1}, 2, 32767, 3, 3, "maximum weight"),
        ({0: 1, 1: 1, 2: 1}, 1, 65535, 2, 3, "weight count"),
        ({1: 3, 3: 1}, 2, 65535, 3, 3, "outside current subnet"),
    ],
)
def test_row_rejects_invalid_ratios_or_uid_count(scores, minimum, limit, cap, n, error):
    pytest.importorskip("bittensor.intents.weights")
    with pytest.raises(ValueError, match=error):
        _row(0, scores, minimum, limit, cap, n)


def test_exact_rate_boundary_and_minimum_version():
    _check_update_window(2, 2, 14, 8, 22)
    _check_update_window(2, 2, 0, 800, 22)
    with pytest.raises(ValueError, match="rate limit"):
        _check_update_window(2, 2, 14, 8, 21)
    with pytest.raises(ValueError, match="version key"):
        _check_update_window(2, 1, 14, 8, 22)


def test_refuse_unreviewed_timelock_queue_rules():
    with pytest.raises(ValueError, match="only Yuma"):
        _check_timelock_mode("Null")


def test_ciphertext_hash_matches_blake2b_256_known_vector():
    assert (
        _cipher_hash("0x616263")
        == _cipher_hash(b"abc")
        == ("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
    )
