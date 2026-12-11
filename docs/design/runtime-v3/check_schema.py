#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the SQL design sketch; not a runtime/proof/finality qualification."""

import sqlite3
import tempfile
from pathlib import Path


def digest(n):
    return n.to_bytes(32, "big")


def insert(db, table, **values):
    # Table/column names are constants owned by this validation script.
    db.execute(
        f"INSERT INTO {table} ({','.join(values)}) VALUES ({','.join('?' for _ in values)})",
        tuple(values.values()),
    )


def must_reject(db, label, action):
    db.execute("SAVEPOINT rejection_check")
    try:
        action()
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError(f"constraint accepted: {label}")
    finally:
        db.execute("ROLLBACK TO rejection_check")
        db.execute("RELEASE rejection_check")
    print(f"PASS {label}")


def check(db):
    insert(db, "profile", singleton=1, profile_id=digest(1), genesis_hash=digest(2),
           evm_chain_id=digest(42), instance_id=digest(3), canonical_profile=b"fixture", schema_version=1)
    insert(db, "checkpoints", checkpoint_id=digest(4), height=0, transition_id=digest(5),
           root=digest(6), state_version=0, kind="qualified_genesis", snapshot_manifest=b"fixture")
    insert(db, "generations", generation=0, base_checkpoint=digest(4), status="active", reason="bootstrap")
    insert(db, "l1_evidence", evidence_id=digest(7), kind="state", block_hash=digest(8),
           block_number=1, verifier_id=digest(9), trust="authenticated", manifest=b"fixture")
    insert(db, "l1_views", view_id=digest(10), anchor_number=1, anchor_hash=digest(8),
           finality_evidence=digest(7), state_evidence=digest(7),
           canonical_context=b"fixture", exact_input_prefixes=b"fixture")
    # Dummy cryptographic bytes intentionally only exercise relational constraints.
    # Production must reject this same-kind finality/state evidence fixture.
    insert(db, "windows", window_id=digest(11), generation=0, view_id=digest(10),
           first_height=1, child_count=1, state="sealed")
    insert(db, "proof_jobs", job_id=digest(12), profile_id=digest(1), kind="child",
           immutable_manifest=b"fixture", request_bytes=b"witness", expected_public=bytes(906),
           state="queued", fence=0)
    insert(db, "transitions", generation=0, height=1, transition_id=digest(13),
           window_id=digest(11), child_index=0, parent_digest=digest(5), public_values=bytes(906),
           child_job_id=digest(12), native_receipt=b"fixture", disposition="tentative")
    insert(db, "ingress", tx_id=digest(14), signed_bytes=b"fixture", admitted_order=0, status="executed_local")
    insert(db, "user_membership", generation=0, height=1, user_index=0, tx_id=digest(14), active=1)
    db.commit()

    must_reject(db, "one active generation", lambda: insert(
        db, "generations", generation=1, base_checkpoint=digest(4), status="active", reason="conflict"))
    must_reject(db, "one unfinished window", lambda: insert(
        db, "windows", window_id=digest(15), generation=0, view_id=digest(10),
        first_height=2, child_count=0, state="building"))
    must_reject(db, "no duplicate active user execution", lambda: insert(
        db, "user_membership", generation=0, height=1, user_index=1, tx_id=digest(14), active=1))
    must_reject(db, "transition requires persisted proof job", lambda: db.execute(
        "UPDATE transitions SET child_job_id=?", (digest(999),)))
    must_reject(db, "canonical public value width", lambda: db.execute(
        "UPDATE proof_jobs SET expected_public=?", (bytes(905),)))
    must_reject(db, "success requires artifact reference", lambda: db.execute(
        "UPDATE proof_jobs SET state='succeeded'"))

    # CAS example: the repository must check rowcount; a stale token changes zero rows.
    db.execute("BEGIN IMMEDIATE")
    assert db.execute("UPDATE proof_jobs SET state='leased',fence=1 WHERE job_id=? AND state='queued' AND fence=0",
                      (digest(12),)).rowcount == 1
    assert db.execute("UPDATE proof_jobs SET state='verifying' WHERE job_id=? AND state='leased' AND fence=0",
                      (digest(12),)).rowcount == 0
    db.commit()
    print("PASS stale fencing token CAS")

    # Shape/durability check only: this is not the unimplemented ledger commit test.
    db.execute("BEGIN IMMEDIATE")
    insert(db, "canonical_state", state_key=b"new-key", state_value=b"new-value")
    insert(db, "proof_jobs", job_id=digest(16), profile_id=digest(1), kind="child",
           immutable_manifest=b"fixture", request_bytes=b"witness", expected_public=bytes(906), state="queued", fence=0)
    db.rollback()
    assert db.execute("SELECT count(*) FROM canonical_state").fetchone()[0] == 0
    assert db.execute("SELECT count(*) FROM proof_jobs WHERE job_id=?", (digest(16),)).fetchone()[0] == 0
    print("PASS state/job transaction rollback")

    for n in (20, 21):
        insert(db, "submission_intents", intent_id=digest(n), operation="aggregate",
               destination=bytes(20), calldata=b"fixture", value_wei=bytes(32),
               expected_effect=b"fixture", status="prepared")
    insert(db, "signer_lanes", lane_id=digest(22), genesis_hash=digest(2), chain_id=digest(42), signer=bytes(20))
    insert(db, "nonce_slots", lane_id=digest(22), nonce=0, intent_id=digest(20), status="unresolved")
    must_reject(db, "one owner per signer nonce", lambda: insert(
        db, "nonce_slots", lane_id=digest(22), nonce=0, intent_id=digest(21), status="unresolved"))
    must_reject(db, "one unresolved nonce per intent", lambda: insert(
        db, "nonce_slots", lane_id=digest(22), nonce=1, intent_id=digest(20), status="unresolved"))
    insert(db, "signing_requests", request_id=digest(26), lane_id=digest(22), nonce=0,
           intent_id=digest(20), unsigned_transaction=b"fixture", signing_digest=digest(27),
           signer_key_id="test-key", status="prepared")
    must_reject(db, "signed attempt belongs to reserved intent", lambda: insert(
        db, "signed_attempts", tx_hash=digest(23), signing_request=digest(26), lane_id=digest(22), nonce=0,
        intent_id=digest(21), signed_bytes=b"fixture", fee_parameters=b"fixture"))
    must_reject(db, "signed attempt requires pre-signing record", lambda: insert(
        db, "signed_attempts", tx_hash=digest(23), signing_request=digest(999), lane_id=digest(22), nonce=0,
        intent_id=digest(20), signed_bytes=b"fixture", fee_parameters=b"fixture"))
    must_reject(db, "no floating point money", lambda: db.execute(
        "UPDATE submission_intents SET value_wei=?", (1.5,)))
    must_reject(db, "fixed-width money", lambda: db.execute(
        "UPDATE submission_intents SET value_wei=?", (bytes(31),)))
    insert(db, "withdrawals", generation=0, height=1, leaf_index=0, obligation_intent=digest(24),
           beneficiary=digest(25), amount_rao=(40000).to_bytes(16, "big"), kind="withdrawal",
           leaf_and_path=b"fixture", status="executed_local")
    must_reject(db, "paid status requires acceptance and payout evidence", lambda: db.execute(
        "UPDATE withdrawals SET status='paid_finalized'"))
    insert(db, "freezes", freeze_id=digest(28), evidence_id=digest(7), checkpoint_id=digest(4),
           frozen_contract_state=b"fixture", retained_state_manifest=b"fixture")
    for n, family in ((29, "account_escape"), (30, "unconsumed_deposit_refund")):
        insert(db, "frozen_rights", right_id=digest(n), freeze_id=digest(28), family=family,
               selector=digest(31), beneficiary=digest(25), amount_rao=(40000).to_bytes(16, "big"),
               claim_package=b"fixture", status="claimable_finalized")
    must_reject(db, "no duplicate frozen account right", lambda: insert(
        db, "frozen_rights", right_id=digest(32), freeze_id=digest(28), family="account_escape",
        selector=digest(31), beneficiary=digest(25), amount_rao=bytes(16),
        claim_package=b"fixture", status="claimable_finalized"))
    must_reject(db, "frozen refund paid requires payout evidence", lambda: db.execute(
        "UPDATE frozen_rights SET status='paid_finalized'"))
    # SQL only checks evidence-reference presence. Kind/trust/right/ancestry are
    # repository-level invariants with negative tests required in R7.
    must_reject(db, "claim receipt state requires evidence reference", lambda: db.execute(
        "UPDATE withdrawals SET status='claim_receipt_finalized',acceptance_evidence=?", (digest(7),)))
    must_reject(db, "frozen right receipt state requires evidence reference", lambda: db.execute(
        "UPDATE frozen_rights SET status='claim_receipt_finalized'"))
    insert(db, "l1_evidence", evidence_id=digest(33), kind="receipt", block_hash=digest(8),
           block_number=1, verifier_id=digest(9), trust="authenticated", manifest=b"fixture")
    db.execute("UPDATE withdrawals SET status='claim_receipt_finalized',acceptance_evidence=?,receipt_evidence=?,accounting_reason='payout_accounting_pending'",
               (digest(7), digest(33)))
    db.execute("UPDATE frozen_rights SET status='claim_receipt_finalized',receipt_evidence=?,accounting_reason='payout_accounting_pending'",
               (digest(33),))
    must_reject(db, "finalized claim receipt alone cannot mark outbox paid", lambda: db.execute(
        "UPDATE withdrawals SET status='paid_finalized'"))
    must_reject(db, "finalized claim receipt alone cannot mark frozen right paid", lambda: db.execute(
        "UPDATE frozen_rights SET status='paid_finalized'"))
    db.commit()
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]


def main():
    with tempfile.TemporaryDirectory(prefix="ranvier-schema-design-") as directory:
        path = Path(directory) / "design.sqlite"
        with sqlite3.connect(path) as db:
            db.executescript(Path(__file__).with_name("schema.sql").read_text())
            check(db)
        with sqlite3.connect(path) as reopened:
            assert reopened.execute("SELECT fence FROM proof_jobs WHERE job_id=?", (digest(12),)).fetchone() == (1,)
            assert reopened.execute("SELECT amount_rao FROM withdrawals").fetchone() == ((40000).to_bytes(16, "big"),)
            assert reopened.execute("SELECT status,accounting_reason FROM withdrawals").fetchone() == (
                "claim_receipt_finalized", "payout_accounting_pending")
        print("PASS reopen retains committed fence and exact money bytes")
    print("Design-schema checks only; runtime recovery and cryptography remain unimplemented.")


if __name__ == "__main__":
    main()
