// SPDX-License-Identifier: AGPL-3.0-or-later
//! Synthetic guest PV fixture assembler for the #272 Forge harness.
//!
//! Reads a `key = value` text file (hex values with 0x prefix, decimal
//! otherwise) describing one v3 transition plus a raw DA envelope, and writes
//! `public_values.bin` (906 bytes, encoded by the #270 v3 public-values
//! codec) and `envelope.bcs` (passthrough bytes) into an output directory.
//!
//! Encoding alone is not proof authority: the output binds whatever values
//! the input carries and asserts nothing about admission.
//!
//! Usage: cargo run -p ranvier-core --example v3_fixture -- <input> <outdir>

use ranvier_core::v3_transition::Transition;
use ranvier_core::{sha256, tao_statement::TaoBoundary};
use std::fs;
use std::process::ExitCode;

struct Fields(Vec<(String, Vec<u8>)>);

impl Fields {
    fn get(&self, key: &str) -> &[u8] {
        &self
            .0
            .iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("missing field {key}"))
            .1
    }
    fn uint<const N: usize>(&self, key: &str) -> [u8; N] {
        let b = self.get(key);
        assert!(b.len() <= N, "field {key} does not fit {N} bytes");
        let mut out = [0u8; N];
        out[N - b.len()..].copy_from_slice(b);
        out
    }
    fn u64(&self, key: &str) -> u64 {
        u64::from_be_bytes(self.uint(key))
    }
    fn u128(&self, key: &str) -> u128 {
        u128::from_be_bytes(self.uint(key))
    }
    fn u256(&self, key: &str) -> [u8; 32] {
        self.uint(key)
    }
    fn fixed<const N: usize>(&self, key: &str) -> [u8; N] {
        let b = self.get(key);
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        out
    }
}

fn boundary(f: &Fields, prefix: &str) -> TaoBoundary {
    TaoBoundary {
        deposits_count: f.u64(&format!("{prefix}.deposits_count")),
        deposits_digest: f.u256(&format!("{prefix}.deposits_digest")),
        deposits_cumulative: f.u128(&format!("{prefix}.deposits_cumulative")),
        supply: f.u128(&format!("{prefix}.supply")),
        issued_withdrawals: f.u128(&format!("{prefix}.issued_withdrawals")),
        issued_deposit_refunds: f.u128(&format!("{prefix}.issued_deposit_refunds")),
        fee_account_transferred: f.u128(&format!("{prefix}.fee_account_transferred")),
        escrow_deposited: f.u128(&format!("{prefix}.escrow_deposited")),
        escrow_refunded: f.u128(&format!("{prefix}.escrow_refunded")),
    }
}

fn parse_value(raw: &str) -> Vec<u8> {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix("0x") {
        let hex = hex.strip_prefix("0x").unwrap_or(hex);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("bad hex digit"))
            .collect()
    } else {
        let n: u128 = raw.parse().expect("bad decimal");
        let hex = format!("{n:x}");
        let hex = if hex.len() % 2 == 1 {
            format!("0{hex}")
        } else {
            hex
        };
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("bad decimal"))
            .collect()
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: v3_fixture <input> <outdir>");
        return ExitCode::FAILURE;
    }
    let text = fs::read_to_string(&args[1]).expect("read input");
    let fields: Vec<(String, Vec<u8>)> = text
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("");
            line.split_once('=')
        })
        .map(|(key, value)| (key.trim().to_string(), parse_value(value)))
        .collect();
    let f = Fields(fields);

    let t = Transition {
        chain_id: f.u256("chain_id"),
        vault: f.fixed("vault"),
        queue: f.fixed("queue"),
        instance: f.u256("instance"),
        execution_spec_digest: f.u256("execution_spec_digest"),
        predecessor: f.u256("predecessor"),
        height: f.u64("height"),
        epoch: f.u64("epoch"),
        mode: f.fixed::<1>("mode")[0],
        pre_root: f.u256("pre_root"),
        pre_version: f.u64("pre_version"),
        post_root: f.u256("post_root"),
        post_version: f.u64("post_version"),
        input_count: f.u64("input_count"),
        kept_count: f.u64("kept_count"),
        outputs_sha3_256: f.u256("outputs_sha3_256"),
        da_commitment: f.u256("da_commitment"),
        forced_from: f.u256("forced_from"),
        forced_to: f.u256("forced_to"),
        anchor_block: f.u256("anchor_block"),
        forced_acc_to: f.u256("forced_acc_to"),
        old_boundary: boundary(&f, "old_boundary"),
        new_boundary: boundary(&f, "new_boundary"),
        outbox_count: f.u64("outbox_count"),
        outbox_root: f.u256("outbox_root"),
        alpha_effects: f.u256("alpha_effects"),
        gas_used_total: f.u128("gas_used_total"),
        proving_cost_total: f.u128("proving_cost_total"),
    };
    let values = t.bytes();
    assert_eq!(values.len(), ranvier_core::v3_transition::ENCODED_LEN);
    fs::create_dir_all(&args[2]).expect("create output directory");
    fs::write(format!("{}/public_values.bin", args[2]), &values).expect("write public_values.bin");
    fs::write(format!("{}/envelope.bcs", args[2]), f.get("envelope")).expect("write envelope.bcs");
    println!(
        "public_values {} bytes, head sha256 {}",
        values.len(),
        sha256::hex(&t.digest())
    );
    ExitCode::SUCCESS
}
