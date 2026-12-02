//! Local administrative tool; no key generation, wallet or network access.
use anyhow::{bail, Context, Result};
use ranvier_core::Mode;
use ranvier_node::native_ledger::{Anchor, Head, Ledger};
use std::{fs, io::Write, path::Path, time::Instant};

const USAGE: &str = "ranvier-native-ledger init DB ANCHOR.json PARENT.bcs
ranvier-native-ledger head DB ANCHOR.json
ranvier-native-ledger snapshot DB ANCHOR.json NEW_PARENT.bcs
ranvier-native-ledger submit DB ANCHOR.json EXPECTED_HEAD.json REQUEST_KEY BATCH.bcs MODE WORKERS";

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        bail!(USAGE);
    }
    let db = Path::new(&args[1]);
    let anchor: Anchor = serde_json::from_slice(&fs::read(&args[2])?)?;
    let start = Instant::now();
    match (args[0].as_str(), &args[3..]) {
        ("init", [image]) => {
            let l = Ledger::initialize(db, &anchor, &fs::read(image)?)?;
            println!("{}", serde_json::to_string(&l.head()?)?);
        }
        ("head", []) => {
            println!(
                "{}",
                serde_json::to_string(&Ledger::open(db, &anchor)?.head()?)?
            );
        }
        ("snapshot", [destination]) => {
            let (head, bytes) = Ledger::open(db, &anchor)?.snapshot()?;
            fs::File::create_new(destination)?.write_all(&bytes)?;
            println!("{}", serde_json::to_string(&head)?);
        }
        ("submit", [parent, key, batch, mode, workers]) => {
            let l = Ledger::open(db, &anchor)?;
            let expected: Head = serde_json::from_slice(&fs::read(parent)?)?;
            let bytes = fs::read(batch)?;
            let mode = Mode::parse(mode).context("expected explicit native execution mode")?;
            let workers = workers.parse()?;
            let (receipt, vm_us, commit_us) = if let Some(old) = l.lookup(key, &expected, &bytes)? {
                (old, 0, 0)
            } else {
                match l.prepare(key, &expected, &bytes, mode, workers) {
                    Ok(prepared) => {
                        let vm_us = prepared.execution_us;
                        let start_commit = Instant::now();
                        let r = l.commit(prepared)?;
                        (r, vm_us, start_commit.elapsed().as_micros())
                    }
                    Err(error) => match l.lookup(key, &expected, &bytes)? {
                        Some(old) => (old, 0, 0),
                        None => return Err(error),
                    },
                }
            };
            println!(
                "{}",
                serde_json::json!({"receipt":receipt,"execution_us":vm_us,"commit_us":commit_us,"total_us":start.elapsed().as_micros()})
            );
        }
        _ => bail!(USAGE),
    }
    Ok(())
}
