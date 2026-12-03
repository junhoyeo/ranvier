use serde::{Deserialize, Serialize};

type Hash = [u8; 32];

/// Complete inclusion/non-inclusion variants. Siblings are always root-to-leaf.
#[derive(Serialize, Deserialize)]
pub enum StateReadWitness {
    Present(Vec<u8>, Vec<Hash>),
    Absent(Option<(Hash, Hash)>, Vec<Hash>),
}
