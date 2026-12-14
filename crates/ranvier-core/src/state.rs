//! Hierarchical state snapshots and deterministic state roots.
//!
//! A snapshot is a JSON object with four sections: accounts, capabilities,
//! objects, and sequences. Writes address a path inside that structure, for
//! example `accounts/alice/balance`. The state root is the SHA-256 of the
//! canonical encoding, so any two equivalent snapshots share one content address.

use crate::json::Json;
use crate::models::{digest_of, ModelError, ModelResult, StateWrite};
use std::collections::BTreeMap;

pub const SECTIONS: [&str; 4] = ["accounts", "capabilities", "objects", "sequences"];

pub fn empty_state() -> Json {
    let mut map = BTreeMap::new();
    for section in SECTIONS {
        map.insert(section.to_string(), Json::Object(BTreeMap::new()));
    }
    Json::Object(map)
}

pub fn state_root(state: &Json) -> String {
    digest_of(state)
}

pub fn balance_key(address: &str) -> String {
    format!("accounts/{}/balance", address)
}

pub fn sequence_key(address: &str) -> String {
    format!("sequences/{}", address)
}

pub fn capability_key(capability_id: &str) -> String {
    format!("capabilities/{}", capability_id)
}

pub fn object_key(object_id: &str) -> String {
    format!("objects/{}", object_id)
}

/// True when two slash delimited state keys address overlapping state.
///
/// Keys conflict when they are equal, or when one is a path ancestor of the
/// other: writing `capabilities/cap:1` replaces the whole entry, so a transaction
/// that reads `capabilities/cap:1/nonces/0` depends on it even though the exact
/// strings differ. Exact equality alone under-approximates conflicts for
/// hierarchical reads and would let a schedule reorder dependent transactions
/// invisibly.
pub fn keys_conflict(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let (short, long) = if left.len() < right.len() {
        (left, right)
    } else {
        (right, left)
    };
    long.starts_with(short) && long.as_bytes()[short.len()] == b'/'
}

pub fn get_path<'a>(value: &'a Json, path: &[&str]) -> Option<&'a Json> {
    let mut cursor = value;
    for part in path {
        cursor = cursor.get(part)?;
    }
    Some(cursor)
}

pub fn get_int(value: &Json, path: &[&str]) -> Option<i64> {
    get_path(value, path).and_then(Json::as_i64)
}

pub fn get_str<'a>(value: &'a Json, path: &[&str]) -> Option<&'a str> {
    get_path(value, path).and_then(Json::as_str)
}

pub fn balance(state: &Json, address: &str) -> Option<i64> {
    get_int(state, &["accounts", address, "balance"])
}

pub fn sequence(state: &Json, address: &str) -> Option<i64> {
    get_int(state, &["sequences", address])
}

pub fn set_path(root: &mut Json, path: &[&str], value: Json) -> ModelResult<()> {
    if path.len() < 2 {
        return Err(ModelError::new(
            "write.key: a write must address a section and an entry",
        ));
    }
    let map = root
        .as_object_mut()
        .ok_or_else(|| ModelError::new("state: root must be an object"))?;
    if !map.contains_key(path[0]) {
        return Err(ModelError::new(format!(
            "write.key: unknown section {}",
            path[0]
        )));
    }
    let mut cursor = map
        .get_mut(path[0])
        .ok_or_else(|| ModelError::new("state: missing section"))?;
    for part in &path[1..path.len() - 1] {
        let object = cursor
            .as_object_mut()
            .ok_or_else(|| ModelError::new("write.key: traverses a scalar value"))?;
        cursor = object
            .entry((*part).to_string())
            .or_insert_with(|| Json::Object(BTreeMap::new()));
    }
    let leaf = path[path.len() - 1];
    let object = cursor
        .as_object_mut()
        .ok_or_else(|| ModelError::new("write.key: traverses a scalar value"))?;
    object.insert(leaf.to_string(), value);
    Ok(())
}

pub fn delete_path(root: &mut Json, path: &[&str]) -> ModelResult<()> {
    if path.len() < 2 {
        return Err(ModelError::new(
            "write.key: a write must address a section and an entry",
        ));
    }
    if let Some(object) = root.as_object_mut() {
        if let Some(section) = object.get_mut(path[0]) {
            delete_inner(section, &path[1..]);
        }
    }
    Ok(())
}

fn delete_inner(cursor: &mut Json, parts: &[&str]) {
    if parts.is_empty() {
        return;
    }
    if let Some(object) = cursor.as_object_mut() {
        if parts.len() == 1 {
            object.remove(parts[0]);
            return;
        }
        if let Some(child) = object.get_mut(parts[0]) {
            delete_inner(child, &parts[1..]);
            let empty = child.as_object().map(|map| map.is_empty()).unwrap_or(false);
            if empty {
                object.remove(parts[0]);
            }
        }
    }
}

pub fn apply_writes(state: &Json, writes: &[StateWrite]) -> ModelResult<Json> {
    let mut result = state.clone();
    for write in writes {
        let parts: Vec<&str> = write.key.split('/').collect();
        if parts.len() < 2 {
            return Err(ModelError::new(format!(
                "write.key: {} does not address a section and an entry",
                write.key
            )));
        }
        if write.deleted {
            delete_path(&mut result, &parts)?;
        } else {
            set_path(&mut result, &parts, write.value.clone())?;
        }
    }
    Ok(result)
}

pub fn apply_result_writes(
    state: &Json,
    results: &[crate::models::TransactionResult],
) -> ModelResult<Json> {
    let writes: Vec<StateWrite> = results
        .iter()
        .filter(|result| result.status == crate::models::STATUS_SUCCESS)
        .flat_map(|result| result.writes.iter().cloned())
        .collect();
    apply_writes(state, &writes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::StateWrite;

    #[test]
    fn empty_state_has_every_section() {
        let state = empty_state();
        for section in SECTIONS {
            assert!(state.get(section).is_some());
        }
        assert_eq!(empty_state(), empty_state());
    }

    #[test]
    fn writes_create_nested_paths() {
        let state = empty_state();
        let updated = apply_writes(
            &state,
            &[StateWrite::put("accounts/alice/balance", Json::Int(10))],
        )
        .unwrap();
        assert_eq!(balance(&updated, "alice"), Some(10));
        assert_eq!(balance(&state, "alice"), None);
    }

    #[test]
    fn deleting_prunes_empty_sections() {
        let state = apply_writes(
            &empty_state(),
            &[
                StateWrite::put("objects/obj:1", Json::Int(1)),
                StateWrite::put("objects/obj:2", Json::Int(2)),
            ],
        )
        .unwrap();
        let updated = apply_writes(&state, &[StateWrite::delete("objects/obj:1")]).unwrap();
        assert!(updated.get("objects").unwrap().get("obj:1").is_none());
        assert_eq!(get_int(&updated, &["objects", "obj:2"]), Some(2));
    }

    #[test]
    fn unknown_sections_are_rejected() {
        assert!(apply_writes(
            &empty_state(),
            &[StateWrite::put("balances/x", Json::Int(1))]
        )
        .is_err());
    }

    #[test]
    fn state_root_tracks_content() {
        let first = apply_writes(
            &empty_state(),
            &[StateWrite::put("accounts/alice/balance", Json::Int(1))],
        )
        .unwrap();
        let second = apply_writes(
            &empty_state(),
            &[StateWrite::put("accounts/alice/balance", Json::Int(2))],
        )
        .unwrap();
        assert_eq!(state_root(&first), state_root(&first.clone()));
        assert_ne!(state_root(&first), state_root(&second));
    }

    #[test]
    fn key_conflicts_are_hierarchical() {
        assert!(keys_conflict("accounts/a/balance", "accounts/a/balance"));
        assert!(keys_conflict(
            "capabilities/cap:1",
            "capabilities/cap:1/nonces/0"
        ));
        assert!(keys_conflict(
            "capabilities/cap:1/nonces/0",
            "capabilities/cap:1"
        ));
        assert!(keys_conflict("objects/obj:1", "objects/obj:1/value"));
        // A shared prefix that is not a whole segment is a different key.
        assert!(!keys_conflict("accounts/alice", "accounts/alice2"));
        // Sibling entries never conflict.
        assert!(!keys_conflict("accounts/a/balance", "accounts/b/balance"));
        assert!(!keys_conflict("sequences/a", "sequences/b"));
    }

    #[test]
    fn only_successful_results_apply() {
        use crate::models::{STATUS_ABORT, STATUS_SUCCESS};
        let state = empty_state();
        let results = vec![
            crate::models::TransactionResult {
                index: 0,
                status: STATUS_SUCCESS.to_string(),
                abort_code: None,
                gas_used: 1,
                sequence_number: 1,
                writes: vec![StateWrite::put("sequences/a", Json::Int(1))],
                events: vec![],
            },
            crate::models::TransactionResult {
                index: 1,
                status: STATUS_ABORT.to_string(),
                abort_code: Some(2),
                gas_used: 1,
                sequence_number: 1,
                writes: vec![StateWrite::put("sequences/a", Json::Int(9))],
                events: vec![],
            },
        ];
        let updated = apply_result_writes(&state, &results).unwrap();
        assert_eq!(sequence(&updated, "a"), Some(1));
    }
}
