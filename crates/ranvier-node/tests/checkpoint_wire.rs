//! Shared local reference checkpoint vectors. No call or chain state is involved.

use ranvier_core::json::{self, Json};
use ranvier_node::checkpoint::{CheckpointEntry, CheckpointManifest};

const FIXTURE: &str = include_str!("../../../fixtures/reference_checkpoint_wire.json");

fn omissions_and_edits(raw: &Json, edits: &Json, mut rejected: impl FnMut(&Json) -> bool) {
    for key in raw.as_object().unwrap().keys() {
        let mut changed = raw.clone();
        changed.as_object_mut().unwrap().remove(key);
        assert!(rejected(&changed), "missing {key}");
    }
    for (key, values) in edits.as_object().unwrap() {
        for value in values.as_array().unwrap() {
            let mut changed = raw.clone();
            changed
                .as_object_mut()
                .unwrap()
                .insert(key.clone(), value.clone());
            assert!(rejected(&changed), "invalid {key}");
        }
    }
}

#[test]
fn decoded_checkpoint_preserves_both_commitments() {
    let fixture = json::parse(FIXTURE).unwrap();
    let raw = fixture.get("checkpoint").unwrap();
    let cp = CheckpointManifest::from_json(raw).unwrap();
    assert_eq!(cp.to_json(), *raw);
    assert_eq!(
        cp.digest(),
        fixture.get("expected_digest").unwrap().as_str().unwrap()
    );
    assert_eq!(
        cp.commitment_bytes(),
        fixture
            .get("expected_commitment_utf8")
            .unwrap()
            .as_str()
            .unwrap()
            .as_bytes()
    );
    let alt = fixture.get("other_valid").unwrap();
    assert_eq!(CheckpointManifest::from_json(alt).unwrap().to_json(), *alt);
}

#[test]
fn checkpoint_and_entry_decoders_enforce_the_shared_schema() {
    let fixture = json::parse(FIXTURE).unwrap();
    let raw = fixture.get("checkpoint").unwrap();
    omissions_and_edits(
        raw,
        fixture.get("invalid_checkpoint_edits").unwrap(),
        |changed| CheckpointManifest::from_json(changed).is_err(),
    );
    let entry = &raw.get("entries").unwrap().as_array().unwrap()[0];
    omissions_and_edits(
        entry,
        fixture.get("invalid_entry_edits").unwrap(),
        |changed| {
            let mut cp = raw.clone();
            cp.as_object_mut()
                .unwrap()
                .insert("entries".into(), Json::Array(vec![changed.clone()]));
            CheckpointEntry::from_json(changed).is_err()
                && CheckpointManifest::from_json(&cp).is_err()
        },
    );
}
