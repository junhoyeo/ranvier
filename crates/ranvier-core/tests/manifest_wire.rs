//! Manifest schema cases shared with the Python wire decoder.

use ranvier_core::json::{parse, Json};
use ranvier_core::models::InputManifest;

#[test]
fn manifest_wire_contract() {
    let fixture = parse(include_str!("../../../fixtures/parity_batch.json")).unwrap();
    let cases = parse(include_str!("../../../fixtures/manifest_wire_cases.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let mut raw = fixture.get("manifest").unwrap().clone();
        let path = case.get("path").unwrap().as_str().unwrap();
        let mut parts = path.split('.');
        let key = parts.next_back().unwrap();
        let mut parent = &mut raw;
        for part in parts {
            parent = match parent {
                Json::Object(map) => map.get_mut(part).unwrap(),
                Json::Array(list) => &mut list[part.parse::<usize>().unwrap()],
                _ => panic!("invalid fixture path: {path}"),
            };
        }
        parent
            .as_object_mut()
            .unwrap()
            .insert(key.into(), case.get("value").unwrap().clone());
        let parsed = InputManifest::from_json(&raw);
        if case.get("valid").unwrap().as_bool().unwrap() {
            assert_eq!(parsed.unwrap().to_json(), raw, "{path}");
        } else {
            assert!(parsed.is_err(), "accepted invalid {path}");
        }
    }
}
