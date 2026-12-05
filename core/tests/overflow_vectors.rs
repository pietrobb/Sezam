//! R11-P1-6: tests/vectors/core_overflow.json through the JSON interface
//! every client calls: what overflowed is refused or answered unwrapped.

use serde_json::Value;

#[test]
fn nothing_overflows() {
    let path = format!(
        "{}/../tests/vectors/core_overflow.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let op = case["op"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let out: Value = serde_json::from_str(&sezam_sync_core::json::call(op, input)).unwrap();
        if case["refused"] == Value::Bool(true) {
            let error = out["error"]
                .as_str()
                .unwrap_or_else(|| panic!("{case}: {out}"));
            assert_ne!(error, "internal", "{case}");
        } else {
            assert_eq!(out["ok"], case["ok"], "{case}");
        }
    }
}
