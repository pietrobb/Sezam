//! Review c02cc47 (R17, open from review 9): every unsent write walked its
//! chain of signed archives again, so one batch over a long chain was
//! quadratic. The chain ends are found once per call.

use serde_json::{json, Value};

#[test]
fn a_batch_over_one_long_chain_is_linear() {
    let n = 20_000;
    let successors: serde_json::Map<String, Value> = (0..n)
        .map(|i| (format!("k{i}"), json!(format!("k{}", i + 1))))
        .collect();
    let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
    let input = json!({ "successors": successors, "held": [format!("k{n}")], "keys": keys });
    let started = std::time::Instant::now();
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "reseal_targets",
        &input.to_string(),
    ))
    .unwrap();
    let elapsed = started.elapsed();
    let targets = out["ok"].as_array().expect("reseal_targets answers a list");
    assert_eq!(targets.len(), n);
    assert!(targets.iter().all(|t| t == &targets[0]), "{:?}", targets[0]);
    assert!(
        targets[0].to_string().contains(&format!("k{n}")),
        "{:?}",
        targets[0]
    );
    assert!(elapsed.as_millis() < 2_000, "{elapsed:?}");
}
