//! Numbers (core/src/number.rs): tests/vectors/numbers.json, and what the
//! three rules promise, with random values.

use std::collections::HashSet;

use serde_json::Value;
use sezam_sync_core::number::{
    login_step, next_number, number_allowed, Record, HIGHEST, HIGHEST_TIME,
};

fn answer(op: &str, case: &Value) -> Value {
    let mut input = case.clone();
    let fields = input.as_object_mut().unwrap();
    for not_an_input in ["name", "line", "expect"] {
        fields.remove(not_an_input);
    }
    let out = sezam_sync_core::json::call(op, &input.to_string());
    serde_json::from_str(&out).unwrap()
}

fn vectors(op: &str) -> Vec<Value> {
    let path = format!(
        "{}/../tests/vectors/numbers.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc[op].as_array().unwrap().clone()
}

#[test]
fn each_case_as_the_table_says() {
    for (op, at_least) in [
        ("next_number", 17),
        ("number_allowed", 13),
        ("login_step", 18),
    ] {
        let cases = vectors(op);
        assert!(cases.len() >= at_least, "{op}: {}", cases.len());
        for case in cases {
            assert_eq!(answer(op, &case)["ok"], case["expect"], "{op}: {case}");
        }
    }
    // Every line of the table but 11: an account the server does not have.
    let lines: HashSet<u64> = vectors("login_step")
        .iter()
        .map(|c| c["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, (1..=15).filter(|line| *line != 11).collect());
}

/// Numbers from a seed (splitmix64), so a failure can be run again.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> i64 {
        (self.next() % n) as i64
    }

    /// A number: small, anywhere in 32 bits, or next to one that matters.
    fn number(&mut self) -> i64 {
        let edges = [0, HIGHEST_TIME, HIGHEST, i64::from(i32::MAX), 1 << 53];
        match self.below(3) {
            0 => self.below(5),
            1 => self.below(1 << 31),
            _ => (edges[self.below(5) as usize] + self.below(7) - 3).max(0),
        }
    }
}

#[test]
fn the_server_takes_every_number_a_device_gives() {
    let mut random = Random(41);
    for _ in 0..1_000_000 {
        let (base, highest) = (random.number(), random.number());
        let now = match random.below(4) {
            0 => None,
            1 => Some(-random.number()),
            _ => Some(random.number()),
        };
        let n = next_number(base, highest, now).unwrap();
        let said = format!("base {base}, highest {highest}, now {now:?}: {n}");
        assert!(n > base && number_allowed(n, base), "{said}");
        // Above all this device ever sent, unless nothing below the limit is.
        assert!(
            n > highest || (n == base + 1 && highest >= HIGHEST),
            "{said}"
        );
        // The time, as soon as it is past both and no clock is far ahead.
        let time = now.unwrap_or(0);
        if time > base.max(highest) && time <= HIGHEST_TIME {
            assert_eq!(n, time, "{said}");
        }
        assert!(n <= HIGHEST || n == base + 1, "{said}");
    }
}

#[test]
fn nothing_follows_the_last_number_of_all() {
    for (base, highest) in [(i64::MAX, 0), (0, i64::MAX)] {
        assert!(next_number(base, highest, None).is_err());
    }
    assert!(!number_allowed(i64::MAX, i64::MAX));
}

#[test]
fn a_time_left_out_is_refused_and_not_unknown() {
    let input = serde_json::json!({"base": 1, "highest": 1});
    assert!(answer("next_number", &input)["error"].is_string());
    let input = serde_json::json!({"server": null, "replaced": false});
    assert!(answer("login_step", &input)["error"].is_string());
}

#[test]
fn a_record_without_its_salt_is_not_the_same_one() {
    let nameless = Record {
        number: 5,
        salt: String::new(),
    };
    assert!(login_step(Some(&nameless), Some(&nameless), false).is_err());
    assert!(login_step(None, None, false).is_err());
}

/// One person, three devices and a server that is put back now and then: when
/// each device asked twice, all have the record with the highest number.
#[test]
fn after_a_restore_the_newest_password_counts_everywhere() {
    let mut random = Random(4);
    for world in 0..20_000 {
        let first = Record {
            number: 1,
            salt: "s0".to_string(),
        };
        let mut server = first.clone();
        let mut backups = vec![first.clone()];
        let mut devices = [first.clone(), first.clone(), first];
        let mut now = 0;
        for step in 1..12 {
            now += random.below(3);
            let i = random.below(3) as usize;
            match random.below(4) {
                // A new password, on a device that is in step.
                0 => {
                    settle(&mut devices[i], &mut server);
                    let n = next_number(server.number, devices[i].number, Some(now)).unwrap();
                    assert!(number_allowed(n, server.number));
                    server = Record {
                        number: n,
                        salt: format!("s{step}"),
                    };
                    devices[i] = server.clone();
                }
                1 => backups.push(server.clone()),
                2 => server = backups[random.below(backups.len() as u64) as usize].clone(),
                _ => settle(&mut devices[i], &mut server),
            }
        }
        let highest = devices.iter().map(|d| d.number).max().unwrap();
        for _ in 0..2 {
            for device in &mut devices {
                settle(device, &mut server);
            }
        }
        assert!(server.number >= highest, "world {world}");
        for device in &devices {
            assert_eq!(*device, server, "world {world}");
        }
    }
}

fn settle(device: &mut Record, server: &mut Record) {
    match login_step(Some(device), Some(server), false).unwrap() {
        "same" => {}
        "take" => *device = server.clone(),
        "give" => *server = device.clone(),
        other => panic!("{other}"),
    }
}
