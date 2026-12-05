//! Review e443cbc H1 in the core (review 11 R11-P2-4, mutant R7): the
//! server's walk over a member's rotations visits each key once, so a cycle
//! of rotations (X -> Y -> X, rules 1) ends it. A walk that does not leave
//! the cycle spins forever; the walk runs on its own thread and must answer
//! within a bound, or this test fails instead of hanging.

use std::collections::HashMap;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use sezam_sync_core::server::{after, Keys};

fn keys(n: u8) -> Keys {
    (
        format!("{n:02x}").repeat(32),
        format!("{:02x}", n + 100).repeat(32),
    )
}

#[test]
fn a_walk_over_a_rotation_cycle_ends() {
    let (x, y, z) = (keys(1), keys(2), keys(3));
    // x -> y -> z -> y: a cycle that does not pass the start again.
    let rotated: HashMap<Option<Keys>, Keys> = HashMap::from([
        (Some(x.clone()), y.clone()),
        (Some(y.clone()), z.clone()),
        (Some(z.clone()), y.clone()),
    ]);
    let (sender, answer) = mpsc::channel();
    let start = x.clone();
    thread::spawn(move || sender.send(after(&rotated, &start)).ok());
    let chain = answer
        .recv_timeout(Duration::from_secs(20))
        .expect("the rotation walk did not leave the cycle in 20 s");
    assert_eq!(chain, vec![y, z]);
}
