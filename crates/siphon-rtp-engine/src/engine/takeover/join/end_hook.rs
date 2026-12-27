//! A panic injected into the end of a join, to prove the sweep finds a join whose end failed.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

fn armed() -> &'static Mutex<HashMap<usize, u32>> {
    static ARMED: OnceLock<Mutex<HashMap<usize, u32>>> = OnceLock::new();
    ARMED.get_or_init(Mutex::default)
}

/// The key of an engine: tests share call ids, never an engine.
pub(in crate::engine) fn key<T>(engine: &T) -> usize {
    std::ptr::from_ref(engine) as usize
}

/// Make every end of a join on this engine panic from now on.
pub(in crate::engine) fn arm(engine: usize) {
    armed().lock().expect("armed").insert(engine, 0);
}

/// Stop panicking; how many times it did.
pub(in crate::engine) fn disarm(engine: usize) -> u32 {
    armed().lock().expect("armed").remove(&engine).unwrap_or(0)
}

pub(super) fn fire(engine: usize) {
    let hit = {
        let mut armed = armed().lock().expect("armed");
        armed.get_mut(&engine).map(|hits| *hits += 1).is_some()
    };
    assert!(!hit, "injected panic in the end of a join");
}
