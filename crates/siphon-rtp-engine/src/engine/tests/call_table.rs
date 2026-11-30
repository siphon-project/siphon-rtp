//! The live-call table's slot size.
//!
//! A `DashMap` shard is a hash table that never gives memory back: removing an entry leaves the
//! table at the capacity it reached, and a shard grows again whenever its own peak of live calls
//! does. Over a long run every shard meets a new random peak now and then, so the table ratchets up
//! a few slots at a time while the number of live calls stays flat. With the call held inline, each
//! slot is the whole `Call` and each ratchet step keeps tens of kilobytes for good (a 4 h soak read
//! it as about 15 bytes per call that never came back). Held behind a pointer, a slot is the key
//! and one pointer, so the same ratchet costs a few hundred bytes over the life of the process.

use super::*;

/// The size of one slot of `map`'s tables: what every unit of capacity a shard keeps costs.
fn slot_size<K, V>(_: &DashMap<K, V>) -> usize {
    std::mem::size_of::<(K, V)>()
}

#[tokio::test]
async fn a_slot_of_the_live_call_table_is_a_key_and_a_pointer_not_a_whole_call() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let pointer_slot = std::mem::size_of::<(String, Box<()>)>();
    assert_eq!(
        slot_size(&engine.calls),
        pointer_slot,
        "the call table must hold each call behind a pointer, so capacity a shard keeps after a \
         peak costs a pointer per slot, not a whole call"
    );
}
