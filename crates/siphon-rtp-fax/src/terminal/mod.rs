//! Fax terminals over T.38: the [`t30`](crate::t30) roles bound to a UDPTL stream.
//!
//! [`link`] is the role-agnostic T.38 side (datagrams in, T.30 inputs out; T.30 frames in, paced
//! datagrams out). [`ReceivingTerminal`] pairs it with the T.30 [`Receiver`](crate::t30::Receiver).

pub mod link;
pub mod receiving;

pub use link::{LinkConfig, LinkInput, Sent, T38Link};
pub use receiving::{PageData, ReceivingConfig, ReceivingTerminal};
