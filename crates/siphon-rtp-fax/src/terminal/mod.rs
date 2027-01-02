//! Fax terminals over T.38: the [`t30`](crate::t30) roles bound to a UDPTL stream.
//!
//! [`link`] is the role-agnostic T.38 side (datagrams in, T.30 inputs out; T.30 frames in, paced
//! datagrams out). [`ReceivingTerminal`] pairs it with the T.30 [`Receiver`](crate::t30::Receiver),
//! [`SendingTerminal`] with the [`Transmitter`](crate::t30::Transmitter).

pub mod link;
pub mod receiving;
pub mod sending;

pub use link::{LinkConfig, LinkInput, Sent, Signal, T38Link};
pub use receiving::{PageData, ReceivingConfig, ReceivingTerminal};
pub use sending::{SendingConfig, SendingEvent, SendingTerminal};
