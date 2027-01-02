//! Pure-Rust Group 3 facsimile over IP for siphon-rtp.
//!
//! This crate holds the fax building blocks the engine's fax terminal (and later the T.38 <-> G.711
//! gateway) are made of. So far:
//!
//! - [`ifp`]: the ITU-T T.38 Internet Facsimile Protocol packet, for the 1998 and the 2002 ASN.1
//!   syntax, encoded with BASIC-ALIGNED PER as T.38 clause 7.1 specifies;
//! - [`udptl`]: the UDPTL transport of T.38 clause 9.1 and Annex A, with redundancy recovery both ways.
//!
//! Both parse untrusted bytes off the network: decoding never panics, validates the whole encoding
//! before handing anything out, and borrows from the datagram rather than allocating.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
pub mod ifp;
mod per;
pub mod udptl;

pub use error::FaxCodecError;
pub use ifp::{
    DataField, DataFields, DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax,
};
pub use udptl::{ErrorRecovery, OctetStrings, Reception, UdptlPacket, UdptlReceiver, UdptlSender};
