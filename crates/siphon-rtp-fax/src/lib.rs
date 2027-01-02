//! Pure-Rust Group 3 facsimile over IP for siphon-rtp.
//!
//! This crate holds the fax building blocks the engine's fax terminal (and later the T.38 <-> G.711
//! gateway) are made of. So far:
//!
//! - [`ifp`]: the ITU-T T.38 Internet Facsimile Protocol packet, for the 1998 and the 2002 ASN.1
//!   syntax, encoded with BASIC-ALIGNED PER as T.38 clause 7.1 specifies;
//! - [`udptl`]: the UDPTL transport of T.38 clause 9.1 and Annex A, with redundancy recovery both ways;
//! - [`hdlc`]: reassembly of T.30 HDLC frames from the IFP data fields that carry them;
//! - [`t30`]: the T.30 frames themselves: signals, the DIS/DCS capability field, identifications and
//!   the error correction mode frames, the called terminal's procedure and the sending one;
//! - [`terminal`]: both procedures bound to a T.38 session: UDPTL datagrams in and out;
//! - [`t4`]: the page data the procedures carry, T.4 MH and MR and T.6 MMR, decoded into rows (with
//!   the copy quality a receiver answers with) and coded from them;
//! - [`tiff`]: TIFF Class F, the received pages written as a file and the pages of a file to send
//!   read and coded the way the receiver allows.
//!
//! All of them parse untrusted bytes off the network: decoding never panics, validates what it hands
//! out, and borrows from the input rather than allocating.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
pub mod hdlc;
pub mod ifp;
mod per;
pub mod t30;
pub mod t4;
pub mod terminal;
pub mod tiff;
pub mod udptl;

pub use error::FaxCodecError;
pub use hdlc::{HdlcAssembler, HdlcEvent};
pub use ifp::{
    DataField, DataFields, DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax,
};
pub use t30::T30Error;
pub use udptl::{ErrorRecovery, OctetStrings, Reception, UdptlPacket, UdptlReceiver, UdptlSender};
