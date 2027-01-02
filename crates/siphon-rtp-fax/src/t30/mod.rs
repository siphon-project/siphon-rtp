//! ITU-T T.30 frames as T.38 carries them.
//!
//! - [`frame`]: the HDLC frame (address, control, FCF, FIF) and every facsimile control field;
//! - [`capabilities`]: the DIS, DTC and DCS bit field of Table 2;
//! - [`ident`]: CSI, TSI and the other 20-digit identifications;
//! - [`ecm`]: the error correction mode frames of Annex A and T.4 Annex A;
//! - [`session`]: what both roles share: the clock and timers, the negotiated session, failures;
//! - [`receiver`]: the called terminal's procedure, with and without error correction mode, as a
//!   sans-I/O state machine;
//! - [`transmitter`]: the calling terminal's procedure for sending, with and without error
//!   correction mode.
//!
//! The parsers take frames off the network: they never panic and borrow from the frame.
//!
//! Bit order is the one thing to keep straight. T.38 carries the first bit T.30 transmits in the
//! most significant bit of an octet (T.38 §7.1.2). FCFs and the Table 2 bit field are defined in
//! transmission order, so they read as written; numbers and characters are sent least significant bit
//! first, so on T.38 each of those octets is bit-reversed. Each module says which applies.

mod block;
pub mod capabilities;
pub mod ecm;
pub mod frame;
pub mod ident;
pub mod receiver;
mod send_block;
pub mod session;
pub mod transmitter;

use thiserror::Error;

pub use capabilities::{Capabilities, CapabilitiesBuilder, ModemCapability, SignallingRate};
pub use ecm::{FcdFrame, PartialPageRequest, PartialPageSignal, PostMessage};
pub use frame::{Fcf, Frame};
pub use receiver::{
    Coding, FailReason, ImageData, Negotiated, Output, PageQuality, Receiver, ReceiverConfig,
    ReceiverEvent,
};
pub use transmitter::{Transmitter, TransmitterConfig, TransmitterEvent, TransmitterOutput};

/// Why a T.30 frame or one of its information fields is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum T30Error {
    /// Fewer octets than address, control and FCF.
    #[error("T.30 frame of {0} octets is shorter than address, control and FCF")]
    FrameTooShort(usize),
    /// An address other than `1111 1111` (T.30 §5.3.4).
    #[error("T.30 address {0:#04x} is not 0xff")]
    Address(u8),
    /// A control field other than `1100 X000` (T.30 §5.3.5).
    #[error("T.30 control field {0:#04x} is neither 0xc0 nor 0xc8")]
    Control(u8),
    /// An FCF octet no signal uses.
    #[error("unknown T.30 FCF {0:#04x}")]
    UnknownFcf(u8),
    /// An information field of the wrong size for its signal.
    #[error("{signal} FIF of {length} octets, expected {minimum}")]
    FifLength {
        /// The signal whose FIF it is.
        signal: &'static str,
        /// The size (or the minimum size) the signal requires.
        minimum: usize,
        /// The size received.
        length: usize,
    },
    /// DCS or CTC bits 11 to 14 that Table 2 marks invalid, reserved or not used.
    #[error("data signalling rate {0:#06b} is not a DCS rate")]
    SignallingRate(u8),
    /// A Table 2 bit number outside 1 to 128.
    #[error("capability bit {0} is outside 1 to 128")]
    CapabilityBit(u16),
    /// A character outside T.30 Table 3 (digits, "+" and space) in an identification.
    #[error("character {0:#04x} is not allowed in a T.30 identification")]
    IdentCharacter(u8),
    /// An identification longer than 20 characters.
    #[error("identification of {0} characters exceeds 20")]
    IdentTooLong(usize),
    /// An FCF2 value Figure A.2 does not use.
    #[error("FCF2 {0:#04x} is not a post-message command")]
    Fcf2(u8),
    /// An FCD facsimile data field outside 1 to 256 octets.
    #[error("FCD data field of {0} octets, expected 1 to 256")]
    FcdDataLength(usize),
    /// A block frame count outside 1 to 256.
    #[error("{0} frames in a block, expected 1 to 256")]
    BlockFrames(u16),
    /// A rate cap below 2400 bit/s, the lowest T.30 rate.
    #[error("rate cap of {0} bit/s is below the lowest T.30 rate, 2400 bit/s")]
    RateCap(u32),
}
