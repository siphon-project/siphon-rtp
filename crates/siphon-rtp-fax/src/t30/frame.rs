//! T.30 HDLC frames: address, control, facsimile control field (FCF) and the FIF that follows.
//!
//! Octet order as T.38 carries it (T.38 §7.1.2 / §7.4): the first bit T.30 transmits is the most
//! significant bit of the octet, so an FCF written "X010 0001" in T.30 §5.3.6.1 is the octet
//! `0b?010_0001`, and the control field "1100 X000" (§5.3.5) is `0xC0` or `0xC8`. T.38 carries no
//! FCS: the `hdlc-fcs-OK` field type stands for a frame whose FCS checked.

use super::T30Error;

/// The HDLC address field, the only format on the switched network (T.30 §5.3.4).
pub const ADDRESS: u8 = 0xFF;
/// Control field of a non-final frame (T.30 §5.3.5, X = 0).
pub const CONTROL_NON_FINAL: u8 = 0xC0;
/// Control field of the final frame before an expected response (T.30 §5.3.5, X = 1).
pub const CONTROL_FINAL: u8 = 0xC8;
/// The X bit of an FCF (T.30 §5.3.6.1): 1 from the terminal that received a valid DIS.
const X_BIT: u8 = 0x80;

macro_rules! fcf_codes {
    (
        fixed { $( $(#[$fixed_doc:meta])* $fixed:ident = $fixed_code:literal, )* }
        with_x { $( $(#[$x_doc:meta])* $with_x:ident = $x_code:literal, )* }
    ) => {
        /// A facsimile control field, without its X bit.
        ///
        /// Codes are the T.30 §5.3.6.1 / Annex A.4 / T.4 Annex A.3.5 formats with X written as 0.
        /// Initial identification (`0000 XXXX`), command to send (`1000 XXXX`) and the T.4 ECM
        /// in-message frames (`0110 000X`) have no X bit; every other group starts with it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Fcf {
            $( $(#[$fixed_doc])* $fixed, )*
            $( $(#[$x_doc])* $with_x, )*
        }

        impl Fcf {
            /// Every signal, for exhaustive tests.
            #[cfg(test)]
            pub(crate) const ALL: &'static [Fcf] = &[ $( Fcf::$fixed, )* $( Fcf::$with_x, )* ];

            /// The FCF octet with X = 0.
            #[must_use]
            pub const fn code(self) -> u8 {
                match self {
                    $( Fcf::$fixed => $fixed_code, )*
                    $( Fcf::$with_x => $x_code, )*
                }
            }

            /// Whether the first bit of this FCF is the X bit.
            #[must_use]
            pub const fn has_x_bit(self) -> bool {
                match self {
                    $( Fcf::$fixed => false, )*
                    $( Fcf::$with_x => true, )*
                }
            }

            /// The T.30 abbreviation, for logs.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Fcf::$fixed => stringify!($fixed), )*
                    $( Fcf::$with_x => stringify!($with_x), )*
                }
            }

            /// Decode an FCF octet into the signal and its X bit.
            ///
            /// # Errors
            /// [`T30Error::UnknownFcf`] for an octet no T.30 signal uses.
            pub fn decode(octet: u8) -> Result<(Self, bool), T30Error> {
                // The X-less groups are matched on the whole octet first: with their first bit
                // masked off, `1000 0001` (DTC) would read as `0000 0001` (DIS).
                match octet {
                    $( $fixed_code => return Ok((Fcf::$fixed, false)), )*
                    _ => {}
                }
                let x = octet & X_BIT != 0;
                match octet & !X_BIT {
                    $( $x_code => Ok((Fcf::$with_x, x)), )*
                    _ => Err(T30Error::UnknownFcf(octet)),
                }
            }
        }
    };
}

fcf_codes! {
    fixed {
        /// Digital identification signal (§5.3.6.1.1).
        Dis = 0x01,
        /// Called subscriber identification.
        Csi = 0x02,
        /// Non-standard facilities.
        Nsf = 0x04,
        /// Digital transmit command (§5.3.6.1.2).
        Dtc = 0x81,
        /// Calling subscriber identification.
        Cig = 0x82,
        /// Password (polling).
        Pwd = 0x83,
        /// Non-standard facilities command.
        Nsc = 0x84,
        /// Selective polling.
        Sep = 0x85,
        /// Polled subaddress.
        Psa = 0x86,
        /// Calling subscriber internet address.
        Cia = 0x87,
        /// Internet selective polling address.
        Isp = 0x88,
        /// Facsimile coded data frame (T.4 Annex A.3.5).
        Fcd = 0x60,
        /// Return to control for partial page (T.4 Annex A.3.5).
        Rcp = 0x61,
    }
    with_x {
        /// Digital command signal (§5.3.6.1.3).
        Dcs = 0x41,
        /// Transmitting subscriber identification.
        Tsi = 0x42,
        /// Subaddress.
        Sub = 0x43,
        /// Non-standard facilities set-up.
        Nss = 0x44,
        /// Sender identification.
        Sid = 0x45,
        /// Transmitting subscriber internet address.
        Tsa = 0x46,
        /// Internet routing address.
        Ira = 0x47,
        /// Continue to correct (Annex A.4.1).
        Ctc = 0x48,
        /// Confirmation to receive (§5.3.6.1.4).
        Cfr = 0x21,
        /// Failure to train.
        Ftt = 0x22,
        /// Response for continue to correct (Annex A.4.2).
        Ctr = 0x23,
        /// Called subscriber internet address.
        Csa = 0x24,
        /// End of message (§5.3.6.1.6).
        Eom = 0x71,
        /// Multipage signal.
        Mps = 0x72,
        /// End of retransmission (Annex A.4.3).
        Eor = 0x73,
        /// End of procedure.
        Eop = 0x74,
        /// Receive ready (Annex A.4.3).
        Rr = 0x76,
        /// End of selection.
        Eos = 0x78,
        /// Procedure interrupt, end of message.
        PriEom = 0x79,
        /// Procedure interrupt, multipage signal.
        PriMps = 0x7A,
        /// Procedure interrupt, end of procedure.
        PriEop = 0x7C,
        /// Partial page signal (Annex A.4.3).
        Pps = 0x7D,
        /// Message confirmation (§5.3.6.1.7).
        Mcf = 0x31,
        /// Retrain negative.
        Rtn = 0x32,
        /// Retrain positive.
        Rtp = 0x33,
        /// Procedure interrupt negative.
        Pin = 0x34,
        /// Procedure interrupt positive.
        Pip = 0x35,
        /// Receive not ready (Annex A.4.4).
        Rnr = 0x37,
        /// Response for end of retransmission (Annex A.4.4).
        Err = 0x38,
        /// Partial page request (Annex A.4.4).
        Ppr = 0x3D,
        /// File diagnostics message (BFT).
        Fdm = 0x3F,
        /// Field not valid (§5.3.6.1.8).
        Fnv = 0x53,
        /// Transmit ready.
        Tr = 0x56,
        /// Transmit not ready.
        Tnr = 0x57,
        /// Command repeat.
        Crp = 0x58,
        /// Disconnect.
        Dcn = 0x5F,
    }
}

/// One T.30 HDLC frame without its flags and FCS, borrowing its FIF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Control field X bit: the last frame before the sender expects a response (T.30 §5.3.5).
    pub final_frame: bool,
    /// The signal.
    pub fcf: Fcf,
    /// The FCF's X bit. Always false for signals without one ([`Fcf::has_x_bit`]).
    pub x: bool,
    /// The facsimile information field: every octet after the FCF.
    pub fif: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Parse the octets of one frame as T.38 delivers them: address, control, FCF, FIF.
    ///
    /// # Errors
    /// [`T30Error::FrameTooShort`] for fewer than three octets, [`T30Error::Address`] and
    /// [`T30Error::Control`] for anything but the single formats T.30 defines, and
    /// [`T30Error::UnknownFcf`].
    pub fn parse(octets: &'a [u8]) -> Result<Self, T30Error> {
        let [address, control, fcf, fif @ ..] = octets else {
            return Err(T30Error::FrameTooShort(octets.len()));
        };
        if *address != ADDRESS {
            return Err(T30Error::Address(*address));
        }
        let final_frame = match *control {
            CONTROL_FINAL => true,
            CONTROL_NON_FINAL => false,
            other => return Err(T30Error::Control(other)),
        };
        let (fcf, x) = Fcf::decode(*fcf)?;
        Ok(Self {
            final_frame,
            fcf,
            x,
            fif,
        })
    }

    /// Append the frame's octets (address, control, FCF, FIF) to `out`.
    ///
    /// The X bit is written only for signals that have one; `x` is ignored for the others.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(ADDRESS);
        out.push(if self.final_frame {
            CONTROL_FINAL
        } else {
            CONTROL_NON_FINAL
        });
        let x = if self.x && self.fcf.has_x_bit() {
            X_BIT
        } else {
            0
        };
        out.push(self.fcf.code() | x);
        out.extend_from_slice(self.fif);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fcf_decodes_from_its_code_with_and_without_x() {
        for &fcf in Fcf::ALL {
            assert_eq!(Fcf::decode(fcf.code()), Ok((fcf, false)), "{}", fcf.name());
            if fcf.has_x_bit() {
                assert_eq!(
                    Fcf::decode(fcf.code() | X_BIT),
                    Ok((fcf, true)),
                    "{}",
                    fcf.name()
                );
            }
        }
    }

    #[test]
    fn no_two_fcfs_share_an_octet() {
        let mut seen = std::collections::HashMap::new();
        for &fcf in Fcf::ALL {
            let mut octets = vec![fcf.code()];
            if fcf.has_x_bit() {
                octets.push(fcf.code() | X_BIT);
            }
            for octet in octets {
                if let Some(other) = seen.insert(octet, fcf) {
                    assert_eq!(other, fcf, "octet {octet:#04x}");
                }
            }
        }
    }

    #[test]
    fn spec_formats_map_to_the_written_bit_order() {
        // T.30 §5.3.6.1: DIS "0000 0001", DTC "1000 0001", DCS "X100 0001", CFR "X010 0001",
        // MCF "X011 0001", DCN "X101 1111"; T.4 A.3.5: FCD "0110 0000".
        assert_eq!(Fcf::decode(0b0000_0001), Ok((Fcf::Dis, false)));
        assert_eq!(Fcf::decode(0b1000_0001), Ok((Fcf::Dtc, false)));
        assert_eq!(Fcf::decode(0b1100_0001), Ok((Fcf::Dcs, true)));
        assert_eq!(Fcf::decode(0b0010_0001), Ok((Fcf::Cfr, false)));
        assert_eq!(Fcf::decode(0b1011_0001), Ok((Fcf::Mcf, true)));
        assert_eq!(Fcf::decode(0b1101_1111), Ok((Fcf::Dcn, true)));
        assert_eq!(Fcf::decode(0b0110_0000), Ok((Fcf::Fcd, false)));
    }

    #[test]
    fn unused_octets_are_refused() {
        for octet in [0x00, 0x03, 0x8F, 0x62, 0xE0, 0x10, 0x7F] {
            assert_eq!(
                Fcf::decode(octet),
                Err(T30Error::UnknownFcf(octet)),
                "{octet:#04x}"
            );
        }
    }

    #[test]
    fn parses_the_cfr_frame_wireshark_dissects() {
        // The CFR checked with Wireshark's T.30 dissector in the IFP codec tests.
        let frame = Frame::parse(&[0xFF, 0xC8, 0x21]).unwrap();
        assert_eq!(
            frame,
            Frame {
                final_frame: true,
                fcf: Fcf::Cfr,
                x: false,
                fif: &[]
            }
        );
    }

    #[test]
    fn parses_a_dis_from_the_spandsp_fixture() {
        // v2-ecm fixture, side B: the DIS Wireshark decodes as V.27 ter, V.29 and V.17.
        let octets = [
            0xFF, 0xC8, 0x01, 0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18,
        ];
        let frame = Frame::parse(&octets).unwrap();
        assert!(frame.final_frame);
        assert_eq!(frame.fcf, Fcf::Dis);
        assert_eq!(frame.fif, &octets[3..]);
    }

    #[test]
    fn malformed_frames_are_refused() {
        assert_eq!(Frame::parse(&[]), Err(T30Error::FrameTooShort(0)));
        assert_eq!(Frame::parse(&[0xFF, 0xC8]), Err(T30Error::FrameTooShort(2)));
        assert_eq!(
            Frame::parse(&[0x03, 0xC8, 0x21]),
            Err(T30Error::Address(0x03))
        );
        // 0x13 is the control octet in LSB-first order: a peer that forgot T.38's bit order.
        assert_eq!(
            Frame::parse(&[0xFF, 0x13, 0x21]),
            Err(T30Error::Control(0x13))
        );
        assert_eq!(
            Frame::parse(&[0xFF, 0xC0, 0x00]),
            Err(T30Error::UnknownFcf(0x00))
        );
    }

    #[test]
    fn encode_writes_x_only_where_the_signal_has_it() {
        let mut out = Vec::new();
        Frame {
            final_frame: true,
            fcf: Fcf::Mcf,
            x: true,
            fif: &[],
        }
        .encode(&mut out);
        assert_eq!(out, [0xFF, 0xC8, 0xB1]);

        out.clear();
        Frame {
            final_frame: false,
            fcf: Fcf::Csi,
            x: true,
            fif: &[0x04, 0x0C],
        }
        .encode(&mut out);
        assert_eq!(out, [0xFF, 0xC0, 0x02, 0x04, 0x0C]);
    }

    #[test]
    fn encode_then_parse_preserves_every_signal() {
        for &fcf in Fcf::ALL {
            for x in [false, true] {
                let frame = Frame {
                    final_frame: x,
                    fcf,
                    x: x && fcf.has_x_bit(),
                    fif: &[0x55, 0xAA],
                };
                let mut out = Vec::new();
                frame.encode(&mut out);
                assert_eq!(Frame::parse(&out), Ok(frame));
            }
        }
    }
}
