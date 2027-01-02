//! What both T.30 roles share: the session clock and timers, what a DCS settles on, why a session
//! fails, and the frame helpers.

use super::capabilities::{ModemCapability, SignallingRate};
use super::frame::{Fcf, Frame};

/// Milliseconds on the session's logical clock.
pub type Millis = u64;

/// T1: how long the terminals keep trying to identify each other (T.30 §5.4.3.1, 35 ± 5 s).
pub const T1: Millis = 35_000;
/// T2: how long to wait for a command (T.30 §5.4.3.1, 6 ± 1 s).
pub const T2: Millis = 6_000;
/// T4: how long to wait for a response before repeating DIS (T.30 Figure 5-2, 3 s ± 15% for an
/// automatic unit).
pub const T4: Millis = 3_000;
/// T5: how long an ECM transmitter keeps asking a busy receiver whether it is ready, from its first
/// RNR (T.30 A.5.4.1, 60 ± 5 s).
pub const T5: Millis = 60_000;

/// How the pages are coded (T.4 §4, T.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// Modified Huffman, one-dimensional (T.4 §4.1).
    Mh,
    /// Modified READ, two-dimensional (T.4 §4.2): DCS bit 16.
    Mr,
    /// Modified Modified READ (T.6): DCS bit 31, only with ECM.
    Mmr,
}

/// What the session's DCS settled on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// Modem and rate of the pages.
    pub rate: SignallingRate,
    /// R8 x 7.7 lines/mm (fine) rather than 3.85 lines/mm.
    pub fine: bool,
    /// The page coding.
    pub coding: Coding,
    /// The ECM frame size, 256 or 64 octets (DCS bit 28); `None` without ECM.
    pub ecm_frame_size: Option<u16>,
    /// DCS recording length bits 19 and 20, raw (`00` A4, `01` unlimited, `10` B4).
    pub recording_length: u8,
    /// The minimum time a coded scan line takes on the line, DCS bits 21 to 23: 0, 5, 10, 20 or
    /// 40 ms. Without ECM the transmitter pads shorter lines with fill (T.4 §4.1.3).
    pub minimum_scan_line_ms: u8,
    /// The other terminal's identification, if it sent one: the TSI to a receiver, the CSI to a
    /// transmitter.
    pub remote_ident: Option<String>,
}

/// Why a session ended without the whole document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailReason {
    /// The other terminal did not identify itself within T1.
    T1Expired,
    /// An expected command did not come within T2, or a response to a command sent three times.
    Timeout,
    /// The other terminal sent DCN before the document was complete.
    RemoteDisconnect,
    /// The other terminal selected or offered nothing this terminal can work with.
    Incompatible(&'static str),
    /// A signal this terminal cannot act on in this session (polling, ECM signals in a session
    /// without ECM, a procedure interrupt with no operator to answer it).
    Unexpected(Fcf),
    /// The training check failed (FTT) at every rate both terminals have.
    TrainingFailed,
    /// The receiver refused this page's copy quality (RTN) on every try.
    PageRejected(u32),
    /// The caller stopped the session; DCN went out if the session had started.
    Stopped,
}

impl FailReason {
    /// A stable name for the reason, the same for every detail it carries: for logs and for a
    /// control protocol to map onto its own vocabulary.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::T1Expired => "t1_expired",
            Self::Timeout => "timeout",
            Self::RemoteDisconnect => "remote_disconnect",
            Self::Incompatible(_) => "incompatible",
            Self::Unexpected(_) => "unexpected",
            Self::TrainingFailed => "training_failed",
            Self::PageRejected(_) => "page_rejected",
            Self::Stopped => "stopped",
        }
    }
}

impl std::fmt::Display for FailReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::T1Expired => formatter.write_str("the other terminal did not identify itself"),
            Self::Timeout => formatter.write_str("no answer in time"),
            Self::RemoteDisconnect => {
                formatter.write_str("the other terminal disconnected before the end")
            }
            Self::Incompatible(detail) => write!(formatter, "incompatible: {detail}"),
            Self::Unexpected(fcf) => write!(formatter, "unexpected signal {fcf:?}"),
            Self::TrainingFailed => formatter.write_str("training failed at every rate"),
            Self::PageRejected(page) => write!(formatter, "page {page} rejected on every try"),
            Self::Stopped => formatter.write_str("stopped"),
        }
    }
}

/// A frame's octets: address, control, FCF and FIF, the X bit clear: the called terminal's frames
/// (T.30 §5.3.6.1: X is 0 for the terminal that received the response to its DIS).
pub(crate) fn frame_octets(final_frame: bool, fcf: Fcf, fif: &[u8]) -> Vec<u8> {
    frame_octets_with_x(final_frame, fcf, false, fif)
}

/// A frame's octets with the X bit as given (T.30 §5.3.6.1: set by the terminal that received a
/// valid DIS, clear on the other side). Signals without an X bit ignore it.
pub(crate) fn frame_octets_with_x(final_frame: bool, fcf: Fcf, x: bool, fif: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + fif.len());
    Frame {
        final_frame,
        fcf,
        x,
        fif,
    }
    .encode(&mut out);
    out
}

/// Whether a DIS offering `modems` allows the DCS rate `rate` (T.30 Table 2, bits 11 to 14).
pub(crate) fn offers(modems: ModemCapability, rate: SignallingRate) -> bool {
    use SignallingRate as Rate;
    let v27ter = matches!(rate, Rate::V27terAt2400 | Rate::V27terAt4800);
    let v29 = matches!(rate, Rate::V29At7200 | Rate::V29At9600);
    match modems {
        ModemCapability::V27terFallback => rate == Rate::V27terAt2400,
        ModemCapability::V27ter => v27ter,
        ModemCapability::V29 => v29,
        ModemCapability::V27terAndV29 => v27ter || v29,
        ModemCapability::V27terV29AndV17 => true,
        ModemCapability::Other(_) => false,
    }
}

/// The lowest rate T.30 has: a rate cap below it leaves nothing to send at.
pub(crate) const LOWEST_BIT_RATE: u32 = 2_400;

/// Whether `rate` is within the cap `max_bit_rate` (none is no cap).
pub(crate) fn within_cap(max_bit_rate: Option<u32>, rate: SignallingRate) -> bool {
    max_bit_rate.is_none_or(|cap| rate.bit_rate() <= cap)
}

/// The modems a receiver offering `modems` advertises under the cap `max_bit_rate`: the smallest
/// class within `modems` that still reaches the fastest rate the cap allows. A DIS cannot say "V.17
/// up to 12 000" (T.30 Table 2 bits 11 to 14 name modems, not rates), so a cap between two rates of
/// one modem keeps the modem, and a faster DCS is answered FTT, which makes the transmitter step
/// down (T.30 §5.3.6.1.4 item 2: FTT rejects the training and asks for a retrain).
pub(crate) fn capped_modems(modems: ModemCapability, max_bit_rate: Option<u32>) -> ModemCapability {
    let Some(fastest) = SignallingRate::ALL
        .into_iter()
        .find(|&rate| offers(modems, rate) && within_cap(max_bit_rate, rate))
    else {
        return modems;
    };
    [
        ModemCapability::V27terFallback,
        ModemCapability::V27ter,
        ModemCapability::V27terAndV29,
        ModemCapability::V27terV29AndV17,
    ]
    .into_iter()
    .find(|&class| {
        SignallingRate::ALL
            .into_iter()
            .all(|rate| !offers(class, rate) || offers(modems, rate))
            && SignallingRate::ALL
                .into_iter()
                .any(|rate| offers(class, rate) && rate.bit_rate() >= fastest.bit_rate())
    })
    .unwrap_or(modems)
}

/// The minimum scan line time a DCS code (bits 21 to 23) selects, in ms; `None` for the codes Table 2
/// leaves blank in the DCS column (`011`, `101`, `110`: a DIS's "half that at fine" offers, which the
/// DCS has to resolve).
pub(crate) fn dcs_scan_line_ms(code: u8) -> Option<u8> {
    match code {
        0b000 => Some(20),
        0b001 => Some(40),
        0b010 => Some(10),
        0b100 => Some(5),
        0b111 => Some(0),
        _ => None,
    }
}

/// The DCS code for the minimum scan line time a DIS code (bits 21 to 23) asks for, at the
/// resolution the DCS selects (T.30 Table 2): `011`, `110` and `101` offer half the time at fine
/// (T7.7 = 1/2 T3.85), the others the same time at both.
pub(crate) fn dcs_scan_line_code(dis_code: u8, fine: bool) -> u8 {
    match (dis_code & 0b111, fine) {
        // 10 ms at 3.85 l/mm, 5 ms at 7.7.
        (0b011, false) => 0b010,
        (0b011, true) => 0b100,
        // 20 ms at 3.85 l/mm, 10 ms at 7.7.
        (0b110, false) => 0b000,
        (0b110, true) => 0b010,
        // 40 ms at 3.85 l/mm, 20 ms at 7.7.
        (0b101, false) => 0b001,
        (0b101, true) => 0b000,
        (code, _) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_go_out_as_address_control_fcf_and_fif() {
        assert_eq!(frame_octets(true, Fcf::Cfr, &[]), [0xFF, 0xC8, 0x21]);
        assert_eq!(
            frame_octets(false, Fcf::Csi, &[0x8C]),
            [0xFF, 0xC0, 0x02, 0x8C]
        );
    }

    #[test]
    fn a_dis_modem_capability_covers_its_table_2_rates() {
        use SignallingRate as Rate;
        assert!(offers(ModemCapability::V27terFallback, Rate::V27terAt2400));
        assert!(!offers(ModemCapability::V27terFallback, Rate::V27terAt4800));
        assert!(offers(ModemCapability::V27terAndV29, Rate::V29At9600));
        assert!(!offers(ModemCapability::V27terAndV29, Rate::V17At9600));
        assert!(offers(ModemCapability::V27terV29AndV17, Rate::V17At14400));
        assert!(!offers(ModemCapability::Other(0b1111), Rate::V27terAt2400));
    }

    #[test]
    fn dcs_scan_line_codes_map_to_their_times_and_the_blank_ones_to_none() {
        let times: Vec<Option<u8>> = (0..8).map(dcs_scan_line_ms).collect();
        assert_eq!(
            times,
            [
                Some(20),
                Some(40),
                Some(10),
                None,
                Some(5),
                None,
                None,
                Some(0)
            ]
        );
    }

    #[test]
    fn a_dis_half_at_fine_offer_resolves_by_resolution() {
        for (dis, standard, fine) in [
            (0b011, 10, 5),
            (0b110, 20, 10),
            (0b101, 40, 20),
            (0b000, 20, 20),
            (0b111, 0, 0),
        ] {
            assert_eq!(
                dcs_scan_line_ms(dcs_scan_line_code(dis, false)),
                Some(standard)
            );
            assert_eq!(dcs_scan_line_ms(dcs_scan_line_code(dis, true)), Some(fine));
        }
    }

    #[test]
    fn every_fail_reason_has_a_stable_code_whatever_its_detail() {
        for (reason, code) in [
            (FailReason::T1Expired, "t1_expired"),
            (FailReason::Timeout, "timeout"),
            (FailReason::RemoteDisconnect, "remote_disconnect"),
            (FailReason::Incompatible("a"), "incompatible"),
            (FailReason::Incompatible("b"), "incompatible"),
            (FailReason::Unexpected(Fcf::Pps), "unexpected"),
            (FailReason::TrainingFailed, "training_failed"),
            (FailReason::PageRejected(3), "page_rejected"),
            (FailReason::Stopped, "stopped"),
        ] {
            assert_eq!(reason.code(), code, "{reason:?}");
        }
    }

    #[test]
    fn a_fail_reason_displays_its_detail() {
        assert_eq!(
            FailReason::Incompatible("no modem in common").to_string(),
            "incompatible: no modem in common"
        );
        assert_eq!(
            FailReason::PageRejected(2).to_string(),
            "page 2 rejected on every try"
        );
        assert_eq!(
            FailReason::Unexpected(Fcf::Pps).to_string(),
            "unexpected signal Pps"
        );
        assert_eq!(FailReason::Stopped.to_string(), "stopped");
    }

    #[test]
    fn a_cap_keeps_every_rate_at_or_below_it() {
        assert!(within_cap(None, SignallingRate::V17At14400));
        assert!(within_cap(Some(9_600), SignallingRate::V29At9600));
        assert!(within_cap(Some(9_600), SignallingRate::V17At9600));
        assert!(!within_cap(Some(9_599), SignallingRate::V29At9600));
    }

    #[test]
    fn a_capped_dis_never_offers_a_modem_the_terminal_lacks() {
        use ModemCapability as Modems;
        // No cap, or a cap above every rate: the configured modems unchanged.
        assert_eq!(capped_modems(Modems::V29, None), Modems::V29);
        assert_eq!(
            capped_modems(Modems::V27terAndV29, Some(14_400)),
            Modems::V27terAndV29
        );
        // A V.29-only terminal has no class within it that adds V.27 ter: it stays V.29.
        assert_eq!(capped_modems(Modems::V29, Some(7_200)), Modems::V29);
        // A cap below every rate the modems have leaves them as they are; DCS rates above the cap
        // are then refused by training.
        assert_eq!(capped_modems(Modems::V29, Some(4_800)), Modems::V29);
        assert_eq!(
            capped_modems(Modems::Other(0b0010), Some(9_600)),
            Modems::Other(0b0010)
        );
        assert_eq!(
            capped_modems(Modems::V27terV29AndV17, Some(4_799)),
            Modems::V27terFallback
        );
    }
}
