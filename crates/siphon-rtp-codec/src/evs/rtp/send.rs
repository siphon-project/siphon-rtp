//! What an EVS sender may send: the peer's `a=fmtp` read as limits on the stream this side
//! transmits, and the codec mode request (CMR) the peer sends back, clamped to those limits.
//!
//! Which parameter limits our sending follows the registration (TS 26.445 A.3.1, `audio/EVS`),
//! read from the **peer's** SDP: the peer's `br-recv` / `bw-recv` / `dtx-recv` / `ch-aw-recv` say
//! what it will accept, so they bound what we send, and a bare `br` / `bw` / `dtx` stands for both
//! directions. (`br-send`, `bw-send` bound what the peer sends us, which is the decoder's side.)
//!
//! # Defaults of an absent parameter
//!
//! - `br`: "all bit-rates consistent with the negotiated bandwidth(s)" (A.3.1). The registration
//!   names no single starting rate, so the sender starts at [`START_RATE`], 13.2 kbit/s, the EVS
//!   rate every EVS terminal supports at wideband and the only one with a channel-aware mode, or
//!   the nearest rate the range allows.
//! - `bw`: every bandwidth (A.3.1), so the input is taken at 48 kHz and coded at the bandwidth the
//!   signal has.
//! - `dtx`: "if dtx is 1 or not present, DTX is enabled" (A.3.1); `dtx-recv` overrides it for the
//!   direction toward the SDP's sender, which is ours.
//! - `ch-aw-recv`: "if ch-aw-recv is 0 or not present, partial redundancy is not used at the start
//!   of the session" (A.3.1). A CMR (T = 5, 6) can still switch it on.
//! - `cmr`: 0 or absent, the CMR values of Table A.3 are enabled; `cmr=-1` disables the CMR field
//!   (nothing is sent, nothing received is acted on); `cmr=1` sends a CMR octet in every
//!   header-full payload (A.3.1).
//! - `hf-only`: 0 or absent allows both formats (A.2.3.1).
//! - `evs-mode-switch`: 0 or absent selects the EVS primary mode at the start of the session, 1 the
//!   AMR-WB IO mode (A.3.1); `mode-set` restricts the IO modes, all nine by default.

use super::cmr::{Cmr, RequestedRate};
use crate::evs::frame::AmrWbIoMode;
use crate::evs_fmtp::{BitrateRange, EvsBandwidth, EvsParams, BITRATES};

/// The rate a sender starts at when the range allows it: 13.2 kbit/s.
pub const START_RATE: u32 = 13_200;

/// The AMR-WB IO mode a sender starts at when the mode set allows it: mode 2, 12.65 kbit/s, the
/// AMR-WB rate every AMR-WB terminal supports.
pub const START_IO_MODE: u8 = 2;

/// The highest bit rate narrowband, or an 8 kHz input, can carry (the reference encoder limits
/// both to 24.4 kbit/s, `encoder.c`).
const NARROWBAND_CEILING: u32 = 24_400;

/// The 13.2 kbit/s of the channel-aware mode (TS 26.445 A.2.2.1.1: a CMR of T = 5, 6 names it).
const CHANNEL_AWARE_RATE: u32 = 13_200;

/// Bit mask of all nine AMR-WB IO modes.
const ALL_IO_MODES: u16 = 0x1FF;

/// The channel-aware (partial copy) setting of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAware {
    /// The partial copy offset in frames: 2, 3, 5 or 7.
    pub offset: u8,
    /// The "H" (high) criticality setting rather than "L".
    pub high_criticality: bool,
}

/// How the codec is run: the EVS primary mode at a rate, or an AMR-WB IO mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendCoding {
    /// The EVS primary mode at this bit rate in bit/s; 5900 is the source-controlled VBR mode.
    Primary(u32),
    /// An AMR-WB interoperable mode.
    AmrWbIo(AmrWbIoMode),
}

/// What the sender is told to do for the next frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendMode {
    /// The coding.
    pub coding: SendCoding,
    /// The widest bandwidth to code.
    pub bandwidth: EvsBandwidth,
    /// Channel-aware mode, only with `Primary(13_200)`.
    pub channel_aware: Option<ChannelAware>,
}

/// The CMR policy of the `cmr` parameter (A.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmrPolicy {
    /// `cmr=-1`: no CMR octet is sent and none received is acted on.
    Disabled,
    /// `cmr=0` or absent: a CMR octet is sent when the sender has a request.
    WhenRequested,
    /// `cmr=1`: a CMR octet in every header-full payload, `no request` when there is none.
    Always,
}

/// What the peer's `a=fmtp` lets this side send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendConfig {
    /// The widest bandwidth the peer accepts; also what the input sampling rate is chosen for.
    pub bandwidth_ceiling: EvsBandwidth,
    /// The lowest and highest primary bit rate, in bit/s.
    pub rates: (u32, u32),
    /// DTX on.
    pub dtx: bool,
    /// `hf-only=1`.
    pub header_full_only: bool,
    /// The CMR policy.
    pub cmr_policy: CmrPolicy,
    /// `ch-aw-recv`: -1 off, 0 on request, 2, 3, 5 or 7 the offset from the start.
    pub channel_aware_recv: i8,
    /// `evs-mode-switch=1`: the AMR-WB IO mode is in use, and may be switched to and from.
    pub mode_switch: bool,
    /// The AMR-WB IO modes allowed, bit `n` for mode `n`.
    pub mode_set: u16,
    /// What the sender starts with, and returns to when a request is withdrawn.
    pub initial: SendMode,
}

impl SendConfig {
    /// Read the limits out of the peer's parameters.
    ///
    /// # Errors
    /// The reason, for a configuration this encoder cannot honour:
    ///
    /// - a bandwidth range that excludes narrowband: the reference encoder codes the bandwidth the
    ///   signal has, up to a ceiling, and has no floor, so a stream that must not be narrowband
    ///   cannot be promised;
    /// - narrowband only (or an 8 kHz ceiling) with a range of rates that is all above 24.4 kbit/s;
    /// - `ch-aw-recv` 2, 3, 5 or 7 where 13.2 kbit/s, wideband or the EVS primary mode is not
    ///   available.
    pub fn from_params(params: &EvsParams) -> Result<Self, &'static str> {
        let bandwidth = params.bandwidth_recv.or(params.bandwidth);
        if bandwidth.is_some_and(|range| range.low > EvsBandwidth::Narrowband) {
            return Err(
                "an EVS bandwidth range that excludes narrowband cannot be honoured: the encoder \
                 codes the bandwidth of the signal and has no lowest bandwidth",
            );
        }
        let bandwidth_ceiling = bandwidth.map_or(EvsBandwidth::Fullband, |range| range.high);
        let range = params
            .bitrate_recv
            .or(params.bitrate)
            .unwrap_or(BitrateRange {
                low: BITRATES[0],
                high: BITRATES[BITRATES.len() - 1],
            });
        let limit = if bandwidth_ceiling == EvsBandwidth::Narrowband {
            NARROWBAND_CEILING
        } else {
            u32::MAX
        };
        let low = range.low;
        let high = range.high.min(limit);
        if low > high {
            return Err(
                "the EVS bit rate range is above what the narrowband bandwidth carries (24.4 kbit/s)",
            );
        }
        let mode_switch = params.evs_mode_switch == Some(true);
        let channel_aware_recv = params.channel_aware_recv.unwrap_or(0);
        let channel_aware_ok = low <= CHANNEL_AWARE_RATE
            && CHANNEL_AWARE_RATE <= high
            && bandwidth_ceiling >= EvsBandwidth::Wideband;
        if channel_aware_recv > 0 && (!channel_aware_ok || mode_switch) {
            return Err(
                "ch-aw-recv needs the EVS primary mode at 13.2 kbit/s and wideband or wider",
            );
        }
        let initial = if mode_switch {
            let mode_set = params.mode_set.unwrap_or(ALL_IO_MODES) & ALL_IO_MODES;
            SendMode {
                coding: SendCoding::AmrWbIo(
                    initial_io_mode(mode_set).ok_or("the AMR-WB IO mode-set is empty")?,
                ),
                bandwidth: EvsBandwidth::Wideband,
                channel_aware: None,
            }
        } else if channel_aware_recv > 0 {
            SendMode {
                coding: SendCoding::Primary(CHANNEL_AWARE_RATE),
                bandwidth: bandwidth_ceiling.min(EvsBandwidth::SuperWideband),
                // A.3.1 gives only the offset; the high criticality setting is the reference
                // encoder's default (`-rf` without LO)
                channel_aware: Some(ChannelAware {
                    offset: u8::try_from(channel_aware_recv).unwrap_or(3),
                    high_criticality: true,
                }),
            }
        } else {
            SendMode {
                coding: SendCoding::Primary(initial_rate(low, high)),
                bandwidth: bandwidth_ceiling,
                channel_aware: None,
            }
        };
        let cmr_policy = match params.cmr {
            Some(-1) => CmrPolicy::Disabled,
            Some(1) => CmrPolicy::Always,
            _ => CmrPolicy::WhenRequested,
        };
        Ok(Self {
            bandwidth_ceiling,
            rates: (low, high),
            // A.3.1: `dtx-recv` is for the direction toward the SDP's sender, which is ours
            dtx: params.dtx_recv.or(params.dtx).unwrap_or(true),
            header_full_only: params.header_full_only(),
            cmr_policy,
            channel_aware_recv,
            mode_switch,
            mode_set: params.mode_set.unwrap_or(ALL_IO_MODES) & ALL_IO_MODES,
            initial,
        })
    }

    /// The rate an EVS primary request names, clamped to the peer's range.
    fn clamp_rate(&self, rate: u32) -> u32 {
        rate.clamp(self.rates.0, self.rates.1)
    }

    /// The mode a received CMR moves the sender to, clamped to what the peer accepts, or `None`
    /// when the request is not one this stream can act on (a CMR that is disabled, an AMR-WB IO
    /// request without `evs-mode-switch`, a channel-aware request the peer ruled out, a reserved
    /// value). Ignoring such a request is what a receiver of a CMR it cannot follow does
    /// (TS 26.445 A.2.2.1.1: a CMR is a request, not a command).
    #[must_use]
    pub fn mode_for_request(&self, request: Cmr) -> Option<SendMode> {
        if self.cmr_policy == CmrPolicy::Disabled {
            return None;
        }
        match request {
            Cmr::Primary { bandwidth, rate } => {
                let wanted = match rate {
                    RequestedRate::SourceControlledVbr => BITRATES[0],
                    RequestedRate::Fixed(rate) => rate.bits_per_second(),
                };
                Some(SendMode {
                    coding: SendCoding::Primary(self.clamp_rate(wanted)),
                    bandwidth: bandwidth.min(self.bandwidth_ceiling),
                    channel_aware: None,
                })
            }
            Cmr::AmrWbIo(mode) => {
                if !self.mode_switch {
                    return None;
                }
                // the highest allowed mode not above the request, else the lowest allowed
                let index = (0..=mode.index())
                    .rev()
                    .find(|candidate| self.mode_set & (1 << candidate) != 0)
                    .or_else(|| (0..=8).find(|candidate| self.mode_set & (1 << candidate) != 0))?;
                Some(SendMode {
                    coding: SendCoding::AmrWbIo(AmrWbIoMode::from_index(index)?),
                    bandwidth: EvsBandwidth::Wideband,
                    channel_aware: None,
                })
            }
            Cmr::ChannelAware {
                bandwidth,
                high_criticality,
                offset,
            } => {
                let allowed = self.channel_aware_recv != -1
                    && self.rates.0 <= CHANNEL_AWARE_RATE
                    && CHANNEL_AWARE_RATE <= self.rates.1
                    && self.bandwidth_ceiling >= EvsBandwidth::Wideband;
                allowed.then_some(SendMode {
                    coding: SendCoding::Primary(CHANNEL_AWARE_RATE),
                    bandwidth: bandwidth.min(self.bandwidth_ceiling),
                    channel_aware: Some(ChannelAware {
                        offset,
                        high_criticality,
                    }),
                })
            }
            // a withdrawn request: back to where the stream started
            Cmr::NoRequest => Some(self.initial),
            Cmr::AmrWbIoCompact(_) | Cmr::Unassigned(_) => None,
        }
    }
}

/// The start rate: [`START_RATE`] if the range holds it, else the lowest rate above it, else the
/// highest below.
fn initial_rate(low: u32, high: u32) -> u32 {
    if (low..=high).contains(&START_RATE) {
        return START_RATE;
    }
    BITRATES
        .iter()
        .copied()
        .filter(|rate| (low..=high).contains(rate))
        .find(|rate| *rate > START_RATE)
        .or_else(|| {
            BITRATES
                .iter()
                .copied()
                .rev()
                .find(|rate| (low..=high).contains(rate))
        })
        .unwrap_or(START_RATE)
}

fn initial_io_mode(mode_set: u16) -> Option<AmrWbIoMode> {
    let index = if mode_set & (1 << START_IO_MODE) != 0 {
        START_IO_MODE
    } else {
        (START_IO_MODE..=8)
            .chain((0..START_IO_MODE).rev())
            .find(|candidate| mode_set & (1 << candidate) != 0)?
    };
    AmrWbIoMode::from_index(index)
}

/// The widest bandwidth an input sampling rate carries: 8 kHz narrowband up to 48 kHz fullband.
#[must_use]
pub fn bandwidth_for_rate(rate_hz: u32) -> EvsBandwidth {
    match rate_hz {
        0..=8_000 => EvsBandwidth::Narrowband,
        8_001..=16_000 => EvsBandwidth::Wideband,
        16_001..=32_000 => EvsBandwidth::SuperWideband,
        _ => EvsBandwidth::Fullband,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::frame::PrimaryRate;

    fn config(fmtp: &str) -> SendConfig {
        SendConfig::from_params(&EvsParams::parse(fmtp).unwrap()).unwrap()
    }

    fn refused(fmtp: &str) -> &'static str {
        SendConfig::from_params(&EvsParams::parse(fmtp).unwrap()).unwrap_err()
    }

    fn primary(bandwidth: EvsBandwidth, rate: PrimaryRate) -> Cmr {
        Cmr::Primary {
            bandwidth,
            rate: RequestedRate::Fixed(rate),
        }
    }

    #[test]
    fn an_absent_parameter_reads_the_registration_default() {
        let config = config("");
        assert_eq!(config.bandwidth_ceiling, EvsBandwidth::Fullband);
        assert_eq!(config.rates, (5_900, 128_000));
        assert!(config.dtx, "A.3.1: DTX is enabled when dtx is not present");
        assert!(!config.header_full_only);
        assert_eq!(config.cmr_policy, CmrPolicy::WhenRequested);
        assert_eq!(config.channel_aware_recv, 0);
        assert!(!config.mode_switch);
        assert_eq!(
            config.initial,
            SendMode {
                coding: SendCoding::Primary(13_200),
                bandwidth: EvsBandwidth::Fullband,
                channel_aware: None
            }
        );
    }

    #[test]
    fn the_bit_rate_range_picks_the_start_rate_and_the_receive_direction_wins() {
        let start = |fmtp: &str| config(fmtp).initial.coding;
        assert_eq!(start("br=7.2-24.4"), SendCoding::Primary(13_200));
        assert_eq!(start("br=5.9-9.6"), SendCoding::Primary(9_600));
        assert_eq!(start("br=16.4-24.4"), SendCoding::Primary(16_400));
        assert_eq!(start("br=32-128"), SendCoding::Primary(32_000));
        assert_eq!(start("br=5.9"), SendCoding::Primary(5_900));
        // br-recv bounds what we send, br-send what the peer sends
        assert_eq!(start("br=7.2;br-recv=24.4"), SendCoding::Primary(24_400));
        assert_eq!(
            start("br-send=7.2;br-recv=9.6-16.4"),
            SendCoding::Primary(13_200)
        );
        assert_eq!(config("br-send=7.2").rates, (5_900, 128_000));
    }

    #[test]
    fn the_bandwidth_ceiling_comes_from_the_receive_direction() {
        assert_eq!(config("bw=nb-wb").bandwidth_ceiling, EvsBandwidth::Wideband);
        assert_eq!(
            config("bw=nb-wb;bw-recv=nb-swb").bandwidth_ceiling,
            EvsBandwidth::SuperWideband
        );
        // bw-send is the peer's sending
        assert_eq!(
            config("bw-send=nb-nb;bw-recv=nb-fb").bandwidth_ceiling,
            EvsBandwidth::Fullband
        );
        assert_eq!(
            config("bw-send=nb").bandwidth_ceiling,
            EvsBandwidth::Fullband
        );
        assert_eq!(
            config("bw=nb-swb").initial.bandwidth,
            EvsBandwidth::SuperWideband
        );
    }

    #[test]
    fn dtx_recv_overrides_dtx_for_the_direction_toward_the_sdp_sender() {
        assert!(config("dtx=1").dtx);
        assert!(!config("dtx=0").dtx);
        assert!(!config("dtx=1;dtx-recv=0").dtx);
        assert!(config("dtx=0;dtx-recv=1").dtx);
    }

    #[test]
    fn hf_only_and_cmr_are_read() {
        assert!(config("hf-only=1").header_full_only);
        assert!(!config("hf-only=0").header_full_only);
        assert_eq!(config("cmr=-1").cmr_policy, CmrPolicy::Disabled);
        assert_eq!(config("cmr=0").cmr_policy, CmrPolicy::WhenRequested);
        assert_eq!(config("cmr=1").cmr_policy, CmrPolicy::Always);
    }

    #[test]
    fn channel_aware_starts_at_the_offset_the_peer_asks_for() {
        let started = config("ch-aw-recv=5;bw=nb-fb");
        assert_eq!(
            started.initial,
            SendMode {
                coding: SendCoding::Primary(13_200),
                bandwidth: EvsBandwidth::SuperWideband,
                channel_aware: Some(ChannelAware {
                    offset: 5,
                    high_criticality: true
                })
            }
        );
        // 0 and -1 do not start it
        assert!(config("ch-aw-recv=0").initial.channel_aware.is_none());
        assert!(config("ch-aw-recv=-1").initial.channel_aware.is_none());
    }

    #[test]
    fn evs_mode_switch_starts_in_the_amr_wb_io_mode_the_mode_set_allows() {
        let io = |fmtp: &str| match config(fmtp).initial.coding {
            SendCoding::AmrWbIo(mode) => mode.index(),
            other => panic!("{other:?}"),
        };
        assert_eq!(io("evs-mode-switch=1"), 2);
        assert_eq!(io("evs-mode-switch=1;mode-set=0,1"), 2 - 1);
        assert_eq!(io("evs-mode-switch=1;mode-set=0"), 0);
        assert_eq!(io("evs-mode-switch=1;mode-set=5,8"), 5);
        assert_eq!(io("evs-mode-switch=1;mode-set=8"), 8);
        assert_eq!(
            config("evs-mode-switch=1").initial.bandwidth,
            EvsBandwidth::Wideband
        );
        assert!(!config("evs-mode-switch=0").mode_switch);
        // mode-set does nothing without the IO mode
        assert!(matches!(
            config("mode-set=0").initial.coding,
            SendCoding::Primary(_)
        ));
    }

    #[test]
    fn what_the_encoder_cannot_honour_is_refused_with_a_reason() {
        assert!(refused("bw=wb").contains("narrowband"));
        assert!(refused("bw-recv=wb-fb").contains("narrowband"));
        assert!(refused("bw=nb;br=32").contains("24.4"));
        assert!(refused("ch-aw-recv=3;br=7.2-9.6").contains("ch-aw-recv"));
        assert!(refused("ch-aw-recv=3;bw=nb").contains("ch-aw-recv"));
        assert!(refused("ch-aw-recv=3;evs-mode-switch=1").contains("ch-aw-recv"));
        // the same parameters the other way round are fine
        let _ = config("bw=nb-wb;br=32");
        let _ = config("bw-send=wb;br-send=32;bw-recv=nb-wb");
    }

    #[test]
    fn a_primary_request_is_clamped_to_the_range_and_the_ceiling() {
        let config = config("br=7.2-24.4;bw=nb-swb");
        let mode = |request| config.mode_for_request(request).unwrap();
        assert_eq!(
            mode(primary(EvsBandwidth::Wideband, PrimaryRate::Rate16400)),
            SendMode {
                coding: SendCoding::Primary(16_400),
                bandwidth: EvsBandwidth::Wideband,
                channel_aware: None
            }
        );
        // above the range: the highest allowed; below: the lowest
        assert_eq!(
            mode(primary(
                EvsBandwidth::SuperWideband,
                PrimaryRate::Rate128000
            ))
            .coding,
            SendCoding::Primary(24_400)
        );
        assert_eq!(
            mode(Cmr::Primary {
                bandwidth: EvsBandwidth::Wideband,
                rate: RequestedRate::SourceControlledVbr
            })
            .coding,
            SendCoding::Primary(7_200)
        );
        // a bandwidth above the ceiling is the ceiling
        assert_eq!(
            mode(primary(EvsBandwidth::Fullband, PrimaryRate::Rate16400)).bandwidth,
            EvsBandwidth::SuperWideband
        );
    }

    #[test]
    fn requests_the_stream_cannot_follow_are_ignored() {
        let io = Cmr::AmrWbIo(AmrWbIoMode::from_index(4).unwrap());
        let channel_aware = Cmr::ChannelAware {
            bandwidth: EvsBandwidth::Wideband,
            high_criticality: false,
            offset: 3,
        };
        // no IO mode without evs-mode-switch
        assert_eq!(config("").mode_for_request(io), None);
        // channel-aware needs 13.2 in the range, wideband, and not ch-aw-recv=-1
        assert!(config("").mode_for_request(channel_aware).is_some());
        assert_eq!(
            config("ch-aw-recv=-1").mode_for_request(channel_aware),
            None
        );
        assert_eq!(config("br=7.2-9.6").mode_for_request(channel_aware), None);
        assert_eq!(config("bw=nb").mode_for_request(channel_aware), None);
        // cmr=-1 disables the field: nothing is acted on
        assert_eq!(
            config("cmr=-1")
                .mode_for_request(primary(EvsBandwidth::Wideband, PrimaryRate::Rate13200)),
            None
        );
        // reserved values and the compact field are not requests
        assert_eq!(config("").mode_for_request(Cmr::Unassigned(0xE8)), None);
        assert_eq!(config("").mode_for_request(Cmr::AmrWbIoCompact(2)), None);
    }

    #[test]
    fn an_io_request_is_clamped_to_the_mode_set() {
        let config = config("evs-mode-switch=1;mode-set=1,3,6");
        let mode = |index| match config
            .mode_for_request(Cmr::AmrWbIo(AmrWbIoMode::from_index(index).unwrap()))
            .unwrap()
            .coding
        {
            SendCoding::AmrWbIo(mode) => mode.index(),
            other => panic!("{other:?}"),
        };
        assert_eq!(mode(8), 6);
        assert_eq!(mode(5), 3);
        assert_eq!(mode(3), 3);
        assert_eq!(mode(2), 1);
        // below the lowest allowed mode: the lowest allowed
        assert_eq!(mode(0), 1);
    }

    #[test]
    fn a_withdrawn_request_returns_to_where_the_stream_started() {
        let config = config("br=7.2-24.4;bw=nb-wb");
        assert_eq!(
            config.mode_for_request(Cmr::NoRequest),
            Some(config.initial)
        );
    }

    #[test]
    fn a_channel_aware_request_names_13_2_and_the_offset() {
        let config = config("bw=nb-fb");
        let mode = config
            .mode_for_request(Cmr::ChannelAware {
                bandwidth: EvsBandwidth::SuperWideband,
                high_criticality: true,
                offset: 7,
            })
            .unwrap();
        assert_eq!(mode.coding, SendCoding::Primary(13_200));
        assert_eq!(mode.bandwidth, EvsBandwidth::SuperWideband);
        assert_eq!(
            mode.channel_aware,
            Some(ChannelAware {
                offset: 7,
                high_criticality: true
            })
        );
    }

    #[test]
    fn the_input_rate_carries_the_bandwidth() {
        assert_eq!(bandwidth_for_rate(8_000), EvsBandwidth::Narrowband);
        assert_eq!(bandwidth_for_rate(16_000), EvsBandwidth::Wideband);
        assert_eq!(bandwidth_for_rate(32_000), EvsBandwidth::SuperWideband);
        assert_eq!(bandwidth_for_rate(48_000), EvsBandwidth::Fullband);
    }
}
