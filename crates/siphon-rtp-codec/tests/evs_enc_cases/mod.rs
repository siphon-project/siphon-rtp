//! The TS 26.444 encoder test cases as upstream's scripts list them, and everything an encoder run
//! needs from the file system: the command line, the 16-bit PCM input, and the per-frame bit rate,
//! bandwidth and channel-aware schedules. Test-only: the engine takes its configuration from the
//! peer's SDP, not from these files.
//!
//! The command line is parsed exactly as the reference's `io_ini_enc_fx` does (`lib_enc/io_enc_fx.c`),
//! option by option, so the configuration it yields is the reference's, including its quirks
//! (`-rf` forms, the 5.9 kbit/s SC-VBR rewrite, the bandwidth clamp to Fs/2, the MODE1 / MODE2 choice
//! per rate). The schedule readers mirror `read_next_brate_fx` / `read_next_bwidth_fx` /
//! `read_next_rfparam_fx`, including the rewind at the end of a file. The tests
//! (`tests/evs_enc_inputs.rs`) hold all 818 cases to this and to the reference's own parse
//! (`fn_enc_init`, which runs `io_ini_enc_fx` itself).

// Each test target using this module needs a different part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use siphon_rtp_codec::evs::cnst::{
    ACELP_13K20, ACELP_24K40, ACELP_5K90, ACELP_7K20, FB, FEC_OFFSET, FIXED_SID_RATE, MODE1, MODE2,
    NB, SWB, WB,
};
use siphon_rtp_codec::evs::rom::BRATE_TBL;

/// The directory holding the reference's test sequences (`SIPHON_RTP_EVS_VECTORS` or
/// `reference/evs/testvec`), or `None` when they are not installed.
pub fn vectors_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SIPHON_RTP_EVS_VECTORS") {
        let path = PathBuf::from(path);
        return path.is_dir().then_some(path);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../reference/evs/testvec");
    dir.is_dir().then_some(dir)
}

/// `SIPHON_RTP_REQUIRE_VECTORS=1`: a missing input is a failure, not a skip.
pub fn required() -> bool {
    std::env::var("SIPHON_RTP_REQUIRE_VECTORS").is_ok_and(|value| value == "1")
}

/// The two scripts that list encoder cases.
pub const SCRIPTS: [&str; 2] = ["Readme_EVS_enc.txt", "Readme_AMRWB_IO_enc.txt"];

/// The AMR-WB IO bit rates `io_ini_enc_fx` accepts beyond `brate_tbl`.
const AMR_WB_IO_RATES: [i32; 9] = [6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850];

/// `st->bitstreamformat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitstreamFormat {
    /// `G192`: the ITU-T G.192 serial format of the conformance sequences.
    G192,
    /// `MIME`: the TS 26.445 Annex A.2.6 storage format.
    Mime,
}

/// The bit rate argument: a fixed rate or a per-frame switching schedule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateSpec {
    Fixed(i32),
    /// Path as given on the command line (relative to the test sequences' directory).
    Schedule(String),
}

/// The `-max_band` argument: a fixed limit or a bandwidth schedule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BandwidthSpec {
    Fixed(i16),
    Schedule(String),
}

/// The channel-aware (`-rf`) configuration source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RfSpec {
    /// Constant FEC indicator and offset on the command line (or the defaults).
    Fixed,
    /// A configuration file read one line per frame.
    File(String),
}

/// What `io_ini_enc_fx` leaves in the encoder state (the fields it sets, with the reference's names),
/// plus the files it opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderConfig {
    pub input_fs: i32,
    pub input_frame: i16,
    pub total_brate: i32,
    pub opt_amr_wb: bool,
    pub opt_rf_on: bool,
    pub rf_fec_offset: i16,
    pub rf_fec_indicator: i16,
    pub max_bwidth: i16,
    pub interval_sid: i16,
    pub var_sid_rate_flag: bool,
    pub opt_dtx_on: bool,
    pub opt_sc_vbr: bool,
    pub bitstream_format: BitstreamFormat,
    pub codec_mode: i16,
    pub quiet: bool,
    pub no_delay_cmp: bool,
    pub rate_schedule: Option<String>,
    pub bandwidth_schedule: Option<String>,
    pub rf_file: Option<String>,
}

/// One line of an encoder script: the command and the reference bitstream it must reproduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncCase {
    /// Script the case comes from.
    pub script: &'static str,
    /// Every argument after the binary, as written.
    pub args: Vec<String>,
    /// The parsed command line.
    pub config: EncoderConfig,
    /// `<input>.INP`, relative to the test sequences' directory.
    pub input: String,
    /// The reference bitstream, relative to the test sequences' directory.
    pub reference: String,
}

fn to_upper(text: &str) -> String {
    text.to_ascii_uppercase()
}

/// `sscanf(text, "%d", &tmp) == 1`: a leading decimal integer (whitespace and sign allowed; `%d`
/// stops at the first non-digit and so accepts `3abc`).
fn scan_int(text: &str) -> Option<i32> {
    let trimmed = text.trim_start();
    let (sign, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    (end > 0).then(|| sign * digits[..end].parse::<i32>().unwrap_or(i32::MAX))
}

/// `CONV_BWIDTH`.
fn conv_bwidth(name: &str) -> Option<i16> {
    match name {
        "NB" => Some(NB),
        "WB" => Some(WB),
        "SWB" => Some(SWB),
        "FB" => Some(FB),
        _ => None,
    }
}

/// `codec_mode` for a bit rate (`io_ini_enc_fx` / `read_next_brate_fx`'s switch), `None` for a rate
/// the switch has no case for (the reference leaves the old value).
fn codec_mode_of(total_brate: i32) -> Option<i16> {
    match total_brate {
        2800 | 5900 | 7200 | 8000 | 13200 | 32000 | 64000 => Some(MODE1),
        9600 | 16400 | 24400 | 48000 | 96000 | 128000 => Some(MODE2),
        _ => None,
    }
}

impl EncoderConfig {
    /// Parse the arguments after the binary name the way `io_ini_enc_fx` does. `root` is only
    /// needed to read the first value of a rate or bandwidth schedule file.
    ///
    /// # Errors
    /// The reference's `usage_enc()` conditions, as text.
    pub fn parse(args: &[String], root: &Path) -> Result<Self, String> {
        // The reference counts argv[0]: `argc = args.len() + 1`, option index `i` starts at 1.
        let argc = args.len() + 1;
        let argv = |index: usize| -> &str {
            index
                .checked_sub(1)
                .and_then(|j| args.get(j))
                .map_or("", String::as_str)
        };
        let mut config = Self {
            input_fs: 16000,
            input_frame: 0,
            total_brate: i32::from(siphon_rtp_codec::evs::cnst::ACELP_12K65),
            opt_amr_wb: false,
            opt_rf_on: false,
            rf_fec_offset: 0,
            rf_fec_indicator: 1,
            max_bwidth: SWB,
            interval_sid: FIXED_SID_RATE,
            var_sid_rate_flag: true,
            opt_dtx_on: false,
            opt_sc_vbr: false,
            bitstream_format: BitstreamFormat::G192,
            codec_mode: 0,
            quiet: false,
            no_delay_cmp: false,
            rate_schedule: None,
            bandwidth_schedule: None,
            rf_file: None,
        };
        if argc < 5 {
            return Err("usage: too few arguments".into());
        }
        let mut i = 1;
        while i + 4 < argc {
            match to_upper(argv(i)).as_str() {
                "-MAX_BAND" => {
                    let value = to_upper(argv(i + 1));
                    let value = value.strip_prefix('-').unwrap_or(&value);
                    if let Some(bandwidth) = conv_bwidth(value) {
                        config.max_bwidth = bandwidth;
                    } else {
                        // A bandwidth profile file: `%d %s` on its first line names the first bandwidth.
                        let first = read_first_line(&root.join(argv(i + 1)))?;
                        let name = first
                            .split_whitespace()
                            .nth(1)
                            .ok_or("cannot read the bandwidth profile file")?;
                        config.max_bwidth =
                            conv_bwidth(&to_upper(name)).ok_or("incorrect bandwidth specified")?;
                        config.bandwidth_schedule = Some(argv(i + 1).to_owned());
                    }
                    i += 2;
                }
                "-Q" => {
                    i += 1;
                    config.quiet = true;
                }
                "-DTX" => {
                    i += 1;
                    let interval = if i + 4 < argc {
                        match scan_int(argv(i)) {
                            Some(value) => {
                                i += 1;
                                value
                            }
                            None => i32::from(FIXED_SID_RATE),
                        }
                    } else {
                        i32::from(FIXED_SID_RATE)
                    };
                    config.opt_dtx_on = true;
                    if interval == 0 {
                        config.var_sid_rate_flag = true;
                        config.interval_sid = 0;
                    } else if (3..=100).contains(&interval) {
                        config.var_sid_rate_flag = false;
                        config.interval_sid = interval as i16;
                    } else {
                        return Err(format!(
                            "incorrect SID update interval specified: {interval}"
                        ));
                    }
                }
                "-NO_DELAY_CMP" => {
                    config.no_delay_cmp = true;
                    i += 1;
                }
                "-RF" => {
                    config.opt_rf_on = true;
                    i += 1;
                    if i + 4 < argc {
                        let mut rf_file_attempt = true;
                        let rf_file_name =
                            argv(i).split_whitespace().next().unwrap_or("").to_owned();
                        match to_upper(argv(i)).as_str() {
                            "LO" => {
                                config.rf_fec_indicator = 0;
                                i += 1;
                                rf_file_attempt = false;
                            }
                            "HI" => {
                                config.rf_fec_indicator = 1;
                                i += 1;
                                rf_file_attempt = false;
                            }
                            _ => {}
                        }
                        match scan_int(argv(i)) {
                            Some(tmp) if i + 4 < argc => {
                                if tmp == 0 {
                                    config.opt_rf_on = false;
                                    config.rf_fec_offset = 0;
                                    i += 1;
                                    rf_file_attempt = false;
                                } else if matches!(tmp, 2 | 3 | 5 | 7) {
                                    config.rf_fec_offset = tmp as i16;
                                    i += 1;
                                    rf_file_attempt = false;
                                } else {
                                    return Err("incorrect FEC offset specified".into());
                                }
                            }
                            _ => config.rf_fec_offset = FEC_OFFSET,
                        }
                        if rf_file_attempt && !rf_file_name.starts_with('-') {
                            config.rf_file = Some(rf_file_name);
                            i += 1;
                        }
                    } else {
                        config.rf_fec_indicator = 1;
                        config.rf_fec_offset = FEC_OFFSET;
                    }
                }
                "-MIME" => {
                    config.bitstream_format = BitstreamFormat::Mime;
                    i += 1;
                }
                _ => return Err(format!("option not recognized, {}", argv(i))),
            }
        }

        // Bit rate: a number, or a switching schedule file whose first value is the rate.
        if i + 2 < argc {
            if let Some(rate) = scan_int(argv(i)) {
                config.total_brate = rate;
                if config.opt_rf_on && config.total_brate != i32::from(ACELP_13K20) {
                    config.opt_rf_on = false;
                }
            } else {
                let bytes = std::fs::read(root.join(argv(i)))
                    .map_err(|e| format!("bitrate profile {}: {e}", argv(i)))?;
                let first = bytes
                    .first_chunk::<4>()
                    .ok_or("cannot read the bitrate profile file")?;
                config.total_brate = i32::from_le_bytes(*first);
                config.rate_schedule = Some(argv(i).to_owned());
            }
            if config.total_brate == i32::from(ACELP_5K90) {
                config.opt_sc_vbr = true;
                config.total_brate = i32::from(ACELP_7K20);
                if config.max_bwidth != NB {
                    config.max_bwidth = WB;
                }
            }
            config.opt_amr_wb = if BRATE_TBL.contains(&config.total_brate) {
                false
            } else if AMR_WB_IO_RATES.contains(&config.total_brate) {
                true
            } else {
                return Err(format!(
                    "incorrect bitrate specification: {}",
                    config.total_brate
                ));
            };
            i += 1;
        } else {
            return Err("no bitrate specified".into());
        }

        // Input sampling frequency.
        if i + 2 < argc {
            config.input_fs = scan_int(argv(i)).unwrap_or(0).wrapping_mul(1000);
            if config.opt_rf_on && config.input_fs == 8000 {
                config.opt_rf_on = false;
                config.rf_fec_offset = 0;
            }
            if ![8000, 16000, 32000, 48000].contains(&config.input_fs) {
                return Err(format!("{} is not a supported sampling rate", argv(i)));
            }
            i += 1;
        } else {
            return Err("no input sampling frequency specified".into());
        }
        if i + 1 >= argc || i >= argc {
            return Err("no input or output file specified".into());
        }

        // Prevent max_bwidth from being higher than Fs/2.
        if config.input_fs == 8000 && config.max_bwidth > NB {
            config.max_bwidth = NB;
        } else if config.input_fs == 16000 && config.max_bwidth > WB {
            config.max_bwidth = WB;
        } else if config.input_fs == 32000 && config.max_bwidth > SWB {
            config.max_bwidth = SWB;
        }

        config.codec_mode = if config.opt_amr_wb {
            MODE1
        } else {
            codec_mode_of(config.total_brate).unwrap_or(0)
        };
        if config.total_brate == i32::from(ACELP_13K20) && config.opt_rf_on {
            config.codec_mode = MODE2;
        }
        config.input_frame = (config.input_fs / 50) as i16;
        Ok(config)
    }

    /// `read_next_brate_fx`'s post-processing of a rate read from the schedule: the SC-VBR rewrite,
    /// the AMR-WB IO flag, the 8 kHz limit and the mode. Returns `(total_brate, opt_amr_wb,
    /// opt_sc_vbr, codec_mode)`.
    pub fn frame_rate(&self, scheduled: i32, codec_mode: i16) -> (i32, bool, bool, i16) {
        let (mut rate, sc_vbr) = if scheduled == i32::from(ACELP_5K90) {
            (i32::from(ACELP_7K20), true)
        } else {
            (scheduled, false)
        };
        let amr_wb = !BRATE_TBL.contains(&rate);
        if self.input_fs == 8000 && rate > i32::from(ACELP_24K40) {
            rate = i32::from(ACELP_24K40);
        }
        let mode = if amr_wb {
            MODE1
        } else {
            codec_mode_of(rate).unwrap_or(codec_mode)
        };
        (rate, amr_wb, sc_vbr, mode)
    }
}

impl EncoderConfig {
    /// Set what `io_ini_enc_fx` and `encoder.c` leave in a zeroed encoder state before
    /// `init_encoder_fx`: the configuration fields and `input_frame_fx`. (`Opt_HE_SAD_ON_fx` is
    /// cleared by the reference's `calloc` and by this being a zeroed state.)
    pub fn apply(&self, st: &mut siphon_rtp_codec::evs::enc::state::EncoderState) {
        st.input_fs = self.input_fs;
        st.input_frame = self.input_frame;
        st.total_brate = self.total_brate;
        st.opt_amr_wb = i16::from(self.opt_amr_wb);
        st.opt_rf_on = i16::from(self.opt_rf_on);
        st.rf_fec_offset = self.rf_fec_offset;
        st.rf_fec_indicator = self.rf_fec_indicator;
        st.max_bwidth = self.max_bwidth;
        st.interval_sid = self.interval_sid;
        st.var_sid_rate_flag = i16::from(self.var_sid_rate_flag);
        st.opt_he_sad_on = 0;
        st.opt_dtx_on = i16::from(self.opt_dtx_on);
        st.opt_sc_vbr = i16::from(self.opt_sc_vbr);
        st.last_opt_sc_vbr = i16::from(self.opt_sc_vbr);
        st.bitstreamformat = match self.bitstream_format {
            BitstreamFormat::G192 => 0,
            BitstreamFormat::Mime => 1,
        };
        st.codec_mode = self.codec_mode;
        st.last_codec_mode = self.codec_mode;
    }
}

fn read_first_line(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.lines()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| format!("{}: empty", path.display()))
}

/// Every case of an encoder script: `$ENC_BIN <args> <in> <out>` followed by the `$DIFF_BIN` that
/// names the reference bitstream.
///
/// # Errors
/// A script line the parser cannot hold to the reference's own command-line rules.
pub fn cases(root: &Path, script: &'static str) -> Result<Vec<EncCase>, String> {
    let text = std::fs::read_to_string(root.join(script)).map_err(|e| format!("{script}: {e}"))?;
    let mut cases = Vec::new();
    let mut pending: Option<(Vec<String>, String)> = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.first() {
            Some(&"$ENC_BIN") => {
                // `... <kHz> <in.INP> <out.COD>`: the last two arguments are the files.
                let args: Vec<String> = fields[1..].iter().map(|f| (*f).to_owned()).collect();
                if args.len() < 4 {
                    return Err(format!("{script}: short command {line:?}"));
                }
                let input = args[args.len() - 2].clone();
                pending = Some((args, input));
            }
            Some(&"$DIFF_BIN") => {
                if let Some((args, input)) = pending.take() {
                    let reference =
                        (*fields.get(1).ok_or_else(|| format!("{script}: {line:?}"))?).to_owned();
                    let config = EncoderConfig::parse(&args, root)
                        .map_err(|e| format!("{script}: {line:?}: {e}"))?;
                    cases.push(EncCase {
                        script,
                        args,
                        config,
                        input,
                        reference,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(cases)
}

/// All 818 cases, both scripts.
///
/// # Errors
/// As [`cases`].
pub fn all_cases(root: &Path) -> Result<Vec<EncCase>, String> {
    let mut all = Vec::new();
    for script in SCRIPTS {
        all.extend(cases(root, script)?);
    }
    Ok(all)
}

/// The 16-bit little-endian PCM of an `.INP` file (a trailing odd byte is dropped, as `fread` of
/// whole `short`s does).
///
/// # Errors
/// I/O errors.
pub fn read_pcm(path: &Path) -> Result<Vec<i16>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| i16::from_le_bytes(*pair))
        .collect())
}

/// The frames `encoder.c` feeds `evs_enc_fx`: the first `enc_delay` samples are read and thrown away
/// (unless `-no_delay_cmp`), then `input_frame` samples at a time, the last one possibly short
/// (`n_samples < input_frame`; the encoder pads it with zeros).
pub fn frames(pcm: &[i16], input_fs: i32, input_frame: i16, no_delay_cmp: bool) -> Vec<&[i16]> {
    use siphon_rtp_codec::evs::com::delay_comp::get_delay;
    use siphon_rtp_codec::evs::macros::ns2sa;
    let skip = if no_delay_cmp {
        0
    } else {
        // ENC = 0 in the reference's `what_delay`.
        usize::try_from(ns2sa(input_fs, get_delay(0, input_fs))).unwrap_or(0)
    };
    let body = pcm.get(skip.min(pcm.len())..).unwrap_or(&[]);
    body.chunks(usize::try_from(input_frame).unwrap_or(1).max(1))
        .collect()
}

/// A bit-rate schedule file: one little-endian 32-bit rate per frame, read again from the start
/// at the end of the file (`read_next_brate_fx`).
#[derive(Debug, Clone)]
pub struct RateSchedule(pub Vec<i32>);

impl RateSchedule {
    /// # Errors
    /// I/O errors, or a file with no complete value.
    pub fn read(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let rates: Vec<i32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| i32::from_le_bytes(*word))
            .collect();
        if rates.is_empty() {
            return Err(format!("{}: no rates", path.display()));
        }
        Ok(Self(rates))
    }

    /// The rate read for frame `frame` (0-based).
    pub fn rate(&self, frame: usize) -> i32 {
        self.0[frame % self.0.len()]
    }
}

/// A bandwidth schedule file: `<count> <NB|WB|SWB|FB>` lines, each holding the bandwidth for
/// `count` frames, read again from the start at the end of the file (`read_next_bwidth_fx`).
#[derive(Debug, Clone)]
pub struct BandwidthSchedule(pub Vec<(u32, i16)>);

impl BandwidthSchedule {
    /// # Errors
    /// I/O errors, a malformed line, or an empty file.
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut entries = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut fields = line.split_whitespace();
            let count: u32 = fields
                .next()
                .and_then(|c| c.parse().ok())
                .ok_or_else(|| format!("{}: {line:?}", path.display()))?;
            let name = fields
                .next()
                .ok_or_else(|| format!("{}: {line:?}", path.display()))?;
            let bandwidth = conv_bwidth(&to_upper(name))
                .ok_or_else(|| format!("{}: bandwidth {name:?}", path.display()))?;
            entries.push((count, bandwidth));
        }
        if entries.is_empty() {
            return Err(format!("{}: no entries", path.display()));
        }
        Ok(Self(entries))
    }

    /// The maximum bandwidth for every frame of `frames`, clamped to `input_fs / 2` as the reference does.
    pub fn per_frame(&self, frames: usize, input_fs: i32) -> Vec<i16> {
        let mut out = Vec::with_capacity(frames);
        let mut entry = 0;
        while out.len() < frames {
            let (count, bandwidth) = self.0[entry % self.0.len()];
            let clamped = match input_fs {
                8000 => bandwidth.min(NB),
                16000 => bandwidth.min(WB),
                32000 => bandwidth.min(SWB),
                _ => bandwidth,
            };
            // `read_next_bwidth_fx` reads `count`, then decrements: the entry covers `count` frames
            // (a count of 0 still covers the frame that read it).
            for _ in 0..count.max(1) {
                if out.len() < frames {
                    out.push(clamped);
                }
            }
            entry += 1;
        }
        out
    }
}

/// A channel-aware configuration file: `<HI|LO> <offset>` lines, one per frame, read again from the
/// start at the end of the file (`read_next_rfparam_fx`). Entries are `(fec_indicator, fec_offset)`.
#[derive(Debug, Clone)]
pub struct RfSchedule(pub Vec<(i16, i16)>);

impl RfSchedule {
    /// # Errors
    /// I/O errors or a line outside the reference's accepted forms.
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut entries = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut fields = line.split_whitespace();
            let indicator = match to_upper(fields.next().unwrap_or("")).as_str() {
                "HI" => 1,
                "LO" => 0,
                other => return Err(format!("{}: FEC indicator {other:?}", path.display())),
            };
            let offset: i16 = fields
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("{}: {line:?}", path.display()))?;
            if ![0, 2, 3, 5, 7].contains(&offset) {
                return Err(format!("{}: FEC offset {offset}", path.display()));
            }
            entries.push((indicator, offset));
        }
        if entries.is_empty() {
            return Err(format!("{}: no entries", path.display()));
        }
        Ok(Self(entries))
    }

    /// `(indicator, offset)` for frame `frame` (0-based).
    pub fn entry(&self, frame: usize) -> (i16, i16) {
        self.0[frame % self.0.len()]
    }
}

/// Every case a test needs the file inputs of, resolved against `root`: PCM, schedules.
pub struct CaseInputs {
    pub pcm: Vec<i16>,
    pub rates: Option<RateSchedule>,
    pub bandwidths: Option<BandwidthSchedule>,
    pub rf: Option<RfSchedule>,
}

impl EncCase {
    /// Read the case's input file and schedules.
    ///
    /// # Errors
    /// I/O errors.
    pub fn inputs(&self, root: &Path) -> Result<CaseInputs, String> {
        let schedule = |name: &Option<String>| name.as_ref().map(|n| root.join(n));
        Ok(CaseInputs {
            pcm: read_pcm(&root.join(&self.input))?,
            rates: schedule(&self.config.rate_schedule)
                .map(|p| RateSchedule::read(&p))
                .transpose()?,
            bandwidths: schedule(&self.config.bandwidth_schedule)
                .map(|p| BandwidthSchedule::read(&p))
                .transpose()?,
            rf: schedule(&self.config.rf_file)
                .map(|p| RfSchedule::read(&p))
                .transpose()?,
        })
    }
}

/// What `encoder.c`'s frame loop does to the encoder state before it calls the encoder for a frame:
/// the next channel-aware parameters, bit rate and maximum bandwidth from their schedule files, the
/// channel-aware fall-backs and the 24.4 kbit/s limit at 8 kHz or narrowband. Frames are numbered
/// from 0 in the order [`FrameDriver::prepare`] is called.
pub struct FrameDriver {
    inputs_rates: Option<RateSchedule>,
    bandwidths: Option<Vec<i16>>,
    rf: Option<RfSchedule>,
    /// `Opt_RF_ON_loc`: the option as the command line set it, before `init_encoder_fx` may clear it.
    opt_rf_on_loc: i16,
    /// `rf_fec_offset_loc`.
    rf_fec_offset_loc: i16,
    frame: usize,
}

impl FrameDriver {
    /// A driver for a case. `frames` bounds how many frames' bandwidth schedule is expanded; call
    /// before `init_encoder` (it records the options the command line set).
    pub fn new(
        config: &EncoderConfig,
        inputs: CaseInputs,
        frames: usize,
        st: &siphon_rtp_codec::evs::enc::state::EncoderState,
    ) -> Self {
        Self {
            inputs_rates: inputs.rates,
            bandwidths: inputs
                .bandwidths
                .map(|b| b.per_frame(frames, config.input_fs)),
            rf: inputs.rf,
            opt_rf_on_loc: st.opt_rf_on,
            rf_fec_offset_loc: st.rf_fec_offset,
            frame: 0,
        }
    }

    /// Frames prepared so far; the next [`prepare`](Self::prepare) is for this frame number.
    pub fn frames_prepared(&self) -> usize {
        self.frame
    }

    /// The per-frame steps of `encoder.c` for the next frame.
    pub fn prepare(
        &mut self,
        config: &EncoderConfig,
        st: &mut siphon_rtp_codec::evs::enc::state::EncoderState,
    ) {
        use siphon_rtp_codec::evs::cnst::ACELP_24K40;
        use siphon_rtp_codec::evs::enc::enc_gen_voic_rf::reset_rf_indices;
        let frame = self.frame;
        self.frame += 1;
        let acelp_13k20 = i32::from(ACELP_13K20);

        if let Some(rf) = &self.rf {
            let (indicator, offset) = rf.entry(frame);
            st.rf_fec_indicator = indicator;
            st.rf_fec_offset = offset;
            self.rf_fec_offset_loc = offset;
        }
        if let Some(rates) = &self.inputs_rates {
            let (rate, amr_wb, sc_vbr, mode) = config.frame_rate(rates.rate(frame), st.codec_mode);
            st.total_brate = rate;
            st.opt_amr_wb = i16::from(amr_wb);
            st.opt_sc_vbr = i16::from(sc_vbr);
            st.codec_mode = mode;
        }
        if let Some(bandwidths) = &self.bandwidths {
            st.max_bwidth = bandwidths[frame.min(bandwidths.len() - 1)];
        }

        if (st.opt_rf_on != 0
            && (st.total_brate != acelp_13k20 || st.input_fs == 8000 || st.max_bwidth == NB))
            || st.rf_fec_offset == 0
        {
            if st.total_brate == acelp_13k20 {
                st.codec_mode = MODE1;
                reset_rf_indices(st);
            }
            st.opt_rf_on = 0;
            st.rf_fec_offset = 0;
        }
        if self.opt_rf_on_loc != 0
            && self.rf_fec_offset_loc != 0
            && st.total_brate == acelp_13k20
            && st.input_fs != 8000
            && st.max_bwidth != NB
        {
            st.codec_mode = MODE2;
            if st.opt_rf_on == 0 {
                reset_rf_indices(st);
            }
            st.opt_rf_on = 1;
            st.rf_fec_offset = self.rf_fec_offset_loc;
        }
        // in case of 8 kHz sampling rate or when in "max_band NB" mode, limit the total bitrate to 24.40 kbps
        if (st.input_fs == 8000 || st.max_bwidth == NB) && st.total_brate > i32::from(ACELP_24K40) {
            st.total_brate = i32::from(ACELP_24K40);
            st.codec_mode = MODE2;
        }
    }
}
