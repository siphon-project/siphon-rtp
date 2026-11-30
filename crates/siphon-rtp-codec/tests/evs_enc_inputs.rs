//! The input side of the encoder test driver (`tests/evs_enc_cases/`): the 818 TS 26.444 encoder
//! cases as upstream's scripts list them, their command lines parsed as `io_ini_enc_fx` does, the
//! 16-bit PCM inputs, and the bit-rate / bandwidth / channel-aware schedule files. The parse is
//! also held to the reference's own: `evs_fn_oracle`'s `enc_init` test builds each distinct
//! configuration with `io_ini_enc_fx` and compares the whole encoder state with the one this
//! module's [`EncoderConfig::apply`](evs_enc_cases::EncoderConfig::apply) produces.

#![cfg(feature = "evs")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod evs_enc_cases;

use evs_enc_cases::{
    all_cases, cases, frames, read_pcm, required, vectors_dir, BandwidthSchedule, BitstreamFormat,
    EncoderConfig, RateSchedule, RfSchedule, SCRIPTS,
};
use std::path::{Path, PathBuf};

fn root() -> Option<PathBuf> {
    let root = vectors_dir();
    assert!(
        root.is_some() || !required(),
        "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
    );
    root
}

fn args(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

fn parse(text: &str) -> EncoderConfig {
    let root = vectors_dir().unwrap_or_else(|| PathBuf::from("."));
    EncoderConfig::parse(&args(text), &root).unwrap()
}

fn scratch_file(name: &str, contents: &[u8]) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("siphon-rtp-evs-enc-inputs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn all_818_cases_parse_and_their_files_exist() {
    let Some(root) = root() else { return };
    let evs = cases(&root, SCRIPTS[0]).unwrap();
    let amr_wb_io = cases(&root, SCRIPTS[1]).unwrap();
    assert_eq!((evs.len(), amr_wb_io.len()), (288, 530));
    let all = all_cases(&root).unwrap();
    assert_eq!(all.len(), 818);

    for case in &all {
        let context = format!("{}: {:?}", case.script, case.args);
        let input = root.join(&case.input);
        let bytes = std::fs::metadata(&input)
            .unwrap_or_else(|e| panic!("{context}: {input:?}: {e}"))
            .len();
        assert_eq!(bytes % 2, 0, "{context}: odd input length");
        assert!(
            root.join(&case.reference).is_file(),
            "{context}: no reference bitstream {}",
            case.reference
        );
        assert_eq!(
            case.config.input_frame,
            (case.config.input_fs / 50) as i16,
            "{context}"
        );
        // every schedule a case names reads
        let inputs = case
            .inputs(&root)
            .unwrap_or_else(|e| panic!("{context}: {e}"));
        assert_eq!(
            inputs.rates.is_some(),
            case.config.rate_schedule.is_some(),
            "{context}"
        );
        assert_eq!(
            inputs.bandwidths.is_some(),
            case.config.bandwidth_schedule.is_some(),
            "{context}"
        );
        assert_eq!(
            inputs.rf.is_some(),
            case.config.rf_file.is_some(),
            "{context}"
        );
        assert!(!inputs.pcm.is_empty(), "{context}");
    }
}

#[test]
fn the_cases_cover_the_documented_option_forms() {
    let Some(root) = root() else { return };
    let all = all_cases(&root).unwrap();
    let any =
        |predicate: &dyn Fn(&EncoderConfig) -> bool| all.iter().any(|case| predicate(&case.config));
    assert!(any(&|c| c.opt_dtx_on
        && !c.var_sid_rate_flag
        && c.interval_sid == 8));
    assert!(any(&|c| c.opt_sc_vbr && c.total_brate == 7200));
    assert!(any(&|c| c.opt_rf_on
        && c.rf_file.is_none()
        && c.rf_fec_offset == 3));
    assert!(any(&|c| c.opt_rf_on && c.rf_file.is_some()));
    assert!(any(&|c| c.opt_amr_wb));
    assert!(any(
        &|c| c.rate_schedule.is_some() && c.bandwidth_schedule.is_some()
    ));
    assert!(any(&|c| c.bitstream_format == BitstreamFormat::G192));
    // the reference vectors never use -mime or -q
    assert!(!any(&|c| c.bitstream_format == BitstreamFormat::Mime
        || c.quiet
        || c.no_delay_cmp));
    for fs in [8000, 16000, 32000, 48000] {
        assert!(any(&|c| c.input_fs == fs), "no case at {fs} Hz");
    }
}

#[test]
fn command_lines_reduce_to_the_reference_configuration() {
    // fixed rate, no options: the SWB default, MODE1 at 13.2, G.192
    let c = parse("13200 16 ./testv/input/wb/stv16c.INP ./out.COD");
    assert_eq!(
        (c.input_fs, c.input_frame, c.total_brate),
        (16000, 320, 13200)
    );
    assert_eq!((c.codec_mode, c.max_bwidth), (1, 1)); // MODE1, clamped from SWB to WB by Fs/2
    assert!(!c.opt_dtx_on && !c.opt_rf_on && !c.opt_amr_wb && !c.opt_sc_vbr);
    assert!(c.var_sid_rate_flag && c.interval_sid == 8);

    // -dtx with the default interval, and with an explicit one
    let c = parse("-dtx 24400 32 ./a.INP ./b.COD");
    assert!(c.opt_dtx_on && !c.var_sid_rate_flag && c.interval_sid == 8);
    assert_eq!(c.codec_mode, 2); // MODE2
    let c = parse("-dtx 50 24400 32 ./a.INP ./b.COD");
    assert!(c.opt_dtx_on && !c.var_sid_rate_flag && c.interval_sid == 50);
    let c = parse("-dtx 0 24400 32 ./a.INP ./b.COD");
    assert!(c.opt_dtx_on && c.var_sid_rate_flag && c.interval_sid == 0);
    assert!(
        EncoderConfig::parse(&args("-dtx 2 24400 32 ./a.INP ./b.COD"), Path::new(".")).is_err()
    );

    // 5.9 kbit/s is SC-VBR at 7.2 and caps the bandwidth at WB
    let c = parse("5900 48 ./a.INP ./b.COD");
    assert!(c.opt_sc_vbr && c.total_brate == 7200 && c.max_bwidth == 1);
    assert_eq!(c.codec_mode, 1);

    // AMR-WB IO rates are MODE1 with the AMR-WB flag
    let c = parse("12650 16 ./a.INP ./b.COD");
    assert!(c.opt_amr_wb && c.codec_mode == 1 && c.total_brate == 12650);
    assert!(EncoderConfig::parse(&args("12000 16 ./a.INP ./b.COD"), Path::new(".")).is_err());

    // channel-aware: explicit indicator and offset, at 13.2 only, not at 8 kHz
    let c = parse("-rf HI 3 13200 16 ./a.INP ./b.COD");
    assert!(c.opt_rf_on && c.rf_fec_indicator == 1 && c.rf_fec_offset == 3 && c.codec_mode == 2);
    let c = parse("-rf LO 5 13200 16 ./a.INP ./b.COD");
    assert!(c.rf_fec_indicator == 0 && c.rf_fec_offset == 5);
    let c = parse("-rf HI 3 24400 16 ./a.INP ./b.COD");
    assert!(!c.opt_rf_on, "channel-aware mode is 13.2 kbit/s only");
    let c = parse("-rf HI 3 13200 8 ./a.INP ./b.COD");
    assert!(
        !c.opt_rf_on && c.rf_fec_offset == 0,
        "no channel-aware mode at 8 kHz"
    );
    let c = parse("-rf rf_config.cfg 13200 16 ./a.INP ./b.COD");
    assert!(c.opt_rf_on && c.rf_file.as_deref() == Some("rf_config.cfg") && c.rf_fec_offset == 3);
    assert!(
        EncoderConfig::parse(&args("-rf HI 4 13200 16 ./a.INP ./b.COD"), Path::new(".")).is_err()
    );

    // -max_band names a bandwidth, which the sampling rate still caps
    let c = parse("-max_band NB 24400 32 ./a.INP ./b.COD");
    assert_eq!(c.max_bwidth, 0);
    let c = parse("-max_band FB 24400 32 ./a.INP ./b.COD");
    assert_eq!(c.max_bwidth, 2, "FB input needs 48 kHz; 32 kHz caps at SWB");
    let c = parse("-max_band FB 24400 48 ./a.INP ./b.COD");
    assert_eq!(c.max_bwidth, 3);

    // an unsupported rate, option or sampling rate is the reference's usage error
    assert!(EncoderConfig::parse(&args("-x 24400 32 ./a.INP ./b.COD"), Path::new(".")).is_err());
    assert!(EncoderConfig::parse(&args("24400 44 ./a.INP ./b.COD"), Path::new(".")).is_err());
    assert!(EncoderConfig::parse(&args("24400 32 ./a.INP"), Path::new(".")).is_err());

    // -mime and the other switches the vectors do not use
    let c = parse("-mime -q -no_delay_cmp 24400 32 ./a.INP ./b.COD");
    assert!(c.bitstream_format == BitstreamFormat::Mime && c.quiet && c.no_delay_cmp);
}

#[test]
fn schedule_files_take_the_first_rate_and_bandwidth_from_their_first_entry() {
    let Some(root) = root() else { return };
    let c = EncoderConfig::parse(
        &args("./switchPaths/sw_72_244.bin 8 ./testv/input/nb/stv8c.INP ./o.COD"),
        &root,
    )
    .unwrap();
    let schedule = RateSchedule::read(&root.join("switchPaths/sw_72_244.bin")).unwrap();
    assert_eq!(c.total_brate, schedule.rate(0));
    assert!(
        [7200, 8000, 9600, 13200, 16400, 24400].contains(&c.total_brate),
        "{}",
        c.total_brate
    );

    let c = EncoderConfig::parse(
        &args("-max_band ./switchPaths/bw_switch_NB_WB_SWB_FB.txt ./switchPaths/sw_72_244.bin 48 ./testv/input/fb/stv48c.INP ./o.COD"),
        &root,
    )
    .unwrap();
    assert_eq!(
        c.max_bwidth, 1,
        "the first entry of the file is WB for 10 frames"
    );
    let bandwidths =
        BandwidthSchedule::read(&root.join("switchPaths/bw_switch_NB_WB_SWB_FB.txt")).unwrap();
    assert_eq!(bandwidths.0[0], (10, 1));
    // 10 WB, 20 NB, 30 WB, ...: per frame, and the first frames of the next entry
    let per_frame = bandwidths.per_frame(35, 48000);
    assert!(per_frame[..10].iter().all(|&b| b == 1));
    assert!(per_frame[10..30].iter().all(|&b| b == 0));
    assert!(per_frame[30..].iter().all(|&b| b == 1));
    // a 16 kHz input caps SWB / FB entries at WB
    assert!(bandwidths.per_frame(500, 16000).iter().all(|&b| b <= 1));
}

#[test]
fn the_rate_schedule_reads_again_from_the_start_at_the_end_of_the_file() {
    let mut bytes = Vec::new();
    for rate in [7200i32, 13200, 24400] {
        bytes.extend_from_slice(&rate.to_le_bytes());
    }
    let schedule = RateSchedule::read(&scratch_file("rates.bin", &bytes)).unwrap();
    let rates: Vec<i32> = (0..7).map(|frame| schedule.rate(frame)).collect();
    assert_eq!(rates, [7200, 13200, 24400, 7200, 13200, 24400, 7200]);
    assert!(RateSchedule::read(&scratch_file("empty.bin", &[1, 2, 3])).is_err());
}

#[test]
fn the_bandwidth_schedule_counts_frames_per_entry_and_wraps() {
    let path = scratch_file("bw.txt", b"2 WB\n1 nb\n3 FB\n");
    let schedule = BandwidthSchedule::read(&path).unwrap();
    assert_eq!(schedule.per_frame(9, 48000), [1, 1, 0, 3, 3, 3, 1, 1, 0]);
    assert_eq!(schedule.per_frame(6, 8000), [0; 6]);
    assert!(BandwidthSchedule::read(&scratch_file("bad.txt", b"2 XB\n")).is_err());
}

#[test]
fn the_channel_aware_schedule_reads_one_line_per_frame_and_wraps() {
    let path = scratch_file("rf.cfg", b"HI 0\nLO 2\nhi 7\n");
    let schedule = RfSchedule::read(&path).unwrap();
    let entries: Vec<(i16, i16)> = (0..4).map(|frame| schedule.entry(frame)).collect();
    assert_eq!(entries, [(1, 0), (0, 2), (1, 7), (1, 0)]);
    assert!(RfSchedule::read(&scratch_file("rf_bad.cfg", b"HI 4\n")).is_err());
}

#[test]
fn pcm_is_read_as_16_bit_little_endian_and_framed_after_the_encoder_delay() {
    let samples: Vec<i16> = (0..1000).map(|n| (n * 7 - 3000) as i16).collect();
    let bytes: Vec<u8> = samples.iter().flat_map(|s| s.to_le_bytes()).collect();
    let mut with_odd_byte = bytes.clone();
    with_odd_byte.push(0x55);
    let path = scratch_file("in.INP", &with_odd_byte);
    assert_eq!(read_pcm(&path).unwrap(), samples);

    // 16 kHz: 320-sample frames after the encoder delay of NS2SA(16000, 8750000 + 937500) samples
    let delay = 155;
    let framed = frames(&samples, 16000, 320, false);
    assert_eq!(framed[0], &samples[delay..delay + 320]);
    assert_eq!(framed.len(), (1000 - delay).div_ceil(320));
    assert_eq!(framed.last().unwrap().len(), (1000 - delay) % 320);
    // -no_delay_cmp keeps the start
    assert_eq!(frames(&samples, 16000, 320, true)[0], &samples[..320]);
    // fewer samples than the delay: no frames
    assert!(frames(&samples[..100], 16000, 320, false).is_empty());
}

#[test]
fn the_reference_pcm_inputs_hold_whole_frames_apart_from_the_last() {
    let Some(root) = root() else { return };
    let all = all_cases(&root).unwrap();
    for case in all.iter().step_by(37) {
        let pcm = read_pcm(&root.join(&case.input)).unwrap();
        let framed = frames(&pcm, case.config.input_fs, case.config.input_frame, false);
        assert!(framed.len() >= 2, "{}: {} frames", case.input, framed.len());
        let frame = usize::try_from(case.config.input_frame).unwrap();
        assert!(framed[..framed.len() - 1].iter().all(|f| f.len() == frame));
    }
}
