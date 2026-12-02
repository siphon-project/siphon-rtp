//! The encoder half of `tcq_position_arith_fx.c` and `tcq_core_enc_fx.c` against `fn_enc_hq_tcq`:
//! the arithmetic encoder, the band search with its trellis (`GetISCScale_fx`, `TCQnew_fx`), the
//! position, magnitude and sign coding, the LSB trellis and the frame coder.

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::tcq_position_arith::{
    ar_encode, ar_encode_uniform, ar_encoder_done, ar_encoder_start, ar_make_model,
    encode_magnitude_tcq, encode_magnitude_usq, encode_position_ari, encode_signs, get_isc_scale,
    restore_tcq, save_tcq_data, tcq_lsb, ArCodec, LsbBuffers,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::tcq_core_enc::tcq_core_lr_enc;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 3000;

fn started(max_bits: i32) -> ArCodec {
    let mut ar = ArCodec::new();
    ar.bs_inst.cur_pos = 7;
    ar_encoder_start(&mut ar, max_bits);
    ar
}

fn bytes(ar: &ArCodec) -> Vec<i64> {
    ar.bs_inst.buf[..=ar.bs_inst.num_byte as usize]
        .iter()
        .map(|&b| i64::from(b))
        .collect()
}

fn out(case: &Case, name: &str) -> Vec<i64> {
    case.outputs[name].clone()
}

fn wide<T: Copy + Into<i64>>(values: &[T]) -> Vec<i64> {
    values.iter().map(|&v| v.into()).collect()
}

fn check(case: &Case, checks: &[(&str, Vec<i64>, Vec<i64>)]) {
    for (name, got, want) in checks {
        if let Some(message) = mismatch(case, name, got, want) {
            panic!("{message}");
        }
    }
}

#[test]
fn the_arithmetic_encoder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_tcq", "arith", CASES) else {
        return;
    };
    for case in &cases {
        let len = case.i16("len");
        let mut model = [0i16; 26];
        let made = ar_make_model(&case.i16s("freq"), &mut model, len);
        let mut ar = started(2000);
        for &symbol in &case.inputs["symbols"] {
            ar_encode(&mut ar, &model, symbol as i32);
        }
        let (uniform, widths) = (&case.inputs["uniform"], &case.inputs["widths"]);
        for i in 0..uniform.len() {
            ar_encode_uniform(&mut ar, uniform[i] as u32, widths[i] as i32);
        }
        ar_encoder_done(&mut ar);
        check(
            case,
            &[
                ("made", vec![i64::from(made)], out(case, "made")),
                ("model", wide(&model[..=len as usize]), out(case, "model")),
                ("bytes", bytes(&ar), out(case, "bytes")),
                (
                    "num_bits",
                    vec![i64::from(ar.num_bits), i64::from(ar.bs_inst.numbits)],
                    vec![out(case, "num_bits")[0], out(case, "numbits")[0]],
                ),
                (
                    "state",
                    vec![
                        i64::from(ar.bits_to_follow),
                        i64::from(ar.low),
                        i64::from(ar.high),
                    ],
                    vec![
                        out(case, "bits_to_follow")[0],
                        out(case, "low")[0],
                        out(case, "high")[0],
                    ],
                ),
            ],
        );
    }
}

#[test]
fn the_band_search_and_coding_match_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_tcq", "band", CASES) else {
        return;
    };
    let mut trellis_runs = 0;
    for case in &cases {
        let size = case.i16("size");
        let n = size as usize;
        let no_tcq = case.i32("no_tcq");
        let with_lsb = case.i32("with_lsb") != 0;
        let quants = case.i32s("quants");
        let mut magn = [0i16; 128];
        let mut savedstates = [0i32; 120];
        let (mut qscale, mut pulses, mut nzp) = (0i32, 0i16, 0i16);
        let mut surplus = case.i32("surplus");
        let (mut bcount, mut abuffer, mut mbuffer, mut sbuffer) =
            (0i16, vec![0i32; 560], vec![0i16; 560], vec![0i32; 560]);
        let lsb = with_lsb.then(|| LsbBuffers {
            bcount: &mut bcount,
            abuffer: &mut abuffer,
            mbuffer: &mut mbuffer,
            sbuffer: &mut sbuffer,
        });
        let ret = get_isc_scale(
            &quants,
            size,
            case.i32("bits"),
            &mut magn,
            &mut qscale,
            &mut surplus,
            &mut pulses,
            &mut savedstates,
            no_tcq,
            &mut nzp,
            lsb,
        );
        if no_tcq == 0 && nzp != pulses {
            trellis_runs += 1;
        }
        let mut ar = started(4000);
        let mut est = 0i32;
        let e1 = encode_position_ari(&mut ar, &magn, size, &mut est);
        let e2 = if no_tcq != 0 {
            encode_magnitude_usq(&mut ar, &magn, size, pulses, nzp, &mut est)
        } else {
            encode_magnitude_tcq(&mut ar, &magn, size, pulses, nzp, &savedstates, &mut est)
        };
        let e3 = encode_signs(&mut ar, &magn, size, nzp, &mut est);
        ar_encoder_done(&mut ar);
        let used = bcount as usize;
        check(
            case,
            &[
                ("ret", vec![i64::from(ret)], out(case, "ret")),
                ("magn", wide(&magn[..n]), out(case, "magn")),
                ("qscale", vec![i64::from(qscale)], out(case, "qscale")),
                (
                    "surplus",
                    vec![i64::from(surplus)],
                    out(case, "out_surplus"),
                ),
                (
                    "pulses",
                    vec![i64::from(pulses), i64::from(nzp)],
                    vec![out(case, "pulses")[0], out(case, "nzp")[0]],
                ),
                (
                    "savedstates",
                    wide(&savedstates[..n]),
                    out(case, "savedstates"),
                ),
                ("bcount", vec![i64::from(bcount)], out(case, "bcount")),
                ("abuffer", wide(&abuffer[..used]), out(case, "abuffer")),
                ("mbuffer", wide(&mbuffer[..used]), out(case, "mbuffer")),
                ("sbuffer", wide(&sbuffer[..used]), out(case, "sbuffer")),
                (
                    "bits estimates",
                    vec![i64::from(e1), i64::from(e2), i64::from(e3), i64::from(est)],
                    vec![
                        out(case, "e1")[0],
                        out(case, "e2")[0],
                        out(case, "e3")[0],
                        out(case, "est")[0],
                    ],
                ),
                ("bytes", bytes(&ar), out(case, "bytes")),
                (
                    "num_bits",
                    vec![i64::from(ar.num_bits)],
                    out(case, "num_bits"),
                ),
            ],
        );
    }
    assert!(
        trellis_runs > CASES / 10,
        "the corpus must exercise the trellis search ({trellis_runs} runs)"
    );
}

#[test]
fn the_lsb_trellis_and_restore_match_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_tcq", "lsb", CASES) else {
        return;
    };
    for case in &cases {
        let bcount = case.i16("bcount");
        let used = bcount as usize;
        let mut abuffer = vec![0i32; 560];
        let mut sbuffer = vec![0i32; 560];
        let mut mbuffer = vec![0i16; 560];
        abuffer[..used].copy_from_slice(&case.i32s("abuffer"));
        sbuffer[..used].copy_from_slice(&case.i32s("sbuffer"));
        mbuffer[..used].copy_from_slice(&case.i16s("mbuffer"));
        let mut dpath = [0i16; 280];
        tcq_lsb(bcount, &abuffer, &mut mbuffer, &sbuffer, &mut dpath);
        let mut ar = started(4000);
        save_tcq_data(&mut ar, &dpath, 10);
        ar_encoder_done(&mut ar);
        let size = case.i16("size");
        let mut magn = case.i16s("magn");
        let mut restore_count = case.i16("restore_count");
        let mut restore_buf = vec![0i16; 560];
        restore_buf[..24].copy_from_slice(&case.i16s("restore_buf"));
        restore_tcq(&mut magn, size, &mut restore_count, &restore_buf);
        check(
            case,
            &[
                ("dpath", wide(&dpath[..11]), out(case, "dpath")),
                ("mbuffer", wide(&mbuffer[..used]), out(case, "out_mbuffer")),
                ("bytes", bytes(&ar), out(case, "bytes")),
                ("magn", wide(&magn), out(case, "out_magn")),
                (
                    "restore_count",
                    vec![i64::from(restore_count)],
                    out(case, "out_restore_count"),
                ),
            ],
        );
    }
}

#[test]
fn the_frame_coder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_tcq", "tcq_core", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        let bands = case.i16("bands");
        let n = bands as usize;
        let coefs_norm_in = case.i32s("coefs_norm");
        let last = coefs_norm_in.len();
        let mut coefs_norm = vec![0i32; 960];
        coefs_norm[..last].copy_from_slice(&coefs_norm_in);
        let mut inp_vector = vec![0i16; 960];
        let mut coefs_quant = vec![0i32; 960];
        let mut r = case.i32s("r");
        let (mut npulses, mut k_sort) = (vec![0i16; n], vec![0i16; n]);
        tcq_core_lr_enc(
            &mut st,
            &mut inp_vector,
            &coefs_norm,
            &mut coefs_quant,
            case.i16("bit_budget"),
            bands,
            &case.i16s("sfm_start"),
            &case.i16s("sfm_end"),
            &case.i16s("sfmsize"),
            &mut r,
            &mut npulses,
            &mut k_sort,
            &case.i16s("p2a_flags"),
            case.i16("p2a_bands"),
            &case.i16s("last_bitalloc"),
            case.i16("input_frame"),
            case.i16("adjust"),
            case.i16("is_transient"),
        );
        let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
        check(
            case,
            &[
                (
                    "inp_vector",
                    wide(&inp_vector[..last]),
                    out(case, "inp_vector"),
                ),
                (
                    "coefs_quant",
                    wide(&coefs_quant[..last]),
                    out(case, "coefs_quant"),
                ),
                ("r", wide(&r), out(case, "out_r")),
                ("npulses", wide(&npulses), out(case, "npulses")),
                ("k_sort", wide(&k_sort), out(case, "k_sort")),
                (
                    "ind_value",
                    used.iter().map(|i| i64::from(i.value)).collect(),
                    out(case, "ind_value"),
                ),
                (
                    "ind_bits",
                    used.iter().map(|i| i64::from(i.nb_bits)).collect(),
                    out(case, "ind_bits"),
                ),
            ],
        );
    }
}
