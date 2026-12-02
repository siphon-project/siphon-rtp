//! The variable-rate (AVQ) LPC quantiser and the TCX LPC quantiser against `fn_enc_lpcavq_fns`:
//! `re8_cod` (with `re8_vor`, `re8_compute_base_index`), `AVQ_cod_lpc`, `vlpc_1st_cod`,
//! `vlpc_2st_cod`, `qlpc_avq`, `encode_lpc_avq`, `msvq_enc`, `Q_lsf_tcxlpc` and
//! `lpc_quantization` with `lpcQuantization == 0`.

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::avq_cod::avq_cod_lpc;
use siphon_rtp_codec::evs::enc::lsf_msvq_ma_enc::{msvq_enc, q_lsf_tcxlpc};
use siphon_rtp_codec::evs::enc::qlpc_avq::{encode_lpc_avq, qlpc_avq, NPRM_LPC_NEW};
use siphon_rtp_codec::evs::enc::qlpc_stoch::lpc_quantization;
use siphon_rtp_codec::evs::enc::re8_cod::re8_cod;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::vlpc_1st_cod::vlpc_1st_cod;
use siphon_rtp_codec::evs::enc::vlpc_2st_cod::vlpc_2st_cod;
use siphon_rtp_codec::evs::rom::{
    LSF_CODEBOOK, LSF_DIMS, LSF_IND_CODEBOOK, LSF_IND_DIMS, LSF_IND_NUMLEVELS, LSF_IND_OFFS,
    LSF_NUMLEVELS, LSF_OFFS,
};

use crate::common::{corpus_sized, mismatch, Case};
use crate::enc_state_dump;

const MODULE: &str = "enc_lpcavq_fns";
const CASES: usize = 6000;
const LIST_SLOTS: usize = 40;
const PATTERN: i16 = 0x5555;

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

#[test]
fn re8_cod_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "re8_cod", CASES) else {
        return;
    };
    let mut by_number = [0usize; 40];
    let mut cleared = 0usize;
    for case in &cases {
        let mut x = case.i16s("x");
        let before = x.clone();
        let (mut n, mut index, mut k) = (PATTERN, 0xBEEF_u16, [0i16; 8]);
        re8_cod(&mut x, &mut n, &mut index, &mut k);
        by_number[(n as usize).min(39)] += 1;
        cleared += usize::from(n == 0 && before.iter().any(|&value| value != 0));
        panic_on(mismatch(case, "x", &x, &case.out_i16s("x_out")));
        panic_on(mismatch(case, "n", &n, &case.out_i16("n")));
        panic_on(mismatch(case, "i", &i32::from(index), &case.out_i32("i")));
        panic_on(mismatch(case, "k", &k.to_vec(), &case.out_i16s("k")));
    }
    // Q0, the base codebooks and the Voronoi extensions all occur, and so do points no
    // subquantiser holds.
    assert!(by_number[0] > 50, "{by_number:?}");
    assert!(by_number[2] > 0, "{by_number:?}");
    assert!(by_number[3] >= 3 && by_number[4] > 100, "{by_number:?}");
    assert!(by_number[5..].iter().sum::<usize>() > 500, "{by_number:?}");
    assert!(cleared > 0, "{cleared}");
}

#[test]
fn avq_cod_lpc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "avq_cod_lpc", CASES) else {
        return;
    };
    for case in &cases {
        let nvec = case.i16s("nvec");
        let (mut nvecq, mut indx) = ([PATTERN; 16], [PATTERN; 80]);
        avq_cod_lpc(&nvec, &mut nvecq, &mut indx, 2);
        panic_on(mismatch(
            case,
            "nvecq",
            &nvecq.to_vec(),
            &case.out_i16s("nvecq"),
        ));
        panic_on(mismatch(
            case,
            "indx",
            &indx.to_vec(),
            &case.out_i16s("indx"),
        ));
    }
}

#[test]
fn vlpc_1st_cod_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "vlpc_1st_cod", CASES) else {
        return;
    };
    let mut distinct = std::collections::BTreeSet::new();
    for case in &cases {
        let (mut lsfq, mut wout) = ([PATTERN; 16], [PATTERN; 16]);
        let index = vlpc_1st_cod(&case.i16s("lsf"), &mut lsfq, &mut wout, case.i16("rf_mode"));
        distinct.insert(index);
        panic_on(mismatch(case, "index", &index, &case.out_i16("index")));
        panic_on(mismatch(
            case,
            "lsfq",
            &lsfq.to_vec(),
            &case.out_i16s("lsfq"),
        ));
        panic_on(mismatch(
            case,
            "wout",
            &wout.to_vec(),
            &case.out_i16s("wout"),
        ));
    }
    assert!(distinct.len() > 100, "{}", distinct.len());
}

#[test]
fn vlpc_2st_cod_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "vlpc_2st_cod", CASES) else {
        return;
    };
    let (mut below_threshold, mut quantised) = (0usize, 0usize);
    for case in &cases {
        let mut lsfq: [i16; 16] = case.i16s("lsfq").try_into().expect("16 values");
        let mut indx = [PATTERN; 80];
        let nbits = vlpc_2st_cod(
            &case.i16s("lsf"),
            &mut lsfq,
            &mut indx,
            case.i16("mode"),
            case.i32("sr_core"),
        );
        if indx[0] == 0 && indx[1] == 0 {
            below_threshold += 1;
        } else {
            quantised += 1;
        }
        panic_on(mismatch(case, "nbits", &nbits, &case.out_i16("nbits")));
        panic_on(mismatch(
            case,
            "lsfq",
            &lsfq.to_vec(),
            &case.out_i16s("lsfq_out"),
        ));
        panic_on(mismatch(
            case,
            "indx",
            &indx.to_vec(),
            &case.out_i16s("indx"),
        ));
    }
    assert!(
        below_threshold > 300 && quantised > 3000,
        "{below_threshold} {quantised}"
    );
}

#[test]
fn qlpc_avq_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "qlpc_avq", CASES) else {
        return;
    };
    let (mut tcx10, mut relative) = (0usize, 0usize);
    for case in &cases {
        let core = case.i16("core");
        let (mut lsf_q, mut lsfmid_q) = ([PATTERN; 16], [PATTERN; 16]);
        let mut index = [PATTERN; NPRM_LPC_NEW];
        let mut nb_indices = PATTERN;
        let mut nbbits = [PATTERN; 2];
        qlpc_avq(
            &case.i16s("lsf"),
            &case.i16s("lsfmid"),
            &mut lsf_q,
            &mut lsfmid_q,
            &mut index,
            &mut nb_indices,
            &mut nbbits,
            core,
            case.i32("sr_core"),
        )
        .unwrap_or_else(|error| panic!("{error}: {}", case.line));
        tcx10 += usize::from(core == 2);
        // The relative middle LPC is the one that replaced the absolute: its type flag is 1.
        let first = 3 + usize::from(index[1].unsigned_abs()) + usize::from(index[2].unsigned_abs());
        relative += usize::from(core == 2 && index[first] == 1);
        panic_on(mismatch(
            case,
            "lsf_q",
            &lsf_q.to_vec(),
            &case.out_i16s("lsf_q"),
        ));
        panic_on(mismatch(
            case,
            "lsfmid_q",
            &lsfmid_q.to_vec(),
            &case.out_i16s("lsfmid_q"),
        ));
        panic_on(mismatch(
            case,
            "index",
            &index.to_vec(),
            &case.out_i16s("index"),
        ));
        panic_on(mismatch(
            case,
            "nb_indices",
            &nb_indices,
            &case.out_i16("nb_indices"),
        ));
        panic_on(mismatch(
            case,
            "nbbits",
            &nbbits.to_vec(),
            &case.out_i16s("nbbits"),
        ));
    }
    assert!(tcx10 > 2000 && relative > 100, "{tcx10} {relative}");
}

#[test]
fn encode_lpc_avq_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "encode_lpc_avq", CASES) else {
        return;
    };
    let mut two_vectors = 0usize;
    for case in &cases {
        let mut st = fresh();
        let numlpc = case.i16("numlpc");
        two_vectors += usize::from(numlpc == 2 && case.i16("mode") != 1);
        let bits = encode_lpc_avq(&mut st, numlpc, &case.i16s("param"), case.i16("mode"));
        panic_on(mismatch(case, "bits", &bits, &case.out_i16("bits")));
        let values: Vec<i64> = st.ind_list[..LIST_SLOTS]
            .iter()
            .map(|i| i64::from(i.value))
            .collect();
        let widths: Vec<i16> = st.ind_list[..LIST_SLOTS]
            .iter()
            .map(|i| i.nb_bits)
            .collect();
        panic_on(mismatch(
            case,
            "list values",
            &values,
            &case.outputs["value"].clone(),
        ));
        panic_on(mismatch(
            case,
            "list widths",
            &widths,
            &case.out_i16s("nb_bits"),
        ));
        panic_on(mismatch(
            case,
            "counters",
            &[st.next_ind, st.nb_bits_tot],
            &[case.out_i16("next_ind"), case.out_i16("nb_bits_tot")],
        ));
    }
    assert!(two_vectors > 500, "{two_vectors}");
}

#[test]
fn msvq_enc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "msvq_enc", CASES) else {
        return;
    };
    let mut six = 0usize;
    for case in &cases {
        let (nb, cdk) = (case.i16("nb") as usize, case.i16("cdk") as usize);
        let max_c = case.i16("max_c");
        six += usize::from(max_c == 6);
        let mut idx = [PATTERN; 3];
        let result = if case.i16("kind") == 0 {
            msvq_enc(
                &LSF_CODEBOOK[nb][cdk],
                Some(&LSF_DIMS),
                Some(&LSF_OFFS),
                &case.i16s("u"),
                &LSF_NUMLEVELS,
                max_c,
                3,
                &case.i16s("w"),
                16,
                16,
                &mut idx,
            )
        } else {
            msvq_enc(
                &LSF_IND_CODEBOOK[nb][cdk],
                Some(&LSF_IND_DIMS),
                Some(&LSF_IND_OFFS),
                &case.i16s("u"),
                &LSF_IND_NUMLEVELS,
                max_c,
                1,
                &case.i16s("w"),
                16,
                16,
                &mut idx,
            )
        };
        result.unwrap_or_else(|error| panic!("{error}: {}", case.line));
        panic_on(mismatch(case, "idx", &idx.to_vec(), &case.out_i16s("idx")));
    }
    assert!(six > 500, "{six}");
}

#[test]
fn q_lsf_tcxlpc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "q_lsf_tcxlpc", CASES) else {
        return;
    };
    let (mut refined, mut plain) = (0usize, 0usize);
    for case in &cases {
        let mut lsf = case.i16s("lsf");
        let (mut lsf_q, mut lsp_q_ind, mut indices) = ([PATTERN; 16], [PATTERN; 16], [PATTERN; 5]);
        let with_ind = case.i16("with_ind") != 0;
        let count = q_lsf_tcxlpc(
            &mut lsf,
            &mut lsf_q,
            with_ind.then_some(&mut lsp_q_ind[..]),
            &mut indices,
            16,
            case.i16("narrowband"),
            case.i16("cdk"),
            &case.i16s("mem_ma"),
            case.i16("coder_type"),
            &case.i32s("bins"),
            case.i16("q_ener"),
        )
        .unwrap_or_else(|error| panic!("{error}: {}", case.line));
        if indices[0] == 0 {
            plain += 1;
        } else {
            refined += 1;
        }
        panic_on(mismatch(case, "count", &count, &case.out_i16("count")));
        panic_on(mismatch(case, "lsf", &lsf, &case.out_i16s("lsf_out")));
        panic_on(mismatch(
            case,
            "lsf_q",
            &lsf_q.to_vec(),
            &case.out_i16s("lsf_q"),
        ));
        panic_on(mismatch(
            case,
            "lsp_q_ind",
            &lsp_q_ind.to_vec(),
            &case.out_i16s("lsp_q_ind"),
        ));
        panic_on(mismatch(
            case,
            "indices",
            &indices.to_vec(),
            &case.out_i16s("indices"),
        ));
    }
    assert!(plain > 300 && refined > 300, "{plain} {refined}");
}

/// The fields `lpc_quantization` may change on the algebraic path.
const CHANGED: [&str; 2] = ["st.clip_var_fx", "st.seed_acelp"];

fn run_lpc_quantization_avq(case: &Case) {
    let mut st = fresh();
    st.sr_core = case.i32("sr_core");
    st.clip_var.copy_from_slice(&case.i16s("clip_var"));
    st.seed_acelp = 0x1234;
    let before = enc_state_dump::dump(&mut st);

    let (mut lsp_q, mut lsf_q, mut lspmid_q, mut lspq_ind) =
        ([PATTERN; 16], [PATTERN; 16], [PATTERN; 16], [PATTERN; 16]);
    let mut param_lpc = [PATTERN; NPRM_LPC_NEW];
    let mut bits_param_lpc = [PATTERN; 10];
    let mut nbits_lpc = [PATTERN; 2];
    let mut no_param_lpc = PATTERN;
    let with_ind = case.i16("with_ind") != 0;
    lpc_quantization(
        &mut st,
        case.i16("core"),
        0,
        &case.i16s("lsp"),
        &case.i16s("lspmid"),
        &mut lsp_q,
        &mut lsf_q,
        &mut lspmid_q,
        with_ind.then_some(&mut lspq_ind[..]),
        case.i16("narrow") as i8,
        case.i16("coder_type"),
        case.i16("mid_lpc") as i8,
        &mut param_lpc,
        &mut nbits_lpc,
        &mut bits_param_lpc,
        &mut no_param_lpc,
        case.i16("q_ener"),
    )
    .unwrap_or_else(|error| panic!("{error}: {}", case.line));

    for (name, got, want) in [
        ("lsp_q", &lsp_q[..], "lsp_q"),
        ("lsf_q", &lsf_q[..], "lsf_q"),
        ("lspmid_q", &lspmid_q[..], "lspmid_q"),
        ("lspq_ind", &lspq_ind[..], "lspq_ind"),
        ("param_lpc", &param_lpc[..], "param_lpc"),
        ("bits_param_lpc", &bits_param_lpc[..], "bits_param_lpc"),
        ("nbits_lpc", &nbits_lpc[..], "nbits_lpc"),
        ("clip_var", &st.clip_var[..], "out_clip_var"),
    ] {
        panic_on(mismatch(case, name, &got.to_vec(), &case.out_i16s(want)));
    }
    panic_on(mismatch(
        case,
        "no_param_lpc",
        &no_param_lpc,
        &case.out_i16("no_param_lpc"),
    ));
    panic_on(mismatch(
        case,
        "seed_acelp",
        &st.seed_acelp,
        &case.out_i16("out_seed_acelp"),
    ));

    // Nothing else of the whole state moved.
    let after = enc_state_dump::dump(&mut st);
    for ((key, was), (_, now)) in before.iter().zip(&after) {
        assert!(
            was == now || CHANGED.iter().any(|field| key.starts_with(field)),
            "{key} changed: {}",
            case.line
        );
    }
}

#[test]
fn lpc_quantization_with_the_algebraic_quantiser_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "lpc_quantization_avq", 2000) else {
        return;
    };
    let tcx10 = cases.iter().filter(|case| case.i16("core") == 2).count();
    for case in &cases {
        run_lpc_quantization_avq(case);
    }
    assert!(tcx10 > 600 && tcx10 < 1400, "{tcx10}");
}

#[test]
fn the_algebraic_quantiser_refuses_short_output_buffers_before_touching_anything() {
    let mut st = fresh();
    st.clip_var[0] = 77;
    let before = st.clip_var;
    let (mut lsp_q, mut lsf_q, mut lspmid_q) = ([0i16; 16], [0i16; 16], [0i16; 16]);
    let mut param_lpc = [0i16; 12];
    let mut bits = [0i16; 10];
    let (mut nbits_lpc, mut no_param_lpc) = (0i16, 0i16);
    let result = lpc_quantization(
        &mut st,
        1,
        0,
        &[0; 16],
        &[0; 16],
        &mut lsp_q,
        &mut lsf_q,
        &mut lspmid_q,
        None,
        0,
        3,
        0,
        &mut param_lpc,
        &mut nbits_lpc,
        &mut bits,
        &mut no_param_lpc,
        8,
    );
    assert!(matches!(
        result,
        Err(siphon_rtp_codec::CodecError::Malformed(_))
    ));
    assert_eq!(st.clip_var, before);
    assert_eq!(st.seed_acelp, 0);
}
