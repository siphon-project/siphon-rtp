//! The IGF encoder (`lib_enc/igf_enc.c`, `lib_enc/igf_scf_enc.c`, `lib_enc/ari_enc.c` and
//! `IGFCommonFuncsWriteSerialBit`) against the reference.
//!
//! Two oracles. `fn_enc_igf_capture` runs the reference's own `encoder.c` over the conformance
//! inputs and records the calls of `IGFEncApplyMono`, `IGFEncWriteBitstream`,
//! `IGFEncConcatenateBitstream`, `IGFEncWriteConcatenatedBitstream`, `IGFEncResetTCX10BitCounter`
//! and `IGFEncSetMode` with the whole IGF instance before and after, so every input is what the
//! encoder produces; each recorded `IGFEncApplyMono` / `IGFEncWriteBitstream` call is followed by a
//! "twin" call on a copy with branch controls the conformance inputs rarely flip. The static
//! functions (`IGF_CalculateEnvelope`, `IGF_Whitening`, `IGF_getSFM`, `IGF_getCrest`,
//! `IGF_ErodeSpectrum`, `IGF_WriteEnvelope`, `IGF_WriteWhiteningLevels`, `IGF_WriteWhiteningTile`,
//! `IGF_WriteFlatteningTrigger`, `IGF_UpdateInfo`, `IGF_write_bit(s)`) are proven through them.
//! `fn_enc_igf_scf` drives the SCF arithmetic encoder (`IGFSCFEncoderOpen` / `Encode` / `Reset` /
//! `SaveContextState` / `RestoreContextState`, `quant_ctx`, `arith_encode_bits`,
//! `arith_encode_residual`, `encode_sfe_vector`) with SCF vectors that reach every escape code, and
//! the arithmetic coder's own routines on an expanded bit buffer.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use siphon_rtp_codec::evs::cnst::N_MAX;
use siphon_rtp_codec::evs::com::bitstream::IndiceSink;
use siphon_rtp_codec::evs::com::igf_base::{igf_common_funcs_igf_get_cf_tables, IgfCfTables};
use siphon_rtp_codec::evs::enc::ari_enc::{
    ari_copy_states, ari_done_cbr_encoding_14bits, ari_done_encoding_14bits, ari_encode_14bits_ext,
    ari_encode_14bits_range, ari_encode_14bits_sign, ari_encode_overflow,
    ari_start_encoding_14bits,
};
use siphon_rtp_codec::evs::enc::igf_enc::{
    igf_enc_apply_mono, igf_enc_concatenate_bitstream, igf_enc_reset_tcx10_bit_counter,
    igf_enc_set_mode, igf_enc_write_bitstream, igf_enc_write_concatenated_bitstream, BitOffset,
};
use siphon_rtp_codec::evs::enc::igf_scf_enc::{
    igf_scf_encoder_encode, igf_scf_encoder_open, igf_scf_encoder_reset,
    igf_scf_encoder_restore_context_state, igf_scf_encoder_save_context_state,
};
use siphon_rtp_codec::evs::enc::state::{IgfEncInstance, IgfscfencInstance, Indice};
use siphon_rtp_codec::evs::rom::CF_SE00_TAB;
use siphon_rtp_codec::itu::stl2009::StlFlags;

use crate::common::{corpus_sized, mismatch, oracle_binary, parse_line, Case};
use crate::enc_state_dump::{check_igf_enc_instance, load_igf_enc_instance};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

const SLOTS: usize = 1953;

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

/// An empty list of indices (free slots have `nb_bits == -1`).
fn empty_list() -> Vec<Indice> {
    vec![
        Indice {
            value: 0,
            nb_bits: -1
        };
        SLOTS
    ]
}

/// The slots `first..next` of a list as the oracle prints them.
fn written(list: &[Indice], first: i16, next: i16) -> (Vec<i64>, Vec<i64>) {
    let slots = &list[first as usize..next.max(first) as usize];
    (
        slots.iter().map(|i| i64::from(i.value as i16)).collect(),
        slots.iter().map(|i| i64::from(i.nb_bits)).collect(),
    )
}

// ---------------------------------------------------------------------------------------------
// The SCF arithmetic encoder and the arithmetic coder, synthetic sequences.
// ---------------------------------------------------------------------------------------------

#[test]
fn scf_encoder_sequences_match_the_reference() {
    let Some(cases) = corpus_sized("enc_igf_scf", "scf_sequence", 4000) else {
        return;
    };
    let (mut real, mut counted, mut resets, mut escapes) = (0, 0, 0, 0);
    for (index, case) in cases.iter().enumerate() {
        let (rate, mode, rf) = (case.i32("rate"), case.i16("mode"), case.i16("rf"));
        let mut coder = IgfscfencInstance::zeroed();
        igf_scf_encoder_open(&mut coder, case.i16("count"), rate, mode, rf);
        let mut list = empty_list();
        let (mut next_ind, mut nb_bits_tot) = (0i16, 0i16);
        let ops = case.i16("ops") as usize;
        let (kinds, indep, bit_counts) = (
            case.i16s("kinds"),
            case.i16s("indep"),
            case.i16s("bit_counts"),
        );
        for k in 0..ops {
            let vector = case.i16s(&format!("vector{k}"));
            let first = next_ind;
            let mut result = 0;
            match kinds[k] {
                0 => {
                    let mut sink = IndiceSink::new(&mut list, &mut next_ind, &mut nb_bits_tot);
                    result = igf_scf_encoder_encode(
                        &mut coder,
                        Some(&mut sink),
                        bit_counts[k],
                        &vector,
                        indep[k],
                    );
                    real += 1;
                }
                1 => {
                    igf_scf_encoder_save_context_state(&mut coder);
                    result =
                        igf_scf_encoder_encode(&mut coder, None, bit_counts[k], &vector, indep[k]);
                    igf_scf_encoder_restore_context_state(&mut coder);
                    counted += 1;
                }
                _ => {
                    igf_scf_encoder_reset(&mut coder);
                    resets += 1;
                }
            }
            let pre = format!("op{k}.");
            let context = format!("case {index} op {k}");
            let (value, bits) = written(&list, first, next_ind);
            let get = |name: &str| case.outputs[&format!("{pre}{name}")].clone();
            check(
                case,
                &format!("{context} result"),
                &i64::from(result),
                &get("result")[0],
            );
            check(
                case,
                &format!("{context} written_value"),
                &value,
                &get("written_value"),
            );
            check(
                case,
                &format!("{context} written_bits"),
                &bits,
                &get("written_bits"),
            );
            let scalar = |value: i64| vec![value];
            check(
                case,
                &format!("{context} ptrBitIndex"),
                &scalar(i64::from(coder.ptr_bit_index)),
                &get("ptrBitIndex"),
            );
            check(
                case,
                &format!("{context} bitCount"),
                &scalar(i64::from(coder.bit_count)),
                &get("bitCount"),
            );
            check(
                case,
                &format!("{context} t"),
                &scalar(i64::from(coder.t)),
                &get("t"),
            );
            check(
                case,
                &format!("{context} tSave"),
                &scalar(i64::from(coder.t_save)),
                &get("tSave"),
            );
            check(
                case,
                &format!("{context} low"),
                &scalar(i64::from(coder.ac_state.low)),
                &get("low"),
            );
            check(
                case,
                &format!("{context} high"),
                &scalar(i64::from(coder.ac_state.high)),
                &get("high"),
            );
            check(
                case,
                &format!("{context} vobf"),
                &scalar(i64::from(coder.ac_state.vobf)),
                &get("vobf"),
            );
            check(
                case,
                &format!("{context} prev"),
                &coder.prev.iter().map(|&v| i64::from(v)).collect::<Vec<_>>(),
                &get("prev"),
            );
            check(
                case,
                &format!("{context} prevSave"),
                &coder
                    .prev_save
                    .iter()
                    .map(|&v| i64::from(v))
                    .collect::<Vec<_>>(),
                &get("prevSave"),
            );
            escapes += usize::from(bits.len() > 40);
        }
    }
    eprintln!("scf_sequence: {real} real, {counted} counted, {resets} resets, {escapes} long");
    assert!(
        real > 4000 && counted > 3000 && resets > 500 && escapes > 1000,
        "{real} real, {counted} counted, {resets} resets, {escapes} long"
    );
}

#[test]
fn arithmetic_coder_sequences_match_the_reference() {
    let Some(cases) = corpus_sized("enc_igf_scf", "ari_sequence", 4000) else {
        return;
    };
    let (mut done, mut cbr) = (0, 0);
    for (index, case) in cases.iter().enumerate() {
        let ops = case.i16("ops") as usize;
        let (kinds, a, b, c) = (
            case.i16s("kinds"),
            case.i16s("a"),
            case.i16s("b"),
            case.i16s("c"),
        );
        let (finish, budget) = (case.i16("finish"), case.i16("budget"));
        let mut ptr = [0i16; 2560];
        let mut state = siphon_rtp_codec::evs::enc::state::TastatEnc::zeroed();
        let mut bp: i16 = 0;
        ari_start_encoding_14bits(&mut state);
        let bits_limit = if finish == 1 { budget } else { 32767 };
        for k in 0..ops {
            if finish == 1 && bp + state.vobf + 16 >= budget {
                break;
            }
            bp = match if finish == 1 && kinds[k] == 0 {
                1
            } else {
                kinds[k]
            } {
                0 => ari_encode_14bits_ext(&mut ptr, bp, &mut state, i32::from(a[k]), &CF_SE00_TAB),
                1 => ari_encode_14bits_sign(&mut ptr, bp, bits_limit, &mut state, b[k] & 1),
                _ => ari_encode_14bits_range(&mut ptr, bp, bits_limit, &mut state, b[k], c[k]),
            };
        }
        let context = format!("case {index}");
        check(
            case,
            &format!("{context} overflow"),
            &i64::from(ari_encode_overflow(&state)),
            &case.outputs["overflow"][0],
        );
        let mut copy = siphon_rtp_codec::evs::enc::state::TastatEnc::zeroed();
        ari_copy_states(&state, &mut copy);
        check(
            case,
            &format!("{context} copy"),
            &vec![
                i64::from(copy.low),
                i64::from(copy.high),
                i64::from(copy.vobf),
            ],
            &vec![
                case.outputs["copy_low"][0],
                case.outputs["copy_high"][0],
                case.outputs["copy_vobf"][0],
            ],
        );
        if finish == 0 {
            bp = ari_done_encoding_14bits(&mut ptr, bp, &state);
            done += 1;
        } else if finish == 1 {
            bp = ari_done_cbr_encoding_14bits(&mut ptr, bp, budget, &mut state);
            cbr += 1;
        }
        check(
            case,
            &format!("{context} bp"),
            &i64::from(bp),
            &case.outputs["bp"][0],
        );
        check(
            case,
            &format!("{context} state"),
            &vec![
                i64::from(state.low),
                i64::from(state.high),
                i64::from(state.vobf),
            ],
            &vec![
                case.outputs["low"][0],
                case.outputs["high"][0],
                case.outputs["vobf"][0],
            ],
        );
        let bits: Vec<i64> = if bp > 0 && bp < 2560 {
            ptr[..bp as usize].iter().map(|&v| i64::from(v)).collect()
        } else {
            Vec::new()
        };
        check(
            case,
            &format!("{context} bits"),
            &bits,
            &case.outputs["bits"],
        );
    }
    eprintln!(
        "ari_sequence: {} cases, {done} done, {cbr} cbr",
        cases.len()
    );
    assert!(done > 800 && cbr > 800, "{done} done, {cbr} cbr");
}

// ---------------------------------------------------------------------------------------------
// The IGF encoder on the calls a real encoder run makes.
// ---------------------------------------------------------------------------------------------

/// Run the capture oracle for `case`, keeping every `stride`-th call up to `max` records.
fn capture(
    binary: &Path,
    root: &Path,
    function: &str,
    stride: u32,
    max: u32,
    case: &EncCase,
) -> Vec<Case> {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let output = Command::new(binary)
        .current_dir(root)
        .args(["run", function, &stride.to_string(), &max.to_string()])
        .args(&args)
        .output()
        .expect("run fn_enc_igf_capture");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("ASCII")
        .lines()
        .map(parse_line)
        .collect()
}

/// One case per distinct configuration (the command line without the input and output) whose bit
/// rate is one the encoder runs IGF at (the AMR-WB IO cases do not).
fn distinct(cases: &[EncCase], minimum_rate: i32) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    cases
        .iter()
        .filter(|case| !case.config.opt_amr_wb && case.config.total_brate >= minimum_rate)
        .filter(|case| seen.insert(case.args[..case.args.len() - 2].join(" ")))
        .collect()
}

/// Run `work` for every case on up to six threads and hand back the results in case order.
fn par_map<T: Send>(cases: &[&EncCase], work: impl Fn(&EncCase) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(6);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(case) = cases.get(index) else {
                    break;
                };
                let result = work(case);
                results.lock().expect("results").push((index, result));
            });
        }
    });
    let mut results = results.into_inner().expect("results");
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// Every record of `function` over the distinct configurations at or above `minimum_rate`.
fn records(function: &str, stride: u32, max: u32, minimum_rate: i32) -> Option<Vec<Case>> {
    let binary = oracle_binary("enc_igf_capture")?;
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let cases = all_cases(&root).expect("cases");
    let chosen = distinct(&cases, minimum_rate);
    Some(
        par_map(&chosen, |case| {
            capture(&binary, &root, function, stride, max, case)
        })
        .into_iter()
        .flatten()
        .collect(),
    )
}

/// An instance loaded from the oracle's dump with the SCF coder's ROM tables the dump cannot carry.
fn instance_before(case: &Case) -> Box<IgfEncInstance> {
    let mut instance = Box::new(IgfEncInstance::zeroed());
    load_igf_enc_instance(&mut instance, &case.inputs, "in.h.");
    let mut tables = IgfCfTables::empty();
    igf_common_funcs_igf_get_cf_tables(
        case.i32("rate"),
        case.i16("mode"),
        case.i16("rf"),
        &mut tables,
    );
    let coder = &mut instance.igf_data.h_igfscf_arith_enc;
    coder.cf_se00 = tables.cf_se00;
    coder.cf_se01 = tables.cf_se01;
    coder.cf_off_se01 = tables.cf_off_se01;
    coder.cf_se02 = tables.cf_se02;
    coder.cf_off_se02 = tables.cf_off_se02;
    coder.cf_se10 = tables.cf_se10;
    coder.cf_off_se10 = tables.cf_off_se10;
    coder.cf_se11 = tables.cf_se11;
    coder.cf_off_se11 = tables.cf_off_se11;
    instance
}

#[test]
fn apply_mono_matches_the_reference_on_real_calls_and_branch_twins() {
    let Some(records) = records("apply_mono", 5, 6, 0) else {
        return;
    };
    let (mut twins, mut with_power, mut shifted, mut grids) = (0, 0, 0, BTreeSet::new());
    let mut rates = BTreeSet::new();
    for (index, case) in records.iter().enumerate() {
        let mut instance = instance_before(case);
        let n = case.i16("n") as usize;
        let mut mdct = vec![0i32; N_MAX as usize];
        mdct[..n].copy_from_slice(&case.i32s("mdct"));
        let has_power = case.i16("has_power") != 0;
        let mut power = vec![0i32; N_MAX as usize];
        if has_power {
            power[..n].copy_from_slice(&case.i32s("power"));
        }
        // the reference's global `Carry`, which the loops of the IGF encoder read and write
        let mut flags = StlFlags {
            carry: case.i16("carry_in") != 0,
            ..StlFlags::default()
        };
        igf_enc_apply_mono(
            &mut instance,
            case.i16("grid"),
            case.i16("attack"),
            &mut mdct,
            case.i16("mdct_e"),
            has_power.then_some(power.as_mut_slice()),
            case.i16("power_e"),
            case.i16("tcx20"),
            case.i16("tns"),
            case.i16("acelp"),
            &mut flags,
        );
        let context = format!("apply_mono record {index}");
        check(
            case,
            &format!("{context} carry"),
            &i64::from(flags.carry),
            &i64::from(case.out_i16("carry_out")),
        );
        let reference = case.out_i32s("mdct");
        check(
            case,
            &format!("{context} mdct"),
            &mdct[..reference.len()].to_vec(),
            &reference,
        );
        if has_power {
            let reference = case.out_i32s("power");
            check(
                case,
                &format!("{context} power"),
                &power[..reference.len()].to_vec(),
                &reference,
            );
        }
        check_igf_enc_instance(&mut instance, &case.outputs, "st.h.", &context);
        // erosion above the IGF start with the doubled start line (every rate but 9.6 and 13.2 kbit/s SWB)
        let index = case.inputs["in.h.igfData.igfInfo.bitRateIndex"][0];
        shifted += usize::from(has_power && case.i16("tcx20") != 0 && ![2, 3, 4].contains(&index));
        twins += case.i16("twin") as usize;
        with_power += usize::from(has_power);
        grids.insert((case.i16("grid"), case.i16("tcx20"), case.i16("tns")));
        rates.insert(case.i32("rate"));
    }
    eprintln!("apply_mono: {} records, {twins} twins, {with_power} with power, {shifted} eroded with the doubled start line, {} grid/tcx20/tns, {} rates", records.len(), grids.len(), rates.len());
    assert!(
        records.len() > 200 && twins > 80 && with_power > 40 && grids.len() > 5 && rates.len() > 2,
        "{} records, {twins} twins, {with_power} with a power spectrum, {} grid/tcx20/tns, {} rates",
        records.len(),
        grids.len(),
        rates.len()
    );
}

#[test]
fn write_bitstream_matches_the_reference_on_real_calls_and_counting_twins() {
    let Some(records) = records("write_bitstream", 5, 6, 0) else {
        return;
    };
    let (mut with_list, mut aliased, mut twins) = (0, 0, 0);
    for (index, case) in records.iter().enumerate() {
        let mut instance = instance_before(case);
        let has_list = case.i16("has_list") != 0;
        let is_aliased = case.i16("aliased") != 0;
        let mut list = empty_list();
        let first = case.i16("next_ind");
        let mut next_ind = first;
        let mut nb_bits_tot = case.i16("nb_bits_tot");
        let mut offset = case.i16("offset");
        let result = {
            let sink =
                has_list.then(|| IndiceSink::new(&mut list, &mut next_ind, &mut nb_bits_tot));
            let mut sink = sink;
            let bit_offset = if is_aliased {
                BitOffset::TotalBitsPerFrameWritten
            } else {
                BitOffset::Separate(&mut offset)
            };
            igf_enc_write_bitstream(
                &mut instance,
                sink.as_mut(),
                bit_offset,
                case.i16("grid"),
                case.i16("indep"),
            )
        };
        if is_aliased {
            offset = instance.info_total_bits_per_frame_written;
        }
        let context = format!("write_bitstream record {index}");
        check(
            case,
            &format!("{context} result"),
            &result,
            &case.out_i16("result"),
        );
        check(
            case,
            &format!("{context} offset"),
            &offset,
            &case.out_i16("offset_after"),
        );
        if has_list {
            check(
                case,
                &format!("{context} next_ind"),
                &next_ind,
                &case.out_i16("next_ind_after"),
            );
            check(
                case,
                &format!("{context} nb_bits_tot"),
                &nb_bits_tot,
                &case.out_i16("nb_bits_tot_after"),
            );
            let (value, bits) = written(&list, first, next_ind);
            check(
                case,
                &format!("{context} written_value"),
                &value,
                &case.outputs["written_value"],
            );
            check(
                case,
                &format!("{context} written_bits"),
                &bits,
                &case.outputs["written_bits"],
            );
        }
        check_igf_enc_instance(&mut instance, &case.outputs, "st.h.", &context);
        with_list += usize::from(has_list);
        aliased += usize::from(is_aliased);
        twins += case.i16("twin") as usize;
    }
    eprintln!(
        "write_bitstream: {} records, {with_list} with a list, {aliased} aliased, {twins} twins",
        records.len()
    );
    assert!(
        records.len() > 200 && with_list > 40 && aliased > 40 && twins > 80,
        "{} records, {with_list} with a list, {aliased} aliased, {twins} twins",
        records.len()
    );
}

#[test]
fn concatenate_bitstream_matches_the_reference_on_real_tcx10_frames() {
    let Some(records) = records("concatenate", 1, 4, 24400) else {
        return;
    };
    for (index, case) in records.iter().enumerate() {
        let mut instance = instance_before(case);
        let mut next_ind = case.i16("next_ind");
        let mut nb_bits = case.i16("nb_bits");
        let bs_bits = case.i16("bs_bits");
        let mut list = empty_list();
        let first = (next_ind - bs_bits) as usize;
        for (slot, (value, bits)) in case
            .i16s("list_value")
            .iter()
            .zip(case.i16s("list_bits"))
            .enumerate()
        {
            list[first + slot] = Indice {
                value: *value as u16,
                nb_bits: bits,
            };
        }
        igf_enc_concatenate_bitstream(&mut instance, bs_bits, &mut next_ind, &mut nb_bits, &list);
        let context = format!("concatenate record {index}");
        check(
            case,
            &format!("{context} next_ind"),
            &next_ind,
            &case.out_i16("next_ind_after"),
        );
        check(
            case,
            &format!("{context} nb_bits"),
            &nb_bits,
            &case.out_i16("nb_bits_after"),
        );
        check_igf_enc_instance(&mut instance, &case.outputs, "st.h.", &context);
    }
    eprintln!("{} records", records.len());
    assert!(records.len() > 2, "{} records", records.len());
}

#[test]
fn write_concatenated_bitstream_matches_the_reference_on_real_tcx10_frames() {
    let Some(records) = records("write_concatenated", 1, 4, 24400) else {
        return;
    };
    for (index, case) in records.iter().enumerate() {
        let instance = instance_before(case);
        let mut list = empty_list();
        let first = case.i16("next_ind");
        let mut next_ind = first;
        let mut nb_bits_tot = case.i16("nb_bits_tot");
        let mut sink = IndiceSink::new(&mut list, &mut next_ind, &mut nb_bits_tot);
        let result = igf_enc_write_concatenated_bitstream(&instance, &mut sink);
        let context = format!("write_concatenated record {index}");
        check(
            case,
            &format!("{context} result"),
            &result,
            &case.out_i16("result"),
        );
        check(
            case,
            &format!("{context} next_ind"),
            &next_ind,
            &case.out_i16("next_ind_after"),
        );
        check(
            case,
            &format!("{context} nb_bits_tot"),
            &nb_bits_tot,
            &case.out_i16("nb_bits_tot_after"),
        );
        let (value, bits) = written(&list, first, next_ind);
        check(
            case,
            &format!("{context} written_value"),
            &value,
            &case.outputs["written_value"],
        );
        check(
            case,
            &format!("{context} written_bits"),
            &bits,
            &case.outputs["written_bits"],
        );
    }
    eprintln!("{} records", records.len());
    assert!(records.len() > 2, "{} records", records.len());
}

#[test]
fn reset_tcx10_bit_counter_matches_the_reference() {
    let Some(records) = records("reset_counter", 1, 4, 24400) else {
        return;
    };
    for (index, case) in records.iter().enumerate() {
        let mut instance = instance_before(case);
        igf_enc_reset_tcx10_bit_counter(&mut instance);
        check_igf_enc_instance(
            &mut instance,
            &case.outputs,
            "st.h.",
            &format!("reset_counter record {index}"),
        );
    }
    eprintln!("{} records", records.len());
    assert!(records.len() > 2, "{} records", records.len());
}

#[test]
fn set_mode_matches_the_reference_on_the_encoders_own_calls() {
    let Some(records) = records("set_mode", 1, 1, 0) else {
        return;
    };
    for (index, case) in records.iter().enumerate() {
        let mut instance = Box::new(IgfEncInstance::zeroed());
        load_igf_enc_instance(&mut instance, &case.inputs, "in.h.");
        let _ = igf_enc_set_mode(
            &mut instance,
            case.i32("rate"),
            case.i16("mode"),
            case.i16("rf"),
        );
        check_igf_enc_instance(
            &mut instance,
            &case.outputs,
            "st.h.",
            &format!("set_mode record {index}"),
        );
    }
    eprintln!("{} records", records.len());
    assert!(records.len() > 20, "{} records", records.len());
}
