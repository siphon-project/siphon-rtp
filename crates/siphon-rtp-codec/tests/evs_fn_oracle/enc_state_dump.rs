//! A walk over every field of the encoder state, for oracles that compare the whole state.
//!
//! The `visit_*` functions below are generated, together with the `rd_dump_*` / `rd_fill_*`
//! functions of `reference/evs/oracle/fn/enc_state_dump.h`, by one gdb walk over the reference's debug
//! info for `Encoder_State_fx` (field names by the rules of `oracle/state_export.py`), so both
//! sides list the same fields in the same order under the same keys (the C field paths).
//! Regenerate both together whenever `gen_state.sh` changes the state.
//! A [`StateVisitor`] either dumps the state as the oracle prints it, fills every integer field
//! with the oracle's deterministic pattern, or loads a state the oracle printed.
//!
//! Pointers: a ROM table is compared on its first entries (it is not loaded: init sets it, and the
//! init oracle proves that); a pointer into the state's own arrays is an offset (or a row index),
//! -1 for NULL; an owned buffer (`Vec`) is compared and loaded in full.

// The generated walks index arrays by position because the index is part of each field key.
#![allow(clippy::too_many_lines, clippy::needless_range_loop, dead_code)]

use std::collections::BTreeMap;

use siphon_rtp_codec::evs::enc::state::*;
use siphon_rtp_codec::evs::rom::types::{PWord16, TnsParameters};

use crate::tns_base::{table_from_id, table_id};

/// The oracle's `rd_pattern_next`: an LCG in [-16384, 16383].
#[derive(Debug, Clone, Copy)]
pub struct Pattern(pub u32);

impl Pattern {
    fn next(&mut self) -> i32 {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12345);
        ((self.0 >> 16) & 0x7fff) as i32 - 16384
    }
}

/// An integer field (or nested array of them) as the oracle prints it.
pub trait Leaf {
    fn put(&self, out: &mut Vec<i64>);
    fn take(&mut self, values: &mut std::slice::Iter<'_, i64>);
    fn fill(&mut self, pattern: &mut Pattern);
}

macro_rules! leaf {
    ($($t:ty => $fill:expr),*) => {$(
        impl Leaf for $t {
            fn put(&self, out: &mut Vec<i64>) {
                out.push(i64::from(*self));
            }
            fn take(&mut self, values: &mut std::slice::Iter<'_, i64>) {
                *self = *values.next().expect("enough values") as $t;
            }
            #[allow(clippy::redundant_closure_call)]
            fn fill(&mut self, pattern: &mut Pattern) {
                *self = ($fill)(pattern.next());
            }
        }
    )*};
}
leaf!(
    i8 => |v: i32| v as i8,
    u8 => |v: i32| v as u8,
    i16 => |v: i32| v as i16,
    u16 => |v: i32| v as u16,
    i32 => |v: i32| v.wrapping_mul(65537),
    u32 => |v: i32| v.wrapping_mul(65537) as u32
);

impl<T: Leaf, const N: usize> Leaf for [T; N] {
    fn put(&self, out: &mut Vec<i64>) {
        for x in self {
            x.put(out);
        }
    }
    fn take(&mut self, values: &mut std::slice::Iter<'_, i64>) {
        for x in self {
            x.take(values);
        }
    }
    fn fill(&mut self, pattern: &mut Pattern) {
        for x in self {
            x.fill(pattern);
        }
    }
}

impl Leaf for PWord16 {
    fn put(&self, out: &mut Vec<i64>) {
        self.v.re.put(out);
        self.v.im.put(out);
    }
    fn take(&mut self, values: &mut std::slice::Iter<'_, i64>) {
        self.v.re.take(values);
        self.v.im.take(values);
    }
    fn fill(&mut self, pattern: &mut Pattern) {
        self.v.re.fill(pattern);
        self.v.im.fill(pattern);
    }
}

/// What a walk does at each field.
pub enum Mode<'a> {
    /// Collect `(key, values)` in walk order.
    Dump(Vec<(String, Vec<i64>)>),
    /// Fill every integer field from the pattern.
    Fill(Pattern),
    /// Load every field from an oracle dump.
    Load(&'a BTreeMap<String, Vec<i64>>),
}

pub struct StateVisitor<'a> {
    pub mode: Mode<'a>,
    /// Keys of ROM pointers: the oracle prints a fixed number of entries, reading past the end of
    /// a short table, so these compare as a prefix (empty only against NULL).
    pub rom_keys: std::collections::BTreeSet<String>,
}

impl StateVisitor<'_> {
    fn loaded(&self, key: &str) -> Option<&[i64]> {
        match &self.mode {
            Mode::Load(map) => Some(
                map.get(key)
                    .unwrap_or_else(|| panic!("no {key} in the oracle dump")),
            ),
            _ => None,
        }
    }

    fn push(&mut self, key: String, values: Vec<i64>) {
        if let Mode::Dump(out) = &mut self.mode {
            out.push((key, values));
        }
    }

    fn leaf_inner<T: Leaf>(&mut self, pre: &str, name: &str, x: &mut T, fill: bool) {
        let key = format!("{pre}{name}");
        match &mut self.mode {
            Mode::Dump(out) => {
                let mut values = Vec::new();
                x.put(&mut values);
                out.push((key, values));
            }
            Mode::Fill(pattern) => {
                if fill {
                    x.fill(pattern);
                }
            }
            Mode::Load(map) => {
                let values = map
                    .get(&key)
                    .unwrap_or_else(|| panic!("no {key} in the oracle dump"));
                let mut it = values.iter();
                x.take(&mut it);
                assert!(it.next().is_none(), "{key}: too many values");
            }
        }
    }

    pub fn leaf<T: Leaf>(&mut self, pre: &str, name: &str, x: &mut T) {
        self.leaf_inner(pre, name, x, true);
    }

    /// A field the pattern fill leaves alone (an input set before the call).
    pub fn leaf_no_fill<T: Leaf>(&mut self, pre: &str, name: &str, x: &mut T) {
        self.leaf_inner(pre, name, x, false);
    }

    pub fn rom16(&mut self, pre: &str, name: &str, table: &'static [i16]) {
        let values = table.iter().take(8).map(|&v| i64::from(v)).collect();
        self.rom_keys.insert(format!("{pre}{name}"));
        self.push(format!("{pre}{name}"), values);
    }

    pub fn romp16(&mut self, pre: &str, name: &str, table: &'static [PWord16]) {
        let mut values = Vec::new();
        for x in table.iter().take(8) {
            x.put(&mut values);
        }
        self.rom_keys.insert(format!("{pre}{name}"));
        self.push(format!("{pre}{name}"), values);
    }

    pub fn tns(&mut self, pre: &str, name: &str, table: &mut &'static [TnsParameters]) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *table = table_from_id(values[0] as i16);
        } else {
            self.push(key, vec![i64::from(table_id(table))]);
        }
    }

    pub fn tns_pointer(&mut self, pre: &str, name: &str, pointer: &mut Option<(usize, usize)>) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *pointer = usize::try_from(values[0]).ok().map(|i| (i / 2, i % 2));
        } else {
            let value = pointer.map_or(-1, |(i, j)| (i * 2 + j) as i64);
            self.push(key, vec![value]);
        }
    }

    pub fn offset(&mut self, pre: &str, name: &str, offset: &mut usize) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *offset = usize::try_from(values[0]).expect("an offset");
        } else {
            self.push(key, vec![*offset as i64]);
        }
    }

    pub fn offset_opt(&mut self, pre: &str, name: &str, offset: &mut Option<usize>) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *offset = usize::try_from(values[0]).ok();
        } else {
            self.push(key, vec![offset.map_or(-1, |o| o as i64)]);
        }
    }

    pub fn vec16(&mut self, pre: &str, name: &str, buffer: &mut Vec<i16>) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            buffer.clear();
            buffer.extend(values.iter().map(|&v| v as i16));
        } else {
            let values = buffer.iter().map(|&v| i64::from(v)).collect();
            self.push(key, values);
        }
    }

    pub fn handle<'h, T>(
        &mut self,
        pre: &str,
        name: &str,
        handle: &'h mut Option<Box<T>>,
    ) -> Option<&'h mut T> {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            assert_eq!(
                values[0] != 0,
                handle.is_some(),
                "{key}: handle presence differs from the dump"
            );
        } else {
            self.push(key, vec![i64::from(handle.is_some())]);
        }
        handle.as_deref_mut()
    }
}

/// The whole state as the oracle prints it, keyed `st.<C path>`.
pub fn dump(st: &mut EncoderState) -> Vec<(String, Vec<i64>)> {
    let mut v = StateVisitor {
        mode: Mode::Dump(Vec::new()),
        rom_keys: std::collections::BTreeSet::new(),
    };
    visit_encoder_state(&mut v, "st.", st);
    match v.mode {
        Mode::Dump(out) => out,
        _ => unreachable!(),
    }
}

/// Fill every integer field with the oracle's pattern from `seed`, as `rd_fill_EncoderState`.
pub fn fill(st: &mut EncoderState, seed: u32) {
    let mut v = StateVisitor {
        mode: Mode::Fill(Pattern(seed)),
        rom_keys: std::collections::BTreeSet::new(),
    };
    visit_encoder_state(&mut v, "st.", st);
}

/// Load a state the oracle printed with prefix `pre` (handles must already exist).
pub fn load(st: &mut EncoderState, side: &BTreeMap<String, Vec<i64>>, pre: &str) {
    let mut v = StateVisitor {
        mode: Mode::Load(side),
        rom_keys: std::collections::BTreeSet::new(),
    };
    visit_encoder_state(&mut v, pre, st);
}

/// Compare the whole state with an oracle dump printed with prefix `pre` and list every difference
/// as `(field key, description)`, in the order of the walk (the order of the reference's struct), so
/// the first entry is the first diverging field. A field one side has and the other lacks is one too.
pub fn differences(
    st: &mut EncoderState,
    side: &BTreeMap<String, Vec<i64>>,
    pre: &str,
) -> Vec<(String, String)> {
    let mut v = StateVisitor {
        mode: Mode::Dump(Vec::new()),
        rom_keys: std::collections::BTreeSet::new(),
    };
    visit_encoder_state(&mut v, pre, st);
    let rom_keys = v.rom_keys;
    let Mode::Dump(rust) = v.mode else {
        unreachable!()
    };
    let mut differences = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (key, values) in &rust {
        seen.insert(key.as_str());
        match side.get(key) {
            None => differences.push((key.clone(), format!("{key}: missing from the oracle dump"))),
            Some(reference)
                if rom_keys.contains(key)
                    && reference.starts_with(values)
                    && values.is_empty() == reference.is_empty() => {}
            Some(reference) if reference != values => {
                let first = values
                    .iter()
                    .zip(reference)
                    .position(|(a, b)| a != b)
                    .unwrap_or(values.len().min(reference.len()));
                differences.push((
                    key.clone(),
                    format!(
                        "{key}: first difference at [{first}] (len rust {} ref {}): rust {:?} ref {:?}",
                        values.len(),
                        reference.len(),
                        values.get(first..(first + 8).min(values.len())),
                        reference.get(first..(first + 8).min(reference.len())),
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    for key in side.keys() {
        if key.starts_with(pre) && !seen.contains(key.as_str()) {
            differences.push((
                key.clone(),
                format!("{key}: in the oracle dump, not in the Rust walk"),
            ));
        }
    }
    differences
}

/// Compare the whole state with an oracle dump printed with prefix `pre`; panics listing the
/// first differing fields (and any field one side has and the other lacks).
pub fn check(st: &mut EncoderState, side: &BTreeMap<String, Vec<i64>>, pre: &str, context: &str) {
    let differences = differences(st, side, pre);
    assert!(
        differences.is_empty(),
        "{context}: {} fields differ:\n  {}",
        differences.len(),
        differences
            .iter()
            .take(40)
            .map(|(_, description)| description.clone())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

// ---------------- generated ----------------

use siphon_rtp_codec::evs::enc::transient_detection::CheckSubblocksForAttack;

impl StateVisitor<'_> {
    /// The list of indices the encoder state owns: the oracle prints the two columns separately.
    pub fn indice_list(&mut self, pre: &str, name: &str, list: &mut [Indice]) {
        let value_key = format!("{pre}{name}.value");
        let bits_key = format!("{pre}{name}.nb_bits");
        match &mut self.mode {
            Mode::Dump(out) => {
                // The value of a free slot (`nb_bits == -1`) is not defined: the reference's list is
                // an uninitialised array on `main`'s stack. Both sides print it as 0.
                out.push((
                    value_key,
                    list.iter()
                        .map(|i| {
                            if i.nb_bits == -1 {
                                0
                            } else {
                                i64::from(i.value)
                            }
                        })
                        .collect(),
                ));
                out.push((
                    bits_key,
                    list.iter().map(|i| i64::from(i.nb_bits)).collect(),
                ));
            }
            Mode::Fill(pattern) => {
                for indice in list {
                    indice.value.fill(pattern);
                    indice.nb_bits.fill(pattern);
                }
            }
            Mode::Load(map) => {
                for (key, take) in [(&value_key, true), (&bits_key, false)] {
                    let values = map
                        .get(key)
                        .unwrap_or_else(|| panic!("no {key} in the oracle dump"));
                    assert_eq!(values.len(), list.len(), "{key}: length");
                    for (indice, &value) in list.iter_mut().zip(values) {
                        if take {
                            indice.value = value as u16;
                        } else {
                            indice.nb_bits = value as i16;
                        }
                    }
                }
            }
        }
    }

    /// A pointer the reference sets to a sibling struct of the state: only whether it is set.
    pub fn flag(&mut self, pre: &str, name: &str, flag: &mut bool) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *flag = values[0] != 0;
        } else {
            self.push(key, vec![i64::from(*flag)]);
        }
    }

    /// `TransientDetector::CheckSubblocksForAttack`: set or NULL.
    pub fn check_subblocks(
        &mut self,
        pre: &str,
        name: &str,
        function: &mut CheckSubblocksForAttack,
    ) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *function = if values[0] != 0 {
                CheckSubblocksForAttack::GetAttackForTcxDecision
            } else {
                CheckSubblocksForAttack::None
            };
        } else {
            self.push(
                key,
                vec![i64::from(*function != CheckSubblocksForAttack::None)],
            );
        }
    }
}
/// The IGF encoder instance on its own (the oracles that capture the IGF encoder's calls print it
/// without the rest of the state): load an instance the oracle printed with prefix `pre`.
pub fn load_igf_enc_instance(
    instance: &mut IgfEncInstance,
    side: &BTreeMap<String, Vec<i64>>,
    pre: &str,
) {
    let mut v = StateVisitor {
        mode: Mode::Load(side),
        rom_keys: std::collections::BTreeSet::new(),
    };
    visit_igf_enc_instance(&mut v, pre, instance);
}

/// Compare an IGF encoder instance with the oracle's dump under prefix `pre`; panics listing the
/// differing fields. The ROM table pointers compare on the first entries the oracle prints.
pub fn check_igf_enc_instance(
    instance: &mut IgfEncInstance,
    side: &BTreeMap<String, Vec<i64>>,
    pre: &str,
    context: &str,
) {
    let mut v = StateVisitor {
        mode: Mode::Dump(Vec::new()),
        rom_keys: std::collections::BTreeSet::new(),
    };
    visit_igf_enc_instance(&mut v, pre, instance);
    let rom_keys = v.rom_keys;
    let Mode::Dump(rust) = v.mode else {
        unreachable!()
    };
    let mut differences = Vec::new();
    for (key, values) in &rust {
        match side.get(key) {
            None => differences.push(format!("{key}: missing from the oracle dump")),
            Some(reference)
                if rom_keys.contains(key)
                    && reference.starts_with(values)
                    && values.is_empty() == reference.is_empty() => {}
            Some(reference) if reference != values => {
                let first = values
                    .iter()
                    .zip(reference)
                    .position(|(a, b)| a != b)
                    .unwrap_or(values.len().min(reference.len()));
                differences.push(format!(
                    "{key}: first difference at [{first}] (len rust {} ref {}): rust {:?} ref {:?}",
                    values.len(),
                    reference.len(),
                    values.get(first..(first + 8).min(values.len())),
                    reference.get(first..(first + 8).min(reference.len())),
                ));
            }
            Some(_) => {}
        }
    }
    assert!(
        differences.is_empty(),
        "{context}: {} fields differ:\n  {}",
        differences.len(),
        differences.join("\n  ")
    );
}

#[allow(clippy::too_many_lines)]
fn visit_indice(v: &mut StateVisitor, pre: &str, p: &mut Indice) {
    v.leaf(pre, "value", &mut p.value);
    v.leaf(pre, "nb_bits", &mut p.nb_bits);
}

#[allow(clippy::too_many_lines)]
fn visit_disp_mem(v: &mut StateVisitor, pre: &str, p: &mut DispMem) {
    v.leaf(pre, "prev_state", &mut p.prev_state);
    v.leaf(pre, "prev_gain_code", &mut p.prev_gain_code);
    v.leaf(pre, "prev_gain_pit", &mut p.prev_gain_pit);
}

#[allow(clippy::too_many_lines)]
fn visit_cldfb_filter_bank(v: &mut StateVisitor, pre: &str, p: &mut CldfbFilterBank) {
    v.rom16(pre, "p_filter", p.p_filter);
    v.vec16(pre, "FilterStates", &mut p.filter_states);
    v.leaf(pre, "FilterStates_e", &mut p.filter_states_e);
    v.leaf(pre, "FilterStates_eg", &mut p.filter_states_eg);
    v.leaf(pre, "p_filter_length", &mut p.p_filter_length);
    v.rom16(pre, "rRotVctr", p.r_rot_vctr);
    v.rom16(pre, "iRotVctr", p.i_rot_vctr);
    v.leaf(pre, "filterScale", &mut p.filter_scale);
    v.leaf(pre, "synGain", &mut p.syn_gain);
    v.leaf(pre, "no_channels", &mut p.no_channels);
    v.leaf(pre, "no_col", &mut p.no_col);
    v.leaf(pre, "lsb", &mut p.lsb);
    v.leaf(pre, "usb", &mut p.usb);
    v.leaf(pre, "zeros", &mut p.zeros);
    v.leaf(pre, "anaScalefactor", &mut p.ana_scalefactor);
    v.leaf(pre, "synScalefactor", &mut p.syn_scalefactor);
    v.leaf(pre, "outScalefactor", &mut p.out_scalefactor);
    v.leaf(pre, "synFilterHeadroom", &mut p.syn_filter_headroom);
    v.leaf(pre, "flags", &mut p.flags);
    v.leaf(pre, "bandsToZero", &mut p.bands_to_zero);
    v.leaf(pre, "filtermode", &mut p.filtermode);
    v.leaf(pre, "type", &mut p.r#type);
    v.vec16(pre, "memory", &mut p.memory);
    v.leaf(pre, "memory_length", &mut p.memory_length);
    v.leaf(pre, "scale", &mut p.scale);
}

#[allow(clippy::too_many_lines)]
fn visit_fd_cng_com(v: &mut StateVisitor, pre: &str, p: &mut FdCngCom) {
    {
        let b = format!("{pre}FdCngSetup.");
        let s = &mut p.fd_cng_setup;
        v.leaf(&b, "fftlen", &mut s.fftlen);
        v.leaf(&b, "stopFFTbin", &mut s.stop_fftbin);
        v.leaf(&b, "numPartitions", &mut s.num_partitions);
        v.rom16(&b, "sidPartitions", s.sid_partitions);
        v.leaf(&b, "numShapingPartitions", &mut s.num_shaping_partitions);
        v.rom16(&b, "shapingPartitions", s.shaping_partitions);
    }
    v.leaf(pre, "numSlots", &mut p.num_slots);
    v.leaf(pre, "regularStopBand", &mut p.regular_stop_band);
    v.leaf(pre, "numCoreBands", &mut p.num_core_bands);
    v.leaf(pre, "stopBand", &mut p.stop_band);
    v.leaf(pre, "startBand", &mut p.start_band);
    v.leaf(pre, "stopFFTbin", &mut p.stop_ff_tbin);
    v.leaf(pre, "frameSize", &mut p.frame_size);
    v.leaf(pre, "fftlen", &mut p.fftlen);
    v.leaf(pre, "fftlenShift", &mut p.fftlen_shift);
    v.leaf(pre, "fftlenFac", &mut p.fftlen_fac);
    v.leaf(pre, "timeDomainBuffer", &mut p.time_domain_buffer);
    v.leaf(pre, "fftBuffer", &mut p.fft_buffer);
    v.offset_opt(pre, "olapBufferAna", &mut p.olap_buffer_ana);
    v.leaf(pre, "olapBufferSynth", &mut p.olap_buffer_synth);
    v.offset_opt(pre, "olapBufferSynth2", &mut p.olap_buffer_synth2);
    v.romp16(pre, "olapWinAna", p.olap_win_ana);
    v.romp16(pre, "olapWinSyn", p.olap_win_syn);
    v.leaf(pre, "msM_win", &mut p.ms_m_win);
    v.leaf(pre, "msM_subwin", &mut p.ms_m_subwin);
    v.leaf(pre, "msFrCnt_init_counter", &mut p.ms_fr_cnt_init_counter);
    v.leaf(pre, "init_old", &mut p.init_old);
    v.leaf(pre, "msFrCnt_init_thresh", &mut p.ms_fr_cnt_init_thresh);
    v.leaf(pre, "msFrCnt", &mut p.ms_fr_cnt);
    v.leaf(pre, "msAlphaCor", &mut p.ms_alpha_cor);
    v.leaf(pre, "msSlope", &mut p.ms_slope);
    v.leaf(pre, "msQeqInvAv", &mut p.ms_qeq_inv_av);
    v.leaf(pre, "msQeqInvAv_exp", &mut p.ms_qeq_inv_av_exp);
    v.leaf(pre, "msMinBufferPtr", &mut p.ms_min_buffer_ptr);
    v.leaf(pre, "msPsdSum", &mut p.ms_psd_sum);
    v.leaf(pre, "msPeriodogSum", &mut p.ms_periodog_sum);
    v.leaf(pre, "msPeriodogSum_exp", &mut p.ms_periodog_sum_exp);
    v.leaf(pre, "offsetflag", &mut p.offsetflag);
    v.leaf(pre, "periodog", &mut p.periodog);
    v.leaf(pre, "periodog_exp", &mut p.periodog_exp);
    v.leaf(pre, "exp_cldfb_periodog", &mut p.exp_cldfb_periodog);
    v.leaf(pre, "cngNoiseLevel", &mut p.cng_noise_level);
    v.leaf(pre, "cngNoiseLevelExp", &mut p.cng_noise_level_exp);
    v.leaf(pre, "seed", &mut p.seed);
    v.leaf(pre, "npart", &mut p.npart);
    v.leaf(pre, "midband", &mut p.midband);
    v.leaf(pre, "nFFTpart", &mut p.n_ff_tpart);
    v.leaf(pre, "part", &mut p.part);
    v.leaf(pre, "psize", &mut p.psize);
    v.leaf(pre, "psize_norm", &mut p.psize_norm);
    v.leaf(pre, "psize_norm_exp", &mut p.psize_norm_exp);
    v.leaf(pre, "psize_inv", &mut p.psize_inv);
    v.leaf(pre, "FFTscalingFactor", &mut p.ff_tscaling_factor);
    v.leaf(pre, "scalingFactor", &mut p.scaling_factor);
    v.leaf(pre, "invScalingFactor", &mut p.inv_scaling_factor);
    v.leaf(pre, "nCLDFBpart", &mut p.n_cldf_bpart);
    v.leaf(pre, "CLDFBpart", &mut p.cldf_bpart);
    v.leaf(pre, "CLDFBpsize_inv", &mut p.cldf_bpsize_inv);
    v.leaf(pre, "inactive_frame_counter", &mut p.inactive_frame_counter);
    v.leaf(pre, "sid_frame_counter", &mut p.sid_frame_counter);
    v.leaf(pre, "active_frame_counter", &mut p.active_frame_counter);
    v.leaf(pre, "sidNoiseEst", &mut p.sid_noise_est);
    v.leaf(pre, "sidNoiseEstExp", &mut p.sid_noise_est_exp);
    v.leaf(pre, "frame_type_previous", &mut p.frame_type_previous);
    v.leaf(pre, "A_cng", &mut p.a_cng);
    v.leaf(pre, "exc_cng", &mut p.exc_cng);
    v.leaf(pre, "CngBitrate", &mut p.cng_bitrate);
    v.leaf(pre, "CngBandwidth", &mut p.cng_bandwidth);
    v.leaf(pre, "flag_noisy_speech", &mut p.flag_noisy_speech);
    v.leaf(
        pre,
        "likelihood_noisy_speech",
        &mut p.likelihood_noisy_speech,
    );
}

#[allow(clippy::too_many_lines)]
fn visit_fd_cng_enc(v: &mut StateVisitor, pre: &str, p: &mut FdCngEnc) {
    if let Some(h) = v.handle(pre, "hFdCngCom", &mut p.h_fd_cng_com) {
        let b = format!("{pre}hFdCngCom.");
        visit_fd_cng_com(v, &b, h);
    }
    v.leaf(pre, "msPeriodog", &mut p.ms_periodog);
    v.leaf(pre, "msPeriodog_exp", &mut p.ms_periodog_exp);
    v.leaf(pre, "msPeriodog_exp_fft", &mut p.ms_periodog_exp_fft);
    v.leaf(pre, "msPeriodog_exp_cldfb", &mut p.ms_periodog_exp_cldfb);
    v.leaf(pre, "msBminWin", &mut p.ms_bmin_win);
    v.leaf(pre, "msBminSubWin", &mut p.ms_bmin_sub_win);
    v.leaf(pre, "msPsd", &mut p.ms_psd);
    v.leaf(pre, "msAlpha", &mut p.ms_alpha);
    v.leaf(pre, "msMinBuf", &mut p.ms_min_buf);
    v.leaf(pre, "msCurrentMinOut", &mut p.ms_current_min_out);
    v.leaf(pre, "msCurrentMin", &mut p.ms_current_min);
    v.leaf(
        pre,
        "msCurrentMinSubWindow",
        &mut p.ms_current_min_sub_window,
    );
    v.leaf(pre, "msLocalMinFlag", &mut p.ms_local_min_flag);
    v.leaf(pre, "msNewMinFlag", &mut p.ms_new_min_flag);
    v.leaf(pre, "msPsdFirstMoment", &mut p.ms_psd_first_moment);
    v.leaf(pre, "msPsdSecondMoment", &mut p.ms_psd_second_moment);
    v.leaf(pre, "msNoiseFloor", &mut p.ms_noise_floor);
    v.leaf(pre, "msNoiseEst", &mut p.ms_noise_est);
    v.leaf(pre, "msNoiseEst_exp", &mut p.ms_noise_est_exp);
    v.leaf(pre, "energy_ho", &mut p.energy_ho);
    v.leaf(pre, "energy_ho_exp", &mut p.energy_ho_exp);
    v.leaf(pre, "msNoiseEst_old", &mut p.ms_noise_est_old);
    v.leaf(pre, "msNoiseEst_old_exp", &mut p.ms_noise_est_old_exp);
    v.leaf(pre, "msPeriodogBuf", &mut p.ms_periodog_buf);
    v.leaf(pre, "msPeriodogBufPtr", &mut p.ms_periodog_buf_ptr);
    v.leaf(pre, "stopFFTbinDec", &mut p.stop_ff_tbin_dec);
    v.leaf(pre, "startBandDec", &mut p.start_band_dec);
    v.leaf(pre, "stopBandDec", &mut p.stop_band_dec);
    v.leaf(pre, "npartDec", &mut p.npart_dec);
    v.leaf(pre, "midbandDec", &mut p.midband_dec);
    v.leaf(pre, "nFFTpartDec", &mut p.n_ff_tpart_dec);
    v.leaf(pre, "partDec", &mut p.part_dec);
    v.leaf(pre, "msLogPeriodog", &mut p.ms_log_periodog);
    v.leaf(pre, "msLogNoiseEst", &mut p.ms_log_noise_est);
}

#[allow(clippy::too_many_lines)]
fn visit_acelp_config(v: &mut StateVisitor, pre: &str, p: &mut AcelpConfig) {
    v.leaf(pre, "mode_index", &mut p.mode_index);
    v.leaf(pre, "midLpc", &mut p.mid_lpc);
    v.leaf(pre, "midLpc_enable", &mut p.mid_lpc_enable);
    v.leaf(pre, "pre_emphasis", &mut p.pre_emphasis);
    v.leaf(pre, "pitch_sharpening", &mut p.pitch_sharpening);
    v.leaf(pre, "phase_scrambling", &mut p.phase_scrambling);
    v.leaf(pre, "formant_enh", &mut p.formant_enh);
    v.leaf(pre, "formant_tilt", &mut p.formant_tilt);
    v.leaf(pre, "voice_tilt", &mut p.voice_tilt);
    v.leaf(pre, "formant_enh_num", &mut p.formant_enh_num);
    v.leaf(pre, "formant_enh_den", &mut p.formant_enh_den);
    v.leaf(pre, "bpf_mode", &mut p.bpf_mode);
    v.leaf(pre, "nrg_mode", &mut p.nrg_mode);
    v.leaf(pre, "nrg_bits", &mut p.nrg_bits);
    v.leaf(pre, "ltp_mode", &mut p.ltp_mode);
    v.leaf(pre, "ltp_bits", &mut p.ltp_bits);
    v.leaf(pre, "ltf_mode", &mut p.ltf_mode);
    v.leaf(pre, "ltf_bits", &mut p.ltf_bits);
    v.leaf(pre, "gains_mode", &mut p.gains_mode);
    v.leaf(pre, "fixed_cdk_index", &mut p.fixed_cdk_index);
}

#[allow(clippy::too_many_lines)]
fn visit_s_tns_config(v: &mut StateVisitor, pre: &str, p: &mut STnsConfig) {
    v.leaf(pre, "maxOrder", &mut p.max_order);
    v.leaf(pre, "nMaxFilters", &mut p.n_max_filters);
    v.tns(pre, "pTnsParameters", &mut p.p_tns_parameters);
    v.leaf(pre, "iFilterBorders", &mut p.i_filter_borders);
}

#[allow(clippy::too_many_lines)]
fn visit_tcx_config(v: &mut StateVisitor, pre: &str, p: &mut TcxConfig) {
    v.romp16(pre, "tcx_mdct_window", p.tcx_mdct_window);
    v.romp16(pre, "tcx_mdct_window_half", p.tcx_mdct_window_half);
    v.romp16(pre, "tcx_mdct_window_minimum", p.tcx_mdct_window_minimum);
    v.romp16(pre, "tcx_mdct_window_trans", p.tcx_mdct_window_trans);
    v.leaf(pre, "tcx_aldo_window_1", &mut p.tcx_aldo_window_1);
    v.leaf(
        pre,
        "tcx_aldo_window_1_trunc",
        &mut p.tcx_aldo_window_1_trunc,
    );
    v.leaf(pre, "tcx_aldo_window_2", &mut p.tcx_aldo_window_2);
    v.leaf(pre, "last_aldo", &mut p.last_aldo);
    v.leaf(pre, "tcx5Size", &mut p.tcx5_size);
    v.leaf(pre, "tcx_mdct_window_length", &mut p.tcx_mdct_window_length);
    v.leaf(
        pre,
        "tcx_mdct_window_half_length",
        &mut p.tcx_mdct_window_half_length,
    );
    v.leaf(
        pre,
        "tcx_mdct_window_min_length",
        &mut p.tcx_mdct_window_min_length,
    );
    v.leaf(
        pre,
        "tcx_mdct_window_trans_length",
        &mut p.tcx_mdct_window_trans_length,
    );
    v.leaf(pre, "tcx_mdct_window_delay", &mut p.tcx_mdct_window_delay);
    v.leaf(pre, "tcx_offset", &mut p.tcx_offset);
    v.leaf(
        pre,
        "tcx_mdct_window_length_old",
        &mut p.tcx_mdct_window_length_old,
    );
    v.romp16(pre, "tcx_mdct_windowFB", p.tcx_mdct_window_fb);
    v.romp16(pre, "tcx_mdct_window_halfFB", p.tcx_mdct_window_half_fb);
    v.romp16(
        pre,
        "tcx_mdct_window_minimumFB",
        p.tcx_mdct_window_minimum_fb,
    );
    v.romp16(pre, "tcx_mdct_window_transFB", p.tcx_mdct_window_trans_fb);
    v.leaf(pre, "tcx_aldo_window_1_FB", &mut p.tcx_aldo_window_1_fb);
    v.leaf(
        pre,
        "tcx_aldo_window_1_FB_trunc",
        &mut p.tcx_aldo_window_1_fb_trunc,
    );
    v.leaf(pre, "tcx_aldo_window_2_FB", &mut p.tcx_aldo_window_2_fb);
    v.leaf(pre, "tcx5SizeFB", &mut p.tcx5_size_fb);
    v.leaf(
        pre,
        "tcx_mdct_window_lengthFB",
        &mut p.tcx_mdct_window_length_fb,
    );
    v.leaf(
        pre,
        "tcx_mdct_window_half_lengthFB",
        &mut p.tcx_mdct_window_half_length_fb,
    );
    v.leaf(
        pre,
        "tcx_mdct_window_min_lengthFB",
        &mut p.tcx_mdct_window_min_length_fb,
    );
    v.leaf(
        pre,
        "tcx_mdct_window_trans_lengthFB",
        &mut p.tcx_mdct_window_trans_length_fb,
    );
    v.leaf(
        pre,
        "tcx_mdct_window_delayFB",
        &mut p.tcx_mdct_window_delay_fb,
    );
    v.leaf(pre, "tcx_offsetFB", &mut p.tcx_offset_fb);
    v.leaf(pre, "tcx_coded_lines", &mut p.tcx_coded_lines);
    v.leaf(pre, "tcx_curr_overlap_mode", &mut p.tcx_curr_overlap_mode);
    v.leaf(pre, "tcx_last_overlap_mode", &mut p.tcx_last_overlap_mode);
    v.leaf(pre, "lfacNext", &mut p.lfac_next);
    v.leaf(pre, "lfacNextFB", &mut p.lfac_next_fb);
    v.leaf(pre, "fIsTNSAllowed", &mut p.f_is_tns_allowed);
    for i0 in 0..2 {
        for i1 in 0..2 {
            let b = format!("{pre}tnsConfig[{i0}][{i1}].");
            visit_s_tns_config(v, &b, &mut p.tns_config[i0][i1]);
        }
    }
    v.tns_pointer(pre, "pCurrentTnsConfig", &mut p.p_current_tns_config);
    v.leaf(pre, "sq_rounding", &mut p.sq_rounding);
    v.leaf(pre, "tcxRateLoopOpt", &mut p.tcx_rate_loop_opt);
    v.leaf(pre, "preemph_fac", &mut p.preemph_fac);
    v.leaf(pre, "bandwidth", &mut p.bandwidth);
    v.leaf(pre, "ctx_hm", &mut p.ctx_hm);
    v.leaf(pre, "resq", &mut p.resq);
    v.leaf(pre, "coder_type", &mut p.coder_type);
    v.leaf(pre, "na_scale", &mut p.na_scale);
    v.leaf(pre, "SFM2", &mut p.sfm2);
}

#[allow(clippy::too_many_lines)]
fn visit_s_tns_filter(v: &mut StateVisitor, pre: &str, p: &mut STnsFilter) {
    v.leaf(pre, "spectrumLength", &mut p.spectrum_length);
    v.leaf(pre, "order", &mut p.order);
    v.leaf(pre, "coefIndex", &mut p.coef_index);
    v.leaf(pre, "predictionGain", &mut p.prediction_gain);
    v.leaf(pre, "avgSqrCoef", &mut p.avg_sqr_coef);
}

#[allow(clippy::too_many_lines)]
fn visit_s_tns_data(v: &mut StateVisitor, pre: &str, p: &mut STnsData) {
    v.leaf(pre, "nFilters", &mut p.n_filters);
    for i0 in 0..2 {
        let b = format!("{pre}filter[{i0}].");
        visit_s_tns_filter(v, &b, &mut p.filter[i0]);
    }
}

#[allow(clippy::too_many_lines)]
fn visit_lpd_state(v: &mut StateVisitor, pre: &str, p: &mut LpdState) {
    v.leaf(pre, "nbits", &mut p.nbits);
    v.leaf(pre, "syn", &mut p.syn);
    v.leaf(pre, "mem_syn", &mut p.mem_syn);
    v.leaf(pre, "mem_syn2", &mut p.mem_syn2);
    v.leaf(pre, "mem_w0", &mut p.mem_w0);
    v.leaf(pre, "tilt_code", &mut p.tilt_code);
    v.leaf(pre, "mem_syn_r", &mut p.mem_syn_r);
    v.leaf(pre, "mem_syn3", &mut p.mem_syn3);
    v.leaf(pre, "old_exc", &mut p.old_exc);
    v.leaf(pre, "Txnq", &mut p.txnq);
    v.offset_opt(pre, "acelp_zir", &mut p.acelp_zir);
    v.leaf(pre, "tcx_target_bits_fac", &mut p.tcx_target_bits_fac);
    v.leaf(pre, "gc_threshold", &mut p.gc_threshold);
}

#[allow(clippy::too_many_lines)]
fn visit_delay_buffer(v: &mut StateVisitor, pre: &str, p: &mut DelayBuffer) {
    v.leaf(pre, "nSubblockSize", &mut p.n_subblock_size);
    v.leaf(pre, "buffer", &mut p.buffer);
    v.leaf(pre, "nDelay", &mut p.n_delay);
}

#[allow(clippy::too_many_lines)]
fn visit_subblock_energies(v: &mut StateVisitor, pre: &str, p: &mut SubblockEnergies) {
    v.flag(pre, "pDelayBuffer", &mut p.p_delay_buffer);
    v.leaf(pre, "subblockNrg", &mut p.subblock_nrg);
    v.leaf(pre, "accSubblockNrg", &mut p.acc_subblock_nrg);
    v.leaf(pre, "subblockNrgChange", &mut p.subblock_nrg_change);
    v.leaf(pre, "nDelay", &mut p.n_delay);
    v.leaf(pre, "nPartialDelay", &mut p.n_partial_delay);
    v.leaf(pre, "facAccSubblockNrg", &mut p.fac_acc_subblock_nrg);
    v.leaf(pre, "firState1", &mut p.fir_state1);
    v.leaf(pre, "firState2", &mut p.fir_state2);
}

#[allow(clippy::too_many_lines)]
fn visit_transient_detector(v: &mut StateVisitor, pre: &str, p: &mut TransientDetector) {
    v.flag(pre, "pSubblockEnergies", &mut p.p_subblock_energies);
    v.leaf(pre, "nDelay", &mut p.n_delay);
    v.leaf(pre, "nSubblocksToCheck", &mut p.n_subblocks_to_check);
    v.check_subblocks(
        pre,
        "CheckSubblocksForAttack",
        &mut p.check_subblocks_for_attack,
    );
    v.leaf(pre, "attackRatioThreshold", &mut p.attack_ratio_threshold);
    v.leaf(pre, "bIsAttackPresent", &mut p.b_is_attack_present);
    v.leaf(pre, "attackIndex", &mut p.attack_index);
}

#[allow(clippy::too_many_lines)]
fn visit_transient_detection(v: &mut StateVisitor, pre: &str, p: &mut TransientDetection) {
    let b = format!("{pre}transientDetector.");
    visit_transient_detector(v, &b, &mut p.transient_detector);
    let b = format!("{pre}delayBuffer.");
    visit_delay_buffer(v, &b, &mut p.delay_buffer);
    let b = format!("{pre}subblockEnergies.");
    visit_subblock_energies(v, &b, &mut p.subblock_energies);
}

#[allow(clippy::too_many_lines)]
fn visit_mem_bpf(v: &mut StateVisitor, pre: &str, p: &mut MemBpf) {
    v.leaf(pre, "noise_buf", &mut p.noise_buf);
    v.leaf(pre, "error_buf", &mut p.error_buf);
    v.leaf(pre, "lp_error", &mut p.lp_error);
    v.leaf(pre, "lp_error_ener", &mut p.lp_error_ener);
    v.leaf(pre, "noise_shift_old", &mut p.noise_shift_old);
}

#[allow(clippy::too_many_lines)]
fn visit_igf_grid(v: &mut StateVisitor, pre: &str, p: &mut IgfGrid) {
    v.leaf(pre, "swb_offset", &mut p.swb_offset);
    v.leaf(pre, "swb_offset_len", &mut p.swb_offset_len);
    v.leaf(pre, "startFrequency", &mut p.start_frequency);
    v.leaf(pre, "stopFrequency", &mut p.stop_frequency);
    v.leaf(pre, "startLine", &mut p.start_line);
    v.leaf(pre, "stopLine", &mut p.stop_line);
    v.leaf(pre, "startSfb", &mut p.start_sfb);
    v.leaf(pre, "stopSfb", &mut p.stop_sfb);
    v.leaf(pre, "sfbWrap", &mut p.sfb_wrap);
    v.leaf(pre, "sbWrap", &mut p.sb_wrap);
    v.leaf(pre, "nTiles", &mut p.n_tiles);
    v.leaf(pre, "minSrcSubband", &mut p.min_src_subband);
    v.leaf(pre, "minSrcFrequency", &mut p.min_src_frequency);
    v.leaf(pre, "tile", &mut p.tile);
    v.leaf(pre, "infoIsRefined", &mut p.info_is_refined);
    v.leaf(pre, "infoGranuleLen", &mut p.info_granule_len);
    v.leaf(pre, "infoTransFac", &mut p.info_trans_fac);
    v.leaf(pre, "whiteningThreshold", &mut p.whitening_threshold);
    v.leaf(pre, "gFactor", &mut p.g_factor);
    v.leaf(pre, "fFactor", &mut p.f_factor);
    v.leaf(pre, "lFactor", &mut p.l_factor);
}

#[allow(clippy::too_many_lines)]
fn visit_igf_info(v: &mut StateVisitor, pre: &str, p: &mut IgfInfo) {
    v.leaf(pre, "nfSeed", &mut p.nf_seed);
    v.leaf(pre, "sampleRate", &mut p.sample_rate);
    v.leaf(pre, "frameLength", &mut p.frame_length);
    v.leaf(pre, "maxHopsize", &mut p.max_hopsize);
    for i0 in 0..3 {
        let b = format!("{pre}grid[{i0}].");
        visit_igf_grid(v, &b, &mut p.grid[i0]);
    }
    v.leaf(pre, "bitRateIndex", &mut p.bit_rate_index);
}

#[allow(clippy::too_many_lines)]
fn visit_tastat_enc(v: &mut StateVisitor, pre: &str, p: &mut TastatEnc) {
    v.leaf(pre, "low", &mut p.low);
    v.leaf(pre, "high", &mut p.high);
    v.leaf(pre, "vobf", &mut p.vobf);
}

#[allow(clippy::too_many_lines)]
fn visit_igfscfenc_instance(v: &mut StateVisitor, pre: &str, p: &mut IgfscfencInstance) {
    v.leaf(pre, "ptrBitIndex", &mut p.ptr_bit_index);
    v.leaf(pre, "bitCount", &mut p.bit_count);
    v.leaf(pre, "prev", &mut p.prev);
    v.leaf(pre, "prevSave", &mut p.prev_save);
    v.leaf(pre, "scfCountLongBlock", &mut p.scf_count_long_block);
    v.leaf(pre, "t", &mut p.t);
    v.leaf(pre, "tSave", &mut p.t_save);
    v.leaf(pre, "context_saved", &mut p.context_saved);
    v.rom16(pre, "cf_se00", p.cf_se00);
    v.rom16(pre, "cf_se01", p.cf_se01);
    v.leaf(pre, "cf_off_se01", &mut p.cf_off_se01);
    v.rom16(pre, "cf_se02", p.cf_se02);
    v.rom16(pre, "cf_off_se02", p.cf_off_se02);
    v.rom16(pre, "cf_se10", p.cf_se10);
    v.leaf(pre, "cf_off_se10", &mut p.cf_off_se10);
    v.rom16(pre, "cf_se11", p.cf_se11);
    v.rom16(pre, "cf_off_se11", p.cf_off_se11);
    let b = format!("{pre}acState.");
    visit_tastat_enc(v, &b, &mut p.ac_state);
}

#[allow(clippy::too_many_lines)]
fn visit_igf_enc_private_data(v: &mut StateVisitor, pre: &str, p: &mut IgfEncPrivateData) {
    let b = format!("{pre}igfInfo.");
    visit_igf_info(v, &b, &mut p.igf_info);
    v.leaf(pre, "igfScfQuantized", &mut p.igf_scf_quantized);
    let b = format!("{pre}hIGFSCFArithEnc.");
    visit_igfscfenc_instance(v, &b, &mut p.h_igfscf_arith_enc);
    v.leaf(
        pre,
        "igfCurrWhiteningLevel",
        &mut p.igf_curr_whitening_level,
    );
    v.leaf(
        pre,
        "igfPrevWhiteningLevel",
        &mut p.igf_prev_whitening_level,
    );
    v.leaf(pre, "prevSFM_FIR", &mut p.prev_sfm_fir);
    v.leaf(pre, "prevSFM_IIR", &mut p.prev_sfm_iir);
    v.leaf(pre, "wasTransient", &mut p.was_transient);
    v.leaf(pre, "igfBitstream", &mut p.igf_bitstream);
    v.leaf(pre, "igfBitstreamBits", &mut p.igf_bitstream_bits);
}

#[allow(clippy::too_many_lines)]
fn visit_igf_enc_instance(v: &mut StateVisitor, pre: &str, p: &mut IgfEncInstance) {
    let b = format!("{pre}igfData.");
    visit_igf_enc_private_data(v, &b, &mut p.igf_data);
    v.leaf(pre, "infoSamplingRate", &mut p.info_sampling_rate);
    v.leaf(pre, "infoStartFrequency", &mut p.info_start_frequency);
    v.leaf(pre, "infoStopFrequency", &mut p.info_stop_frequency);
    v.leaf(pre, "infoStartLine", &mut p.info_start_line);
    v.leaf(pre, "infoStopLine", &mut p.info_stop_line);
    v.leaf(pre, "infoTotalBitsWritten", &mut p.info_total_bits_written);
    v.leaf(
        pre,
        "infoTotalBitsPerFrameWritten",
        &mut p.info_total_bits_per_frame_written,
    );
    v.leaf(pre, "flatteningTrigger", &mut p.flattening_trigger);
    v.leaf(pre, "spec_be_igf", &mut p.spec_be_igf);
    v.leaf(pre, "spec_be_igf_e", &mut p.spec_be_igf_e);
    v.leaf(pre, "tns_predictionGain", &mut p.tns_prediction_gain);
}

#[allow(clippy::too_many_lines)]
fn visit_plc_enc_evs(v: &mut StateVisitor, pre: &str, p: &mut PlcEncEvs) {
    v.leaf(pre, "nBits", &mut p.n_bits);
    v.leaf(pre, "enableGplc", &mut p.enable_gplc);
    v.leaf(pre, "Q_new", &mut p.q_new);
    v.leaf(pre, "Q_exp", &mut p.q_exp);
    v.leaf(pre, "T0_4th", &mut p.t0_4th);
    v.leaf(pre, "T0", &mut p.t0);
    v.leaf(pre, "old_exc_Qold", &mut p.old_exc_qold);
    v.leaf(pre, "calcOnlylsf", &mut p.calc_onlylsf);
    v.leaf(pre, "pit_min", &mut p.pit_min);
    v.leaf(pre, "pit_max", &mut p.pit_max);
    v.leaf(pre, "lsfoldbfi0_14Q1", &mut p.lsfoldbfi0_14_q1);
    v.leaf(pre, "lsfoldbfi1_14Q1", &mut p.lsfoldbfi1_14_q1);
    v.leaf(pre, "lsfold_14Q1", &mut p.lsfold_14_q1);
    v.leaf(pre, "lspold_Q15", &mut p.lspold_q15);
    v.leaf(pre, "mem_MA_14Q1", &mut p.mem_ma_14_q1);
    v.leaf(pre, "mem_AR", &mut p.mem_ar);
    v.leaf(
        pre,
        "lsf_adaptive_mean_14Q1",
        &mut p.lsf_adaptive_mean_14_q1,
    );
    v.leaf(pre, "stab_fac_Q15", &mut p.stab_fac_q15);
    v.flag(pre, "LPDmem", &mut p.lp_dmem);
    v.leaf(pre, "lsf_con", &mut p.lsf_con);
    v.leaf(pre, "last_lsf_ref", &mut p.last_lsf_ref);
    v.leaf(pre, "last_lsf_con", &mut p.last_lsf_con);
}

#[allow(clippy::too_many_lines)]
fn visit_temporal_envelope_coding_encoder_fx(
    v: &mut StateVisitor,
    pre: &str,
    p: &mut TemporalEnvelopeCodingEncoderFx,
) {
    v.leaf(pre, "loBuffer", &mut p.lo_buffer);
    v.leaf(pre, "loTempEnv", &mut p.lo_temp_env);
    v.leaf(pre, "loTempEnv_ns", &mut p.lo_temp_env_ns);
    v.leaf(pre, "hiTempEnv", &mut p.hi_temp_env);
    v.leaf(pre, "tranFlag", &mut p.tran_flag);
    v.leaf(pre, "corrFlag", &mut p.corr_flag);
}

#[allow(clippy::too_many_lines)]
fn visit_t_vad_exp(v: &mut StateVisitor, pre: &str, p: &mut TVadExp) {
    v.leaf(pre, "s16Exp", &mut p.s16_exp);
    v.leaf(pre, "s32Mantissa", &mut p.s32_mantissa);
}

#[allow(clippy::too_many_lines)]
fn visit_t_cldfb_vad_state(v: &mut StateVisitor, pre: &str, p: &mut TCldfbVadState) {
    v.leaf(pre, "bw_index", &mut p.bw_index);
    v.leaf(pre, "sp_center", &mut p.sp_center);
    v.leaf(pre, "ltd_stable_rate", &mut p.ltd_stable_rate);
    v.leaf(pre, "sfm", &mut p.sfm);
    v.leaf(pre, "f_tonality_rate", &mut p.f_tonality_rate);
    v.leaf(pre, "pre_spec_low_dif", &mut p.pre_spec_low_dif);
    v.leaf(pre, "frames_power_32", &mut p.frames_power_32);
    v.leaf(pre, "frame_sb_energy", &mut p.frame_sb_energy);
    v.leaf(pre, "t_bg_energy", &mut p.t_bg_energy);
    let b = format!("{pre}t_bg_energy_sum.");
    visit_t_vad_exp(v, &b, &mut p.t_bg_energy_sum);
    v.leaf(pre, "tbg_energy_count", &mut p.tbg_energy_count);
    v.leaf(pre, "bg_update_count", &mut p.bg_update_count);
    v.leaf(pre, "frame_energy_smooth", &mut p.frame_energy_smooth);
    v.leaf(pre, "smooth_spec_amp", &mut p.smooth_spec_amp);
    v.leaf(pre, "pre_snr", &mut p.pre_snr);
    v.leaf(pre, "sb_bg_energy", &mut p.sb_bg_energy);
    v.leaf(pre, "continuous_noise_num", &mut p.continuous_noise_num);
    v.leaf(pre, "continuous_speech_num", &mut p.continuous_speech_num);
    v.leaf(pre, "continuous_speech_num2", &mut p.continuous_speech_num2);
    v.leaf(pre, "fg_energy_est_start", &mut p.fg_energy_est_start);
    v.leaf(pre, "speech_flag", &mut p.speech_flag);
    v.leaf(
        pre,
        "lt_noise_sp_center_diff_counter",
        &mut p.lt_noise_sp_center_diff_counter,
    );
    v.leaf(pre, "fg_energy", &mut p.fg_energy);
    v.leaf(pre, "bg_energy", &mut p.bg_energy);
    v.leaf(pre, "lt_bg_highf_eng", &mut p.lt_bg_highf_eng);
    v.leaf(
        pre,
        "lt_noise_sp_center_diff_sum",
        &mut p.lt_noise_sp_center_diff_sum,
    );
    v.leaf(pre, "lt_snr_org", &mut p.lt_snr_org);
    v.leaf(pre, "l_speech_snr", &mut p.l_speech_snr);
    v.leaf(pre, "l_silence_snr", &mut p.l_silence_snr);
    v.leaf(pre, "l_speech_snr_count", &mut p.l_speech_snr_count);
    v.leaf(pre, "l_silence_snr_count", &mut p.l_silence_snr_count);
    v.leaf(pre, "lf_snr_smooth", &mut p.lf_snr_smooth);
    v.leaf(pre, "frameloop", &mut p.frameloop);
    v.leaf(pre, "lt_noise_sp_center0", &mut p.lt_noise_sp_center0);
    v.leaf(pre, "lt_noise_sp_center3", &mut p.lt_noise_sp_center3);
    v.leaf(pre, "music_background_rate", &mut p.music_background_rate);
    v.leaf(pre, "tonality_rate3", &mut p.tonality_rate3);
    v.leaf(pre, "bg_energy_count", &mut p.bg_energy_count);
    v.leaf(pre, "fg_energy_count", &mut p.fg_energy_count);
    v.leaf(pre, "Q_frames_power_32", &mut p.q_frames_power_32);
    v.leaf(pre, "scale_spec_low_dif", &mut p.scale_spec_low_dif);
    v.leaf(pre, "sb_bg_energy_scale", &mut p.sb_bg_energy_scale);
    v.leaf(pre, "frame_sb_energy_scale", &mut p.frame_sb_energy_scale);
    v.leaf(pre, "scale_t_bg_energy", &mut p.scale_t_bg_energy);
    v.leaf(
        pre,
        "frame_energy_smooth_scale",
        &mut p.frame_energy_smooth_scale,
    );
    v.leaf(pre, "bg_energy_scale", &mut p.bg_energy_scale);
    v.leaf(pre, "fg_energy_scale", &mut p.fg_energy_scale);
    v.leaf(pre, "updateNumWithSnr", &mut p.update_num_with_snr);
    v.leaf(pre, "update_count", &mut p.update_count);
    v.leaf(pre, "warm_hang_num", &mut p.warm_hang_num);
    v.leaf(pre, "vad_flag_for_bk_update", &mut p.vad_flag_for_bk_update);
}

#[allow(clippy::too_many_lines)]
fn visit_encoder_state(v: &mut StateVisitor, pre: &str, p: &mut EncoderState) {
    v.leaf_no_fill(pre, "codec_mode", &mut p.codec_mode);
    v.leaf_no_fill(pre, "last_codec_mode", &mut p.last_codec_mode);
    v.leaf(pre, "last_codec_mode_cng", &mut p.last_codec_mode_cng);
    v.leaf(pre, "mdct_sw_enable", &mut p.mdct_sw_enable);
    v.leaf(pre, "mdct_sw", &mut p.mdct_sw);
    v.leaf(pre, "prev_hi_ener", &mut p.prev_hi_ener);
    v.leaf(pre, "prev_hi_sparse", &mut p.prev_hi_sparse);
    v.leaf(pre, "clas_sec_old_fx", &mut p.clas_sec_old);
    v.leaf(pre, "clas_final_old_fx", &mut p.clas_final_old);
    v.leaf(pre, "last_gain1", &mut p.last_gain1);
    v.leaf(pre, "last_gain2", &mut p.last_gain2);
    v.leaf(pre, "last_enerBuffer_exp", &mut p.last_ener_buffer_exp);
    v.leaf(pre, "nb_bits_tot_fx", &mut p.nb_bits_tot);
    v.leaf(pre, "next_bit_pos_fx", &mut p.next_bit_pos);
    v.indice_list(pre, "ind_list_fx", &mut p.ind_list);
    v.leaf(pre, "next_ind_fx", &mut p.next_ind);
    v.leaf(pre, "last_ind_fx", &mut p.last_ind);
    v.leaf_no_fill(pre, "bitstreamformat", &mut p.bitstreamformat);
    v.leaf_no_fill(pre, "input_Fs_fx", &mut p.input_fs);
    v.leaf_no_fill(pre, "total_brate_fx", &mut p.total_brate);
    v.leaf(pre, "last_total_brate_fx", &mut p.last_total_brate);
    v.leaf(pre, "last_total_brate_cng_fx", &mut p.last_total_brate_cng);
    v.leaf(pre, "core_fx", &mut p.core);
    v.leaf(pre, "core_brate_fx", &mut p.core_brate);
    v.leaf(pre, "last_core_brate_fx", &mut p.last_core_brate);
    v.leaf_no_fill(pre, "input_frame_fx", &mut p.input_frame);
    v.leaf(pre, "extl_fx", &mut p.extl);
    v.leaf(pre, "last_extl_fx", &mut p.last_extl);
    v.leaf(pre, "extl_brate_fx", &mut p.extl_brate);
    v.leaf(pre, "input_bwidth_fx", &mut p.input_bwidth);
    v.leaf(pre, "last_input_bwidth_fx", &mut p.last_input_bwidth);
    v.leaf(pre, "bwidth_fx", &mut p.bwidth);
    v.leaf_no_fill(pre, "max_bwidth_fx", &mut p.max_bwidth);
    v.leaf(pre, "last_bwidth_fx", &mut p.last_bwidth);
    v.leaf(pre, "last_bwidth_cng_fx", &mut p.last_bwidth_cng);
    v.leaf(pre, "L_frame_fx", &mut p.l_frame);
    v.leaf_no_fill(pre, "Opt_AMR_WB_fx", &mut p.opt_amr_wb);
    v.leaf_no_fill(pre, "Opt_DTX_ON_fx", &mut p.opt_dtx_on);
    v.leaf(pre, "cng_type_fx", &mut p.cng_type);
    v.leaf(pre, "active_fr_cnt_fx", &mut p.active_fr_cnt);
    v.leaf_no_fill(pre, "Opt_SC_VBR_fx", &mut p.opt_sc_vbr);
    v.leaf_no_fill(pre, "last_Opt_SC_VBR_fx", &mut p.last_opt_sc_vbr);
    v.leaf(pre, "lp_cng_mode2", &mut p.lp_cng_mode2);
    v.leaf(pre, "clas_fx", &mut p.clas);
    v.leaf(pre, "last_clas_fx", &mut p.last_clas);
    v.leaf(pre, "Bin_E_fx", &mut p.bin_e);
    v.leaf(pre, "Bin_E_old_fx", &mut p.bin_e_old);
    v.leaf(pre, "lsp_old1_fx", &mut p.lsp_old1);
    v.leaf(pre, "lsf_old1_fx", &mut p.lsf_old1);
    v.leaf(pre, "lsp_old_fx", &mut p.lsp_old);
    v.leaf(pre, "lsf_old_fx", &mut p.lsf_old);
    v.leaf(pre, "lsp_old16k_fx", &mut p.lsp_old16k);
    v.leaf(pre, "lspold_enc_fx", &mut p.lspold_enc);
    v.leaf(pre, "pstreaklen_fx", &mut p.pstreaklen);
    v.leaf(pre, "streaklimit_fx", &mut p.streaklimit);
    v.leaf(pre, "offset_scale1_fx", &mut p.offset_scale1);
    v.leaf(pre, "offset_scale2_fx", &mut p.offset_scale2);
    v.leaf(pre, "offset_scale1_p_fx", &mut p.offset_scale1_p);
    v.leaf(pre, "offset_scale2_p_fx", &mut p.offset_scale2_p);
    v.leaf(pre, "no_scales_fx", &mut p.no_scales);
    v.leaf(pre, "no_scales_p_fx", &mut p.no_scales_p);
    v.leaf(pre, "stab_fac_fx", &mut p.stab_fac);
    v.leaf(pre, "mem_decim_fx", &mut p.mem_decim);
    v.leaf(pre, "mem_deemph_fx", &mut p.mem_deemph);
    v.leaf(pre, "mem_preemph_fx", &mut p.mem_preemph);
    v.leaf(pre, "mem_hp20_in_fx", &mut p.mem_hp20_in);
    v.leaf(pre, "old_inp_12k8_fx", &mut p.old_inp_12k8);
    v.leaf(pre, "old_wsp_fx", &mut p.old_wsp);
    v.leaf(pre, "old_wsp2_fx", &mut p.old_wsp2);
    v.leaf(pre, "fr_bands1_fx", &mut p.fr_bands1);
    v.leaf(pre, "fr_bands2_fx", &mut p.fr_bands2);
    v.leaf(pre, "mem_wsp_fx", &mut p.mem_wsp);
    v.leaf(pre, "mem_decim2_fx", &mut p.mem_decim2);
    v.leaf(pre, "mem_syn1_fx", &mut p.mem_syn1);
    v.leaf(pre, "clip_var_fx", &mut p.clip_var);
    v.leaf(pre, "past_qua_en_fx", &mut p.past_qua_en);
    v.leaf(pre, "mem_AR_fx", &mut p.mem_ar);
    v.leaf(pre, "mem_MA_fx", &mut p.mem_ma);
    v.leaf(pre, "mCb1_fx", &mut p.m_cb1);
    v.leaf(pre, "coder_type_raw_fx", &mut p.coder_type_raw);
    v.leaf(pre, "last_coder_type_raw_fx", &mut p.last_coder_type_raw);
    v.leaf(pre, "last_coder_type_fx", &mut p.last_coder_type);
    v.leaf(pre, "ini_frame_fx", &mut p.ini_frame);
    v.leaf(pre, "old_thres_fx", &mut p.old_thres);
    v.leaf(pre, "old_corr_fx", &mut p.old_corr);
    v.leaf(pre, "old_pitch", &mut p.old_pitch);
    v.leaf(pre, "delta_pit_fx", &mut p.delta_pit);
    v.leaf(pre, "ee_old_fx", &mut p.ee_old);
    v.leaf(pre, "min_band_fx", &mut p.min_band);
    v.leaf(pre, "max_band_fx", &mut p.max_band);
    v.leaf(pre, "tc_cnt_fx", &mut p.tc_cnt);
    v.leaf(pre, "audio_frame_cnt_fx", &mut p.audio_frame_cnt);
    v.leaf(pre, "old_dE1_fx", &mut p.old_d_e1);
    v.leaf(pre, "old_ind_deltaMax_fx", &mut p.old_ind_delta_max);
    v.leaf(pre, "old_enr_ssf_fx", &mut p.old_enr_ssf);
    v.leaf(pre, "spike_hyst_fx", &mut p.spike_hyst);
    v.leaf(pre, "music_hysteresis_fx", &mut p.music_hysteresis);
    v.leaf(pre, "last_harm_flag_acelp_fx", &mut p.last_harm_flag_acelp);
    v.leaf(pre, "old_Aq_12_8_fx", &mut p.old_aq_12_8);
    v.leaf(pre, "old_Es_pred_fx", &mut p.old_es_pred);
    v.leaf(pre, "high_stable_cor_fx", &mut p.high_stable_cor);
    v.leaf(pre, "seed_tcx_fx", &mut p.seed_tcx);
    v.leaf(pre, "cor_strong_limit_fx", &mut p.cor_strong_limit);
    v.leaf(pre, "GSC_noisy_speech_fx", &mut p.gsc_noisy_speech);
    v.leaf(pre, "mem_last_pit_band_fx", &mut p.mem_last_pit_band);
    v.leaf(pre, "mem_w0_tmp_fx", &mut p.mem_w0_tmp);
    v.leaf(pre, "mem_syn_tmp_fx", &mut p.mem_syn_tmp);
    v.leaf(pre, "var_cor_t_fx", &mut p.var_cor_t);
    v.leaf(pre, "mid_dyn_fx", &mut p.mid_dyn);
    v.leaf(pre, "noise_lev_fx", &mut p.noise_lev);
    v.leaf(pre, "past_dyn_dec_fx", &mut p.past_dyn_dec);
    v.leaf(pre, "Last_frame_ener_fx", &mut p.last_frame_ener);
    v.leaf(pre, "pit_exc_hangover", &mut p.pit_exc_hangover);
    v.leaf(pre, "last_exc_dct_in_fx", &mut p.last_exc_dct_in);
    v.leaf(
        pre,
        "last_bitallocation_band_fx",
        &mut p.last_bitallocation_band,
    );
    v.leaf(pre, "past_PS_fx", &mut p.past_ps);
    v.leaf(pre, "past_ps_diff_fx", &mut p.past_ps_diff);
    v.leaf(pre, "past_epsP2_fx", &mut p.past_eps_p2);
    v.leaf(pre, "inact_cnt_fx", &mut p.inact_cnt);
    v.leaf(pre, "wdrop_fx", &mut p.wdrop);
    v.leaf(pre, "wdlp_0_95_sp_fx", &mut p.wdlp_0_95_sp);
    v.leaf(pre, "sp_mus_state_fx", &mut p.sp_mus_state);
    v.leaf(pre, "past_dec_fx", &mut p.past_dec);
    v.leaf(pre, "past_dlp_fx", &mut p.past_dlp);
    v.leaf(pre, "last_lsp_fx", &mut p.last_lsp);
    v.leaf(pre, "last_cor_map_sum_fx", &mut p.last_cor_map_sum);
    v.leaf(pre, "last_non_sta_fx", &mut p.last_non_sta);
    v.leaf(pre, "past_log_enr_fx", &mut p.past_log_enr);
    v.leaf(pre, "mold_corr_fx", &mut p.mold_corr);
    v.leaf(pre, "lt_gpitch_fx", &mut p.lt_gpitch);
    v.leaf(pre, "mean_avr_dyn_fx", &mut p.mean_avr_dyn);
    v.leaf(pre, "last_sw_dyn_fx", &mut p.last_sw_dyn);
    v.leaf(pre, "lt_dec_thres_fx", &mut p.lt_dec_thres);
    v.leaf(pre, "ener_RAT_fx", &mut p.ener_rat);
    v.leaf(pre, "lgBin_E_fx", &mut p.lg_bin_e);
    v.leaf(pre, "old_Bin_E_fx", &mut p.old_bin_e);
    v.leaf(pre, "buf_flux_fx", &mut p.buf_flux);
    v.leaf(pre, "buf_pkh_fx", &mut p.buf_pkh);
    v.leaf(pre, "buf_epsP_tilt_fx", &mut p.buf_eps_p_tilt);
    v.leaf(pre, "buf_cor_map_sum_fx", &mut p.buf_cor_map_sum);
    v.leaf(pre, "buf_Ntonal_fx", &mut p.buf_ntonal);
    v.leaf(pre, "buf_Ntonal2_fx", &mut p.buf_ntonal2);
    v.leaf(pre, "buf_Ntonal_lf_fx", &mut p.buf_ntonal_lf);
    v.leaf(pre, "buf_dlp_fx", &mut p.buf_dlp);
    v.leaf(pre, "onset_cnt_fx", &mut p.onset_cnt);
    v.leaf(pre, "buf_etot_fx", &mut p.buf_etot);
    v.leaf(pre, "attack_hangover_fx", &mut p.attack_hangover);
    v.leaf(pre, "dec_mov_fx", &mut p.dec_mov);
    v.leaf(pre, "dec_mov1_fx", &mut p.dec_mov1);
    v.leaf(pre, "mov_log_max_spl_fx", &mut p.mov_log_max_spl);
    v.leaf(pre, "old_lt_diff_fx", &mut p.old_lt_diff);
    v.leaf(pre, "UV_cnt1_fx", &mut p.uv_cnt1);
    v.leaf(pre, "LT_UV_cnt1_fx", &mut p.lt_uv_cnt1);
    v.leaf(pre, "lpe_buf_fx", &mut p.lpe_buf);
    v.leaf(pre, "voicing_buf_fx", &mut p.voicing_buf);
    v.leaf(pre, "gsc_hangover_fx", &mut p.gsc_hangover);
    v.leaf(pre, "sparse_buf_fx", &mut p.sparse_buf);
    v.leaf(pre, "hf_spar_buf_fx", &mut p.hf_spar_buf);
    v.leaf(pre, "LT_sparse_fx", &mut p.lt_sparse);
    v.leaf(pre, "gsc_cnt_fx", &mut p.gsc_cnt);
    v.leaf(pre, "last_vad_spa_fx", &mut p.last_vad_spa);
    v.leaf(pre, "lt_music_hangover_fx", &mut p.lt_music_hangover);
    v.leaf(pre, "tonality2_buf_fx", &mut p.tonality2_buf);
    v.leaf(pre, "tonality3_buf_fx", &mut p.tonality3_buf);
    v.leaf(pre, "LPCErr_buf_fx", &mut p.lpc_err_buf);
    v.leaf(pre, "lt_music_state_fx", &mut p.lt_music_state);
    v.leaf(pre, "lt_speech_state_fx", &mut p.lt_speech_state);
    v.leaf(pre, "lt_speech_hangover_fx", &mut p.lt_speech_hangover);
    v.leaf(pre, "Last_pulse_pos_fx", &mut p.last_pulse_pos);
    v.leaf(pre, "lsfoldbfi0_fx", &mut p.lsfoldbfi0);
    v.leaf(pre, "lsfoldbfi1_fx", &mut p.lsfoldbfi1);
    v.leaf(pre, "lsf_adaptive_mean_fx", &mut p.lsf_adaptive_mean);
    v.leaf(
        pre,
        "next_force_safety_net_fx",
        &mut p.next_force_safety_net,
    );
    v.leaf(pre, "gsc_last_music_flag_fx", &mut p.gsc_last_music_flag);
    v.leaf(pre, "gsc_lt_diff_etot_fx", &mut p.gsc_lt_diff_etot);
    v.leaf(pre, "gsc_thres_fx", &mut p.gsc_thres);
    v.leaf(pre, "gsc_nb_thr_1_fx", &mut p.gsc_nb_thr_1);
    v.leaf(pre, "gsc_nb_thr_3_fx", &mut p.gsc_nb_thr_3);
    v.leaf(pre, "gsc_mem_etot_fx", &mut p.gsc_mem_etot);
    v.leaf(pre, "old_S_fx", &mut p.old_s);
    v.leaf(pre, "cor_map_fx", &mut p.cor_map);
    v.leaf(pre, "noise_char_fx", &mut p.noise_char);
    v.leaf(pre, "ave_enr2_fx", &mut p.ave_enr2);
    v.leaf(pre, "act_pred_fx", &mut p.act_pred);
    v.leaf(pre, "multi_harm_limit_fx", &mut p.multi_harm_limit);
    v.leaf(pre, "enrO_fx", &mut p.enr_o);
    v.leaf(pre, "bckr_fx", &mut p.bckr);
    v.leaf(pre, "ave_enr_fx", &mut p.ave_enr);
    v.leaf(pre, "pitO_fx", &mut p.pit_o);
    v.leaf(pre, "aEn_fx", &mut p.a_en);
    v.leaf(pre, "totalNoise_fx", &mut p.total_noise);
    v.leaf(pre, "first_noise_updt_fx", &mut p.first_noise_updt);
    v.leaf(pre, "harm_cor_cnt_fx", &mut p.harm_cor_cnt);
    v.leaf(pre, "bg_cnt_fx", &mut p.bg_cnt);
    v.leaf(pre, "prim_act_quick_fx", &mut p.prim_act_quick);
    v.leaf(pre, "prim_act_slow_fx", &mut p.prim_act_slow);
    v.leaf(pre, "prim_act_fx", &mut p.prim_act);
    v.leaf(pre, "prim_act_quick_he_fx", &mut p.prim_act_quick_he);
    v.leaf(pre, "prim_act_slow_he_fx", &mut p.prim_act_slow_he);
    v.leaf(pre, "prim_act_he_fx", &mut p.prim_act_he);
    v.leaf(pre, "Etot_l_fx", &mut p.etot_l);
    v.leaf(pre, "Etot_h_fx", &mut p.etot_h);
    v.leaf(pre, "Etot_l_lp_fx", &mut p.etot_l_lp);
    v.leaf(pre, "Etot_last_fx", &mut p.etot_last);
    v.leaf(pre, "Etot_lp_fx", &mut p.etot_lp);
    v.leaf(pre, "lt_tn_track_fx", &mut p.lt_tn_track);
    v.leaf(pre, "lt_tn_dist_fx", &mut p.lt_tn_dist);
    v.leaf(pre, "lt_Ellp_dist_fx", &mut p.lt_ellp_dist);
    v.leaf(pre, "lt_haco_ev_fx", &mut p.lt_haco_ev);
    v.leaf(pre, "low_tn_track_cnt_fx", &mut p.low_tn_track_cnt);
    v.leaf(pre, "epsP_0_2_lp_fx", &mut p.eps_p_0_2_lp);
    v.leaf(pre, "epsP_0_2_ad_lp_fx", &mut p.eps_p_0_2_ad_lp);
    v.leaf(pre, "epsP_2_16_lp_fx", &mut p.eps_p_2_16_lp);
    v.leaf(pre, "epsP_2_16_lp2_fx", &mut p.eps_p_2_16_lp2);
    v.leaf(pre, "epsP_2_16_dlp_lp2_fx", &mut p.eps_p_2_16_dlp_lp2);
    v.leaf(pre, "lt_aEn_zero_fx", &mut p.lt_a_en_zero);
    v.leaf(pre, "Etot_st_est_fx", &mut p.etot_st_est);
    v.leaf(pre, "Etot_sq_st_est_fx", &mut p.etot_sq_st_est);
    v.leaf(pre, "nb_active_frames_fx", &mut p.nb_active_frames);
    v.leaf(pre, "hangover_cnt_fx", &mut p.hangover_cnt);
    v.leaf(pre, "lp_speech_fx", &mut p.lp_speech);
    v.leaf(pre, "Etot_v_h2_fx", &mut p.etot_v_h2);
    v.leaf(pre, "sign_dyn_lp_fx", &mut p.sign_dyn_lp);
    v.leaf_no_fill(pre, "Opt_HE_SAD_ON_fx", &mut p.opt_he_sad_on);
    v.leaf(pre, "nb_active_frames_he_fx", &mut p.nb_active_frames_he);
    v.leaf(pre, "hangover_cnt_he_fx", &mut p.hangover_cnt_he);
    v.leaf(
        pre,
        "nb_active_frames_HE_SAD_fx",
        &mut p.nb_active_frames_he_sad,
    );
    v.leaf(pre, "L_vad_flag_reg_H_fx", &mut p.l_vad_flag_reg_h);
    v.leaf(pre, "L_vad_flag_reg_L_fx", &mut p.l_vad_flag_reg_l);
    v.leaf(pre, "L_vad_prim_reg_fx", &mut p.l_vad_prim_reg);
    v.leaf(pre, "vad_flag_cnt_50_fx", &mut p.vad_flag_cnt_50);
    v.leaf(pre, "vad_prim_cnt_16_fx", &mut p.vad_prim_cnt_16);
    v.leaf(pre, "hangover_cnt_dtx_fx", &mut p.hangover_cnt_dtx);
    v.leaf(pre, "hangover_cnt_music_fx", &mut p.hangover_cnt_music);
    v.leaf(pre, "bcg_flux_fx", &mut p.bcg_flux);
    v.leaf(pre, "soft_hangover_fx", &mut p.soft_hangover);
    v.leaf(pre, "voiced_burst_fx", &mut p.voiced_burst);
    v.leaf(pre, "bcg_flux_init_fx", &mut p.bcg_flux_init);
    v.leaf(pre, "voicing_old_fx", &mut p.voicing_old);
    v.leaf(pre, "nb_active_frames_he1_fx", &mut p.nb_active_frames_he1);
    v.leaf(pre, "hangover_cnt_he1_fx", &mut p.hangover_cnt_he1);
    v.leaf(pre, "bckr_tilt_lt", &mut p.bckr_tilt_lt);
    v.leaf_no_fill(pre, "var_SID_rate_flag_fx", &mut p.var_sid_rate_flag);
    v.leaf(pre, "lp_ener_fx", &mut p.lp_ener);
    v.leaf(pre, "cng_seed_fx", &mut p.cng_seed);
    v.leaf(pre, "lspCNG_fx", &mut p.lsp_cng);
    v.leaf(pre, "first_CNG_fx", &mut p.first_cng);
    v.leaf(pre, "lp_noise_fx", &mut p.lp_noise);
    v.leaf(pre, "cnt_SID_fx", &mut p.cnt_sid);
    v.leaf(pre, "max_SID_fx", &mut p.max_sid);
    v.leaf_no_fill(pre, "interval_SID_fx", &mut p.interval_sid);
    v.leaf(pre, "old_enr_index_fx", &mut p.old_enr_index);
    v.leaf(pre, "Enew_fx", &mut p.enew);
    v.leaf(pre, "VarDTX_cnt_voiced_fx", &mut p.var_dtx_cnt_voiced);
    v.leaf(pre, "lt_ener_voiced_fx", &mut p.lt_ener_voiced);
    v.leaf(pre, "VarDTX_cnt_noise_fx", &mut p.var_dtx_cnt_noise);
    v.leaf(pre, "lt_ener_noise_fx", &mut p.lt_ener_noise);
    v.leaf(pre, "lt_ener_last_SID_fx", &mut p.lt_ener_last_sid);
    v.leaf(pre, "cng_hist_size_fx", &mut p.cng_hist_size);
    v.leaf(pre, "cng_hist_ptr_fx", &mut p.cng_hist_ptr);
    v.leaf(pre, "cng_lsp_hist_fx", &mut p.cng_lsp_hist);
    v.leaf(pre, "cng_ener_hist_fx", &mut p.cng_ener_hist);
    v.leaf(pre, "cng_cnt_fx", &mut p.cng_cnt);
    v.leaf(pre, "cng_ener_seed_fx", &mut p.cng_ener_seed);
    v.leaf(pre, "cng_ener_seed1_fx", &mut p.cng_ener_seed1);
    v.leaf(pre, "frame_ener_fx", &mut p.frame_ener);
    v.leaf(pre, "lp_sp_enr_fx", &mut p.lp_sp_enr);
    v.leaf(pre, "last_allow_cn_step_fx", &mut p.last_allow_cn_step);
    v.leaf(pre, "ho_hist_size_fx", &mut p.ho_hist_size);
    v.leaf(pre, "ho_hist_ptr_fx", &mut p.ho_hist_ptr);
    v.leaf(pre, "ho_sid_bw_fx", &mut p.ho_sid_bw);
    v.leaf(pre, "ho_lsp_hist_fx", &mut p.ho_lsp_hist);
    v.leaf(pre, "ho_ener_hist_fx", &mut p.ho_ener_hist);
    v.leaf(pre, "ho_env_hist_fx", &mut p.ho_env_hist);
    v.leaf(pre, "act_cnt_fx", &mut p.act_cnt);
    v.leaf(pre, "ho_circ_size_fx", &mut p.ho_circ_size);
    v.leaf(pre, "ho_circ_ptr_fx", &mut p.ho_circ_ptr);
    v.leaf(pre, "ho_lsp_circ_fx", &mut p.ho_lsp_circ);
    v.leaf(pre, "ho_ener_circ_fx", &mut p.ho_ener_circ);
    v.leaf(pre, "ho_env_circ_fx", &mut p.ho_env_circ);
    v.leaf(pre, "burst_ho_cnt_fx", &mut p.burst_ho_cnt);
    v.leaf(pre, "cng_buf_cnt", &mut p.cng_buf_cnt);
    v.leaf(pre, "cng_exc2_buf", &mut p.cng_exc2_buf);
    v.leaf(pre, "cng_Qexc_buf", &mut p.cng_qexc_buf);
    v.leaf(pre, "cng_brate_buf", &mut p.cng_brate_buf);
    v.leaf(pre, "CNG_mode_fx", &mut p.cng_mode);
    v.leaf(pre, "last_active_brate_fx", &mut p.last_active_brate);
    v.leaf(pre, "ho_16k_lsp_fx", &mut p.ho_16k_lsp);
    v.leaf(pre, "last_CNG_L_frame_fx", &mut p.last_cng_l_frame);
    v.leaf(pre, "act_cnt2_fx", &mut p.act_cnt2);
    v.leaf(pre, "ho_lsp_circ2_fx", &mut p.ho_lsp_circ2);
    v.leaf(pre, "num_ho_fx", &mut p.num_ho);
    v.leaf(
        pre,
        "hangover_terminate_flag_fx",
        &mut p.hangover_terminate_flag,
    );
    v.leaf(pre, "old_env_fx", &mut p.old_env);
    v.leaf(pre, "lp_env_fx", &mut p.lp_env);
    v.leaf(pre, "cng_res_env_fx", &mut p.cng_res_env);
    v.leaf(pre, "exc_mem_fx", &mut p.exc_mem);
    v.leaf(pre, "exc_mem1_fx", &mut p.exc_mem1);
    v.leaf(pre, "exc_mem2_fx", &mut p.exc_mem2);
    let b = format!("{pre}dm_fx.");
    visit_disp_mem(v, &b, &mut p.dm);
    v.leaf(pre, "uv_count_fx", &mut p.uv_count);
    v.leaf(pre, "act_count_fx", &mut p.act_count);
    v.leaf(pre, "ge_sm_fx", &mut p.ge_sm);
    v.leaf(pre, "lspold_s_fx", &mut p.lspold_s);
    v.leaf(pre, "noimix_seed_fx", &mut p.noimix_seed);
    v.leaf(pre, "min_alpha_fx", &mut p.min_alpha);
    v.leaf(pre, "exc_pe_fx", &mut p.exc_pe);
    v.leaf(pre, "last_L_frame_fx", &mut p.last_l_frame);
    v.leaf(pre, "mem_decim16k_fx", &mut p.mem_decim16k);
    v.leaf(pre, "mem_preemph16k_fx", &mut p.mem_preemph16k);
    v.leaf(pre, "old_inp_16k_fx", &mut p.old_inp_16k);
    v.leaf(pre, "mem_deemp_preQ_fx", &mut p.mem_deemp_pre_q);
    v.leaf(pre, "mem_preemp_preQ_fx", &mut p.mem_preemp_pre_q);
    v.leaf(pre, "last_nq_preQ_fx", &mut p.last_nq_pre_q);
    v.leaf(pre, "use_acelp_preq", &mut p.use_acelp_preq);
    v.leaf(pre, "bpf_off_fx", &mut p.bpf_off);
    v.leaf(pre, "old_pitch_buf_fx", &mut p.old_pitch_buf);
    v.leaf(pre, "lps_fx", &mut p.lps);
    v.leaf(pre, "lpm_fx", &mut p.lpm);
    v.leaf(pre, "voicing0_sm_fx", &mut p.voicing0_sm);
    v.leaf(pre, "voicing_sm_fx", &mut p.voicing_sm);
    v.leaf(pre, "LF_EnergyRatio_sm_fx", &mut p.lf_energy_ratio_sm);
    v.leaf(pre, "predecision_flag_fx", &mut p.predecision_flag);
    v.leaf(pre, "diff_sm_fx", &mut p.diff_sm);
    v.leaf(pre, "energy_sm_fx", &mut p.energy_sm);
    v.leaf(pre, "last_ener_fx", &mut p.last_ener);
    v.leaf(pre, "gain_alpha_fx", &mut p.gain_alpha);
    v.leaf(pre, "mem_hf2_enc_fx", &mut p.mem_hf2_enc);
    v.leaf(pre, "mem_hp400_enc_fx", &mut p.mem_hp400_enc);
    v.leaf(pre, "mem_hf_enc_fx", &mut p.mem_hf_enc);
    v.leaf(pre, "mem_syn_hf_enc_fx", &mut p.mem_syn_hf_enc);
    v.leaf(pre, "seed2_enc_fx", &mut p.seed2_enc);
    if let Some(h) = v.handle(pre, "cldfbAna_Fx", &mut p.cldfb_ana_fx) {
        let b = format!("{pre}cldfbAna_Fx.");
        visit_cldfb_filter_bank(v, &b, h);
    }
    if let Some(h) = v.handle(pre, "cldfbSyn_Fx", &mut p.cldfb_syn_fx) {
        let b = format!("{pre}cldfbSyn_Fx.");
        visit_cldfb_filter_bank(v, &b, h);
    }
    if let Some(h) = v.handle(pre, "hFdCngEnc_fx", &mut p.h_fd_cng_enc) {
        let b = format!("{pre}hFdCngEnc_fx.");
        visit_fd_cng_enc(v, &b, h);
    }
    v.leaf(pre, "fd_cng_reset_flag", &mut p.fd_cng_reset_flag);
    v.leaf(pre, "last_totalNoise_fx", &mut p.last_total_noise);
    v.leaf(
        pre,
        "totalNoise_increase_hist_fx",
        &mut p.total_noise_increase_hist,
    );
    v.leaf(
        pre,
        "totalNoise_increase_len_fx",
        &mut p.total_noise_increase_len,
    );
    v.leaf(pre, "vadsnr_fx", &mut p.vadsnr);
    v.leaf(pre, "vadnoise_fx", &mut p.vadnoise);
    v.leaf(pre, "shape1_filt_mem_fx", &mut p.shape1_filt_mem);
    v.leaf(pre, "shape2_filt_mem_fx", &mut p.shape2_filt_mem);
    v.leaf(pre, "shape3_filt_mem_fx", &mut p.shape3_filt_mem);
    v.leaf(pre, "txlpf1_filt1_mem_fx", &mut p.txlpf1_filt1_mem);
    v.leaf(pre, "txlpf1_filt2_mem_fx", &mut p.txlpf1_filt2_mem);
    v.leaf(pre, "txhpf1_filt1_mem_fx", &mut p.txhpf1_filt1_mem);
    v.leaf(pre, "txhpf1_filt2_mem_fx", &mut p.txhpf1_filt2_mem);
    v.leaf(pre, "bp1_filt_mem_wb_fx", &mut p.bp1_filt_mem_wb);
    v.leaf(pre, "bp1_filt_mem_nb_fx", &mut p.bp1_filt_mem_nb);
    v.leaf(pre, "nelp_lp_fit_mem", &mut p.nelp_lp_fit_mem);
    v.leaf(pre, "nelp_enc_seed_fx", &mut p.nelp_enc_seed);
    v.leaf(pre, "nelp_gain_mem_fx", &mut p.nelp_gain_mem);
    v.leaf(pre, "last_nelp_mode_fx", &mut p.last_nelp_mode);
    v.leaf(pre, "nelp_mode_fx", &mut p.nelp_mode);
    v.leaf(pre, "qprevIn_fx", &mut p.qprev_in);
    v.leaf(pre, "qprevGain_fx", &mut p.qprev_gain);
    v.leaf(pre, "pppcountE_fx", &mut p.pppcount_e);
    v.leaf(pre, "bump_up_fx", &mut p.bump_up);
    v.leaf(pre, "last_ppp_mode_fx", &mut p.last_ppp_mode);
    v.leaf(pre, "ppp_mode_fx", &mut p.ppp_mode);
    v.leaf(pre, "prev_ppp_gain_pit_fx", &mut p.prev_ppp_gain_pit);
    v.leaf(pre, "prev_tilt_code_fx", &mut p.prev_tilt_code);
    v.leaf(pre, "firstTime_voicedenc_fx", &mut p.first_time_voicedenc);
    v.leaf(pre, "dtfs_enc_a_fx", &mut p.dtfs_enc_a);
    v.leaf(pre, "dtfs_enc_b_fx", &mut p.dtfs_enc_b);
    v.leaf(pre, "dtfs_enc_lag_fx", &mut p.dtfs_enc_lag);
    v.leaf(pre, "dtfs_enc_nH_fx", &mut p.dtfs_enc_n_h);
    v.leaf(pre, "dtfs_enc_nH_4kHz_fx", &mut p.dtfs_enc_n_h_4k_hz);
    v.leaf(
        pre,
        "dtfs_enc_upper_cut_off_freq_of_interest_fx",
        &mut p.dtfs_enc_upper_cut_off_freq_of_interest,
    );
    v.leaf(
        pre,
        "dtfs_enc_upper_cut_off_freq_fx",
        &mut p.dtfs_enc_upper_cut_off_freq,
    );
    v.leaf(pre, "dtfs_enc_Q", &mut p.dtfs_enc_q);
    v.leaf(pre, "prev_cw_en_fx", &mut p.prev_cw_en);
    v.leaf(pre, "ph_offset_E_fx", &mut p.ph_offset_e);
    v.leaf(pre, "lastLgainE_fx", &mut p.last_lgain_e);
    v.leaf(pre, "lastHgainE_fx", &mut p.last_hgain_e);
    v.leaf(pre, "lasterbE_fx", &mut p.lasterb_e);
    v.leaf(pre, "Q_prev_cw_en_fx", &mut p.q_prev_cw_en);
    v.leaf(pre, "mode_QQF_fx", &mut p.mode_qqf);
    v.leaf(pre, "rate_control_fx", &mut p.rate_control);
    v.leaf(pre, "SNR_THLD_fx", &mut p.snr_thld);
    v.leaf(pre, "Q_to_F_fx", &mut p.q_to_f);
    v.leaf(pre, "pattern_m_fx", &mut p.pattern_m);
    v.leaf(pre, "patterncount_fx", &mut p.patterncount);
    v.leaf(pre, "Last_Resort_fx", &mut p.last_resort);
    v.leaf(pre, "numactive_fx", &mut p.numactive);
    v.leaf(pre, "sum_of_rates_fx", &mut p.sum_of_rates);
    v.leaf(pre, "global_avr_rate_fx", &mut p.global_avr_rate);
    v.leaf(pre, "frame_cnt_ratewin_fx", &mut p.frame_cnt_ratewin);
    v.leaf(pre, "set_ppp_generic_fx", &mut p.set_ppp_generic);
    v.leaf(pre, "avoid_HQ_VBR_NB", &mut p.avoid_hq_vbr_nb);
    v.leaf(pre, "input_buff", &mut p.input_buff);
    v.offset(pre, "input", &mut p.input);
    v.offset(pre, "old_input_signal_fx", &mut p.old_input_signal);
    v.leaf(pre, "Q_old_wtda", &mut p.q_old_wtda);
    v.leaf(pre, "old_hpfilt_in_fx", &mut p.old_hpfilt_in);
    v.leaf(pre, "old_hpfilt_out_fx", &mut p.old_hpfilt_out);
    v.leaf(pre, "EnergyLT_fx", &mut p.energy_lt);
    v.leaf(pre, "Energy_Old_fx", &mut p.energy_old);
    v.leaf(pre, "TransientHangOver_fx", &mut p.transient_hang_over);
    v.leaf(pre, "old_out_fx", &mut p.old_out);
    v.leaf(pre, "Q_old_out", &mut p.q_old_out);
    v.leaf(pre, "last_core_fx", &mut p.last_core);
    v.leaf(
        pre,
        "hq_generic_speech_class_fx",
        &mut p.hq_generic_speech_class,
    );
    v.leaf(pre, "mode_count_fx", &mut p.mode_count);
    v.leaf(pre, "mode_count1_fx", &mut p.mode_count1);
    v.leaf(pre, "Nb_ACELP_frames_fx", &mut p.nb_acelp_frames);
    v.leaf(pre, "prev_Npeaks_fx", &mut p.prev_npeaks);
    v.leaf(pre, "prev_peaks_fx", &mut p.prev_peaks);
    v.leaf(pre, "hvq_hangover_fx", &mut p.hvq_hangover);
    v.leaf(pre, "prev_hqswb_clas_fx", &mut p.prev_hqswb_clas);
    v.leaf(pre, "prev_SWB_peak_pos_fx", &mut p.prev_swb_peak_pos);
    v.leaf(pre, "lt_old_mode", &mut p.lt_old_mode);
    v.leaf(pre, "lt_voicing", &mut p.lt_voicing);
    v.leaf(pre, "lt_corr", &mut p.lt_corr);
    v.leaf(pre, "lt_tonality", &mut p.lt_tonality);
    v.leaf(pre, "lt_corr_pitch", &mut p.lt_corr_pitch);
    v.leaf(pre, "lt_hangover", &mut p.lt_hangover);
    v.leaf(pre, "lowrate_pitchGain", &mut p.lowrate_pitch_gain);
    v.leaf(pre, "prev_frm_index_fx", &mut p.prev_frm_index);
    v.leaf(pre, "prev_frm_hfe2_fx", &mut p.prev_frm_hfe2);
    v.leaf(pre, "prev_stab_hfe2_fx", &mut p.prev_stab_hfe2);
    v.leaf(pre, "prev_ni_ratio_fx", &mut p.prev_ni_ratio);
    v.leaf(pre, "prev_En_sb_fx", &mut p.prev_en_sb);
    v.leaf(
        pre,
        "last_bitalloc_max_band_fx",
        &mut p.last_bitalloc_max_band,
    );
    v.leaf(pre, "last_ni_gain_fx", &mut p.last_ni_gain);
    v.leaf(pre, "last_env_fx", &mut p.last_env);
    v.leaf(pre, "last_max_pos_pulse_fx", &mut p.last_max_pos_pulse);
    v.leaf(pre, "rc_low_fx", &mut p.rc_low);
    v.leaf(pre, "rc_range_fx", &mut p.rc_range);
    v.leaf(pre, "rc_cache_fx", &mut p.rc_cache);
    v.leaf(pre, "rc_carry_fx", &mut p.rc_carry);
    v.leaf(pre, "rc_carry_count_fx", &mut p.rc_carry_count);
    v.leaf(pre, "rc_num_bits_fx", &mut p.rc_num_bits);
    v.leaf(pre, "rc_tot_bits_fx", &mut p.rc_tot_bits);
    v.leaf(pre, "rc_offset_fx", &mut p.rc_offset);
    v.leaf(pre, "old_speech_shb_fx", &mut p.old_speech_shb);
    v.leaf(pre, "old_speech_wb_fx", &mut p.old_speech_wb);
    v.leaf(pre, "old_input_fhb_fx", &mut p.old_input_fhb);
    v.leaf(pre, "old_input_fhb_fx_Q", &mut p.old_input_fhb_fx_q);
    v.leaf(pre, "state_ana_filt_shb_fx", &mut p.state_ana_filt_shb);
    v.leaf(pre, "cldfbHBLT", &mut p.cldfb_hblt);
    v.leaf(pre, "mem_csfilt_fx", &mut p.mem_csfilt);
    v.leaf(pre, "state_syn_shbexc_fx", &mut p.state_syn_shbexc);
    v.leaf(pre, "state_lpc_syn_fx", &mut p.state_lpc_syn);
    v.leaf(pre, "old_bwe_exc_fx", &mut p.old_bwe_exc);
    v.leaf(pre, "bwe_seed_fx", &mut p.bwe_seed);
    v.leaf(
        pre,
        "bwe_non_lin_prev_scale_fx",
        &mut p.bwe_non_lin_prev_scale,
    );
    v.leaf(pre, "old_bwe_exc_extended_fx", &mut p.old_bwe_exc_extended);
    v.leaf(pre, "syn_overlap_fx", &mut p.syn_overlap);
    v.leaf(pre, "decim_state1_fx", &mut p.decim_state1);
    v.leaf(pre, "decim_state2_fx", &mut p.decim_state2);
    v.leaf(
        pre,
        "mem_genSHBexc_filt_down_wb2_fx",
        &mut p.mem_gen_sh_bexc_filt_down_wb2,
    );
    v.leaf(
        pre,
        "mem_genSHBexc_filt_down_wb3_fx",
        &mut p.mem_gen_sh_bexc_filt_down_wb3,
    );
    v.leaf(
        pre,
        "mem_genSHBexc_filt_down_shb_fx",
        &mut p.mem_gen_sh_bexc_filt_down_shb,
    );
    v.leaf(
        pre,
        "elliptic_bpf_2_48k_mem_fx",
        &mut p.elliptic_bpf_2_48k_mem,
    );
    v.leaf(
        pre,
        "elliptic_bpf_2_48k_mem_fx_Q",
        &mut p.elliptic_bpf_2_48k_mem_fx_q,
    );
    v.leaf(pre, "prev_fb_energy_fx", &mut p.prev_fb_energy);
    v.leaf(pre, "prev_fb_energy_fx_Q", &mut p.prev_fb_energy_fx_q);
    v.leaf(pre, "prev_gainFr_SHB_fx", &mut p.prev_gain_fr_shb);
    v.leaf(pre, "lsp_shb_slow_interpl_fx", &mut p.lsp_shb_slow_interpl);
    v.leaf(pre, "lsp_shb_fast_interpl_fx", &mut p.lsp_shb_fast_interpl);
    v.leaf(pre, "shb_inv_filt_mem_fx", &mut p.shb_inv_filt_mem);
    v.leaf(pre, "lsp_shb_spacing_fx", &mut p.lsp_shb_spacing);
    v.leaf(pre, "prev_swb_GainShape_fx", &mut p.prev_swb_gain_shape);
    v.leaf(pre, "prev_frGainAtten_fx", &mut p.prev_fr_gain_atten);
    v.leaf(pre, "spectral_tilt_reset_fx", &mut p.spectral_tilt_reset);
    v.leaf(pre, "consec_inactive_fx", &mut p.consec_inactive);
    v.leaf(pre, "ra_deltasum_fx", &mut p.ra_deltasum);
    v.leaf(pre, "trigger_SID_fx", &mut p.trigger_sid);
    v.leaf(pre, "running_avg_fx", &mut p.running_avg);
    v.leaf(pre, "L_snr_sum_vad_fx", &mut p.l_snr_sum_vad);
    v.leaf(pre, "prev_wb_GainShape", &mut p.prev_wb_gain_shape);
    v.leaf(pre, "swb_lsp_prev_interp_fx", &mut p.swb_lsp_prev_interp);
    v.leaf(pre, "fb_state_lpc_syn_fx", &mut p.fb_state_lpc_syn);
    v.leaf(pre, "prev_Q_bwe_exc_fb", &mut p.prev_q_bwe_exc_fb);
    v.leaf(pre, "fb_tbe_demph_fx", &mut p.fb_tbe_demph);
    v.leaf(pre, "tilt_mem_fx", &mut p.tilt_mem);
    v.leaf(pre, "prev_coder_type_fx", &mut p.prev_coder_type);
    v.leaf(pre, "prev_lsf_diff_fx", &mut p.prev_lsf_diff);
    v.leaf(pre, "prev_tilt_para_fx", &mut p.prev_tilt_para);
    v.leaf(pre, "cur_sub_Aq_fx", &mut p.cur_sub_aq);
    v.leaf(pre, "lsf_idx_fx", &mut p.lsf_idx);
    v.leaf(pre, "m_idx_fx", &mut p.m_idx);
    v.leaf(pre, "grid_idx_fx", &mut p.grid_idx);
    v.leaf(pre, "idxSubGains_fx", &mut p.idx_sub_gains);
    v.leaf(pre, "idxFrameGain_fx", &mut p.idx_frame_gain);
    v.leaf(pre, "idx_shb_fr_gain_fx", &mut p.idx_shb_fr_gain);
    v.leaf(pre, "idx_res_gs_fx", &mut p.idx_res_gs);
    v.leaf(pre, "idx_mixFac_fx", &mut p.idx_mix_fac);
    v.leaf(pre, "lsf_WB_fx", &mut p.lsf_wb);
    v.leaf(pre, "gFrame_WB_fx", &mut p.g_frame_wb);
    v.leaf(pre, "idxGain_fx", &mut p.idx_gain);
    v.leaf(pre, "dec_2_over_3_mem_fx", &mut p.dec_2_over_3_mem);
    v.leaf(pre, "dec_2_over_3_mem_lp_fx", &mut p.dec_2_over_3_mem_lp);
    v.leaf(pre, "new_input_hp_fx", &mut p.new_input_hp);
    v.leaf(pre, "old_input_fx", &mut p.old_input);
    v.leaf(pre, "old_input_wb_fx", &mut p.old_input_wb);
    v.leaf(pre, "old_input_lp_fx", &mut p.old_input_lp);
    v.leaf(pre, "old_syn_12k8_16k_fx", &mut p.old_syn_12k8_16k);
    v.leaf(pre, "old_fdbwe_speech_fx", &mut p.old_fdbwe_speech);
    v.leaf(pre, "mem_deemph_old_syn_fx", &mut p.mem_deemph_old_syn);
    v.leaf(pre, "prev_mode_fx", &mut p.prev_mode);
    v.leaf(pre, "L_old_wtda_swb_fx", &mut p.l_old_wtda_swb);
    v.leaf(pre, "prev_Q_input_lp", &mut p.prev_q_input_lp);
    v.leaf(pre, "prev_L_swb_norm1_fx", &mut p.prev_l_swb_norm1);
    v.leaf(pre, "prev_global_gain_fx", &mut p.prev_global_gain);
    v.leaf(pre, "modeCount_fx", &mut p.modeCount);
    v.leaf(pre, "EnergyLF_fx", &mut p.energy_lf);
    v.leaf(pre, "tbe_demph_fx", &mut p.tbe_demph);
    v.leaf(pre, "tbe_premph_fx", &mut p.tbe_premph);
    v.leaf(pre, "mem_stp_swb_fx", &mut p.mem_stp_swb);
    v.offset(pre, "ptr_mem_stp_swb_fx", &mut p.ptr_mem_stp_swb);
    v.leaf(pre, "gain_prec_swb_fx", &mut p.gain_prec_swb);
    v.leaf(pre, "mem_zero_swb_fx", &mut p.mem_zero_swb);
    v.leaf(pre, "lt_mean_NB_fx", &mut p.lt_mean_nb);
    v.leaf(pre, "lt_mean_WB_fx", &mut p.lt_mean_wb);
    v.leaf(pre, "lt_mean_SWB_fx", &mut p.lt_mean_swb);
    v.leaf(pre, "count_WB_fx", &mut p.count_wb);
    v.leaf(pre, "count_SWB_fx", &mut p.count_swb);
    v.leaf(pre, "count_FB_fx", &mut p.count_fb);
    v.leaf(pre, "last_vad_fx", &mut p.last_vad);
    v.leaf(pre, "last_wb_cng_ener_fx", &mut p.last_wb_cng_ener);
    v.leaf(pre, "last_shb_cng_ener_fx", &mut p.last_shb_cng_ener);
    v.leaf(pre, "mov_wb_cng_ener_fx", &mut p.mov_wb_cng_ener);
    v.leaf(pre, "mov_shb_cng_ener_fx", &mut p.mov_shb_cng_ener);
    v.leaf(pre, "shb_cng_ini_cnt_fx", &mut p.shb_cng_ini_cnt);
    v.leaf(pre, "last_SID_bwidth_fx", &mut p.last_sid_bwidth);
    v.leaf(pre, "shb_NO_DATA_cnt_fx", &mut p.shb_no_data_cnt);
    v.leaf(pre, "rf_mode", &mut p.rf_mode);
    v.leaf(pre, "rf_mode_last", &mut p.rf_mode_last);
    v.leaf(pre, "last_rf_mode_cng", &mut p.last_rf_mode_cng);
    v.leaf_no_fill(pre, "Opt_RF_ON", &mut p.opt_rf_on);
    v.leaf(pre, "rf_frame_type", &mut p.rf_frame_type);
    v.leaf(pre, "rf_target_bits_write", &mut p.rf_target_bits_write);
    v.leaf_no_fill(pre, "rf_fec_offset", &mut p.rf_fec_offset);
    v.leaf_no_fill(pre, "rf_fec_indicator", &mut p.rf_fec_indicator);
    v.leaf(pre, "rf_targetbits_buff", &mut p.rf_targetbits_buff);
    v.leaf(pre, "rf_indx_frametype", &mut p.rf_indx_frametype);
    v.leaf(pre, "rf_mem_w0", &mut p.rf_mem_w0);
    v.leaf(pre, "rf_clip_var", &mut p.rf_clip_var);
    v.leaf(pre, "rf_tilt_code", &mut p.rf_tilt_code);
    v.leaf(pre, "rf_mem_syn2", &mut p.rf_mem_syn2);
    let b = format!("{pre}rf_dm_fx.");
    visit_disp_mem(v, &b, &mut p.rf_dm);
    v.leaf(pre, "rf_gc_threshold", &mut p.rf_gc_threshold);
    v.leaf(pre, "rf_target_bits", &mut p.rf_target_bits);
    v.leaf(pre, "rf_tilt_buf", &mut p.rf_tilt_buf);
    v.leaf(pre, "rf_indx_lsf", &mut p.rf_indx_lsf);
    v.leaf(pre, "rf_indx_pitch", &mut p.rf_indx_pitch);
    v.leaf(pre, "rf_indx_fcb", &mut p.rf_indx_fcb);
    v.leaf(pre, "rf_indx_gain", &mut p.rf_indx_gain);
    v.leaf(pre, "rf_indx_EsPred", &mut p.rf_indx_es_pred);
    v.leaf(pre, "rf_indx_ltfMode", &mut p.rf_indx_ltf_mode);
    v.leaf(pre, "rf_indx_nelp_fid", &mut p.rf_indx_nelp_fid);
    v.leaf(pre, "rf_indx_nelp_iG1", &mut p.rf_indx_nelp_i_g1);
    v.leaf(pre, "rf_indx_nelp_iG2", &mut p.rf_indx_nelp_i_g2);
    v.leaf(pre, "rf_indx_tbeGainFr", &mut p.rf_indx_tbe_gain_fr);
    v.leaf(
        pre,
        "rf_tcxltp_pitch_int_past",
        &mut p.rf_tcxltp_pitch_int_past,
    );
    v.leaf(pre, "rf_last_tns_active", &mut p.rf_last_tns_active);
    v.leaf(
        pre,
        "rf_second_last_tns_active",
        &mut p.rf_second_last_tns_active,
    );
    v.leaf(pre, "rf_second_last_core", &mut p.rf_second_last_core);
    v.leaf(pre, "rf_clas", &mut p.rf_clas);
    v.leaf(pre, "rf_gain_tcx", &mut p.rf_gain_tcx);
    v.leaf(pre, "rf_tcxltp_param", &mut p.rf_tcxltp_param);
    v.leaf(pre, "rf_bwe_gainFr_ind", &mut p.rf_bwe_gain_fr_ind);
    v.leaf(pre, "prev_Q_bwe_exc", &mut p.prev_q_bwe_exc);
    v.leaf(pre, "prev_Q_bwe_syn", &mut p.prev_q_bwe_syn);
    v.leaf(pre, "Q_stat_noise_ge", &mut p.q_stat_noise_ge);
    v.leaf(pre, "Q_stat_noise", &mut p.q_stat_noise);
    v.leaf(pre, "Q_syn2", &mut p.q_syn2);
    v.leaf(pre, "Q_syn", &mut p.q_syn);
    v.leaf(pre, "Q_max", &mut p.q_max);
    v.leaf(pre, "Q_max_16k", &mut p.q_max_16k);
    v.leaf(pre, "Q_old", &mut p.q_old);
    v.leaf(pre, "prev_Q_old", &mut p.prev_q_old);
    v.leaf(pre, "old_wsp_max", &mut p.old_wsp_max);
    v.leaf(pre, "old_wsp_shift", &mut p.old_wsp_shift);
    v.leaf(pre, "prev_Q_new", &mut p.prev_q_new);
    v.leaf(pre, "prev_Q_shb", &mut p.prev_q_shb);
    v.leaf(pre, "EnergyLT_fx_exp", &mut p.energy_lt_fx_exp);
    v.leaf(pre, "prev_lsp_shb_fx", &mut p.prev_lsp_shb);
    v.leaf(pre, "prev_lsp_wb_fx", &mut p.prev_lsp_wb);
    v.leaf(pre, "prev_lpc_wb_fx", &mut p.prev_lpc_wb);
    v.leaf(pre, "last_last_ppp_mode_fx", &mut p.last_last_ppp_mode);
    v.leaf(pre, "prev_lsp_wb_temp_fx", &mut p.prev_lsp_wb_temp);
    v.leaf(pre, "frame_size_index", &mut p.frame_size_index);
    v.leaf(pre, "bits_frame_nominal", &mut p.bits_frame_nominal);
    v.leaf(pre, "bits_frame", &mut p.bits_frame);
    v.leaf(pre, "bits_frame_core", &mut p.bits_frame_core);
    v.leaf(pre, "narrowBand", &mut p.narrow_band);
    let b = format!("{pre}acelp_cfg.");
    visit_acelp_config(v, &b, &mut p.acelp_cfg);
    let b = format!("{pre}acelp_cfg_rf.");
    visit_acelp_config(v, &b, &mut p.acelp_cfg_rf);
    v.leaf(pre, "mode_index", &mut p.mode_index);
    let b = format!("{pre}tcx_cfg.");
    visit_tcx_config(v, &b, &mut p.tcx_cfg);
    v.leaf(pre, "L_frameTCX", &mut p.l_frame_tcx);
    v.leaf(pre, "mem_preemph_enc", &mut p.mem_preemph_enc);
    v.offset(pre, "speech_TCX", &mut p.speech_tcx);
    v.offset(pre, "new_speech_TCX", &mut p.new_speech_tcx);
    v.offset(pre, "speech_enc", &mut p.speech_enc);
    v.offset(pre, "speech_enc_pe", &mut p.speech_enc_pe);
    v.offset(pre, "new_speech_enc", &mut p.new_speech_enc);
    v.offset(pre, "new_speech_enc_pe", &mut p.new_speech_enc_pe);
    v.leaf(pre, "buf_speech_enc", &mut p.buf_speech_enc);
    v.leaf(pre, "buf_speech_enc_pe", &mut p.buf_speech_enc_pe);
    v.offset(pre, "wspeech_enc", &mut p.wspeech_enc);
    v.leaf(pre, "buf_wspeech_enc", &mut p.buf_wspeech_enc);
    v.offset(pre, "synth", &mut p.synth);
    v.leaf(pre, "buf_synth", &mut p.buf_synth);
    v.leaf(pre, "noiseTiltFactor", &mut p.noise_tilt_factor);
    v.leaf(pre, "noiseLevelMemory", &mut p.noise_level_memory);
    for i0 in 0..2 {
        let b = format!("{pre}tnsData[{i0}].");
        visit_s_tns_data(v, &b, &mut p.tns_data[i0]);
    }
    v.leaf(pre, "fUseTns", &mut p.f_use_tns);
    v.leaf(pre, "enableTcxLpc", &mut p.enable_tcx_lpc);
    v.leaf(pre, "envWeighted", &mut p.env_weighted);
    v.leaf(pre, "acelpEnabled", &mut p.acelp_enabled);
    v.leaf(pre, "tcx10Enabled", &mut p.tcx10_enabled);
    v.leaf(pre, "tcx20Enabled", &mut p.tcx20_enabled);
    v.leaf(pre, "tcxMode", &mut p.tcx_mode);
    let b = format!("{pre}LPDmem.");
    visit_lpd_state(v, &b, &mut p.lp_dmem);
    v.leaf(pre, "mem_wsp_enc", &mut p.mem_wsp_enc);
    v.leaf(pre, "nb_bits_header_ace", &mut p.nb_bits_header_ace);
    v.leaf(pre, "nb_bits_header_tcx", &mut p.nb_bits_header_tcx);
    v.leaf(pre, "restrictedMode", &mut p.restricted_mode);
    v.leaf(pre, "nb_subfr", &mut p.nb_subfr);
    v.leaf(pre, "preemph_fac", &mut p.preemph_fac);
    v.leaf(pre, "gamma", &mut p.gamma);
    v.leaf(pre, "inv_gamma", &mut p.inv_gamma);
    let b = format!("{pre}transientDetection.");
    visit_transient_detection(v, &b, &mut p.transient_detection);
    v.leaf(pre, "transient_info", &mut p.transient_info);
    v.leaf(pre, "acelpFramesCount", &mut p.acelp_frames_count);
    v.leaf(pre, "prevTempFlatness_fx", &mut p.prev_temp_flatness);
    v.leaf(pre, "prevEnergyHF_fx", &mut p.prev_energy_hf);
    v.leaf(pre, "currEnergyHF_fx", &mut p.curr_energy_hf);
    v.leaf(pre, "currEnergyHF_e_fx", &mut p.curr_energy_hf_e);
    v.leaf(
        pre,
        "energyCoreLookahead_Fx",
        &mut p.energy_core_lookahead_fx,
    );
    v.leaf(
        pre,
        "sf_energyCoreLookahead_Fx",
        &mut p.sf_energy_core_lookahead_fx,
    );
    v.leaf(pre, "parcorr", &mut p.parcorr);
    v.leaf(pre, "parcorr_mid", &mut p.parcorr_mid);
    v.leaf(pre, "lpcQuantization", &mut p.lpc_quantization);
    v.leaf(pre, "numlpc", &mut p.numlpc);
    v.leaf(pre, "encoderLookahead_enc", &mut p.encoder_lookahead_enc);
    v.leaf(
        pre,
        "encoderPastSamples_enc",
        &mut p.encoder_past_samples_enc,
    );
    v.leaf(pre, "encoderLookahead_FB", &mut p.encoder_lookahead_fb);
    v.leaf(pre, "old_pitch_la", &mut p.old_pitch_la);
    v.leaf(pre, "old_voicing_la", &mut p.old_voicing_la);
    v.leaf(pre, "band_energies", &mut p.band_energies);
    v.leaf(pre, "band_energies_exp", &mut p.band_energies_exp);
    v.leaf(pre, "tcxonly", &mut p.tcxonly);
    v.leaf(pre, "Q_max_enc", &mut p.q_max_enc);
    v.leaf(pre, "finalVAD", &mut p.final_vad);
    v.leaf(pre, "flag_noisy_speech_snr", &mut p.flag_noisy_speech_snr);
    v.leaf(pre, "Pos_relE_cnt", &mut p.pos_rel_e_cnt);
    v.leaf(pre, "fscale", &mut p.fscale);
    v.leaf(pre, "sr_core", &mut p.sr_core);
    v.leaf(pre, "last_sr_core", &mut p.last_sr_core);
    v.leaf(pre, "acelp_autocorr", &mut p.acelp_autocorr);
    v.leaf(pre, "pit_min", &mut p.pit_min);
    v.leaf(pre, "pit_fr1", &mut p.pit_fr1);
    v.leaf(pre, "pit_fr1b", &mut p.pit_fr1b);
    v.leaf(pre, "pit_fr2", &mut p.pit_fr2);
    v.leaf(pre, "pit_max", &mut p.pit_max);
    v.leaf(pre, "pit_res_max", &mut p.pit_res_max);
    v.leaf(pre, "L_frame_past", &mut p.l_frame_past);
    v.leaf(pre, "memQuantZeros", &mut p.mem_quant_zeros);
    v.leaf(pre, "bpf_gain_param", &mut p.bpf_gain_param);
    v.leaf(pre, "bpf_T", &mut p.bpf_t);
    v.leaf(pre, "bpf_gainT", &mut p.bpf_gain_t);
    let b = format!("{pre}mem_bpf.");
    visit_mem_bpf(v, &b, &mut p.mem_bpf);
    v.leaf(pre, "tcxltp", &mut p.tcxltp);
    v.leaf(pre, "tcxltp_pitch_int", &mut p.tcxltp_pitch_int);
    v.leaf(pre, "tcxltp_pitch_fr", &mut p.tcxltp_pitch_fr);
    v.leaf(pre, "tcxltp_gain", &mut p.tcxltp_gain);
    v.leaf(pre, "tcxltp_pitch_int_past", &mut p.tcxltp_pitch_int_past);
    v.leaf(pre, "tcxltp_pitch_fr_past", &mut p.tcxltp_pitch_fr_past);
    v.leaf(pre, "tcxltp_gain_past", &mut p.tcxltp_gain_past);
    v.leaf(pre, "tcxltp_norm_corr_past", &mut p.tcxltp_norm_corr_past);
    v.leaf(pre, "buf_speech_ltp", &mut p.buf_speech_ltp);
    v.offset(pre, "speech_ltp", &mut p.speech_ltp);
    v.offset(pre, "new_speech_ltp", &mut p.new_speech_ltp);
    v.leaf(pre, "tcxltp_bits", &mut p.tcxltp_bits);
    v.leaf(pre, "tcxltp_param", &mut p.tcxltp_param);
    v.leaf(pre, "measuredBwRatio", &mut p.measured_bw_ratio);
    v.leaf(pre, "nmStartLine", &mut p.nm_start_line);
    v.leaf(pre, "glr", &mut p.glr);
    v.leaf(pre, "glr_idx", &mut p.glr_idx);
    v.leaf(pre, "gain_code", &mut p.gain_code);
    v.leaf(pre, "mean_gc", &mut p.mean_gc);
    v.leaf(pre, "prev_lsf4_mean", &mut p.prev_lsf4_mean);
    v.leaf(pre, "last_stab_fac", &mut p.last_stab_fac);
    v.leaf(pre, "glr_reset", &mut p.glr_reset);
    v.leaf(pre, "rate_switching_reset", &mut p.rate_switching_reset);
    v.leaf(
        pre,
        "rate_switching_reset_16kHz",
        &mut p.rate_switching_reset_16k_hz,
    );
    v.leaf(pre, "enablePlcWaveadjust", &mut p.enable_plc_waveadjust);
    v.leaf(pre, "Tonal_SideInfo", &mut p.tonal_side_info);
    let b = format!("{pre}hIGFEnc.");
    visit_igf_enc_instance(v, &b, &mut p.h_igf_enc);
    v.leaf(pre, "igf", &mut p.igf);
    v.leaf(pre, "seed_acelp", &mut p.seed_acelp);
    v.leaf(pre, "tcx_lpc_shaped_ari", &mut p.tcx_lpc_shaped_ari);
    let b = format!("{pre}plcExt.");
    visit_plc_enc_evs(v, &b, &mut p.plc_ext);
    v.leaf(pre, "tec_tfa", &mut p.tec_tfa);
    let b = format!("{pre}tecEnc.");
    visit_temporal_envelope_coding_encoder_fx(v, &b, &mut p.tec_enc);
    v.leaf(pre, "tec_flag", &mut p.tec_flag);
    v.leaf(pre, "tfa_flag", &mut p.tfa_flag);
    v.leaf(pre, "tfa_enr", &mut p.tfa_enr);
    v.leaf(pre, "nTimeSlots", &mut p.n_time_slots);
    let b = format!("{pre}vad_st.");
    visit_t_cldfb_vad_state(v, &b, &mut p.vad_st);
    v.leaf(pre, "vbr_generic_ho_fx", &mut p.vbr_generic_ho);
    v.leaf(pre, "last_7k2_coder_type_fx", &mut p.last_7k2_coder_type);
    v.leaf(pre, "sharpFlag", &mut p.sharp_flag);
    v.leaf(pre, "Local_VAD", &mut p.local_vad);
}
