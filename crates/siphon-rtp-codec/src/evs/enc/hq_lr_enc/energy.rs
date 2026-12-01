//! The band-energy coding of `lib_enc/hq_lr_enc_fx.c` (TS 26.445 §5.3.4.2.2): the quantisation of the
//! log band energies and their two entropy codings, the "large symbol" one (`large_symbol_enc_fx`,
//! Huffman with outliers or fixed depth) and the "small symbol" ones (`small_symbol_enc_fx`,
//! `small_symbol_enc_tran_fx`: the envelope indices of `hq_env_enc`). The cheaper is written.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ABS_ENG_OFFSET, BANDS_MAX, BITS_ABS_ENG, BITS_DE_8SMODE, BITS_DE_8SMODE_N0, BITS_DE_8SMODE_N1,
    BITS_DE_8SPOS, BITS_DE_CMODE, BITS_DE_FCOMP, BITS_DE_HMODE, BITS_DE_LSB, BITS_MAX_DEPTH,
    DE_LIMIT, DE_OFFSET0, DE_OFFSET1, IND_HQ2_DENG_8SDEPTH, IND_HQ2_DENG_8SMODE,
    IND_HQ2_DENG_8SMODE_N0, IND_HQ2_DENG_8SMODE_N1, IND_HQ2_DENG_8SPOS, IND_HQ2_DENG_MODE,
    IND_HQ2_DIFF_ENERGY, LOW_RATE_HQ_CORE, LOW_RATE_HQ_CORE_TRAN, LRMDCT_BE_LIMIT,
    LRMDCT_BE_OFFSET, MAXIMUM_ENERGY_LOWBRATE, MINIMUM_ENERGY_LOWBRATE, SWB_BWE_LR_QS,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq2_core_com::reverse_transient_frame_energies;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::enc::diffcod::diffcod_lrmdct;
use crate::evs::enc::hq_env_enc::encode_envelope_indices;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{HESCODE_FX, HESSIZE_FX};
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_abs, l_deposit_l, l_mac, l_mult, l_shl, l_shr, norm_l, round_word,
    shl, shr, sub,
};
use crate::itu::oper_32b::l_comp;

/// `hessize_fx[index + 4]`; an index outside the table cannot occur for energies limited to
/// `-256..=255` (the offsets stay in the table's 0..=8).
fn hes_size(index: i16) -> i16 {
    usize::try_from(i32::from(index) + 4)
        .ok()
        .and_then(|i| HESSIZE_FX.get(i))
        .copied()
        .unwrap_or(0)
}

/// `hescode_fx[index + 4]`
fn hes_code(index: i16) -> i16 {
    usize::try_from(i32::from(index) + 4)
        .ok()
        .and_then(|i| HESCODE_FX.get(i))
        .copied()
        .unwrap_or(0)
}

/// `small_symbol_enc_tran_fx`: Huffman coding of the differential energies of a transient frame,
/// estimating the bits (`flag_pack == 0`, `h_lc_mode` out) or packing them (`h_lc_mode` in).
/// Returns the bits, or -1 when the Huffman code cannot take the vector.
pub fn small_symbol_enc_tran(
    st: &mut EncoderState,
    qbidx: &[i16],
    bands: i16,
    h_lc_mode: &mut i16,
    flag_pack: i16,
    is_transient: i16,
) -> i16 {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    let mut difidx = [0i16; BANDS_MAX as usize];

    for i in 0..count {
        difidx[i] = add(qbidx[i], LRMDCT_BE_OFFSET);
    }

    for &value in &difidx[..count] {
        if sub(value, LRMDCT_BE_LIMIT) > 0 || value < 0 {
            // Huffman cannot encode this vector
            return -1;
        }
    }

    // Preparing lossless coding input
    let bits;
    if flag_pack == 0 {
        // estimating # of bits
        let estimated = encode_envelope_indices(
            st,
            bands,
            -1,
            &mut difidx,
            h_lc_mode,
            flag_pack,
            LOW_RATE_HQ_CORE_TRAN,
            is_transient,
        );
        // xx bits for diff. energies + BITS_DE_FCOMP bits for first energies
        bits = add(estimated, BITS_DE_FCOMP);
    } else {
        bits = 0;
        encode_envelope_indices(
            st,
            bands,
            -1,
            &mut difidx,
            h_lc_mode,
            flag_pack,
            LOW_RATE_HQ_CORE_TRAN,
            is_transient,
        );
    }

    add(bits, BITS_DE_HMODE) // xx bits for diff. energies + 1 bit for LC coding mode
}

/// `small_symbol_enc_fx`: Huffman coding of the differential energies (MSBs by the envelope coder,
/// LSBs raw), estimating or packing as [`small_symbol_enc_tran`]. Returns the bits, or -1.
pub fn small_symbol_enc(
    st: &mut EncoderState,
    qbidx: &[i16],
    bands: i16,
    h_lc_mode: &mut i16,
    flag_pack: i16,
    is_transient: i16,
) -> i16 {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    let mut difidx = [0i16; BANDS_MAX as usize];
    let mut lsb = [0i16; BANDS_MAX as usize];

    // Preparing lossless coding input
    difidx[0] = add(qbidx[0], DE_OFFSET0);

    for i in 1..count {
        difidx[i] = add(qbidx[i], DE_OFFSET1);
    }

    for &value in &difidx[..count] {
        if sub(value, DE_LIMIT) >= 0 || value < 0 {
            // Huffman cannot encode this vector
            return -1;
        }
    }

    // splitting MSB and LSB
    for i in 0..count {
        lsb[i] = difidx[i] & 1;
        difidx[i] = shr(difidx[i], 1);
    }

    let mut bits;
    if flag_pack == 0 {
        // estimating # of bits; Encoding MSB bits
        bits = encode_envelope_indices(
            st,
            bands,
            -1,
            &mut difidx,
            h_lc_mode,
            flag_pack,
            LOW_RATE_HQ_CORE,
            is_transient,
        );
        // xx bits for diff. energies + BITS_DE_FCOMP bits for first energies
        bits = add(bits, BITS_DE_FCOMP);

        // Encoding LSB bit packing
        bits = add(bits, bands);
    } else {
        bits = 0;
        // Encoding MSB bits
        encode_envelope_indices(
            st,
            bands,
            -1,
            &mut difidx,
            h_lc_mode,
            flag_pack,
            LOW_RATE_HQ_CORE,
            is_transient,
        );

        // Encoding LSB bit packing
        for &value in &lsb[..count] {
            push_indice(st, IND_HQ2_DIFF_ENERGY, value as u16, BITS_DE_LSB);
        }
    }

    add(bits, BITS_DE_HMODE) // xx bits for diff. energies + 1 bit for LC coding mode
}

/// What `large_symbol_enc_fx` finds out about the energies in its first (Huffman with outliers,
/// mode 0) and second (fixed depth, mode 1) coding.
struct LargeSymbol {
    cnt_outlyer0: i16,
    cnt_outlyer: i16,
    pos_outlyer: i16,
    bitsmode0: i16,
    bitsmode1: i16,
    lsbdepth1: i16,
    tdifidx0: [i16; BANDS_MAX as usize],
    tdifidx1: [i16; BANDS_MAX as usize],
    lsb1: [i16; BANDS_MAX as usize],
}

/// The mode 0 analysis of `large_symbol_enc_fx`: at most two outliers (the first energy and one
/// more) coded absolute, the rest with the Huffman code `hescode_fx`.
fn large_symbol_mode0(qbidx: &[i16], bands: i16, s: &mut LargeSymbol) {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    if sub(qbidx[0], sub(ABS_ENG_OFFSET, 1)) > 0 || sub(qbidx[0], -ABS_ENG_OFFSET) < 0 {
        s.cnt_outlyer0 = 2;
    } else if sub(qbidx[0], 3) > 0 || sub(qbidx[0], -4) < 0 {
        s.cnt_outlyer0 = 1;
    } else {
        s.cnt_outlyer0 = 0;
    }

    s.cnt_outlyer = 0;
    s.pos_outlyer = -1;
    for i in 1..count {
        if sub(qbidx[i], 3) > 0 || sub(qbidx[i], -4) < 0 {
            s.cnt_outlyer = add(s.cnt_outlyer, 1);
            s.pos_outlyer = i as i16;
        }

        if sub(qbidx[i], sub(ABS_ENG_OFFSET, 1)) > 0 || sub(qbidx[i], -ABS_ENG_OFFSET) < 0 {
            s.cnt_outlyer = add(s.cnt_outlyer, 1);
        }
    }

    // The positions below are bands, `pos_outlyer` is -1 (none) or a band index.
    let pos = s.pos_outlyer;
    if s.cnt_outlyer0 == 0 && sub(s.cnt_outlyer, 1) <= 0 {
        s.bitsmode0 = add(add(BITS_DE_8SMODE, BITS_DE_8SMODE_N0), BITS_DE_8SMODE_N1);
        if sub(s.cnt_outlyer, 1) == 0 {
            // 01
            s.bitsmode0 = add(s.bitsmode0, add(BITS_DE_8SPOS, BITS_ABS_ENG));
        }

        for i in 0..pos.max(0) as usize {
            s.tdifidx0[i] = qbidx[i];
            s.bitsmode0 = add(s.bitsmode0, hes_size(s.tdifidx0[i]));
        }

        for i in (add(pos, 1).max(0) as usize)..count {
            s.tdifidx0[i] = qbidx[i];
            s.bitsmode0 = add(s.bitsmode0, hes_size(s.tdifidx0[i]));
        }
    } else if sub(s.cnt_outlyer0, 1) == 0 && sub(s.cnt_outlyer, 1) <= 0 {
        s.bitsmode0 = add(add(BITS_DE_8SMODE, BITS_DE_8SMODE_N0), BITS_DE_8SMODE_N1);
        s.tdifidx0[0] = qbidx[0];
        s.bitsmode0 = add(s.bitsmode0, BITS_ABS_ENG);
        if sub(s.cnt_outlyer, 1) == 0 {
            // 11
            s.bitsmode0 = add(s.bitsmode0, add(BITS_DE_8SPOS, BITS_ABS_ENG));
        } else {
            s.pos_outlyer = 0;
        }

        let pos = s.pos_outlyer;
        for i in 1..pos.max(0) as usize {
            s.tdifidx0[i] = qbidx[i];
            s.bitsmode0 = add(s.bitsmode0, hes_size(s.tdifidx0[i]));
        }

        for i in (add(pos, 1).max(0) as usize)..count {
            s.tdifidx0[i] = qbidx[i];
            s.bitsmode0 = add(s.bitsmode0, hes_size(s.tdifidx0[i]));
        }
    } else {
        s.bitsmode0 = 20000;
    }
}

/// The mode 1 analysis of `large_symbol_enc_fx`: all energies with one shift (`lsbdepth1`, the
/// cheapest of three) split into Huffman coded MSBs and raw LSBs.
fn large_symbol_mode1(qbidx: &[i16], bands: i16, s: &mut LargeSymbol) {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    // components 0 range : -256~255
    let mut max_q = MINIMUM_ENERGY_LOWBRATE;
    let mut min_q = MAXIMUM_ENERGY_LOWBRATE;
    for &value in &qbidx[..count] {
        max_q = value.max(max_q);
        min_q = value.min(min_q);
    }

    // Counting bits for transmitting all components using same method
    let mut i: i16 = 0;
    loop {
        if sub(max_q, sub(shl(2, add(i, 1)), 1)) <= 0 && sub(min_q, -shl(2, add(i, 1))) >= 0 {
            break;
        }
        i += 1;
    }
    let basic_shift = i;

    let mut min_bits: i16 = 1000;
    let mut min_bits_pos = basic_shift;
    let tmp = add(basic_shift, 3);
    for offset0 in basic_shift..tmp {
        s.bitsmode1 = add(BITS_DE_8SMODE, BITS_MAX_DEPTH);
        for &value in &qbidx[..count] {
            s.bitsmode1 = add(s.bitsmode1, add(hes_size(shr(value, offset0)), offset0));
        }

        if sub(min_bits, s.bitsmode1) > 0 {
            min_bits_pos = offset0;
            min_bits = s.bitsmode1;
        }
    }

    s.bitsmode1 = min_bits;
    s.lsbdepth1 = min_bits_pos;

    for i in 0..count {
        s.lsb1[i] = qbidx[i] & sub(shl(1, s.lsbdepth1), 1);
        s.tdifidx1[i] = shr(qbidx[i], s.lsbdepth1);
    }
}

/// `large_symbol_enc_fx`: code the energy differences `qbidx` (-256..=255) with the cheaper of the
/// two Huffman schemes, estimating (`flag_pack == 0`, the mode into `h_lc_mode0`) or packing (the
/// mode in `h_lc_mode0`). Returns the bits.
pub fn large_symbol_enc(
    st: &mut EncoderState,
    qbidx: &[i16],
    bands: i16,
    h_lc_mode0: &mut i16,
    flag_pack: i16,
) -> i16 {
    let mut s = LargeSymbol {
        cnt_outlyer0: 0,
        cnt_outlyer: 0,
        pos_outlyer: 0,
        bitsmode0: 0,
        bitsmode1: 0,
        lsbdepth1: 0,
        tdifidx0: [0; BANDS_MAX as usize],
        tdifidx1: [0; BANDS_MAX as usize],
        lsb1: [0; BANDS_MAX as usize],
    };

    if flag_pack == 0 || (sub(flag_pack, 1) == 0 && *h_lc_mode0 == 0) {
        large_symbol_mode0(qbidx, bands, &mut s);
    }

    if flag_pack == 0 || *h_lc_mode0 == 1 {
        large_symbol_mode1(qbidx, bands, &mut s);
    }

    // Preparing lossless coding input
    if flag_pack == 0 {
        // estimating # of bits; Encoding MSB bits
        if sub(s.bitsmode0, s.bitsmode1) < 0 {
            *h_lc_mode0 = 0;
            s.bitsmode0
        } else {
            *h_lc_mode0 = 1;
            s.bitsmode1
        }
    } else if *h_lc_mode0 == 0 {
        large_symbol_pack_mode0(st, qbidx, bands, &s)
    } else {
        large_symbol_pack_mode1(st, bands, &s)
    }
}

/// The packing of mode 0 of `large_symbol_enc_fx`.
fn large_symbol_pack_mode0(
    st: &mut EncoderState,
    qbidx: &[i16],
    bands: i16,
    s: &LargeSymbol,
) -> i16 {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    let pos = s.pos_outlyer;
    let mut bits = BITS_DE_8SMODE;
    push_indice(st, IND_HQ2_DENG_8SMODE, 0, BITS_DE_8SMODE);
    // The energy of an outlier is coded as an offset binary number.
    let absolute = |index: i16| add(qbidx[index.max(0) as usize], ABS_ENG_OFFSET) as u16;
    if s.cnt_outlyer0 == 0 {
        push_indice(st, IND_HQ2_DENG_8SMODE_N0, 0, BITS_DE_8SMODE_N0);
        bits = add(bits, BITS_DE_8SMODE_N0);
        if sub(s.cnt_outlyer, 1) == 0 {
            // 01
            push_indice(st, IND_HQ2_DENG_8SMODE_N1, 1, BITS_DE_8SMODE_N1);
            bits = add(bits, BITS_DE_8SMODE_N1);
            push_indice(st, IND_HQ2_DENG_8SPOS, pos as u16, BITS_DE_8SPOS);
            bits = add(bits, BITS_DE_8SPOS);
            push_indice(st, IND_HQ2_DIFF_ENERGY, absolute(pos), BITS_ABS_ENG);
            bits = add(bits, BITS_ABS_ENG);
        } else {
            // 00
            push_indice(st, IND_HQ2_DENG_8SMODE_N1, 0, BITS_DE_8SMODE_N1);
            bits = add(bits, BITS_DE_8SMODE_N1);
        }

        // The reference counts these into `bitsmode0` and not into the returned `bits`.
        for i in 0..pos.max(0) as usize {
            let index = s.tdifidx0[i];
            push_indice(
                st,
                IND_HQ2_DIFF_ENERGY,
                hes_code(index) as u16,
                hes_size(index),
            );
        }

        for i in (add(pos, 1).max(0) as usize)..count {
            let index = s.tdifidx0[i];
            push_indice(
                st,
                IND_HQ2_DIFF_ENERGY,
                hes_code(index) as u16,
                hes_size(index),
            );
        }
    } else if sub(s.cnt_outlyer0, 1) == 0 {
        push_indice(st, IND_HQ2_DENG_8SMODE_N0, 1, BITS_DE_8SMODE_N0);
        bits = add(bits, BITS_DE_8SMODE_N0);
        if sub(s.cnt_outlyer, 1) == 0 {
            push_indice(st, IND_HQ2_DENG_8SMODE_N1, 1, BITS_DE_8SMODE_N1);
            bits = add(bits, BITS_DE_8SMODE_N1);
            push_indice(st, IND_HQ2_DENG_8SPOS, pos as u16, BITS_DE_8SPOS);
            bits = add(bits, BITS_DE_8SPOS);
            push_indice(st, IND_HQ2_DIFF_ENERGY, absolute(0), BITS_ABS_ENG);
            bits = add(bits, BITS_ABS_ENG);
            push_indice(st, IND_HQ2_DIFF_ENERGY, absolute(pos), BITS_ABS_ENG);
            bits = add(bits, BITS_ABS_ENG);
        } else {
            push_indice(st, IND_HQ2_DENG_8SMODE_N1, 0, BITS_DE_8SMODE_N1);
            bits = add(bits, BITS_DE_8SMODE_N1);
            push_indice(st, IND_HQ2_DIFF_ENERGY, absolute(0), BITS_ABS_ENG);
            bits = add(bits, BITS_ABS_ENG);
        }

        for i in 1..pos.max(0) as usize {
            let index = s.tdifidx0[i];
            push_indice(
                st,
                IND_HQ2_DIFF_ENERGY,
                hes_code(index) as u16,
                hes_size(index),
            );
            bits = add(bits, hes_size(index));
        }

        for i in (pos + 1).max(0) as usize..count {
            let index = s.tdifidx0[i];
            push_indice(
                st,
                IND_HQ2_DIFF_ENERGY,
                hes_code(index) as u16,
                hes_size(index),
            );
            bits = add(bits, hes_size(index));
        }
    }
    bits
}

/// The packing of mode 1 of `large_symbol_enc_fx`.
fn large_symbol_pack_mode1(st: &mut EncoderState, bands: i16, s: &LargeSymbol) -> i16 {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    let mut bits = add(BITS_DE_8SMODE, BITS_MAX_DEPTH);
    push_indice(st, IND_HQ2_DENG_8SMODE, 1, BITS_DE_8SMODE);
    push_indice(st, IND_HQ2_DENG_8SDEPTH, s.lsbdepth1 as u16, BITS_MAX_DEPTH);

    for i in 0..count {
        let index = s.tdifidx1[i];
        push_indice(
            st,
            IND_HQ2_DIFF_ENERGY,
            hes_code(index) as u16,
            hes_size(index),
        );
        bits = add(bits, hes_size(index));
    }

    if s.lsbdepth1 > 0 {
        for i in 0..count {
            push_indice(st, IND_HQ2_DIFF_ENERGY, s.lsb1[i] as u16, s.lsbdepth1);
        }
        bits = add(bits, extract_h(l_shl(l_mult(bands, s.lsbdepth1), 15)));
    }
    bits
}

/// `band_energy_quant_fx`: the log2 energy of each band of `l_t_audio` (Q`SWB_BWE_LR_QBE`) into
/// `l_band_energy`, quantised with the step `l_qint` (Q29) relative to `eref` (Q10), and coded with
/// the cheaper of the large and small symbol codings; `l_band_energy` becomes the quantised
/// energies. Returns the bits written.
pub fn band_energy_quant(
    st: &mut EncoderState,
    l_t_audio: &[i32],
    band_start: &[i16],
    band_end: &[i16],
    l_band_energy: &mut [i32],
    bands: i16,
    l_qint: i32,
    eref: i16,
    is_transient: i16,
) -> i16 {
    let count = bands.clamp(0, BANDS_MAX) as usize;
    let mut bq1 = [0i16; BANDS_MAX as usize];
    let mut bq2 = [0i16; BANDS_MAX as usize];
    let mut bq1_temp = [0i16; BANDS_MAX as usize];
    let mut bq2_temp = [0i16; BANDS_MAX as usize];
    let exp_safe: i16 = 4; // never overflow happen at L_E

    // Calculate the band energies
    for k in 0..count {
        let mut l_tmp = l_deposit_l(1295); // 1295 = sqrt(0.1) (Qs)
        for i in band_start[k]..=band_end[k] {
            l_tmp |= l_abs(l_t_audio[i as usize]);
        }
        let mut exp_norm = norm_l(l_tmp);
        exp_norm = sub(exp_norm, exp_safe); // safe_shift

        let qe = add(shl(sub(add(SWB_BWE_LR_QS, exp_norm), 16), 1), 1);
        // 590   0.018f(Q15 -> QE)
        let mut l_e = l_shl(590, sub(qe, 15));
        for i in band_start[k]..=band_end[k] {
            let temp = round_word(l_shl(l_t_audio[i as usize], exp_norm));
            l_e = l_mac(l_e, temp, temp); // (Qs+exp_norm-16)*2+1
        }

        // band_energy[k] = (float) log2_f (E + 1.0e-1f);
        let exp_norm2 = norm_l(l_e);
        let mut exp = add(
            add(shl(sub(add(SWB_BWE_LR_QS, exp_norm), 16), 1), 1),
            exp_norm2,
        );
        l_e = l_shl(l_e, exp_norm2);
        let frac = log2_norm_lc(l_e);
        exp = sub(30, exp);
        let l_tmp = l_comp(exp, frac);
        l_band_energy[k] = l_shr(l_tmp, 2); // Q16->Qbe(Q14)
    }

    if is_transient != 0 {
        reverse_transient_frame_energies(l_band_energy, bands);
    }

    // Quantize the reference and band energies
    let exp_normd = norm_l(l_qint);
    // Q14-(29+exp_normd-16)+15
    let rev_qint = div_s(0x4000, round_word(l_shl(l_qint, exp_normd)));
    let qrev_qint = sub(14 - (29 - 16) + 15, exp_normd);

    // 16-(10+Qrev_qint+1)
    let bq0 = round_word(l_shl(l_mult(eref, rev_qint), sub(5, qrev_qint)));
    for k in 0..count {
        // bq1[k] = round_f (band_energy[k] / qint);
        let l_tmp = mpy_32_16_1(l_band_energy[k], rev_qint); // Q14+Qrev_qint-15
        bq1[k] = round_word(l_shl(l_tmp, sub(17, qrev_qint))); // 16-(14+Qrev_qint-15)
    }

    if is_transient != 0 {
        bq1_temp[..count].copy_from_slice(&bq1[..count]);

        // Calculate the differential energies
        diffcod_lrmdct(bands, bq0, &mut bq1_temp, &mut bq2_temp, is_transient);
    }

    // Calculate the differential energies
    bq2[0] = sub(bq1[0], bq0);
    for k in 1..count {
        bq2[k] = sub(bq1[k], bq1[k - 1]);
    }

    // Modifying qbidx to be located in the range -256~255
    for value in &mut bq2[..count] {
        if sub(*value, MAXIMUM_ENERGY_LOWBRATE) > 0 {
            *value = MAXIMUM_ENERGY_LOWBRATE;
        }
        if sub(*value, MINIMUM_ENERGY_LOWBRATE) < 0 {
            *value = MINIMUM_ENERGY_LOWBRATE;
        }
    }

    // Get number of bits by Huffman0 coding
    let mut h_lc_mode0: i16 = 0;
    let ebits = large_symbol_enc(st, &bq2, bands, &mut h_lc_mode0, 0);

    // Get number of bits by Huffman coding
    let mut h_lc_mode1: i16 = 0;
    let hbits = if is_transient != 0 {
        small_symbol_enc_tran(st, &bq2_temp, bands, &mut h_lc_mode1, 0, is_transient)
    } else {
        small_symbol_enc(st, &bq2, bands, &mut h_lc_mode1, 0, is_transient)
    };

    // comparing used bits
    let deng_bits;
    if sub(ebits, hbits) < 0 || sub(hbits, -1) == 0 {
        let deng_cmode: i16 = 0;
        push_indice(st, IND_HQ2_DENG_MODE, deng_cmode as u16, BITS_DE_CMODE);
        large_symbol_enc(st, &bq2, bands, &mut h_lc_mode0, 1);
        deng_bits = add(ebits, BITS_DE_CMODE);
    } else {
        // setting energy difference coding mode and storing it
        let deng_cmode: i16 = 1;
        push_indice(st, IND_HQ2_DENG_MODE, deng_cmode as u16, BITS_DE_CMODE);

        deng_bits = add(hbits, BITS_DE_CMODE);

        // packing indice
        if is_transient != 0 {
            bq2[..count].copy_from_slice(&bq2_temp[..count]);
            small_symbol_enc_tran(st, &bq2, bands, &mut h_lc_mode1, 1, is_transient);
        } else {
            small_symbol_enc(st, &bq2, bands, &mut h_lc_mode1, 1, is_transient);
        }
    }

    // Reconstruct quantized spectrum
    bq1[0] = add(bq2[0], bq0);
    for k in 1..count {
        bq1[k] = add(bq2[k], bq1[k - 1]);
    }

    for k in 0..count {
        l_band_energy[k] = mpy_32_16_1(l_qint, bq1[k]); // 29+0-15 -> Qbe(Q14)
    }

    if is_transient != 0 {
        reverse_transient_frame_energies(l_band_energy, bands);
    }

    deng_bits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn small_symbols_outside_the_huffman_range_are_refused() {
        let mut st = fresh();
        let mut mode = 0;
        let qbidx = [200i16, 0, 0, 0];
        assert_eq!(small_symbol_enc(&mut st, &qbidx, 4, &mut mode, 0, 0), -1);
        assert_eq!(
            small_symbol_enc_tran(&mut st, &qbidx, 4, &mut mode, 0, 1),
            -1
        );
        assert_eq!(st.nb_bits_tot, 0);
    }

    #[test]
    fn a_flat_energy_vector_codes_in_mode_0_with_no_outlier() {
        let mut st = fresh();
        let mut mode = 1;
        let qbidx = [1i16, 0, -1, 0, 1, 0];
        let estimate = large_symbol_enc(&mut st, &qbidx, 6, &mut mode, 0);
        let packed = large_symbol_enc(&mut st, &qbidx, 6, &mut mode, 1);
        assert_eq!(mode, 0);
        assert!(estimate > 0 && packed > 0);
        assert!(st.nb_bits_tot > 0);
    }

    #[test]
    fn a_large_first_energy_is_written_as_an_absolute_value() {
        let mut st = fresh();
        let mut mode = 0;
        let qbidx = [60i16, 0, 0, 0];
        large_symbol_enc(&mut st, &qbidx, 4, &mut mode, 0);
        let before = st.nb_bits_tot;
        large_symbol_enc(&mut st, &qbidx, 4, &mut mode, 1);
        // mode 0 with an outlier first energy: mode bits, N0, N1 and the absolute energy
        assert!(st.nb_bits_tot > before);
    }

    #[test]
    fn a_silent_band_energy_quantises_to_the_lowest_level() {
        let mut st = fresh();
        let audio = [0i32; 8];
        let mut energy = [0i32; 2];
        let bits = band_energy_quant(
            &mut st,
            &audio,
            &[0, 4],
            &[3, 7],
            &mut energy,
            2,
            1 << 28,
            0,
            0,
        );
        assert!(bits > 0);
        assert!(energy[0] <= 0);
    }
}
