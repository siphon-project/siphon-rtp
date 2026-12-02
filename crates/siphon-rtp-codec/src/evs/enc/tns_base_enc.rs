//! TS 26.442 `lib_enc/tns_base_enc.c`: the encoder side of the temporal noise shaping (TS 26.445
//! §5.3.3.2.2): the detection of the TNS filters from the spectrum (`DetectTnsFilt`, with the
//! reflection coefficient quantiser `Parcor2Index`), the mapping of the filters onto the stream
//! (`EncodeTnsData`) and its writing into the bit stream (`WriteTnsData`).
//!
//! `Overflow` / `Carry`: nothing here reads them (the reference switches the saturation warning
//! off around the two values it compares against a threshold).

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    INDEX_SHIFT, PRED_GAIN_E, TNS_COEF_RES, TNS_MAX_FILTER_ORDER, TNS_MAX_NUM_OF_FILTERS,
};
use crate::evs::com::basop_util::{divide3232, get_scale_factor32, imult1616, norm32_norm};
use crate::evs::com::lpc_tools::e_lpc_schur;
use crate::evs::com::parameter_bitmaping::{
    get_parameters, write_to_bitstream, ParamSource, TNSENABLEDSWBTCX10BITMAP,
    TNSENABLEDSWBTCX20BITMAP, TNSENABLEDWBTCX20BITMAP,
};
use crate::evs::com::tns_base::{
    clear_tns_filter_coefficients, reset_tns_data, STnsData, STnsFilter, TNS_NO_ERROR,
};
use crate::evs::dec::state::STnsConfig;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{TNSACFWINDOW, TNSCOEFF4};
use crate::itu::basic_ops::{
    add, div_s, l_add, l_deposit_l, l_shl, l_shr, l_sub, mult, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mac0;

/// `MAX_SUBDIVISIONS`: the most parts a filter's spectrum is divided into.
const MAX_SUBDIVISIONS: usize = 3;

/// `GetFilterParameters`: derive the filter from the autocorrelation `rxx` (order `max_order`):
/// the reflection coefficients by the Le Roux-Gueguen recursion, quantised to the indices of
/// `p_tns_filter`, the order reduced by the trailing zeros, the prediction gain and the average
/// squared coefficient.
fn get_filter_parameters(rxx: &mut [i32], max_order: i16, p_tns_filter: &mut STnsFilter) {
    let mut par_coeff = [0i16; TNS_MAX_FILTER_ORDER as usize];
    let mut eps_p = [0i32; TNS_MAX_FILTER_ORDER as usize + 1];
    // TNS_COEF_RES == 4
    let values = &TNSCOEFF4;

    // compute TNS filter in lattice (ParCor) form with LeRoux-Gueguen algorithm
    let l_tmp = e_lpc_schur(rxx, &mut par_coeff, &mut eps_p, max_order);

    // Allow saturation, this value is compared against a threshold.
    p_tns_filter.prediction_gain = divide3232(l_shr(eps_p[0], PRED_GAIN_E), l_tmp);

    // non-linear quantization of TNS lattice coefficients with given resolution
    parcor2_index(&par_coeff, &mut p_tns_filter.coef_index, max_order);

    // reduce filter order by truncating trailing zeros
    let mut i = sub(max_order, 1);
    while i >= 0 && p_tns_filter.coef_index[i as usize] == 0 {
        i = sub(i, 1);
    }
    p_tns_filter.order = add(i, 1);

    // compute avg(coef*coef)
    let mut l_tmp = l_deposit_l(0);
    let mut i = p_tns_filter.order - 1;
    while i >= 0 {
        let value = shr(
            values[(p_tns_filter.coef_index[i as usize] + INDEX_SHIFT) as usize],
            1,
        );
        l_tmp = l_mac0(l_tmp, value, value);
        i -= 1;
    }
    p_tns_filter.avg_sqr_coef = round_word(l_tmp);
}

/// `Parcor2Index`: quantise `order` reflection coefficients (Q15) to the indices of the
/// coefficient table (`TNS_COEF_RES` bits), by the mid-points of its values.
fn parcor2_index(par_coeff: &[i16], index: &mut [i16], order: i16) {
    let n_values: i16 = 1 << TNS_COEF_RES;
    // TNS_COEF_RES == 4
    let values = &TNSCOEFF4;

    for i in 0..order.max(0) as usize {
        let mut i_index: i16 = 1;
        let x = par_coeff[i];

        // parCoeff is in the range of -1.0 ... 1.0 by definition
        while i_index < n_values
            && x > add(
                shr(values[(i_index - 1) as usize], 1),
                shr(values[i_index as usize], 1),
            )
        {
            i_index = add(i_index, 1);
        }

        index[i] = sub(i_index, 1 + INDEX_SHIFT);
    }
}

/// The part `[i_start_line, i_end_line)` of a filter's spectrum (`idx0` its first line, `length`
/// its length) that subdivision `i_subdivisions` of `n_subdivisions` covers.
fn subdivision(idx0: i16, length: i16, i_subdivisions: i16, n_subdivisions: i16) -> (i16, i16) {
    // iStartLine = idx0 + (idx1-idx0)*iSubdivisions/nSubdivisions;
    // iEndLine = idx0 + (idx1-idx0)*(iSubdivisions+1)/nSubdivisions;
    let mut i_start_line = imult1616(length, i_subdivisions);
    let mut i_end_line = add(i_start_line, length);
    if sub(n_subdivisions, 3) == 0 {
        i_start_line = mult(i_start_line, 0x2AAB);
    }
    i_start_line = add(i_start_line, idx0);
    if sub(n_subdivisions, 3) == 0 {
        i_end_line = mult(i_end_line, 0x2AAB);
    }
    i_end_line = add(i_end_line, idx0);
    (i_start_line, i_end_line)
}

/// `DetectTnsFilt`: analyse `spectrum` for the filters of `tns_config` and fill `tns_data` (reset
/// first): each filter's spectrum part is divided in `nSubdivisions`, a part that is too quiet
/// rules the filter out, otherwise the filter is derived from the normalised autocorrelation of
/// the parts; a filter is kept when its prediction gain or average squared coefficient passes
/// its threshold, a weaker one below a kept filter is sent as order 1 with a zero coefficient.
/// `prediction_gain` (`NULL` as `None`; the reference asserts a single filter) receives the first
/// filter's prediction gain. Returns whether any filter is on.
#[must_use]
pub fn detect_tns_filt(
    tns_config: &STnsConfig,
    spectrum: &[i32],
    tns_data: &mut STnsData,
    prediction_gain: Option<&mut i16>,
) -> i16 {
    let mut facs = [[0i16; MAX_SUBDIVISIONS]; TNS_MAX_NUM_OF_FILTERS as usize];
    let mut facs_e = [[0i16; MAX_SUBDIVISIONS]; TNS_MAX_NUM_OF_FILTERS as usize];
    let mut shifts = [[0i16; MAX_SUBDIVISIONS]; TNS_MAX_NUM_OF_FILTERS as usize];

    reset_tns_data(tns_data);

    if tns_config.max_order <= 0 {
        return 0;
    }

    // Calculate norms for each spectrum part
    for i_filter in 0..tns_config.n_max_filters.max(0) as usize {
        let idx0 = tns_config.i_filter_borders[i_filter + 1];
        let idx1 = tns_config.i_filter_borders[i_filter];
        let n_subdivisions = tns_config.p_tns_parameters[i_filter].n_subdivisions;

        for i_subdivisions in 0..n_subdivisions.max(0) {
            let (i_start_line, i_end_line) =
                subdivision(idx0, sub(idx1, idx0), i_subdivisions, n_subdivisions);
            let band = &spectrum[i_start_line.max(0) as usize..];
            let length = sub(i_end_line, i_start_line);
            let sub_index = i_subdivisions as usize;

            let headroom = get_scale_factor32(band, length);

            // Calculate norm of spectrum band
            let mut shift = 0i16;
            let mut l_tmp = norm32_norm(band, headroom, length, &mut shift);

            // Check threshold HLM_MIN_NRG
            let tmp32 = l_sub(
                l_shl(l_tmp, 31.min(sub(shift, 24 - 31 * 2))),
                3277, /* HLM_MIN_NRG Q7 */
            );

            // get pre-shift for autocorrelation
            let mut tmp = sub(shift, norm_l(l_tmp)); // exponent for normalized L_tmp
            tmp = shr(sub(1, tmp), 1); // pre-shift to apply before autocorrelation
            shifts[i_filter][sub_index] = tmp.min(headroom);

            // calc normalization factor
            facs[i_filter][sub_index] = 0;
            facs_e[i_filter][sub_index] = 0;
            if tmp32 > 0 {
                facs[i_filter][sub_index] = 0x7FFF;
            }
            if tmp32 > 0 && sub(n_subdivisions, 1) > 0 {
                facs_e[i_filter][sub_index] = shl(sub(tmp, shifts[i_filter][sub_index]), 1);

                tmp = sub(1, shl(tmp, 1)); // exponent of autocorrelation
                l_tmp = l_shl(l_tmp, sub(shift, tmp)); // shift L_tmp to that exponent

                // calc factor (with 2 bits headroom for sum of 3 subdivisions)
                facs[i_filter][sub_index] = div_s(0x2000, round_word(l_tmp)); // L_tmp is >= 0x2000000
            }
        }
    }

    // Calculate normalized autocorrelation for spectrum subdivision and get TNS filter
    // parameters based on it
    for i_filter in 0..tns_config.n_max_filters.max(0) as usize {
        let mut rxx = [0i32; TNS_MAX_FILTER_ORDER as usize + 1];
        let mut tmpbuf = [0i16; 325];

        let idx0 = tns_config.i_filter_borders[i_filter + 1];
        let idx1 = tns_config.i_filter_borders[i_filter];
        let spectrum_length = sub(idx1, idx0);
        let n_subdivisions = tns_config.p_tns_parameters[i_filter].n_subdivisions;

        let mut i_subdivisions: i16 = 0;
        while i_subdivisions < n_subdivisions {
            let sub_index = i_subdivisions as usize;
            if facs[i_filter][sub_index] == 0 {
                break;
            }

            let (i_start_line, i_end_line) =
                subdivision(idx0, spectrum_length, i_subdivisions, n_subdivisions);

            let shift = shifts[i_filter][sub_index];
            let mut window = TNSACFWINDOW.iter();

            let n = sub(i_end_line, i_start_line);
            // the reference asserts n < the size of tmpbuf
            for i in 0..n.max(0) as usize {
                tmpbuf[i] = round_word(l_shl(spectrum[i_start_line as usize + i], shift));
            }

            for lag in 0..=tns_config.max_order {
                let n = sub(sub(i_end_line, lag), i_start_line);

                let mut l_tmp = l_deposit_l(0);
                for i in 0..n.max(0) as usize {
                    l_tmp = l_mac0(l_tmp, tmpbuf[i], tmpbuf[i + lag as usize]);
                }

                if lag != 0 {
                    l_tmp = mpy_32_16_1(l_tmp, window.next().copied().unwrap_or(0));
                }
                l_tmp = mpy_32_16_1(l_tmp, facs[i_filter][sub_index]);
                l_tmp = l_shl(l_tmp, facs_e[i_filter][sub_index]);

                rxx[lag as usize] = l_add(rxx[lag as usize], l_tmp);
            }

            i_subdivisions += 1;
        }

        if sub(i_subdivisions, n_subdivisions) == 0 {
            // meaning there is no subdivision with low energy
            let p_filter = &mut tns_data.filter[i_filter];
            p_filter.spectrum_length = spectrum_length;

            // Limit the maximum order to spectrum length/4
            get_filter_parameters(
                &mut rxx,
                tns_config.max_order.min(shr(p_filter.spectrum_length, 2)),
                p_filter,
            );
        }
    }

    if let Some(prediction_gain) = prediction_gain {
        // the reference asserts nMaxFilters == 1
        *prediction_gain = tns_data.filter[0].prediction_gain;
    }

    // We check the filter's decisions in the opposite direction
    let mut i_filter = sub(tns_config.n_max_filters, 1);
    while i_filter >= 0 {
        let p_tns_parameters = &tns_config.p_tns_parameters[i_filter as usize];
        let p_filter = &mut tns_data.filter[i_filter as usize];

        if sub(
            p_filter.prediction_gain,
            p_tns_parameters.min_prediction_gain,
        ) > 0
            || sub(p_filter.avg_sqr_coef, p_tns_parameters.min_avg_sqr_coef) > 0
        {
            tns_data.n_filters = add(tns_data.n_filters, 1);
        } else if tns_data.n_filters > 0 {
            // If a previous filter is turned on
            // Since TNS filter of order 0 is not allowed we haved to signal in the stream filter
            // of order 1 with the 0th coefficient equal to 0
            clear_tns_filter_coefficients(p_filter);
            p_filter.order = 1;
            tns_data.n_filters = add(tns_data.n_filters, 1);
        } else {
            clear_tns_filter_coefficients(p_filter);
        }
        i_filter = sub(i_filter, 1);
    }

    i16::from(tns_data.n_filters > 0)
}

/// `EncodeTnsData`: map the filters of `tns_data` onto the stream `stream` (the values the bit
/// stream carries); `*n_size` is the number of values and `*n_bits` the bits they take. The map is
/// the one of the configuration: two filters with a 10 ms or a 20 ms SWB/FB layout, or the single
/// WB filter. Returns the reference's `TNS_NO_ERROR`.
pub fn encode_tns_data(
    tns_config: &STnsConfig,
    tns_data: &STnsData,
    stream: &mut [i16],
    n_size: &mut i16,
    n_bits: &mut i16,
) -> i16 {
    *n_size = 0;
    *n_bits = 0;
    let mut at: usize = 0;
    let parameter = ParamSource::Data(std::slice::from_ref(tns_data));

    if sub(tns_config.n_max_filters, 1) > 0 {
        if sub(tns_config.i_filter_borders[0], 512) < 0 {
            get_parameters(
                &TNSENABLEDSWBTCX10BITMAP,
                1,
                parameter,
                stream,
                &mut at,
                n_size,
                n_bits,
            );
        } else {
            get_parameters(
                &TNSENABLEDSWBTCX20BITMAP,
                1,
                parameter,
                stream,
                &mut at,
                n_size,
                n_bits,
            );
        }
    } else {
        get_parameters(
            &TNSENABLEDWBTCX20BITMAP,
            1,
            parameter,
            stream,
            &mut at,
            n_size,
            n_bits,
        );
    }

    TNS_NO_ERROR
}

/// `WriteTnsData`: write the TNS values `stream` (as [`encode_tns_data`] made them) into the
/// indice list of `st`, in the layout of the configuration; `*n_size` counts the values and
/// `*n_bits` the bits written. Returns the reference's `TNS_NO_ERROR`.
pub fn write_tns_data(
    tns_config: &STnsConfig,
    stream: &[i16],
    n_size: &mut i16,
    st: &mut EncoderState,
    n_bits: &mut i16,
) -> i16 {
    let mut at: usize = 0;

    if sub(tns_config.n_max_filters, 1) > 0 {
        if sub(tns_config.i_filter_borders[0], 512) < 0 {
            write_to_bitstream(
                &TNSENABLEDSWBTCX10BITMAP,
                1,
                stream,
                &mut at,
                n_size,
                st,
                n_bits,
            );
        } else {
            write_to_bitstream(
                &TNSENABLEDSWBTCX20BITMAP,
                1,
                stream,
                &mut at,
                n_size,
                st,
                n_bits,
            );
        }
    } else {
        write_to_bitstream(
            &TNSENABLEDWBTCX20BITMAP,
            1,
            stream,
            &mut at,
            n_size,
            st,
            n_bits,
        );
    }

    TNS_NO_ERROR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parcor2_index_maps_zero_to_the_centre_index() {
        let mut index = [7i16; 4];
        parcor2_index(&[0, 0, 0, 0], &mut index, 4);
        assert_eq!(index, [0; 4]);
    }

    #[test]
    fn parcor2_index_is_monotonic_and_odd_symmetric_at_the_extremes() {
        let mut index = [0i16; 2];
        parcor2_index(&[32767, -32768], &mut index, 2);
        assert_eq!(index[0], 7);
        assert_eq!(index[1], -8);
    }

    #[test]
    fn a_silent_spectrum_has_no_filter() {
        let mut config = STnsConfig::zeroed();
        config.max_order = 8;
        config.n_max_filters = 0;
        let mut data = STnsData::zeroed();
        data.n_filters = 3;
        assert_eq!(detect_tns_filt(&config, &[0; 8], &mut data, None), 0);
        assert_eq!(data.n_filters, 0);
        assert_eq!(data.filter[0].prediction_gain, 128);
    }

    #[test]
    fn no_filters_encode_to_a_single_disabled_flag() {
        let mut config = STnsConfig::zeroed();
        config.n_max_filters = 2;
        config.i_filter_borders[0] = 640;
        let data = STnsData::zeroed();
        let mut stream = [9i16; 4];
        let (mut size, mut bits) = (0, 0);
        assert_eq!(
            encode_tns_data(&config, &data, &mut stream, &mut size, &mut bits),
            TNS_NO_ERROR
        );
        assert_eq!((size, bits, stream[0]), (1, 1, 0));
    }

    #[test]
    fn write_tns_data_counts_what_encode_tns_data_counted() {
        let mut config = STnsConfig::zeroed();
        config.n_max_filters = 1;
        config.i_filter_borders[0] = 200;
        let mut data = STnsData::zeroed();
        data.n_filters = 1;
        data.filter[0].order = 2;
        data.filter[0].coef_index[..2].copy_from_slice(&[3, -2]);
        let mut stream = [0i16; 8];
        let (mut size, mut bits) = (0, 0);
        encode_tns_data(&config, &data, &mut stream, &mut size, &mut bits);

        let mut st = Box::new(EncoderState::zeroed());
        let (mut written_size, mut written_bits) = (0, 0);
        write_tns_data(
            &config,
            &stream,
            &mut written_size,
            &mut st,
            &mut written_bits,
        );
        assert_eq!((written_size, written_bits), (size, bits));
        assert_eq!(st.nb_bits_tot, bits);
        assert_eq!(st.next_ind, size);
    }
}
