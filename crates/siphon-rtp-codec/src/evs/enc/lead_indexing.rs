//! RE8 base codebook index of an element of Q2, Q3 or Q4 (TS 26.442 `lib_enc/lead_indexing_fx.c`;
//! TS 26.445 §5.2.3.1.6).

use crate::evs::rom::{IS_FX, SELECT_TABLE22_FX, VALS_A_FX, VALS_Q_FX};
use crate::itu::basic_ops::{abs_s, add, extract_l, l_add, shl, shr, sub};
use crate::itu::stl2009::l_mult0;

/// `select_table22_fx[row][column]`, 0 past the table (the reference indexes it with a position
/// count and a pulse number, both at most 8).
fn select(row: i16, column: i16) -> i16 {
    usize::try_from(row)
        .ok()
        .and_then(|row| SELECT_TABLE22_FX.get(row))
        .and_then(|row_values| row_values.get(usize::try_from(column).unwrap_or(usize::MAX)))
        .copied()
        .unwrap_or(0)
}

/// `re8_compute_base_index_fx`: the base index `i` of the element `x` of Q2, Q3 or Q4 whose
/// absolute leader is `ka`.
pub fn re8_compute_base_index(x: &[i16], ka: i16, i_out: &mut u16) {
    let mut setor_8p = [0_i16; 8];
    let mut setor_8p_temp = [0_i16; 8];

    let ka_index = usize::try_from(ka).unwrap_or(0);
    let a1 = &VALS_A_FX[ka_index];
    let a2 = &VALS_Q_FX[ka_index];

    // the sign process
    let mut sign_8p: i16 = 0;
    let mut m: i16 = 0;
    let mut code_index: i16 = 0;
    let k1 = a2[0];

    if sub(a2[1], 2) == 0 && (a1[0] ^ 1) != 0 && sub(ka, 5) != 0 {
        for (i, &value) in x.iter().take(8).enumerate() {
            if value != 0 {
                sign_8p = shl(sign_8p, 1);
                setor_8p_temp[m as usize] = i as i16;
                m = add(m, 1);
            }

            if value < 0 {
                sign_8p = add(sign_8p, 1);
            }
        }

        code_index = fcb_encode_pos(&setor_8p_temp, 8, m);
        code_index = add(shl(code_index, k1), sign_8p);

        let offset = IS_FX[ka_index];

        *i_out = extract_l(l_add(i32::from(offset), i32::from(code_index))) as u16;
    } else {
        for i in 0..8 {
            setor_8p[i] = abs_s(x[i]);

            if x[i] != 0 {
                sign_8p = shl(sign_8p, 1);
                m = add(m, 1);
            }

            if x[i] < 0 {
                sign_8p = add(sign_8p, 1);
            }
        }

        if sub(k1, m) != 0 {
            sign_8p = shr(sign_8p, 1);
        }

        // code level by level
        let code_level = sub(a2[1], 1);
        let mut code_area: i16 = 8;

        if sub(a2[2], 1) != 0 {
            for &leader_value in a1.iter().take(code_level.max(0) as usize) {
                m = 0;

                for i in 0..code_area.max(0) as usize {
                    if sub(setor_8p[i], leader_value) != 0 {
                        setor_8p_temp[m as usize] = i as i16;
                        // `m <= i`, so this in-place compaction never overwrites an unread value
                        setor_8p[m as usize] = setor_8p[i];
                        m = add(m, 1);
                    }
                }
                code_index = extract_l(l_mult0(code_index, select(m, code_area)));
                code_index = add(code_index, fcb_encode_pos(&setor_8p_temp, code_area, m));
                code_area = m;
            }
        } else {
            for (i, &value) in setor_8p.iter().enumerate().take(code_area.max(0) as usize) {
                if sub(value, a1[1]) == 0 {
                    code_index = add(code_index, i as i16);
                }
            }
        }

        code_index = add(shl(code_index, k1), sign_8p);
        let offset = IS_FX[ka_index];

        *i_out = extract_l(l_add(i32::from(offset), i32::from(code_index))) as u16;
    }
}

/// `fcb_encode_pos_fx`: the base function of the base index, the index of the `pos_num`
/// positions `pos_vector` among `pulse_num`.
fn fcb_encode_pos(pos_vector: &[i16], pulse_num: i16, pos_num: i16) -> i16 {
    let temp = sub(pulse_num, 1);

    let mut code_index = sub(
        select(pos_num, pulse_num),
        select(pos_num, sub(pulse_num, pos_vector[0])),
    );

    let mut j: i16 = 1;

    let iters = sub(pos_num, 1);
    for i in 0..iters.max(0) as usize {
        let temp1 = sub(pos_num, j);

        code_index = add(
            code_index,
            sub(
                select(temp1, sub(temp, pos_vector[i])),
                select(temp1, sub(pulse_num, pos_vector[j as usize])),
            ),
        );

        j = add(j, 1);
    }

    code_index
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_index(x: [i16; 8], ka: i16) -> u16 {
        let mut index = 0xBEEF;
        re8_compute_base_index(&x, ka, &mut index);
        index
    }

    #[test]
    fn the_index_is_the_leader_offset_plus_the_position_and_sign_code() {
        // Known answers of the reference: ka 0 is the all-ones leader (offset 0, a 7-bit sign
        // code), ka 1 the (2, 2, 0, ...) leader (offset 128), ka 4 the (4, 0, ...) leader (offset
        // 240), ka 3 the (3, 1, ...) leader (offset 1376).
        assert_eq!(base_index([1; 8], 0), 0);
        assert_eq!(base_index([-1; 8], 0), 127);
        assert_eq!(base_index([2, 2, 0, 0, 0, 0, 0, 0], 1), 128);
        assert_eq!(base_index([4, 0, 0, 0, 0, 0, 0, 0], 4), 240);
        assert_eq!(base_index([3, 1, 1, 1, 1, 1, 1, 1], 3), 1376);
    }

    #[test]
    fn positions_and_signs_move_the_index_within_the_leader() {
        // The same leader with the non-zero pair in another place or with another sign.
        let first = base_index([2, 2, 0, 0, 0, 0, 0, 0], 1);
        assert_ne!(base_index([2, 0, 2, 0, 0, 0, 0, 0], 1), first);
        assert_ne!(base_index([-2, 2, 0, 0, 0, 0, 0, 0], 1), first);
    }

    #[test]
    fn the_position_code_counts_the_ways_to_place_the_pulses() {
        // fcb_encode_pos: positions {0} among 8 is the first of 8 placements, {7} the last.
        assert_eq!(fcb_encode_pos(&[0], 8, 1), 0);
        assert_eq!(fcb_encode_pos(&[7], 8, 1), 7);
    }
}
