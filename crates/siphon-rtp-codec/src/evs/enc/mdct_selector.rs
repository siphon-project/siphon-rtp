//! TS 26.442 `lib_enc/mdct_selector.c`: MODE1 / MODE2 MDCT selector (reset).

use crate::evs::enc::state::EncoderState;

/// `MDCT_selector_reset`: forget the high-energy and sparseness history.
pub fn mdct_selector_reset(st: &mut EncoderState) {
    st.prev_hi_ener = 0;
    st.prev_hi_sparse = -1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_the_history() {
        let mut st = Box::new(EncoderState::zeroed());
        st.prev_hi_ener = 5;
        st.prev_hi_sparse = 5;
        mdct_selector_reset(&mut st);
        assert_eq!((st.prev_hi_ener, st.prev_hi_sparse), (0, -1));
    }
}
