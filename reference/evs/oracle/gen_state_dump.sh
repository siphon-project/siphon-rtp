#!/usr/bin/env bash
# Regenerate the whole-state dump used by the state-level oracles (usage: gen_state_dump.sh [dec|enc]):
#   dec: reference/evs/oracle/fn/init_dec.c                  C side (rd_dump_* / rd_fill_* spliced in)
#        crates/siphon-rtp-codec/tests/evs_fn_oracle/state_dump.rs   Rust side (dump / fill / load)
#   enc: reference/evs/oracle/fn/enc_state_dump.h            C side, included by the encoder oracles
#        crates/siphon-rtp-codec/tests/evs_fn_oracle/enc_state_dump.rs
#
# One gdb walk of the state (gen/state_dump_export.py, field naming as state_export.py) emits both
# sides, so they cannot drift. Rerun whenever gen_state.sh changes the generated state.
set -euo pipefail

evs_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="${evs_dir}/c-code"
crate_dir="${evs_dir}/../../crates/siphon-rtp-codec"
gen="${evs_dir}/oracle/gen"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

mode="${1:-dec}"
case "${mode}" in
  dec) root=Decoder_State_fx; init_source=lib_dec/init_dec_fx.c ;;
  enc) root=Encoder_State_fx; init_source=lib_enc/init_enc_fx.c ;;
  *) echo "usage: gen_state_dump.sh [dec|enc]" >&2; exit 2 ;;
esac
gcc -c -g -O0 -w -fno-eliminate-unused-debug-types -DRELEASE -I"${source_dir}/basic_op" -I"${source_dir}/basic_math" \
  -I"${source_dir}/lib_com" -I"${source_dir}/lib_dec" -I"${source_dir}/lib_enc" -o "${work}/init.o" "${source_dir}/${init_source}"
grep -o '^pub struct [A-Za-z0-9_]*' "${crate_dir}/src/evs/rom/types.rs" | awk '{print $3}' > "${work}/rom_types.txt"
STATE_DUMP_ROOT="${root}" STATE_DUMP_C_OUT="${work}/dump.c" STATE_DUMP_RUST_OUT="${work}/dump.rs" \
  STATE_DUMP_ROM_TYPES="${work}/rom_types.txt" gdb -batch -nx -x "${gen}/state_dump_export.py" "${work}/init.o"
# Splice the shared runtime into a head file at its @@RUNTIME@@ marker.
with_runtime() {
  python3 -I -c 'import sys; print(open(sys.argv[1]).read().replace("@@RUNTIME@@\n", open(sys.argv[2]).read()), end="")' "$1" "${gen}/state_dump_runtime.c"
}
if [[ "${mode}" == dec ]]; then
  { with_runtime "${gen}/init_dec_head.c"; cat "${work}/dump.c" "${gen}/init_dec_tail.c"; } > "${evs_dir}/oracle/fn/init_dec.c"
  cat "${gen}/state_dump_head.rs" "${work}/dump.rs" > "${crate_dir}/tests/evs_fn_oracle/state_dump.rs"
  rustfmt --edition 2021 "${crate_dir}/tests/evs_fn_oracle/state_dump.rs"
  echo "wrote fn/init_dec.c and tests/evs_fn_oracle/state_dump.rs"
else
  { with_runtime "${gen}/enc_state_dump_head.h"; cat "${work}/dump.c" "${gen}/enc_state_dump_tail.h"; } > "${evs_dir}/oracle/fn/enc_state_dump.h"
  sed -e 's/DecoderState/EncoderState/g' -e 's/visit_decoder_state/visit_encoder_state/g' \
    -e 's/evs::dec::state/evs::enc::state/g' -e 's/decoder state/encoder state/g' -e 's/Decoder_State_fx/Encoder_State_fx/g' \
    -e 's#fn/init_dec.c#fn/enc_state_dump.h#g' \
    "${gen}/state_dump_head.rs" > "${work}/head.rs"
  cat "${work}/head.rs" "${gen}/enc_state_dump_extra.rs" "${work}/dump.rs" > "${crate_dir}/tests/evs_fn_oracle/enc_state_dump.rs"
  rustfmt --edition 2021 "${crate_dir}/tests/evs_fn_oracle/enc_state_dump.rs"
  echo "wrote fn/enc_state_dump.h and tests/evs_fn_oracle/enc_state_dump.rs"
fi
