#!/usr/bin/env bash
# Build the out-of-tree EVS oracles from the reference sources fetch.sh installed:
#   build/EVS_dec, build/EVS_cod   the TS 26.442 reference codec, to reproduce the vectors and probe
#   build/basop_oracle             the basic-operator oracle tests/evs_basop_oracle.rs replays
#   build/libevsref.a              the reference decoder and shared code without main
#   build/libevsenc.a              the reference encoder (lib_enc without encoder.c, which holds main)
#   build/fn_<module>              function-level oracles from oracle/fn/<module>.c
#
# `build.sh fn` rebuilds only the function-level oracles against an existing libevsref.a.
# `build.sh enc` rebuilds only libevsenc.a and the harnesses.
#
# Everything is compiled with -fwrapv. The reference relies on signed overflow wrapping (L_add_c,
# L_lshl, ...), which C leaves undefined; without the flag gcc may optimise those checks away and
# the build stops reproducing the vectors. See README.md.
set -euo pipefail

evs_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="${evs_dir}/c-code"
build_dir="${evs_dir}/build"

if [[ ! -d "${source_dir}/lib_com" ]]; then
  echo "no reference sources in ${source_dir}; run fetch.sh first" >&2
  exit 1
fi
mkdir -p "${build_dir}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# The encoder library: every lib_enc source but encoder.c (main), so a harness can run the
# reference encoder's own functions (it links lib_com's from libevsref.a).
build_encoder_library() {
  local objects="${work}/objects_enc"
  mkdir -p "${objects}"
  for file in "${source_dir}"/lib_enc/*.c; do
    [[ "$(basename "${file}")" == "encoder.c" ]] && continue
    echo "gcc -c -g -O1 -fwrapv -w -DRELEASE -I${source_dir}/basic_op -I${source_dir}/basic_math \
      -I${source_dir}/lib_com -I${source_dir}/lib_dec -I${source_dir}/lib_enc \
      -o ${objects}/$(basename "${file}" .c).o ${file}"
  done | xargs -P "$(nproc)" -I{} sh -c '{}'
  rm -f "${build_dir}/libevsenc.a"
  ar rcs "${build_dir}/libevsenc.a" "${objects}"/*.o
}

build_harnesses() {
  local enc_library=()
  [[ -f "${build_dir}/libevsenc.a" ]] && enc_library=("${build_dir}/libevsenc.a")
  # Link-time hooks for the encoder lockstep driver, built from the reference's own prototypes.
  python3 -I "${evs_dir}/oracle/gen/lockstep_wrappers.py" "${source_dir}" "${build_dir}/enc_lockstep_wrappers.h"
  for harness in "${evs_dir}"/oracle/fn/*.c; do
    [[ -e "${harness}" ]] || continue
    module="$(basename "${harness}" .c)"
    # A harness may ask for extra link flags in a leading `/* build-flags: ... */` line.
    local extra
    extra="$(sed -n 's#^/\* build-flags: \(.*\) \*/$#\1#p' "${harness}")"
    # shellcheck disable=SC2086
    gcc -O1 -g -fwrapv -w -DRELEASE -I"${evs_dir}/oracle/fn" -I"${build_dir}" ${extra} \
      -I"${source_dir}/basic_op" -I"${source_dir}/basic_math" -I"${source_dir}/lib_com" \
      -I"${source_dir}/lib_dec" -I"${source_dir}/lib_enc" \
      -o "${build_dir}/fn_${module}" "${harness}" "${enc_library[@]}" "${build_dir}/libevsref.a" -lm
  done
}

if [[ "${1:-}" == "enc" ]]; then
  [[ -f "${build_dir}/libevsref.a" ]] || { echo "no libevsref.a; run build.sh without arguments first" >&2; exit 1; }
  build_encoder_library
  build_harnesses
  echo "built: $(ls "${build_dir}" | tr '\n' ' ')"
  exit 0
fi

if [[ "${1:-}" == "fn" ]]; then
  [[ -f "${build_dir}/libevsref.a" ]] || { echo "no libevsref.a; run build.sh without arguments first" >&2; exit 1; }
  build_harnesses
  echo "built: $(ls "${build_dir}" | tr '\n' ' ')"
  exit 0
fi

echo "building the reference codec"
cp -r "${source_dir}/." "${work}/"
make -C "${work}" -j"$(nproc)" RELEASE=1 DEBUG=0 CC="gcc -fwrapv" > "${work}/build.log" 2>&1 \
  || { tail -20 "${work}/build.log" >&2; exit 1; }
cp "${work}/EVS_dec" "${work}/EVS_cod" "${build_dir}/"

echo "building the basic-operator oracle"
gcc -O2 -fwrapv -w \
  -I"${source_dir}/basic_op" -I"${source_dir}/basic_math" -I"${source_dir}/lib_com" \
  -o "${build_dir}/basop_oracle" \
  "${evs_dir}/oracle/basop_oracle.c" \
  "${source_dir}/basic_op/basop32.c" "${source_dir}/basic_op/enh1632.c" \
  "${source_dir}/basic_op/enhUL32.c" "${source_dir}/basic_op/enh40.c" "${evs_dir}/oracle/basop40_wrappers.c" \
  "${source_dir}/basic_op/control.c" "${source_dir}/basic_op/count.c" \
  "${source_dir}/basic_math/oper_32b.c" "${source_dir}/basic_math/math_32.c" \
  "${source_dir}/basic_math/log2.c" "${source_dir}/basic_math/rom_basic_math.c" \
  "${source_dir}/lib_com/basop_mpy.c"

echo "building libevsref.a (the reference decoder and shared code, without main)"
objects="${work}/objects"
mkdir -p "${objects}"
for file in "${source_dir}"/lib_com/*.c "${source_dir}"/lib_dec/*.c "${source_dir}"/basic_op/*.c \
  "${source_dir}"/basic_math/*.c; do
  [[ "$(basename "${file}")" == "decoder.c" ]] && continue
  echo "gcc -c -g -O1 -fwrapv -w -DRELEASE -I${source_dir}/basic_op -I${source_dir}/basic_math \
    -I${source_dir}/lib_com -I${source_dir}/lib_dec -I${source_dir}/lib_enc \
    -o ${objects}/$(basename "${file}" .c).o ${file}"
done | xargs -P "$(nproc)" -I{} sh -c '{}'
rm -f "${build_dir}/libevsref.a"
ar rcs "${build_dir}/libevsref.a" "${objects}"/*.o

echo "building libevsenc.a (the reference encoder, without main)"
build_encoder_library

build_harnesses

echo "built: $(ls "${build_dir}" | tr '\n' ' ')"
