#!/usr/bin/env bash
# KIFA reproduction script.
#
# Builds and runs the 20 key-recovery attacks across BAKSHEESH, DEFAULT,
# GIFT-128, and GIFT-64.  Per-attack outputs (result.txt and
# optimal_order_analysis.txt) are written next to each binary during a run,
# then moved to <cipher>/Results/reproduce/<run-id>/<attack>/ so code dirs stay clean.
#
# Usage:
#   ./reproduce.sh                                 # all 20 attacks (paper num_str)
#   ./reproduce.sh --quick                         # small num_str -- verifies build + binary
#                                                  # output format; 1 to 10 min, depending
#                                                  # on the seed and the machine
#   ./reproduce.sh --cipher BAKSHEESH              # restrict to one cipher
#   ./reproduce.sh --attack 7round_attack_difa_rent_nibble_fault    # restrict to one attack name
#   ./reproduce.sh --seed 42                       # fixed PRNG seed (reproducible); without it
#                                                  # the seed is derived from the clock and PID
#   ./reproduce.sh --jobs 4                        # build in parallel
#   ./reproduce.sh --no-run                        # build only, do not execute
#   ./reproduce.sh --surviving-analysis            # also run the effective-mask and
#                                                  # surviving-keyspace tools for
#                                                  # BAKSHEESH/GIFT-128/GIFT-64, the
#                                                  # GIFT-64 byte-fault check and the
#                                                  # DEFAULT property and fault-position
#                                                  # checks (--cipher restricts these too)
#
# Environment overrides:
#   CC=clang ./reproduce.sh             # use a different compiler (default: gcc)
#   GIFT_SKIP_STAGE34=1 ./reproduce.sh  # skip GIFT-64 Stage 3+4 (Phase 2);
#                                       # report Combine-A (Phase 1) only.
#                                       # Default: run full Stage 1-4.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-gcc}"
CFLAGS="${CFLAGS:--O2 -Wall -Wno-unused-result -Wno-misleading-indentation}"
LDFLAGS="${LDFLAGS:--lm}"
JOBS=1
NO_RUN=0
ONLY_CIPHER=""
ONLY_ATTACK=""
SEED=""
SURVIVING_ANALYSIS=0
QUICK=0

# Run GIFT-64 Stage 3+4 (Phase 2) by default so mk_keyspace reports the full
# Combine-A x Combine-B count (for the two 7R byte attacks, the 2^32 count at
# which they bottom out is set in Combine-B: all 256 K_24 candidates per group).
export GIFT_SKIP_STAGE34="${GIFT_SKIP_STAGE34:-0}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-run)  NO_RUN=1 ;;
        --quick)   QUICK=1 ;;
        --surviving-analysis) SURVIVING_ANALYSIS=1 ;;
        --cipher)  ONLY_CIPHER="$2"; shift ;;
        --attack)  ONLY_ATTACK="$2"; shift ;;
        --seed)    SEED="$2"; shift ;;
        --jobs)    JOBS="$2"; shift ;;
        -h|--help)
            sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

# Default seed: the clock plus this shell's PID.  The PID alone would be 1 on
# every `docker run --rm kifa ./reproduce.sh`, where the script is process 1.
if [[ -z "$SEED" ]]; then
    SEED=$(( ( $(date +%s) + $$ ) % 1000000 ))
fi

# (cipher, attack-dir, source-file, default_num_str, quick_num_str)
# default_num_str matches the paper trial; quick_num_str is the smallest
# value that exercises the full attack pipeline without blowing up the
# Stage-2 cross-group search.  The two GIFT-64 two-fault-set attacks take two
# counts, written NS1:NS2 (first set at X_21, second at X_19); run_one passes
# them as two arguments.
ATTACKS=(
    "BAKSHEESH 7round_attack_difa_rent_nibble_fault BAKSHEESH_7round_attack_difa_rent_nibble_fault.c 10  4"
    "BAKSHEESH 8round_attack_kifa_byte_fault      BAKSHEESH_8round_attack_kifa_byte_fault.c      8  4"
    "BAKSHEESH 8round_attack_kifa_random_position_byte_fault BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c 6  6"
    "DEFAULT   8round_attack_difa_rent_nibble_fault DEFAULT_8round_attack_difa_rent_nibble_fault.c   10  4"
    "DEFAULT   8round_attack_kifa_nibble_fault    DEFAULT_8round_attack_kifa_nibble_fault.c       8  4"
    "DEFAULT   9round_attack_kifa_nibble_fault    DEFAULT_9round_attack_kifa_nibble_fault.c      16  8"
    "DEFAULT   9round_attack_kifa_nibble_fault_simple_ks DEFAULT_9round_attack_kifa_nibble_fault_simple_ks.c 28 12"
    "DEFAULT   10round_attack_kifa_byte_fault     DEFAULT_10round_attack_kifa_byte_fault.c       12  6"
    "DEFAULT   10round_attack_kifa_byte_fault_simple_ks DEFAULT_10round_attack_kifa_byte_fault_simple_ks.c 6  5"
    "DEFAULT   9round_attack_kifa_random_position_nibble_fault DEFAULT_9round_attack_kifa_random_position_nibble_fault.c 16 12"
    "DEFAULT   9round_attack_kifa_random_position_nibble_fault_simple_ks DEFAULT_9round_attack_kifa_random_position_nibble_fault_simple_ks.c 20 12"
    "DEFAULT   10round_attack_kifa_random_position_byte_fault DEFAULT_10round_attack_kifa_random_position_byte_fault.c 12  8"
    "DEFAULT   10round_attack_kifa_random_position_byte_fault_simple_ks DEFAULT_10round_attack_kifa_random_position_byte_fault_simple_ks.c 8  5"
    "GIFT128   7round_attack_kifa_nibble_fault    GIFT128_7round_attack_kifa_nibble_fault.c      20  5"
    "GIFT128   8round_attack_kifa_byte_fault      GIFT128_8round_attack_kifa_byte_fault.c        10 10"
    "GIFT64    6round_attack_kifa_nibble_fault    GIFT64_6round_attack_kifa_nibble_fault.c      128 16"
    "GIFT64    7round_attack_kifa_byte_fault      GIFT64_7round_attack_kifa_byte_fault.c         64  4"
    "GIFT64    7round_attack_kifa_random_position_byte_fault GIFT64_7round_attack_kifa_random_position_byte_fault.c 64  4"
    "GIFT64    7round_attack_kifa_byte_fault_two_sets GIFT64_7round_attack_kifa_byte_fault_two_sets.c 64:16 4:4"
    "GIFT64    7round_attack_kifa_random_position_byte_fault_two_sets GIFT64_7round_attack_kifa_random_position_byte_fault_two_sets.c 64:16 4:4"
)

select_attacks() {
    for spec in "${ATTACKS[@]}"; do
        read -r cipher attack src nstr_default nstr_quick <<<"$spec"
        [[ -n "$ONLY_CIPHER" && "$cipher" != "$ONLY_CIPHER" ]] && continue
        [[ -n "$ONLY_ATTACK" && "$attack" != "$ONLY_ATTACK" ]] && continue
        if [[ $QUICK -eq 1 ]]; then
            echo "$cipher $attack $src $nstr_quick"
        else
            echo "$cipher $attack $src $nstr_default"
        fi
    done
}

build_one() {
    local cipher="$1" attack="$2" src="$3"
    local dir="$ROOT/$cipher/Codes/key_recovery_attack/$attack"
    local bin="${src%.c}"
    echo "[build] $cipher/$attack <- $src"
    ( cd "$dir" && $CC $CFLAGS "$src" -o "$bin" $LDFLAGS )
}
export -f build_one
export ROOT CC CFLAGS LDFLAGS

run_one() {
    local cipher="$1" attack="$2" src="$3" nstr="$4"
    local dir="$ROOT/$cipher/Codes/key_recovery_attack/$attack"
    local bin="${src%.c}"
    local seed="${SEED:-$$}"
    local nargs=(${nstr//:/ })       # "NS1:NS2" (two-set attacks) -> two arguments
    echo "[run]   $cipher/$attack  num_str=${nargs[0]}${nargs[1]:+ num_str2=${nargs[1]}} seed=$seed"
    ( cd "$dir" && "./$bin" "${nargs[@]}" "$seed" )
    local out="$ROOT/$cipher/Results/reproduce/$RUN_ID/$attack"
    mkdir -p "$out"
    if [[ -f "$dir/result.txt" ]]; then mv "$dir/result.txt" "$out/"; fi
    if [[ -f "$dir/optimal_order_analysis.txt" ]]; then mv "$dir/optimal_order_analysis.txt" "$out/"; fi
}

# 1) Build all selected attacks.  Balanced-property masks are provided
#    pre-translated under <cipher>/Codes/kifa_property/<fault>/properties_*.txt;
#    the code that mined them is in milp/ (see README.md and milp/README.md).
echo "=== Building attacks ==="
if [[ $JOBS -gt 1 ]]; then
    select_attacks | awk '{print $1, $2, $3}' \
        | xargs -L 1 -P "$JOBS" bash -c 'build_one "$@"' _
else
    while read -r cipher attack src _; do
        build_one "$cipher" "$attack" "$src"
    done < <(select_attacks)
fi

if [[ $NO_RUN -eq 1 ]]; then
    echo "Built. --no-run set, skipping execution."
    exit 0
fi

# 2) Run all selected attacks.  Each writes to its own folder; the output is
#    then moved into <cipher>/Results/reproduce/<RUN_ID>/.
RUN_ID="$(date +%Y%m%d-%H%M%S)"
echo "=== Running attacks (outputs moved -> <cipher>/Results/reproduce/$RUN_ID/) ==="

while read -r cipher attack src nstr; do
    run_one "$cipher" "$attack" "$src" "$nstr"
done < <(select_attacks)

echo
echo "Done.  Outputs moved under <cipher>/Results/reproduce/$RUN_ID/."

# 3) Validation tools.  Effective-mask and per-K-bar-nibble surviving-keyspace
#    counts are diagnostics the paper does not quote; the GIFT-64 byte-fault check
#    backs the Section 4.3 statements that every bit of X_{R-3} (X_25) and X_{R-4}
#    (X_24) is balanced at every byte position of the fault and that every nibble
#    value of X_{R-4} occurs an even number of times, so K-bar_{R-4} cannot be
#    filtered (the 2^32 floor of both 7R attacks); the DEFAULT property check backs
#    paper Section 4.1, and the DEFAULT fault-position check backs the
#    Section 4.1 statement that the properties hold at every fault position, on
#    which the random-position DEFAULT attacks rely.
#    --cipher restricts this block as well.
want_cipher() { [[ -z "$ONLY_CIPHER" || "$ONLY_CIPHER" == "$1" ]]; }
if [[ $SURVIVING_ANALYSIS -eq 1 ]]; then
    echo
    echo "=== Validation diagnostics, GIFT-64 byte-fault check, DEFAULT property and fault-position checks ==="
    if ! want_cipher BAKSHEESH && ! want_cipher GIFT128 && ! want_cipher GIFT64 && ! want_cipher DEFAULT; then
        echo "(no validation tools for --cipher $ONLY_CIPHER)"
    fi
fi

if [[ $SURVIVING_ANALYSIS -eq 1 ]] && want_cipher BAKSHEESH; then
    echo "[BAK] Stage 1 effective masks"
    cd "$ROOT/BAKSHEESH/Codes/key_recovery_validation"
    $CC $CFLAGS count_effective_bak_stage1.c -o count_effective_bak_stage1 $LDFLAGS
    ./count_effective_bak_stage1 2000

    echo "[BAK] Stage 2 substage effective masks (Combine A / B / merge)"
    $CC $CFLAGS count_effective_bak_stage2.c -o count_effective_bak_stage2 $LDFLAGS
    ./count_effective_bak_stage2 2000

    echo "[BAK] Stage 2 substage effective masks, random-position attack (112 position-invariant masks)"
    ./count_effective_bak_stage2 2000 ../kifa_property/7r_byte_fault/properties_6r_posinv.txt
fi

if [[ $SURVIVING_ANALYSIS -eq 1 ]] && want_cipher GIFT128; then
    echo "[GIFT-128] Effective masks (n=2000) and per-K-bar-nibble surviving counts"
    cd "$ROOT/GIFT128/Codes/key_recovery_validation"
    $CC $CFLAGS count_effective_gift128.c -o count_effective_gift128 $LDFLAGS
    $CC $CFLAGS surviving_gift128.c       -o surviving_gift128       $LDFLAGS
    ./count_effective_gift128 5r 2000
    ./count_effective_gift128 6r 2000
    ./surviving_gift128 5r 1 2000
    ./surviving_gift128 5r 2 2000
    ./surviving_gift128 6r 1 2000
fi

if [[ $SURVIVING_ANALYSIS -eq 1 ]] && want_cipher GIFT64; then
    cd "$ROOT/GIFT64/Codes/key_recovery_validation"
    # The byte-fault check backs Section 4.3, so it runs before the GIFT-64 diagnostics
    # below (about 70 single-thread minutes that the paper does not quote).
    echo "[GIFT-64] Byte-fault check for the 7R attacks (every byte of X_21): bits of X_24 and X_25, nibble multiplicities of X_24, X_26 property files, controls"
    # 1000 keys x 1000 structures per key at each of the 8 byte positions (8 x 10^6
    # structures); built like its Makefile does, with -O3 and OpenMP where $CC accepts
    # it (no -march=native): about 2.5 min on 20 threads, the same counts on any
    # number of threads (OMP_NUM_THREADS).
    GIFT64_CHECK_FLAGS="-O3"
    $CC -fopenmp -dM -E -x c - </dev/null 2>/dev/null | grep -q _OPENMP && GIFT64_CHECK_FLAGS="$GIFT64_CHECK_FLAGS -fopenmp"
    $CC $CFLAGS $GIFT64_CHECK_FLAGS check_gift64_byte_fault.c -o check_gift64_byte_fault $LDFLAGS $GIFT64_CHECK_FLAGS
    ./check_gift64_byte_fault

    echo "[GIFT-64] Effective masks (n=2000) and per-K-bar-nibble surviving counts"
    $CC $CFLAGS count_effective_gift64.c -o count_effective_gift64 $LDFLAGS
    $CC $CFLAGS surviving_gift64.c       -o surviving_gift64       $LDFLAGS
    ./count_effective_gift64 4r 2000
    ./count_effective_gift64 5r 2000
    ./surviving_gift64 4r 1 2000
    ./surviving_gift64 4r 2 2000
    ./surviving_gift64 4r 3 2000
    ./surviving_gift64 4r 4 2000
    ./surviving_gift64 5r 1 2000
    ./surviving_gift64 5r 2 2000
    ./surviving_gift64 5r 3 2000
    ./surviving_gift64 5r 4 2000
fi

if [[ $SURVIVING_ANALYSIS -eq 1 ]] && want_cipher DEFAULT; then
    echo "[DEFAULT] Property check for the FP-9 / FP-10 attacks (kernel dimensions, membership, validation)"
    cd "$ROOT/DEFAULT/Codes/key_recovery_validation"
    # Validation is 1000 keys x 1000 structures per key for each fault model and key
    # schedule (4 x 10^6 structures); built like its Makefile does, with -O3,
    # -march=native and OpenMP where $CC accepts them: about 75 s on 20 threads,
    # about 12.5 min on one (OMP_NUM_THREADS), the same counts either way.
    DEFAULT_CHECK_FLAGS="-O3"
    $CC -march=native -E -x c - </dev/null >/dev/null 2>&1 && DEFAULT_CHECK_FLAGS="$DEFAULT_CHECK_FLAGS -march=native"
    $CC -fopenmp -dM -E -x c - </dev/null 2>/dev/null | grep -q _OPENMP && DEFAULT_CHECK_FLAGS="$DEFAULT_CHECK_FLAGS -fopenmp"
    $CC $CFLAGS $DEFAULT_CHECK_FLAGS check_default_properties.c -o check_default_properties $LDFLAGS $DEFAULT_CHECK_FLAGS
    ./check_default_properties

    echo "[DEFAULT] Fault-position check for the random-position FP-9 / FP-10 attacks (every nibble of X_19, every byte of X_18)"
    # The same measurements and validation (1000 keys x 1000 structures per key) at each of
    # the 32 nibble and 16 byte positions, for both key schedules (96 x 10^6 structures),
    # built the same way: about 20 min on 20 threads.
    $CC $CFLAGS $DEFAULT_CHECK_FLAGS check_default_positions.c -o check_default_positions $LDFLAGS $DEFAULT_CHECK_FLAGS
    ./check_default_positions
fi

if [[ $SURVIVING_ANALYSIS -eq 1 ]]; then
    cd "$ROOT"
    echo
    echo "Validation diagnostics, GIFT-64 byte-fault check, DEFAULT property and fault-position checks done.  Compare to {BAKSHEESH,GIFT128,GIFT64,DEFAULT}/Results/paper/key_recovery_validation/."
fi
