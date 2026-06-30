#!/usr/bin/env bash
# KIFA reproduction script.
#
# Builds and runs the 9 key-recovery attacks across BAKSHEESH, DEFAULT,
# GIFT-128, and GIFT-64.  Per-attack outputs (result.txt and
# optimal_order_analysis.txt) are written next to each binary during a run,
# then moved to <cipher>/Results/reproduce/<run-id>/<attack>/ so code dirs stay clean.
#
# Usage:
#   ./reproduce.sh                                 # all 9 attacks (paper num_str)
#   ./reproduce.sh --quick                         # small num_str — verifies build + binary
#                                                  # output format in ~1 minute (a few seeds run longer)
#   ./reproduce.sh --cipher BAKSHEESH              # restrict to one cipher
#   ./reproduce.sh --attack 7round_attack_difa_rent_nibble_fault    # restrict to one attack name
#   ./reproduce.sh --seed 42                       # fixed PRNG seed (reproducible)
#   ./reproduce.sh --jobs 4                        # build in parallel
#   ./reproduce.sh --no-run                        # build only, do not execute
#   ./reproduce.sh --surviving-analysis            # also run surviving-keyspace tools
#                                                  # for BAKSHEESH/GIFT-128/GIFT-64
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
# Combine-A x Combine-B count (the N_mk^inf floor lives in Combine-B).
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
            sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

# (cipher, attack-dir, source-file, default_num_str, quick_num_str)
# default_num_str matches the paper trial; quick_num_str is the smallest
# value that exercises the full attack pipeline without blowing up the
# Stage-2 cross-group search.
ATTACKS=(
    "BAKSHEESH 7round_attack_difa_rent_nibble_fault BAKSHEESH_7round_attack_difa_rent_nibble_fault.c 10  4"
    "BAKSHEESH 8round_attack_kifa_byte_fault      BAKSHEESH_8round_attack_kifa_byte_fault.c      8  4"
    "BAKSHEESH 8round_attack_kifa_random_position_byte_fault BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c 6  6"
    "DEFAULT   8round_attack_difa_rent_nibble_fault DEFAULT_8round_attack_difa_rent_nibble_fault.c   10  4"
    "DEFAULT   8round_attack_kifa_nibble_fault    DEFAULT_8round_attack_kifa_nibble_fault.c       8  4"
    "GIFT128   7round_attack_kifa_nibble_fault    GIFT128_7round_attack_kifa_nibble_fault.c      20  5"
    "GIFT128   8round_attack_kifa_byte_fault      GIFT128_8round_attack_kifa_byte_fault.c        10 10"
    "GIFT64    6round_attack_kifa_nibble_fault    GIFT64_6round_attack_kifa_nibble_fault.c      128 16"
    "GIFT64    7round_attack_kifa_byte_fault      GIFT64_7round_attack_kifa_byte_fault.c         32  4"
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
    echo "[run]   $cipher/$attack  num_str=$nstr seed=$seed"
    ( cd "$dir" && "./$bin" "$nstr" "$seed" )
    local out="$ROOT/$cipher/Results/reproduce/$RUN_ID/$attack"
    mkdir -p "$out"
    if [[ -f "$dir/result.txt" ]]; then mv "$dir/result.txt" "$out/"; fi
    if [[ -f "$dir/optimal_order_analysis.txt" ]]; then mv "$dir/optimal_order_analysis.txt" "$out/"; fi
}

# 1) Build all selected attacks.  Balanced-property masks are provided
#    pre-translated under <cipher>/Codes/kifa_property/<fault>/properties_*.txt;
#    the kernel-mining pipeline that produced them is not included (see paper Section 3).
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

# 3) Surviving-keyspace analysis (paper Sections 3.3 and 4):
#    effective-mask counts and per-K̄-nibble surviving counts.
if [[ $SURVIVING_ANALYSIS -eq 1 ]]; then
    echo
    echo "=== Surviving-keyspace analysis (Sections 3.3, 4) ==="

    echo "[BAK] Stage 1 effective masks"
    cd "$ROOT/BAKSHEESH/Codes/key_recovery_validation"
    $CC $CFLAGS count_effective_bak_stage1.c -o count_effective_bak_stage1 $LDFLAGS
    ./count_effective_bak_stage1 2000

    echo "[BAK] Stage 2 substage effective masks (Combine A / B / merge)"
    $CC $CFLAGS count_effective_bak_stage2.c -o count_effective_bak_stage2 $LDFLAGS
    ./count_effective_bak_stage2 2000

    echo "[GIFT-128] Effective masks (n=2000) and per-K̄-nibble surviving counts"
    cd "$ROOT/GIFT128/Codes/key_recovery_validation"
    $CC $CFLAGS count_effective_gift128.c -o count_effective_gift128 $LDFLAGS
    $CC $CFLAGS surviving_gift128.c       -o surviving_gift128       $LDFLAGS
    ./count_effective_gift128 5r 2000
    ./count_effective_gift128 6r 2000
    ./surviving_gift128 5r 1 2000
    ./surviving_gift128 5r 2 2000
    ./surviving_gift128 6r 1 2000

    echo "[GIFT-64] Effective masks (n=2000) and per-K-bar-nibble surviving counts"
    cd "$ROOT/GIFT64/Codes/key_recovery_validation"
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

    cd "$ROOT"
    echo
    echo "Surviving-keyspace analysis done.  Compare to {BAKSHEESH,GIFT128,GIFT64}/Results/paper/key_recovery_validation/."
fi
