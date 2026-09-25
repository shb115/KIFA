BAKSHEESH 7-round nibble attack under DIFA-Rent's and the kernel miner's property sets.

Question.  With a nibble fault at X_28 of BAKSHEESH (R = 35), DIFA-Rent's 7-round attack
(ePrint 2025/2053, Section 4.1; reproduced in
BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault/) filters with 32
6-round masks at X_34 in Stage 1 and with the 128 single bits of X_33 (5 rounds) in Stage 2
and the merge.  Under the same fault the kernel miner finds 48 6-round masks at X_34, whose
span contains DIFA-Rent's 32, and the same 128 bits at X_33
(BAKSHEESH/Codes/kifa_property/6r_nibble_fault/).  Does the attack perform the same with them?

Answer.  Yes.  On each of the 419 of 420 paired trials that finished, the kernel's
48 properties give exactly the same result as DIFA-Rent's 32.  The N_mk is the same, hence
so is the final candidate set, and the correct key is kept in both.  The last pair (Linux,
NumStr 3, seed 10) ends Stage 2 with the same lists in both arms, so its final set is the
same too.  The 16 extra dimensions are key-dependent and do filter more at Stage 1, but
only candidates that the X_33 checks of Stage 2 and the merge remove anyway.

Arms (paired: for a given (NumStr, seed) both draw the same master key and fault structures).
  B-DIFA-Rent  BAKSHEESH_7round_attack_difa_rent_nibble_fault
               the shipped source ../../BAKSHEESH/Codes/key_recovery_attack/
               7round_attack_difa_rent_nibble_fault/*.c, compiled here unchanged
  C-kernel     BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props
               the same source with its two property paths pointed at
               ../../kifa_property/6r_nibble_fault/ (same frame, same format, same stages);
               `python3 make_variant.py --check` shows that nothing else differs

The two property sets, stage by stage (span_check.py; exact, output in
comparison/Results/bak7r_nibble/span_check.txt):
  - Stage 1, X_34 (post-P).  Every one of the 48 kernel masks lies in one R-group
    {g, g+8, g+16, g+24}, so the per-group filter applies all 48, none dropped: in R-groups
    0-3 the same 4 masks as DIFA-Rent, in R-groups 4-7 eight masks against DIFA-Rent's four.
    span(DIFA-Rent) is contained in span(kernel), rank 32 against 48; in R-groups 4-7 each
    DIFA-Rent mask is the sum of a weight-2 and a weight-3 kernel mask
    (e.g. [16,49,82] = [16,115] + [49,82,115]).
  - The key guess.  Nibble n of X_34 is S^-1(Z_n xor U35_n), and u.S^-1 is affine only for
    u in {0x0, 0x8} (x_3 = y_0 + y_1 + y_2), so the key-dependent part of a mask is its bits
    0-2 of every nibble.  Its rank is 32 for DIFA-Rent and 48 for the kernel: all 16 extra
    dimensions are key-dependent (in DEFAULT the extra dimensions were key-independent).
    Each weight-2 kernel mask reduces to one bit 0 of one nibble, e.g. [16,115] to bit 16:
    a single-nibble test on U35 nibble 4, since bit 115 (bit 3 of nibble 28) is affine.  So,
    at Stage 1, the extra masks are NOT implied by DIFA-Rent's under the key guess.
  - S^-1(y xor 0xf) = S^-1(y) xor 0x8, so guesses k and k xor 0xf of a nibble shift X_34 by
    a constant that cancels over the 16 faults under any mask: under either file at least
    2^4 = 16 candidates per R-group survive Stage 1 (every R-group of every run ends at
    exactly 16 from NumStr 8 on), and only Stage 2, through the key schedule, separates them.
  - Stage 2 and merge, X_33.  The two 5-round files are the same 128 single-bit masks in
    another order, so they filter identically.
  Hence, run by run, every kernel candidate list is a subset of the DIFA-Rent list of the same
  stage, and equal counts mean equal sets.

Result (comparison/Results/bak7r_nibble/runs_bak7r.csv and summary.txt).
  - 420 paired trials: 210 per C library, NumStr {3, 4, 6, 8, 10, 12, 16} x seeds 1-30.
    Of these, 419 finished in both arms.  In all 419 N_mk is equal, and N_mk = 1 with the
    correct key holds in the same trials:
      NumStr               3     4     6     8    10    12    16
      Windows (B = C)    0/30  2/30  6/30 14/30 20/30 24/30 29/30
      Linux   (B = C)    1/29  1/30  8/30 13/30 19/30 23/30 29/30
    The real key is in r1, r2 and the final set in every one of the 838 finished runs.
  - Linux NumStr 3, seed 10 was stopped by hand (SIGTERM, EXIT-15) after 10,102 s in both
    arms.  It was in the A x B merge of 65,536 x 32,768 candidate pairs, which takes about
    8 h at the rate of the other NumStr-3 runs.  Rerun under stdbuf -oL, the same binaries
    give r2 = 65536 32768 in both arms, with the real key in r1 and r2
    (Results/bak7r_nibble/evidence/).  Those are the same lists, so the final set is the
    same.
  - The extra masks do act.  The Stage-1 lists of R-groups 4-7 are smaller with the kernel
    masks in 91 of the 419 pairs, and also in the stopped one.  All of these are at
    NumStr 3 and 4, and R-groups 0-3 never differ.  One Stage-2 combination list is smaller
    in 3 pairs.  The final lists are equal in all 419.
  - Run time differs only at NumStr 3, where the shorter Stage-1 lists cut the Stage-2
    enumeration: the median drops from 254 s to 91 s on Windows and from 239 s to 131 s on
    Linux.
  - Arm B reproduces the shipped CSVs.
    - Linux: attack_evaluation_acns.csv row for row (180 of 180, NumStr 4-16).
    - Windows: the earlier baseline attack_evaluation.csv.  It agrees on all 150 rows at
      NumStr 6-16, on 26 of 30 at NumStr 4 and on 25 of 30 at NumStr 3.  The other nine:
      - 5 TIMEOUT rows.  That campaign's limits were 90 s at NumStr 4 and 3,600 s at
        NumStr 3; ours took 186 to 489 s and 4,629 s.
      - 4 NumStr-3 rows (seeds 5, 15, 21, 24) whose instance exceeds a capacity of the
        earlier attack version that wrote the file: 256 Stage-1 candidates per R-group,
        65,536 Stage-2 and merge survivors.  They read 1,024 -> 2,048, 0 -> 128,
        65,536 -> 4,194,304 and 65,536 -> 131,072.
      Three more rows exceed a cap with the same N_mk; no row under the caps differs.

Files.
  BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props.c
                    arm C, made by make_variant.py (two lines differ from the shipped source)
  make_variant.py   writes the variant; --check redoes it in memory and compares
  span_check.py     the property-set analysis above (standard library only, a second)
  run_bak7r.py      runs both arms over NumStr {3, 4, 6, 8, 10, 12, 16} x seeds 1..30, each
                    run in its own working directory in a temporary tree (the attack folders
                    are only read), one log per run in _logs/<platform>/; --summarize writes
                    the comparison; --pack-logs the log archive
  Makefile          both arms with the artifact's attack flags (-O2), no -march=native;
                    `make variant-check`, `make span-check`

Outputs, in comparison/Results/bak7r_nibble/:
  runs_bak7r.csv       840 runs, one row each: platform, arm, num_str, seed, the loaded
                       property counts, r1 (per R-group), r2 (Combine A, B), N_mk, whether the
                       real key is in r1, r2 and the final set, time, status
  summary.txt          run_bak7r.py --summarize runs_bak7r.csv
  span_check.txt       span_check.py
  per_run_logs.tar.gz  the 840 per-run stdout logs
  run.log              the runner's progress lines (wall times)
  evidence/            linux-glibc_{B-DIFA-Rent,C-kernel}_n3_s10_to_r2.log: the pair stopped in
                       the merge, rerun with the same binaries under stdbuf -oL (r1, r2 lines)

Reproduce (from this directory):
  make && python3 make_variant.py --check && python3 span_check.py
  python3 run_bak7r.py --jobs 16                 # 420 runs; writes ../Results/bak7r_nibble/runs_rerun.csv
  python3 run_bak7r.py --summarize ../Results/bak7r_nibble/runs_rerun.csv

Run time.  NumStr 4 to 16 take seconds to minutes per run (longest 489 s on Windows,
2,551 s on Linux).  NumStr 3 dominates: up to 4,629 s on Windows and 9,985 s on Linux, and one
Linux pair needs about 8 h, beyond the default 6 h per-run limit (--timeout, in seconds).  The
shipped runs took 1.3 h on Windows (14 workers) and 2.8 h on Linux (40 workers; ended by the
stop above), or 9.7 and 29.3 hours summed over the runs.

The attacks use rand(), so a seed selects the same instance only with the same C library:
Windows / MinGW reproduces the windows-mingw rows, Linux / glibc the linux-glibc rows.  On
Windows keep the working tree short (the default temporary directory is): the binaries open
../../<dir>/6r_nibble_fault/properties_*.txt relative to it, and MinGW's fopen fails beyond
MAX_PATH.
