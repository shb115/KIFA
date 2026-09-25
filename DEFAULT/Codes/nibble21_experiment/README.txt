DEFAULT fixed-position experiment: the fault fixed at nibble 21 of X_19 instead of nibble 0.

What it supports.  A single sentence of paper Section 4.1: that fixing the fault at a
position whose balanced spaces are larger does not help the attack.  Nothing else in the
paper rests on this directory; the paper's attacks use a random-position fault, and the
chosen-position companions fault nibble 0.

Why nibble 21.  Of the 32 nibble positions of X_19 = X_{R-9} it is the only one whose
balanced spaces are larger than the nibble-0 ones by 3 dimensions at every state
(DEFAULT/Results/paper/key_recovery_validation/default_position_check.txt: 99, 67 and
35 at X_25, X_26 and X_27, against 96, 64 and 32 at nibble 0).

Result.
  - At nibble 21 the balanced spaces at X_25, X_26, X_27 have dimension 99, 67, 35 under
    both key schedules and contain the nibble-0 spaces; the ciphertext X_28 carries a
    3-dimensional balanced space that is 0-dimensional at nibble 0.
  - The extra dimensions are key-independent.  The key-dependent image rank (nibble
    components u with u.S^-1 not affine) of every nibble-21 file is 32, the same as that
    of the nibble-0 file; every extra mask has all its nibble components affine through
    S^-1, and the three extra masks at X_r lift through round r to masks balanced at
    X_{r+1} at nibble 21 but not at nibble 0, ending in the 3 ciphertext masks, which
    involve no key at all.  The attacks' reduction to single-nibble masks (derive_sn)
    drops them: 3, 35 and 67 key-independent combinations at Stages 1, 2 and 3.
  - Hence the nibble-21 files give the attack nothing the nibble-0 files do not: with the
    fault at nibble 21, N_mk with the nibble-21 files (s21, r21) equals N_mk with the
    nibble-0 files (s21o, r21o) on all 330 simple-schedule (NumStr, seed) pairs (11 NumStr
    x 30 seeds) and all 90 rotating-schedule pairs (3 x 30).
  - The position itself changes the data.  Under the simple key schedule the nibble-21
    attack needs more structures than the nibble-0 attack: at NumStr 12 it leaves a single
    master-key candidate in 10 of 30 trials against 23 of 30, and in all 30 only from
    NumStr 64 against NumStr 28.  Because s21 and s21o agree run for run, this comes from
    the fault position (the structures it produces), not from the extra dimensions.
    Under the rotating key schedule, where every attack stops at the 2^64 bound, the
    nibble-21 attack reaches it in all 30 trials from NumStr 12 and the nibble-0 attack
    from NumStr 16 (29 of 30 at NumStr 12): there the position shifts one trial the
    other way, and again the files make no difference.
  - Every run keeps the real key; the key-independent combinations never depend on the
    key guess and every prop is balanced on the real round keys in every structure of
    every nibble-21 run (the three extra checks of the variants).  The 360 nibble-0 runs
    (s0 at NumStr 8 to 40, r0) give mk_raw identical, seed by seed, to the paper data
    DEFAULT/Results/paper/attack_evaluation_acns.csv.

Files.
  kifa_property/properties_8r_nibble_fault_nibble21.txt   X_27, 35 props (0..31 = the nibble-0 8r file)
  kifa_property/properties_7r_nibble_fault_nibble21.txt   X_26, 67 props (0..63 = the nibble-0 7r file)
  kifa_property/properties_6r_nibble_fault_nibble21.txt   X_25, 99 props (0..63 = the nibble-0 6r file,
                                                           64..95 complete it to the nibble-0 space)
  kifa_property/properties_9r_ciphertext_nibble21.txt     X_28 (ciphertext), 3 props; read by the check only
  DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21.c, DEFAULT_9round_attack_kifa_nibble_fault_nibble21.c
      the two chosen-position 9-round nibble attacks of ../key_recovery_attack/ with the fault
      at nibble FAULT_NIBBLE (default 21) and the files above (or, built with -DNIBBLE0_FILES,
      the nibble-0 files), plus three checks (see the header of either file).  They are a
      literal transformation of the shipped sources: `python3 make_variants.py --check`.
  check_nibble21_properties.c   the property check: spaces at nibble 0 and 21, membership,
      key-independence and lifts of the extra dimensions, validation of every prop at
      nibble 21 on 1000 keys x 1000 structures per key and schedule, and the negative
      control at nibble 0 (the extra props must fail there, and do).
  run_nibble21.py   runs s21, s21o, s0 (simple, NumStr 8 to 64) and r21, r21o, r0 (rotating,
      NumStr 8, 12, 16), 30 seeds each; s0 and r0 are the companions in
      ../key_recovery_attack/, whose rows it also compares with the paper CSV.
  Makefile          -O2 for the attacks, -O3 (+ OpenMP where available) for the check,
                    no -march=native.

Outputs, in DEFAULT/Results/paper/nibble21_experiment/:
  property_check.txt              check_nibble21_properties (ALL CHECKS PASS)
  attack_evaluation_nibble21.csv  1,260 runs, one row each (run_nibble21.py)
  summary.txt                     per-cell counts, the pairings, and the comparison with the paper CSV
  run.log                         the run that produced them (wall times)

Reproduce (from this directory; the property paths are relative to it):
  make
  ./check_nibble21_properties            # about 8 s on 20 threads; same counts on any number
  python3 run_nibble21.py                # about 9 min on 20 processes; writes
                                         # DEFAULT/Results/reproduce/nibble21_experiment/
  python3 run_nibble21.py --compare      # every rerun row against the shipped CSV (all columns but time_sec)
The attacks use rand() for keys and plaintexts, so, as for every DEFAULT attack, a seed
selects the same instance only with the same C library (the shipped runs: Windows, MinGW
gcc 11.2); check_nibble21_properties uses its own generator and prints the same counts
everywhere.
