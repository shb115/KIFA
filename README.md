# KIFA — Kernel-based Integral Fault Analysis Artifact

Reference C implementations, balanced-property data files, and trial
data for the KIFA paper.  KIFA integrates the kernel-based
balanced-property miner of Hwang et al. into the DiFA framework and
extends the fault penetration (FP — number of rounds covered after the
fault) on BAKSHEESH, GIFT-128, DEFAULT and GIFT-64.  On DEFAULT the attacks reach FP 9
(random-position nibble fault) and FP 10 (random-position byte fault), one and two
rounds beyond the prior FP 8:
under the simple key schedule of DEFAULT's first preprint version (every
DEFAULT-LAYER round key is the master key) they recover the master key uniquely,
and under the published rotating key schedule they leave $2^{64}$ candidates, the
key space DIFA-Rent reaches at FP 8 (paper Section 4.1 and Table 2).  On GIFT-64 two
7-round byte attacks, one with the fault byte fixed and one with it drawn at random for
every structure, reach FP 7, one round beyond the prior best FP 6, and leave $2^{32}$
master-key candidates (paper Section 4.3 and Tables 1 and 5).  With a second set of byte faults
two rounds earlier, as DiFA injects one, the same attacks recover the master key:
$N_{mk} = 1$ in all 30 trials with $64 + 16$ byte structures (125,360 CCP injections) for
the random byte attack, and with $64 + 32$ (150,432) for the random-position one.

The artifact covers four ciphers — **BAKSHEESH**, **GIFT-128**,
**GIFT-64**, **DEFAULT** — under a unified equivalent-key K̄ peeling
structure, output format, and CLI
(`./<attack-name> [num_str [seed]]`; the two GIFT-64 two-fault-set attacks take
`[num_str [num_str2 [seed]]]`, the structure counts of the two fault sets).

| Cipher    | Prior best       | Prior FP | KIFA attack (this work) | KIFA FP | #Faults (CCP) and mean $N_{mk}$ over 30 trials |
| --------- | ---------------- | -------: | ----------------------- | ------: | ---------------------------------------------- |
| BAKSHEESH | DIFA-Rent (2025) |        7 | 8R, random byte          |   **8** | 6,268 → 1.13;  15,670 → 1 |
|           |                  |          | 8R, random-position byte |   **8** | 6,268 → 1.13;  9,402 → 1  |
| GIFT-128  | ToFA (TCHES 2025) |        5 | 7R, random nibble        |   **7** | 795 → 1.10;  1,590 → 1 |
|           |                  |          | 8R, random byte          |   **8** | 9,402 → 1 |
| DEFAULT, simple key schedule | MIFA (TCHES 2026) | 8 | 9R, random-position nibble | **9** | 636 → 1.17;  1,060 → 1 |
|           |                  |          | 10R, random-position byte |  **10** | 7,835 → 1.13;  12,536 → 1 |
| DEFAULT, rotating key schedule (published) | MIFA (TCHES 2026), DIFA-Rent (2025) |  8 | 9R, random-position nibble | **9** | 848 → $2^{64}$ |
|           |                  |          | 10R, random-position byte |  **10** | 18,804 → $2^{64}$ |
| GIFT-64   | see paper Table 1 |        6 | 7R, random byte          |   **7** | 100,288 → $2^{32}$ |
|           |                  |          | 7R, random-position byte |   **7** | 100,288 → $2^{32}$ |
|           |                  |          | 7R‡, random byte (two fault sets) | **7** | 125,360 → 1 |
|           |                  |          | 7R‡, random-position byte (two fault sets) | **7** | 125,360 → 1.43;  150,432 → 1 |

These rows are the KIFA rows of paper Table 1, except the last one (the
random-position two-set attack, not a Table 1 row); the DEFAULT rows are also in
paper Table 2 and Section 4.1, the GIFT-128 rows in Table 3 and Section 4.2, the
one-set GIFT-64 rows in Table 5 and the GIFT-64 rows in Section 4.3, and the BAKSHEESH
rows in Table 6 and Section 4.4.  In the paper's names these attacks are the 9-round
nibble and 10-round byte attacks on DEFAULT (random-position faults), the 7-round
nibble and 8-round byte attacks on GIFT-128, the 7-round byte attacks on GIFT-64 and
the 8-round byte attacks on BAKSHEESH, the last two each as a random byte and a
random-position byte attack.  ‡: a second set of
byte faults at $X_{R-9}$ ($X_{19}$), two rounds before the first set at $X_{R-7}$
($X_{21}$), as in DiFA; the FP is counted from the first set, as DiFA's FP 6 is, and
the fault count is that of both sets.  MIFA uses single bit-flip faults.  Under the
simple key schedule it recovers the key uniquely at FP 8 from 2 faults.  Under
the rotating one it needs 11 + α faults (MIFA Table 1, α being extra faults in
DEFAULT-CORE), and only its first step is at FP 8: 9 faults at the eighth-to-last
round leave $2^{64}$ candidates for an equivalent key, then 2 faults at the
sixteenth-to-last round and the α faults in DEFAULT-CORE recover the key (MIFA
Section 4.4).  DIFA-Rent's FP-8 attack under the rotating schedule leaves
$2^{64}$.  See
[Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping) for the CSV
rows behind each one.

The DEFAULT attacks of the paper are random-position attacks: the faulted nibble
or byte is drawn at random for every structure.  The artifact also ships each of
them with the fault fixed at nibble 0 or byte 0, as a chosen-position companion
that reads the same property files; the paper does not report the companions.
Both, and the check that the properties hold at every fault position, are described
under [DEFAULT](#default-paper-section-41).  GIFT-64 ships both variants of its 7-round
byte attack, both reported in the paper, and a two-fault-set version of each,
of which the paper reports the random byte one; see
[GIFT-64](#gift-64-paper-section-43).

---

## Terminology

| Term | Definition |
| --- | --- |
| **FP** (Fault Penetration) | Number of cipher rounds covered after the fault injection — paper Sections 1 and 2.1 |
| **NumStr** / **$N_S$** | Number of independent fault structures used in the attack (one structure per random base plaintext) |
| **CCP** (Coupon-Collector Problem) | Convention for fault counts: building one structure of size $\vert\mathcal{C}\vert$ requires $\vert\mathcal{C}\vert \cdot H_{\vert\mathcal{C}\vert-1}$ fault injections on average ($\approx 53$ for nibble, $\approx 1567$ for byte) — paper Section 1 and Section 2.4 |
| **$N_{mk}$** | Master-key candidate space remaining after the attack; $N_{mk} = 1$ = unique recovery.  The paper's Tables 2, 3, 5 and 6 and the KIFA rows of Table 1 report its **mean** over 30 trials |
| **$L^{\min}$** | The LS-induced lower bound on the surviving key candidates (paper Section 3.2, "Required $N_S$"): $L_i^{\min} = 2^{d \cdot \vert P_i\vert}$ per part of a partition of the round-key nibbles, $L^{\min} = 2^{d \cdot n}$ overall, where $d$ is the S-box's linear-structure dimension.  BAKSHEESH ($d = 1$): $2^4$ per 4-nibble group, $2^{32}$ over 32 nibbles.  DEFAULT ($d = 2$): $2^8$ per 4-nibble R-group, $2^{64}$ over 32 nibbles after one filtering round.  LS-free GIFT-128: $L^{\min} = 1$ |
| **Active bits / weight** | The nonzero coordinates of a balanced-property mask; Hamming weight = count of active bits |
| **Effective mask test** | Per-mask binary classification: does the mask reject at least one wrong key? (an artifact diagnostic with $N_{\mathrm{sample}} = 2000$; the paper neither uses it nor quotes its counts) |
| **Surviving-keyspace test** | `surviving_gift128` / `surviving_gift64` (GIFT-128 and GIFT-64 only): for each round-key nibble of $\bar K$, the number of candidate values that pass every effective mask on all $N_{\mathrm{sample}}$ structures; the product over the nibbles is a finite-sample estimate of the surviving $\bar K$ space at that stage.  The paper does not use this test and quotes no number from it |
| **KIFA** | This work — kernel-mined property extension of DiFA |
| **DIFA-Rent** | Prior work — MILP+LS extension of DiFA (Ghosh et al., ePrint 2025/2053) |

**Note on fault counts.** The simulator builds each fault structure by deterministically
enumerating all values (256 for a byte structure, 16 for a nibble), so it does not incur
the coupon-collector cost. The CCP injection counts above (≈ 53 per nibble structure,
≈ 1,567 per byte structure) are an analytical estimate of the real-hardware cost of
*collecting* those distinct values via random fault injection, applied to the structure
count for the KIFA and DIFA-Rent fault counts in Tables 1–6 — not a quantity the code
itself measures.

---

## Table of Contents

1. [Repository Layout](#repository-layout)
2. [Dependencies](#dependencies)
3. [Usage](#usage)
4. [Per-cipher Details](#per-cipher-details)
   - [BAKSHEESH (paper Section 4.4)](#baksheesh-paper-section-44)
   - [GIFT-128 (paper Section 4.2)](#gift-128-paper-section-42)
   - [GIFT-64 (paper Section 4.3)](#gift-64-paper-section-43)
   - [DEFAULT (paper Section 4.1)](#default-paper-section-41)
5. [Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping)
6. [Reproducing Cross-cipher Results](#reproducing-cross-cipher-results)
7. [Miner Comparison (paper Table 4)](#miner-comparison-paper-table-4)
8. [Balanced-property Mining (`milp/`)](#balanced-property-mining-milp)
9. [What Was Run for This Version](#what-was-run-for-this-version)
10. [License](#license)

---

## Repository Layout

```
.
├── README.md                           # this file
├── LICENSE
├── .gitignore
├── .gitattributes
├── Dockerfile                          # pinned Ubuntu 22.04 image (see Docker below)
├── .dockerignore                       # keeps .git, *.exe / *.o, bytecode, reruns and scratch out of the image
├── Makefile                            # top-level entry point — all common workflows (build / trial / analyze / clean / reproduce)
├── reproduce.sh                        # build + single-seed run of every attack (invoked by `make reproduce`; also runnable directly)
├── scripts/
│   ├── run_attack_evaluation.py        # runs each attack across (N_S × seed) values; writes one CSV per cipher
│   ├── analyze_attack_evaluation.py    # aggregates the four per-cipher CSVs into one summary table
│   └── kernel_position_scan.py         # kernel-miner scans over every fault position (GIFT-64, BAKSHEESH, GIFT-128), in the GIFT-128 6-round byte scan's format
│
├── BAKSHEESH/
│   ├── Codes/
│   │   ├── cipher_ref/baksheesh_ref.c                    # standalone reference cipher (not used by the attacks; verifies primitives)
│   │   ├── kifa_property/                              # KIFA balanced-property masks the attacks read; the code that mined them is in milp/ (method: paper Section 3)
│   │   │   ├── 6r_nibble_fault/
│   │   │   │   └── properties_{5,6}r_nibble_fault.txt    # mask supports with inv P applied
│   │   │   ├── {6,7}r_byte_position_scan/byte{00..15}/   # kernel-miner output at every byte position (six files each; counts in README.txt)
│   │   │   ├── 7r_nibble_position_scan/nibble{00..31}/   # 7 rounds after a nibble fault at X_{R-8} (X_27, the byte scans' fault state): the validated kernel is {0} at every one of the 32 nibble positions (Section 4.4); read by no attack
│   │   │   └── 7r_byte_fault/
│   │   │       └── properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # _posinv: position-invariant masks read by the random-position byte attack
│   │   ├── kifa_mining/{kmine_bak.c,Makefile}            # row emitter behind the position scans; `make -C BAKSHEESH/Codes/kifa_mining scan` reruns the two byte scans into Results/reproduce/position_scan/ and diffs, `scan-inplace` rewrites them; `scan-nibble` / `scan-nibble-inplace` do the same for the nibble scan
│   │   ├── difa_property/                                # arm A of the miner comparison — masks DiFA (ACNS 2023) finds, i.e. balanced INDIVIDUAL OUTPUT BITS
│   │   │   └── 7r_byte_fault/properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # properties_7r_byte_fault.txt is EMPTY BY CONSTRUCTION — see comparison/README.md
│   │   ├── difa_rent_property/                           # masks reproduced from DIFA-Rent (arm B of the miner comparison)
│   │   │   ├── 6r_nibble_fault/properties_{5,6}r_nibble_fault.txt
│   │   │   └── 7r_byte_fault/properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # the one-round LS extension applied at BOTH stage depths
│   │   ├── key_recovery_attack/
│   │   │   ├── 7round_attack_difa_rent_nibble_fault/{BAKSHEESH_7round_attack_difa_rent_nibble_fault.c,Makefile}  # DIFA-Rent 7R baseline
│   │   │   ├── 8round_attack_kifa_byte_fault/{BAKSHEESH_8round_attack_kifa_byte_fault.c,Makefile}            # KIFA 8R random byte (paper Section 4.4)
│   │   │   └── 8round_attack_kifa_random_position_byte_fault/{BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c,Makefile}  # KIFA 8R random-position byte (paper Section 4.4)
│   │   ├── key_recovery_validation/                      # effective-mask tools (diagnostics; the paper quotes none of their counts)
│   │   │   ├── Makefile
│   │   │   ├── count_effective_bak_stage1.c              # Stage 1: 32 7R masks
│   │   │   └── count_effective_bak_stage2.c              # Stage 2: Combine A / B (the paper's two halves of the R-groups) / merge; optional 2nd argument = property file
│   │   └── ns_trial/ns_trial.py                          # per-attack runner that iterates N_S values
│   └── Results/
│       ├── paper/                                        # data behind the paper's numbers (do not overwrite)
│       │   ├── attack_evaluation_acns.csv                 # ← THE NUMBERS THIS PAPER QUOTES (attack × N_S × seed)
│       │   ├── attack_evaluation.csv                      # the earlier baseline, superseded — see "Which CSV the paper quotes" below
│       │   ├── key_recovery_attack/<attack>/             # expected_result.txt
│       │   └── key_recovery_validation/                  # 8r_stage1_ls_n2000_C.txt, 8r_stage2_n2000_C.txt, 8r_stage2_posinv_n2000_C.txt
│       ├── baseline/                                     # earlier data kept for comparison only; NO paper number comes from here
│       │   ├── README.txt                                # what the files are and why they differ from the paper
│       │   └── ns_trial/                                 # trial_8r.csv, summary_8r.csv (from an earlier version of the attack code)
│       └── reproduce/                                    # gitignored — starts empty; each tool below adds its own output
│           ├── 20260514-134823/                          # reproduce.sh: one directory per run (named YYYYMMDD-HHMMSS)
│           │   └── <attack>/                             #   result.txt + optimal_order_analysis.txt for each attack
│           ├── ns_trial/20260514-134823/                 # ns_trial.py: created only after you run ns_trial.py
│           ├── position_scan/                            # make -C <cipher>/Codes/kifa_mining scan (also GIFT-64, GIFT-128) and scan-nibble (BAKSHEESH, GIFT-64)
│           └── attack_evaluation.csv                     # run_attack_evaluation.py: created only after you run it
│
├── GIFT128/ (parallel layout; both attacks are KIFA: 7round_attack_kifa_nibble_fault + 8round_attack_kifa_byte_fault.  difa_property/6r_byte_fault/ and difa_rent_property/6r_byte_fault/ hold the comparison's arm A and arm B — 36 masks each against the kernel miner's 38.  Results/paper/ likewise carries attack_evaluation_acns.csv alongside the superseded attack_evaluation.csv; key_recovery_validation/ holds count_effective_gift128.c + surviving_gift128.c; kifa_property/{6r_byte,5r_byte,5r_nibble,4r_nibble}_position_scan/ hold the kernel-miner output at every fault position, the 6r one the reference scan and the other three produced by kifa_mining/{kmine_gift128.c,Makefile} + scripts/kernel_position_scan.py; Results/baseline/ns_trial/ holds earlier 7R/8R sweeps that no paper number comes from)
├── GIFT64/  (parallel layout; no difa_rent_property/ — all five attacks are KIFA: 7round_attack_kifa_byte_fault and 7round_attack_kifa_random_position_byte_fault (paper Section 4.3; the random-position one reads the 24 position-invariant 5-round masks of kifa_property/5r_byte_fault/properties_5r_posinv.txt), their two-fault-set versions 7round_attack_kifa_byte_fault_two_sets and 7round_attack_kifa_random_position_byte_fault_two_sets (a second set of byte faults at X_{R-9} (X_19) recovers K_24 and the master key; paper Section 4.3) + 6round_attack_kifa_nibble_fault.  kifa_property/{4r_nibble,5r_byte}_position_scan/ and 5r_byte_position_scan_x19/ (the second fault set's X_19) hold the kernel-miner output at every fault position, produced by kifa_mining/kmine64.c + scripts/kernel_position_scan.py; kifa_property/5r_nibble_position_scan/ (5 rounds after a nibble fault at X_21, read by no attack; `make -C GIFT64/Codes/kifa_mining scan-nibble`) backs the Section 4.3 statement that under a nibble fault the kernel miner returns only what DiFA reports.  difa_property/7r_byte_fault/ holds arm A, the bits DiFA's method proves balanced (milp/mine_gift64/): the same sets as kifa_property/5r_byte_fault/, read by no attack.  key_recovery_validation/ adds check_gift64_byte_fault.c, the byte-fault check behind Section 4.3 (bit balance at X_{R-3} (X_25) and X_{R-4} (X_24), even nibble multiplicities at X_{R-4}; output in Results/paper/key_recovery_validation/gift64_byte_fault_check.txt), and bf_k24_gift64.c, the optional 2^32 search over K_24 that finishes the 7R attacks (seed-1 output in Results/paper/key_recovery_validation/bf_k24_seed1.txt).  Results/paper/attack_evaluation_acns.csv holds the two 7R byte attacks and their two-set versions (660 runs, the numbers the paper quotes), attack_evaluation.csv the earlier baseline in the older schema (the 6R nibble attack and an earlier grid of the 7R byte attack).  Results/baseline/ns_trial/ holds earlier sweeps no paper number comes from)
├── DEFAULT/
│   ├── Codes/
│   │   ├── cipher_ref/default_ref.c                      # standalone reference cipher (spec test vectors)
│   │   ├── kifa_property/                                # README.txt: which attack stage reads which file
│   │   │   ├── 6r_nibble_fault/properties_6r_nibble_fault.txt   # X_25: unit bits 4i, 4i+2 (Stage 3 of the simple-schedule FP-9 / FP-10 attacks)
│   │   │   ├── 7r_nibble_fault/properties_7r_nibble_fault.txt   # X_27 of the FP-8 attack; X_26 (Stage 2) of the FP-9 / FP-10 attacks
│   │   │   ├── 8r_nibble_fault/properties_8r_nibble_fault.txt   # X_27 (Stage 1) of the FP-9 nibble attacks
│   │   │   └── 9r_byte_fault/properties_9r_byte_fault.txt       # X_27 (Stage 1) of the FP-10 byte attacks (same space as 8r nibble)
│   │   ├── difa_rent_property/7r_nibble_fault/           # DIFA-Rent's 7-round masks (read by the DIFA-Rent FP-8 reproduction)
│   │   ├── difa_property/                                # the bits DiFA's method proves balanced (milp/mine_default/), read by no attack:
│   │   │   ├── 9r_nibble_fault/properties_{6r,7r,8r}_nibble_fault.txt   #   nibble fault at X_19: 64 bits of X_25, EMPTY at X_26 and X_27
│   │   │   └── 10r_byte_fault/properties_{7r,8r,9r}_byte_fault.txt      #   byte fault at X_18: the same 64, EMPTY at X_26 and X_27
│   │   ├── nibble21_experiment/                          # the fault FIXED at nibble 21 of X_19 (largest balanced spaces); README.txt
│   │   │   ├── kifa_property/properties_{6r,7r,8r}_nibble_fault_nibble21.txt, properties_9r_ciphertext_nibble21.txt   # 99 / 67 / 35 / 3 dims
│   │   │   ├── DEFAULT_9round_attack_kifa_nibble_fault{,_simple_ks}_nibble21.c   # the two 9R nibble attacks at nibble 21 (make_variants.py --check)
│   │   │   ├── check_nibble21_properties.c               # membership, key-independence and validation of the nibble-21 files
│   │   │   └── run_nibble21.py, make_variants.py, Makefile
│   │   ├── key_recovery_attack/
│   │   │   ├── 8round_attack_difa_rent_nibble_fault/     # DIFA-Rent FP 8 reproduction (rotating key schedule)
│   │   │   ├── 8round_attack_kifa_nibble_fault/          # KIFA FP 8 (rotating key schedule)
│   │   │   ├── 9round_attack_kifa_random_position_nibble_fault/          # KIFA FP 9 (paper), random-position nibble fault, rotating (published) key schedule: Stage 1, 2^64
│   │   │   ├── 9round_attack_kifa_random_position_nibble_fault_simple_ks/   # KIFA FP 9 (paper), random-position nibble fault, simple key schedule: Stages 1-3, unique key
│   │   │   ├── 10round_attack_kifa_random_position_byte_fault/           # KIFA FP 10 (paper), random-position byte fault, rotating key schedule: Stage 1, 2^64
│   │   │   ├── 10round_attack_kifa_random_position_byte_fault_simple_ks/    # KIFA FP 10 (paper), random-position byte fault, simple key schedule: Stages 1-3, unique key
│   │   │   ├── 9round_attack_kifa_nibble_fault{,_simple_ks}/    # chosen-position companions of the two FP-9 attacks (fault at nibble 0 of X_19); not in the paper
│   │   │   └── 10round_attack_kifa_byte_fault{,_simple_ks}/     # chosen-position companions of the two FP-10 attacks (fault at byte 0 of X_18); not in the paper
│   │   └── key_recovery_validation/
│   │       ├── Makefile
│   │       ├── check_default_properties.c                # kernel dimensions, membership and validation of the four property files (fault at nibble 0 / byte 0), and the Stage-1 algebra of Section 4.1
│   │       └── check_default_positions.c                 # the same at every nibble / byte fault position (backs the random-position attacks of the paper)
│   └── Results/
│       ├── paper/
│       │   ├── attack_evaluation_acns.csv                # ← THE NUMBERS PAPER TABLES 1 AND 2 AND SECTION 4.1 QUOTE: its last 660 rows, the four random-position FP-9 / FP-10 attacks; the first 930 are their chosen-position companions (1,590 in total)
│       │   ├── attack_evaluation.csv                     # the two FP-8 attacks, earlier artifact version, older 8-column schema (baseline)
│       │   ├── key_recovery_attack/<attack>/             # expected_result.txt (the FP-9 / FP-10 ones recorded on Windows, MinGW gcc 11.2)
│       │   ├── key_recovery_validation/                  # default_property_check.txt (check_default_properties), default_position_check.txt (check_default_positions)
│       │   └── nibble21_experiment/                      # property_check.txt, attack_evaluation_nibble21.csv (1,260 runs), summary.txt, run.log
│       └── reproduce/                                    # gitignored; nibble21_experiment/ from run_nibble21.py
│
├── comparison/                         # three-arm miner comparison — paper Table 4.  See comparison/README.md
│   ├── README.md                       # the arms, the commands, the runtimes, the Results glossary
│   ├── build_arm_trees.py              # builds the 7 arm trees from the artifact's own sources (only the 2 property-path #defines differ)
│   ├── gate.sh                         # compiles them and PROVES that claim — run before trusting any sweep
│   ├── run_comparison.py               # the (arm × cipher × attack × N_S × seed) sweep driver; --grid smoke|table4|baksheesh|full (table3 = table4)
│   ├── analyze_comparison.py           # runs.csv + per-run logs -> cells.csv; --table4 (alias --table3) prints paper Table 4
│   ├── separation.py                   # paired McNemar arm-vs-kernel test -> separation.csv
│   ├── emit_runs.py                    # cells.csv + separation.csv -> runs_structured.json
│   ├── Results/                        # runs.csv (2,520 runs), cells.csv (84 cells), separation.csv (66 tests),
│   │                                   #   runs_structured.json, per_run_logs.tar.gz (2,520 logs, 91 KB), evidence/,
│   │                                   #   bak7r_nibble/ (runs_bak7r.csv, summary.txt, span_check.txt, per_run_logs.tar.gz, run.log, evidence/)
│   ├── bak7r_nibble/                   # BAKSHEESH 7R nibble attack under DIFA-Rent's 32 vs the kernel's 48 6-round masks:
│   │                                   #   the variant (make_variant.py, 2 lines differ), span_check.py, run_bak7r.py, README.txt
│   └── _trees/, _logs/                 # gitignored scratch — regenerated by build_arm_trees.py / run_comparison.py
│
└── milp/                               # division-property MILP, the balanced-property miners, validation and audit
    ├── README.md                       # what each script does, solver requirements, runtimes, the paper numbers
    ├── Makefile                        # selftest | tools | loadtest-run | check-arms | check-nibble | validate | clean
    ├── dp_core.py                      # S-box ANF, Xiang Algorithm-2 division-trail tables, P128, P64 (gift64 entry), the DEFAULT-LAYER S-box (default entry)
    ├── dp_milp.py                      # model builder, LP emitter, solver driver (glpsol / CBC)
    ├── props.py                        # property-file parser + name -> <cipher>/Codes/<method>_property/ map
    ├── gsolve.py                       # OPTIONAL Gurobi backend; import is lazy, never required
    ├── selftest.py                     # acceptance gate — run first, needs no solver
    ├── sweep.py                        # weight-1 sweep (128 bits, 64 for gift64) for one (cipher, rounds, input structure)
    ├── nibble_difa.py                  # DiFA's bit-level search under a nibble fault at every position vs the nibble-fault scans (GIFT-64 5R/4R, BAKSHEESH 7R; --mine re-mines)
    ├── crosscheck.py  cc4.py           # SizeReduce monotonicity, unreduced table, CBC-vs-GLPK agreement
    ├── val1_gift.py  val23_bak.py      # reproductions of DiFA's and DIFA-Rent's own published tables
    ├── experiment.py  final.py         # cross-cipher summary tables
    ├── cref/harness.c                  # brute-force checker; #includes the artifact's OWN cipher_ref sources
    ├── mine_bak/                       # BAKSHEESH byte-fault miner, kernel comparison, loadtest.c
    ├── mine_gift/                      # GIFT-128 miner + kernel miner re-implementation (kmine.c)
    ├── mine_gift64/                    # GIFT-64: DiFA's bit-level search (mine.py), comparison with the kernel miner + arm A (compare.py)
    ├── mine_default/                   # DEFAULT: DiFA's bit-level search (mine.py), DIFA-Rent's extension, comparison + arm A (compare.py), ineq_default.py
    ├── arms/                           # build_arms.py (--check), validate_arms.py, mine_5r.py
    ├── audit/                          # independent re-implementation used to audit the model (GLPK only)
    └── Results/                        # bak/ gift/ gift64/ default/ arms/ validation/ — mined sets, property files, logs, verdicts
```

The `Codes/` subtree holds source code together with the balanced-property
`.txt` files the attacks read.  `Results/paper/` holds the data the paper's
numbers come from (do not overwrite).  `Results/baseline/` (BAKSHEESH,
GIFT-128 and GIFT-64) holds `ns_trial/` sweeps produced with an earlier version
of this artifact; each directory's `README.txt` explains them, and **no number
in the paper comes from them**.  `Results/reproduce/` is gitignored
and collects locally-generated outputs: `reproduce.sh` per-run outputs, new
`ns_trial.py` runs, `scripts/run_attack_evaluation.py` measurements, and the
position-scan reruns of `make -C <cipher>/Codes/kifa_mining scan`
(`Results/reproduce/position_scan/`, BAKSHEESH, GIFT-64 and GIFT-128) and of
`scan-nibble` (BAKSHEESH and GIFT-64).
Per-run attack outputs land in
`Codes/key_recovery_attack/<attack>/result.txt` (also gitignored).

Each `key_recovery_attack/<attack>/` and `key_recovery_validation/`
directory has its own small `Makefile`, so you can `cd` in and build a
single attack with `make`; the top-level `Makefile` orchestrates
everything (see [Usage](#usage)).

---

## Dependencies

| Tool | Tested version | Used for |
| --- | --- | --- |
| **gcc** | 11.4 (Ubuntu 22.04); MinGW-w64 gcc 11.2 (Windows 11) — or any C99 compiler | building attack binaries |
| **GNU make** | 4.3 | top-level + per-attack `Makefile` |
| **bash** | 5.x | `reproduce.sh` (alternative entry point) |
| **Python** | 3.10+ | `ns_trial.py`, `scripts/*.py`, everything under `comparison/` |
| `pandas` | 2.3.3 | `scripts/analyze_attack_evaluation.py` only |
| `numpy` | 2.1.3 (Ubuntu), 1.24.4 (Windows) | `scripts/analyze_attack_evaluation.py` (it imports numpy directly; pandas also needs it) and `scripts/kernel_position_scan.py` |
| **GLPK** (`glpsol`) | 5.0 | `milp/` MILP solves — *or* use CBC below |
| `pulp` | 3.3.2 | `milp/` MILP solves via its bundled CBC — *or* use GLPK above |

The Python versions above are the ones installed where this version was run;
the `Dockerfile` pins numpy 2.1.3, pandas 2.3.3 and pulp 3.3.2.  Install the
Python deps with `pip install pandas` (which brings numpy).  Everything under
`comparison/` uses only the Python standard library — no pandas, no NumPy,
no SciPy — so the miner comparison runs on a bare Python 3 install.

On Windows, check the artifact out to a short path (a root of at most 97
characters), because the longest attack path, the `.exe` of
`9round_attack_kifa_random_position_nibble_fault_simple_ks`, is the root plus 162
characters and MinGW `make`, `cmd` and Python's `subprocess` fail on paths beyond
MAX_PATH (260 characters, the terminating NUL included).  With a longer checkout path,
map its root to a drive letter (`subst K: <checkout root>` in `cmd`) and work from
`K:`: `make`, `reproduce.sh` and the Python drivers all work from there
(every Python script that starts a binary, and `comparison/build_arm_trees.py`,
which writes the arm trees, takes its root with `os.path.abspath`, not
`Path.resolve()`, which would expand the drive back to the long path).

> Either solver is sufficient; you do not need both (except for `milp/crosscheck.py`
> and `milp/cc4.py`, whose purpose is to compare them).  Install with
> `apt-get install glpk-utils` or `pip install pulp`.  **Gurobi is optional and
> nothing in the paper depends on it** — it was used only for speed, and
> `milp/Results/gift/milp_glpk.json` versus `milp_gurobi.json`,
> `milp/Results/bak/solver_crosscheck.log` and `milp/Results/validation/cc4.log`
> are the shipped evidence that the free solvers reach identical sets.  No licence
> material of any kind is in this repository.  Only re-mining needs a solver at
> all; the arm construction, the comparisons and the brute-force validation need
> only Python and a C compiler.  With CBC but not GLPK, `export KIFA_SOLVER=cbc`
> sets the default for every script.

The example commands below use `python3`; the top-level `Makefile`
auto-detects `python3` or `python` (override with `make PYTHON=...`).  The
balanced-property masks are provided as plain `.txt` in each cipher's
`Codes/kifa_property/<attack>/`, and the code that mined them is in `milp/`.
For the kernel-based method itself, see Hwang et al., Cryptology ePrint Archive,
Paper 2026/340 (https://eprint.iacr.org/2026/340).

All attacks run on a single thread; the trials over seeds run in parallel
via `multiprocessing.Pool`.  No GPU is needed.

**Tested on**: the re-measured BAKSHEESH and GIFT-128 attack CSVs and the
BAKSHEESH `expected_result.txt` files were produced on Ubuntu 22.04 LTS with
gcc 11.4, GNU make 4.3 and Python 3.10 (the same machine has pandas 2.3, which
only `analyze_attack_evaluation.py` uses).  The DEFAULT FP-9 / FP-10 rows of
`DEFAULT/Results/paper/attack_evaluation_acns.csv` and their
`expected_result.txt` files were produced on Windows 11 with MinGW-w64
gcc 11.2 and Python 3.10, and so were `GIFT64/Results/paper/attack_evaluation_acns.csv`,
the four GIFT-64 7R `expected_result.txt` files and the GIFT-64 6R nibble one (its
seed-dependent lines match a MinGW run at seed 1 byte for byte).  This version of the artifact was
also built and partly run on Windows 11 with MinGW-w64 gcc 11.2, GNU make 4.3
and Python 3.10 (details in [What Was Run for This Version](#what-was-run-for-this-version)).
There are no platform-specific code paths, so any Linux system (or WSL on
Windows) with the dependencies above should work; macOS has not been exercised.

**Determinism & cross-platform reproducibility.** Each run draws the random
master key, the base plaintexts, and (for the random-position attacks) the
fault positions from the C standard-library PRNG — `srand(seed)` /
`rand()`, seeded by the `seed` argument (default: wall-clock time).  The one
exception is the fault position of the two GIFT-64 random-position attacks (one and
two fault sets), which comes from a xorshift stream of its own seeded by the same
`seed`, so that for a given seed each draws the same master key and base plaintexts as
its chosen-position GIFT-64 counterpart and only the faulted bytes differ.  Because
libc `rand()` produces different sequences on different platforms and
compilers, a given `seed` selects a *different* random instance on, e.g.,
Linux vs Windows vs macOS.  Consequently the exact per-seed output — the
per-group survivor counts, the intermediate `mk_keyspace length`, the run
time, and hence the byte content of the `expected_result.txt` references — is
platform-specific.  **Platform-independent** are (i) the structural quantities
— the fault penetration and the LS-induced lower bound $L^{\min}$ of paper
Section 3.2 — which are deterministic on any platform, and (ii) the 30-seed
aggregate statistics (mean $N_{mk}$, the $N_{mk} = 1$ rate), which reproduce
up to the sampling variance of drawing a fresh set of random instances.  The
shipped `Results/paper/` reference data corresponds to the Ubuntu run, except
the DEFAULT FP-9 / FP-10 data and the GIFT-64 data (the 7R data and the 6R
`expected_result.txt`), which correspond to the Windows run (see **Tested on**); regenerate an `expected_result.txt` on your own platform for a
byte-exact local comparison, and pass a fixed `--seed` for a reproducible
single run.  The validation tools under `<cipher>/Codes/key_recovery_validation/`
do not use `rand()`: they carry their own xorshift generator, so their counts
do not depend on the platform.  The one exception is `bf_k24_gift64 --seed S`, which
draws the instance of the GIFT-64 7R attacks for seed `S` with `rand()` on purpose, so
its shipped seed-1 output (`GIFT64/Results/paper/key_recovery_validation/bf_k24_seed1.txt`)
is that of the Windows run.

### Docker (pinned environment)

A `Dockerfile` pins the toolchain (Ubuntu 22.04, gcc, make, bash, Python 3
with numpy 2.1.3, pandas 2.3.3 and pulp 3.3.2, and both free MILP solvers,
GLPK's `glpsol` and PuLP's CBC; no Gurobi) so reviewers can build and run the
artifact without installing anything locally:

```bash
docker build -t kifa .       # build the image; compiles all 20 attack binaries and the validation tools
docker run --rm -it kifa     # open a shell at the artifact root, then:
./reproduce.sh --quick       # build + run all 20 attacks (a few minutes, depending on the seed; see Run time)
make analyze                 # reproduce the paper's cross-cipher summary table
```

The image builds the validation tools with `make validation OPTFLAGS=-O3`.  A local
`make validation` builds the two DEFAULT checks with `-march=native`, which would
tie the image to the CPU of the machine that built it (the GIFT-64 `bf_k24_gift64`
is built with `-O3` and OpenMP, without `-march=native`, in either case).

---

## Usage

`make` is the primary entry point for all common workflows.
The end-to-end "build + run every attack at the paper-default $N_S$,
then move each result aside" pipeline lives in `reproduce.sh`; `make
reproduce` calls it under the hood, and you can also invoke
`./reproduce.sh` directly with the same flags.

### Run time

**A single attack** runs in seconds — one execution at the paper NumStr
with one seed.  The figures are the median `time_sec` of that NumStr's 30
runs in the shipped paper-side CSVs (`attack_evaluation_acns.csv` for
BAKSHEESH, GIFT-128, the DEFAULT FP-9 / FP-10 attacks and the four GIFT-64 7R attacks,
`attack_evaluation.csv` for the DEFAULT FP-8 attacks and the GIFT-64 6R attack); expect
the same order of magnitude elsewhere:

| Attack                        | NumStr | Run time |
| ----------------------------- | -----: | -------: |
| BAKSHEESH 7R DIFA-Rent nibble |     10 |   ~ 2 s  |
| BAKSHEESH 8R KIFA byte      |      8 |  ~ 19 s  |
| BAKSHEESH 8R KIFA random-pos byte | 6 |  ~ 36 s  |
| DEFAULT 8R DIFA-Rent nibble   |     10 |   < 1 s  |
| DEFAULT 8R KIFA nibble      |      8 |   ~ 4 s  |
| DEFAULT 9R KIFA random-position nibble, rotating key schedule |  16 |   < 1 s  |
| DEFAULT 9R KIFA random-position nibble, simple key schedule   |  20 |   ~ 5 s  |
| DEFAULT 10R KIFA random-position byte, rotating key schedule  |  12 |   < 1 s  |
| DEFAULT 10R KIFA random-position byte, simple key schedule    |   8 |   ~ 8 s  |
| DEFAULT 9R KIFA nibble (companion), rotating key schedule |  16 |   < 1 s  |
| DEFAULT 9R KIFA nibble (companion), simple key schedule   |  28 |  ~ 14 s  |
| DEFAULT 10R KIFA byte (companion), rotating key schedule  |  12 |   < 1 s  |
| DEFAULT 10R KIFA byte (companion), simple key schedule    |   6 |  ~ 16 s  |
| GIFT-128 7R KIFA nibble     |     20 |   < 1 s  |
| GIFT-128 8R KIFA byte       |     10 |   ~ 22 s |
| GIFT-64 6R KIFA nibble      |    128 |   < 1 s  |
| GIFT-64 7R KIFA byte        |     64 |   < 1 s  |
| GIFT-64 7R KIFA random-position byte |  64 |   < 1 s  |
| GIFT-64 7R KIFA byte, two fault sets | 64 + 16 |   < 1 s  |
| GIFT-64 7R KIFA random-position byte, two fault sets | 64 + 16 |   < 1 s  |

The medians of the four random-position DEFAULT attacks come from runs with 20
attacks in parallel on a 20-thread Windows machine, those of their four
chosen-position companions from runs with 19 in parallel on the same machine; run
alone, the two random-position simple-schedule attacks took 2.4 and 4.3 s at those
NumStr (their `expected_result.txt`), and the two companions take 3 to 7 s (the
`expected_result.txt` and `reproduce.sh` runs).  The two GIFT-64 7R medians (0.67 and
0.55 s) also come from runs with 20 in parallel on a 20-thread Windows machine; each of
their 420 runs took under a second.  So do the two two-set medians at NumStr 64 + 16
(0.66 and 0.53 s; each of their 240 runs under a second); run alone with seed 1 they
take 0.33 and 0.30 s.
Run times depend strongly on the machine and on how loaded it is.  The
BAKSHEESH times in the re-measured CSV are about three times those in the
earlier baseline CSV (median ratio 2.95 over the 416 `(attack, NumStr, seed)`
runs present in both; 2.4–3.4 in 13 of the 14 cells), but that factor comes
from the machine and load of the two measurement campaigns, not from the
attack correction: built from the sources before and after the correction and
run back to back on one machine (MinGW gcc 11.2, 8R random byte, NumStr = 8,
seeds 1–3), the two binaries printed identical `result.txt` apart from the
`Time:` line and ran within 6 % of each other (13.7 / 13.5 s, 5.9 / 5.9 s,
6.7 / 6.3 s).  Load alone moves the time by a similar factor: on one Linux
machine, the random-position attack at NumStr = 6, seed 1 took 64.3 s when the
shipped `expected_result.txt` was recorded and 24.8 s in a later run of the
same source with the same output.  For GIFT-128 the overall median ratio is
0.60, but the two attacks split (per-cell ratios over the runs `OK` in both files,
as for BAKSHEESH): every 7R nibble cell ran faster in the
re-measured CSV (per-cell median ratios 0.07–0.57), while 7 of the 9 matched
8R byte cells ran slower (1.02–2.35; 0.50 and 0.57 at NumStr 2 and 5).  Low-NumStr cells are far
slower than the table suggests — the slowest single shipped run took 2,522 s.

**Whole workflows.**  These rows show the scripts that are actually executed;
the `make ...` column is just the convenience shortcut for each (the Makefile
runs the script — it does not merely compile).  The first three times were
measured for this README on Ubuntu 22.04 (gcc 11.4, a lightly loaded
multi-core machine), with `--seed 1` for the two `reproduce.sh` runs and the
default `--jobs 4` for the trial:

| Script run                                       | `make` shortcut        | Time      | What it does                                            |
| ------------------------------------------------ | ---------------------- | --------: | ------------------------------------------------------ |
| `./reproduce.sh --quick`                         | `make reproduce-quick` | 3 m 20 s  | build (4 s), then run all 20 attacks once at minimal NumStr (smoke test) |
| `./reproduce.sh`                                 | `make reproduce`       | 1 m 3 s   | build, then run all 20 attacks once at their default NumStr (for the paper's attacks the paper NumStr) |
| `python3 scripts/run_attack_evaluation.py --quick`| `make trial-quick`     | 2 m 10 s  | 100 runs: 5 seeds × largest NumStr per attack (for a two-set attack, the largest NumStr and NS2); timed when it had 45 runs |
| `python3 scripts/run_attack_evaluation.py`        | `make trial`           | ≥ 5 h at `--jobs 4` (estimate) | 3,900 runs: 30 seeds × full NumStr range |
| `python3 scripts/analyze_attack_evaluation.py`    | `make analyze`         | a few seconds | summarize the CSVs into one table                  |

The three times were measured before the eight DEFAULT FP-9 / FP-10 attacks
were added.  The four chosen-position companions add, on Windows with `--seed 1`,
28 s to `./reproduce.sh --quick` and 33 s to `./reproduce.sh` for `--cipher DEFAULT`
(the six DEFAULT attacks of that time, build included).  The four random-position
attacks were not timed through `reproduce.sh` (on the machine that measured them
the checkout root exceeds the MAX_PATH limit of the Dependencies note); run alone
at their default NumStr with seed 1 they take about 7 s together.  The eight add
40 runs to the quick trial.  The GIFT-64 random-position attack was added after that
as well; it adds one sub-second run to each `reproduce.sh` run and 5 runs to the quick
trial, and the two GIFT-64 7R grids of the full trial (420 runs) take about 3.3
CPU-minutes.  The two GIFT-64 two-set attacks came last: they add two sub-second runs
to each `reproduce.sh` run and 10 runs to the quick trial, and their two grids (240
runs) take about 2.4 CPU-minutes (27 s with 20 in parallel).

`--quick` is not uniformly faster than the default run: its minimal NumStr
values make some seeds expensive (with `--seed 1`, the BAKSHEESH DIFA-Rent
attack at NumStr = 4 alone took 121 s).  With a random seed either run can take
longer or shorter: two other `--quick` runs of this version took 55 s (Windows,
seed 1408) and 9 min 16 s (Ubuntu 22.04 under a load average of about 8, seed
979615, of which the DIFA-Rent attack at NumStr = 4 took 481 s).  Without
`--seed`, `reproduce.sh` derives the seed from the clock and its process ID and
prints it on every `[run]` line.

Only the full trial is long.  It runs 3,900 attack executions.  For the 1,860 of
them outside the DEFAULT FP-9 / FP-10 grids, the GIFT-64 random-position grid and the
two GIFT-64 two-set grids the
shipped paper-side CSVs record
16.6 CPU-hours (the GIFT-128 file has 723 rows because three runs were repeated;
see [Which CSV the paper quotes](#which-csv-the-paper-quotes)), and the 1,590
DEFAULT FP-9 / FP-10 rows add 3.6 CPU-hours (12,845 s: 2,754 s for the 660
random-position runs, measured with 20 runs in parallel, and 10,091 s for the 930
companion runs, with 19), so it takes at least about 5 hours at the default
`--jobs 4` and about 1.3 hours at `--jobs 16` on a machine as fast as the ones
that measured them.  The cost is concentrated in
the low-NumStr GIFT-128 cells; pass `--timeout 21600` for that cipher.  It is
**resumable** —
interrupt with Ctrl-C and re-run, and runs already recorded in
`<cipher>/Results/reproduce/attack_evaluation.csv` as `OK` or `OVER_BUDGET` (or as
`TIMEOUT` under a `--timeout` at least the current one) are skipped, so you can do it in
chunks.  A run recorded as `NO_BINARY`, `ERROR`, `PARSE_FAIL`, `EXIT<n>`, or `TIMEOUT`
under a shorter `--timeout`, is run again and its old row replaced, so rerunning after
a missing build or with a larger `--timeout` fills those cells.  Functional checks usually only need the smoke tests above.  The
`--jobs N` flag (default 4) sets how many runs go at once; see the note
below.

`--surviving-analysis` (`make reproduce ARGS="--surviving-analysis"`) also takes hours.
After the attacks it runs the validation tools of each selected cipher, one after
another.  Each cipher's block alone (`./reproduce.sh --cipher C --attack none
--surviving-analysis`), the four run at once on a 20-thread Windows machine with other
jobs running, took 16 min for BAKSHEESH, 29 min for DEFAULT (its two checks, on 20
threads with OpenMP), 62 min for GIFT-128 and 91 min for GIFT-64 (3.3 hours summed);
apart from the DEFAULT checks and the GIFT-64 byte-fault check, every tool runs on one
thread.  Within GIFT-64 the byte-fault check, which backs Section 4.3, runs first and
was done after 5 min; the rest of that block is diagnostics the paper does not quote.
Every output was identical to the shipped `Results/paper/key_recovery_validation/`
files apart from the timings.  For the paper-backing checks alone, use
`--cipher DEFAULT`, or run `check_gift64_byte_fault` directly (see
[GIFT-64](#gift-64-paper-section-43)).

### Build and run

Compile the binaries (no attacks run yet):

```bash
make                          # build all 20 attack binaries
make validation               # build effective-mask / surviving tools, the DEFAULT property and fault-position checks, the GIFT-64 byte-fault check (check_gift64_byte_fault) and the GIFT-64 K_24 search
make BAKSHEESH                # one cipher only (also DEFAULT, GIFT128, GIFT64)
make clean                    # remove all binaries (incl. stray .exe)
```

Or `cd` into any individual attack directory and `make` — each
`key_recovery_attack/<attack>/` and `key_recovery_validation/` folder
has its own small Makefile.

Build, then run every attack once (end-to-end, single seed):

```bash
make reproduce                # ./reproduce.sh — paper-default num_str
make reproduce-quick          # ./reproduce.sh --quick — verifies the pipeline in a few minutes
make reproduce ARGS="--surviving-analysis"   # also run the effective-mask and surviving-keyspace tools (BAKSHEESH, GIFT-128, GIFT-64), the GIFT-64 byte-fault check and the DEFAULT property and fault-position checks (hours; see Run time)

# equivalent direct calls:
./reproduce.sh
./reproduce.sh --quick
./reproduce.sh --surviving-analysis
```

Useful subset flags (pass via `ARGS=` to make, or directly to `reproduce.sh`):

```bash
./reproduce.sh --cipher BAKSHEESH      # restrict to one cipher
./reproduce.sh --attack 8round_attack_kifa_byte_fault
./reproduce.sh --seed 42               # fixed PRNG seed
./reproduce.sh --jobs 4                # parallel build
./reproduce.sh --no-run                # build only
```

### Per-cipher trial (30 seeds × full NumStr range; resumable)

```bash
make trial                                         # all four ciphers (heavy)
make trial-quick                                   # 5 seeds smoke test
make trial ARGS="--cipher BAKSHEESH"               # one cipher
make trial ARGS="--seeds 100 --jobs 8"             # custom

# equivalent direct calls:
python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH
python3 scripts/run_attack_evaluation.py
python3 scripts/run_attack_evaluation.py --quick
```

`--jobs N` sets how many attack runs execute at once (N parallel worker
processes; default 4).  Higher N finishes the trial faster on a machine
with more CPU cores but does not change the results.  Each run is
single-threaded, so `--jobs` only helps because the trial launches many
independent runs.

Output goes to one CSV per cipher at
`<cipher>/Results/reproduce/attack_evaluation.csv` (e.g.
`GIFT128/Results/reproduce/attack_evaluation.csv`).  `Results/reproduce/` is
gitignored, so the paper-side CSVs under `<cipher>/Results/paper/` are never
overwritten by a re-measurement.

For GIFT-128, pass `--timeout 21600`: the default per-run timeout is one hour
and the low-NumStr cells can exceed it on a loaded machine (see the note in
[`comparison/README.md`](comparison/README.md)).

### Cross-cipher summary table

Reads the paper-side CSVs of all four ciphers by default — the re-measured
`attack_evaluation_acns.csv` where one exists, otherwise `attack_evaluation.csv`
(see [Which CSV the paper quotes](#which-csv-the-paper-quotes)):

```bash
make analyze                                       # paper data
make analyze-reproduce                             # use locally-generated CSVs

# equivalent direct calls:
python3 scripts/analyze_attack_evaluation.py
python3 scripts/analyze_attack_evaluation.py --reproduce   # locally-measured CSVs
python3 scripts/analyze_attack_evaluation.py --baseline    # the earlier baseline CSVs
```

The summary has one row per `(cipher, attack, num_str)`.  Column meanings:

| Column | Meaning |
| --- | --- |
| `n_seeds` | total runs in the cell (**includes** any `TIMEOUT` / unparsed rows) |
| `succ_unique_pct` | % of all runs with $N_{mk} = 1$ (i.e. $\log_2 N_{mk} < 0.5$) |
| `succ_mk_le_2_pct` | % of all runs with $N_{mk} \le 2$ |
| `succ_enum_pct` | % of all runs with $N_{mk} \le 2^{20}$ (brute-forceable) |
| `log2_mk_median` / `_q1` / `_q3` | median / quartiles of $\log_2 N_{mk}$ over all runs (a TIMEOUT counts as $N_{mk} = +\infty$) |
| `time_median_s` | median per-run wall clock |

**TIMEOUT handling.** A `TIMEOUT` run (empty `mk_log2`) is a non-recovery,
mapped to $N_{mk} = +\infty$.  It counts in `n_seeds`, against every
`succ_*` percentage, and as the largest value when taking the median and
quartiles, so every statistic is over the full `n_seeds` rather than over the
subset that finished.  **In the re-measured CSVs there are no TIMEOUT rows at
all**: all 420 BAKSHEESH, all 723 GIFT-128 and all 660 GIFT-64 runs have
`status = OK`, so this rule changes nothing for the numbers the paper quotes.  The DEFAULT
`attack_evaluation_acns.csv` has no TIMEOUT rows either; 20 of its 1,590 rows have
`status = OVER_BUDGET` (1 of the random-position FP-10 simple-schedule attack at
NumStr = 4, the cell paper Table 2 omits, and 19 of its chosen-position companion at
NumStr = 3 and 4; see the `status` table below), and each counts with its recorded
upper bound,
i.e. as a non-recovery.  It still applies to the
earlier baseline CSVs (readable with `--baseline`), which do contain
TIMEOUT rows, and to any rerun of your own.

Note that Tables 2, 3, 5 and 6 (and the KIFA rows of Table 1) report the **mean**
$N_{mk}$ over the 30 trials, while this script reports the **median** and
quartiles of $\log_2 N_{mk}$.  The column that maps one-to-one onto the paper
is `succ_unique_pct`, the $N_{mk} = 1$ percentage (Table 5 and the rotating half of
Table 2 give the share of trials at exactly $2^{32}$ and $2^{64}$ instead, which it does
not print); the one-liner in
[Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping) prints the
means.

### Which CSV the paper quotes

All four ciphers ship **two** paper-side CSVs, and the difference
matters:

| File | What it is |
| --- | --- |
| `<cipher>/Results/paper/attack_evaluation_acns.csv` | **the measurement this paper's Tables 1, 2, 3, 5 and 6 and Sections 4.1–4.4 quote.** BAKSHEESH 420 runs, GIFT-128 723 runs, DEFAULT 1,590 runs (660 for the four random-position FP-9 / FP-10 attacks the paper reports, 930 for their chosen-position companions, which it does not), GIFT-64 660 runs (420 for the two 7R byte attacks, chosen and random fault position, NumStr 4 to 64; 240 for their two-fault-set versions, NumStr 64 for the first set and 4 to 32 for the second), measured with the attack logic in this tree.  (Since that measurement the two BAKSHEESH 8R sources have changed only in comments, in variable names, in the removal of a write-only array, and in the wording of the self-check message, which reports failing Stage-2 properties and removes none; the property set each attack uses is unchanged.) |
| `<cipher>/Results/paper/attack_evaluation.csv` | **the earlier baseline**, measured with an earlier version of this artifact. Kept so the two can be compared; **its numbers are not the paper's.**  For DEFAULT it holds different attacks, the two FP-8 attacks (300 runs, older 8-column schema); for GIFT-64 the 6R nibble attack and an earlier NumStr grid of the chosen-position 7R byte attack (420 runs, older 8-column schema). |

The two files genuinely disagree.  For BAKSHEESH the attack sources were
corrected in between — e.g. 8R byte at $N_S = 4$ reads 76.7 % unique recovery
(23/30) in the baseline and 93.3 % (28/30) in the file the paper quotes.  For
the BAKSHEESH 7R DIFA-Rent attack, the change is not the attack logic but the C
library and the capacities.  The baseline's 210 rows are the Windows / MinGW instances,
while the `_acns` rows are the Linux / glibc ones.  Its earlier attack version capped
Stage 1 at 256 candidates per R-group and Stage 2 and the merge at 65,536 survivors.  The
current source, built with MinGW, gives the baseline's $N_{mk}$ on every row where those
caps were not exceeded and the run did not time out.  The exceptions are 4 NumStr-3 rows
that exceed a cap and 5 TIMEOUT rows
(`comparison/Results/bak7r_nibble/summary.txt`).  For
GIFT-128 the two files are separate measurement campaigns that differ in a few
cells, e.g. 7R nibble at $N_S = 15$: 29/30 in the baseline, 28/30 in the file
the paper quotes.  For `GIFT64/` the two files overlap in the chosen-position 7R byte
attack at NumStr 4, 8, 16, 32 and 64, and there the 150 rows agree in `mk_raw` seed by
seed; the `_acns` file adds NumStr 24 and 48, drops 1 and 128, adds the random-position
attack and the two two-set attacks and has the `mk_correct` column, and only the
baseline has the 6R nibble attack.
For `DEFAULT/` the two files hold different attacks:
`attack_evaluation_acns.csv` the four random-position FP-9 / FP-10 attacks of
this paper and their four chosen-position companions, `attack_evaluation.csv` the
two FP-8 attacks measured with an earlier version of this artifact.

`scripts/analyze_attack_evaluation.py` prefers `attack_evaluation_acns.csv`
wherever it exists, so its default output is the paper's numbers, and it says
which source it used on the first line. Pass `--baseline` to read the old files
instead (for DEFAULT, the FP-8 attacks; for GIFT-64, the 6R nibble attack).

Two more things a reader should know about the re-measured GIFT-128 file. Its
8R-byte $N_S = 4$ cell contains **33 rows for 30 seeds**: seeds 1, 14 and 24 were
re-run late in the campaign and both copies were kept. The two copies of each
agree on every field except wall time (all three are `mk_raw = 1`,
`mk_correct = yes`), so the outcome is unaffected, but left in they would make
the cell read 33 trials. `analyze_attack_evaluation.py` keeps the first
occurrence of each `(cipher, attack, num_str, seed)` and prints exactly which
rows it dropped. That cell is not one of Table 3's rows in any case — Table 3's
8-round byte attack series starts at $N_S = 6$.

### attack_evaluation.csv schema

Each `<cipher>/Results/{paper,reproduce}/attack_evaluation*.csv` row records one
`(attack, num_str, seed)` run.  **Two schemas are in use**: the
`attack_evaluation_acns.csv` files of all four ciphers carry two
extra columns (`mk_correct`, `trunc`) that the earlier `attack_evaluation.csv`
baselines do not.
`analyze_attack_evaluation.py` concatenates the files and tolerates both,
leaving the added columns empty for the files that lack them.  Columns:

| Column     | Meaning |
| ---------- | ------- |
| `cipher`   | `BAKSHEESH` / `DEFAULT` / `GIFT128` / `GIFT64` |
| `attack`   | attack directory name, e.g. `8round_attack_kifa_byte_fault`; for the two GIFT-64 two-fault-set attacks the directory name followed by `_ns2_<N>`, $N$ the second fault set's NumStr (e.g. `7round_attack_kifa_byte_fault_two_sets_ns2_16`), so that every `(attack, num_str, seed)` is one run and each $N$ is its own cell of the summary |
| `num_str`  | NumStr ($N_S$) — number of independent fault structures (for a two-set attack, those of the first set) |
| `seed`     | PRNG seed (1-indexed) |
| `mk_raw`   | the binary's final keyspace size — from its `mk_keyspace length:` line (for GIFT-128, the Stage-2-verified `Stage 2 surviving mk:` count is used instead when Stage 2 runs; see the Stage-2 note below) — one of: a single integer count (`1`, `256`, `65536`, …), `> 2^64` (keyspace too large to count in 64 bits), or `~ 2^X.Y (> 2^64)`; the DEFAULT FP-9 / FP-10 attacks print the exact decimal count, followed by ` (= 2^X.XX)` above $2^{20}$ (e.g. `18446744073709551616 (= 2^64.00)`, recorded as `mk_log2 = 64.0`) |
| `mk_log2`  | numeric $\log_2 N_{mk}$ derived from `mk_raw`.  Sentinel `64.5` marks a `> 2^64` keyspace |
| `time_sec` | per-run wall clock (binary's own `Time:` line if present, else subprocess wall clock) |
| `status`   | run outcome (table below) |
| `mk_correct` | *(re-measured files only)* did the **real** master key survive into the final candidate set — `yes` / `no` / empty. Empty means the binary took a non-converged branch and printed no membership line, so success is genuinely unknown rather than a failure. A run with $N_{mk} = 1$ and `mk_correct = no` is a *wrong* unique answer, not a success. |
| `trunc`    | *(re-measured files only)* the text of the binary's `TRUNCATED:` line, printed by the BAKSHEESH attacks when a candidate set hits their `MAX_CAND` capacity (a missing real key is then a capacity artefact rather than an attack failure), or of its `OVER_BUDGET:` line (DEFAULT FP-9 / FP-10 simple key schedule; see `status`). Empty in every shipped BAKSHEESH, GIFT-128 and GIFT-64 row; set in the 20 `OVER_BUDGET` rows of the DEFAULT file. |

`status` values:

| Value         | When |
| ------------- | ---- |
| `OK`          | binary exited 0 and `mk_keyspace` line parsed |
| `TIMEOUT`     | exceeded `--timeout` (default 1 hour) — recorded for completeness |
| `OVER_BUDGET` | (DEFAULT FP-9 / FP-10 simple key schedule only) the binary printed `OVER_BUDGET:`: more than 1,024 Stage-1 coset patterns, or more than $2^{28}$ joint Stage-3 candidates, so Stage 2 and 3 were not run for them; `mk_raw` is the smallest exact upper bound the run has (the Stage-1 count, or the Stage-2 count of the skipped patterns) and the real key is inside it |
| `EXIT<N>`     | non-zero exit code `N` |
| `PARSE_FAIL`  | exited 0 but `mk_keyspace` line not found in stdout |
| `NO_BINARY`   | binary not built (run `make` first) |
| `ERROR`       | other subprocess exception |

**Stage-2 enumeration (GIFT-128 only).**  The GIFT-128 attacks are two-stage.
Stage 1 filters the per-group key candidates to a surviving keyspace; Stage 2
then enumerates those survivors, lifts each to a master key, and verifies it
against deeper balanced properties.  The simulator runs Stage 2 only when the
Stage-1 keyspace is small enough to enumerate (at most $2^{22}$ candidates;
`mk_total <= 1ULL << 22` in the code).  At low NumStr the Stage-1 keyspace is
much larger, so Stage 2 is skipped and `mk_raw` reports the Stage-1
`mk_keyspace length`.  The low-NumStr GIFT-128 rows (in the re-measured CSV,
median $N_{mk} \approx 2^{27.6}$ for the 7R nibble attack at NumStr=5 and
$\approx 2^{28.7}$ for the 8R byte attack at NumStr=3) are therefore
Stage-1-only, while the $N_{mk}=1$ rows are the full two-stage result.  This is
a simulator enumeration limit, not an attack limitation.  At low data the
attacker brute-forces the Stage-1 survivors directly.  The BAKSHEESH, GIFT-64
and DEFAULT FP-8 attacks do not use this step; the DEFAULT FP-9 / FP-10
simple-schedule attacks have a budget of their own (`OVER_BUDGET` above).

**Timeout criterion.**  Each individual run is given **3600 s (1 hour)**;
if the attack binary has not finished by then it is killed and the row is
recorded as `TIMEOUT` with `mk_raw=TIMEOUT`, `mk_log2` empty, and
`time_sec=3600`.  Change the limit with `--timeout <seconds>` (e.g.
`python3 scripts/run_attack_evaluation.py --timeout 600`).  A `TIMEOUT`
therefore means "no result within the time limit," not a failure of the
attack.  These rows cluster at the smallest NumStr values — chiefly
BAKSHEESH, where too few fault structures leave the per-group key space
unfilterable, so the Stage-2 cross-group search blows up.  **The re-measured CSVs contain no TIMEOUT rows**: the grid now starts at
$N_S = 4$ for BAKSHEESH precisely because $N_S = 3$ did not converge, and all
420 BAKSHEESH and 723 GIFT-128 runs completed, as did all 1,590 DEFAULT FP-9 /
FP-10 runs (20 of them over budget, none timed out) and all 660 GIFT-64 runs.  The earlier baseline CSVs
(readable with `--baseline`) do carry them: 27 rows for BAKSHEESH (22 for the
8R byte attack at NumStr = 1, 4 for the 7R DIFA-Rent attack at NumStr = 4 and
1 at NumStr = 3) and 2 for GIFT-128 (7R nibble at NumStr = 1, 8R byte at
NumStr = 5).  This `TIMEOUT` is wall-clock only.  The Timeout column of paper
Table 4 counts something else, the runs whose Stage-1 space exceeds $2^{22}$
(`declined_by_budget` in `comparison/Results/cells.csv`).

For GIFT-128 the 1-hour default is thin: the slowest shipped run took 2,522 s,
and the same cell under load took over 6,000 s during the miner comparison.
Pass `--timeout 21600` when re-measuring GIFT-128.

`analyze_attack_evaluation.py` keeps `TIMEOUT` rows (informative — they
mark the very-low-NumStr cells) and defensively discards any `ERROR` row.
A clean run produces no `ERROR` rows — the shipped paper data has none —
so that filter only guards against an unexpected crash during a local
re-run.

---

## Per-cipher Details

### BAKSHEESH (paper Section 4.4)

35-round cipher on 128-bit blocks, S-box has linear-structure subspace
$|\mathrm{LS}(\mathrm{S})| = 2$ (dimension $d = 1$).  The KIFA attacks, the
paper's two 8-round byte attacks, target the last 8 rounds (FP = 8,
input-structure size $2^8 = 256$) under two byte fault models: a **random byte**
fault fixed at byte 0 of $X_{R-8}$ ($X_{27}$, $R = 35$; the paper's random byte
attack), and a **random-position byte** fault whose injection position is also
randomized (the random-position byte attack).  The paper's $X_{R-1}$ and $X_{R-2}$,
where the 7-round and 6-round properties hold, are $X_{34}$ and $X_{33}$ here.

**Attack code**:
- `BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/BAKSHEESH_8round_attack_kifa_byte_fault.c` (random byte fault, fixed at byte 0 of $X_{R-8}$ ($X_{27}$); paper Section 4.4)
- `BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_random_position_byte_fault/BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c` (random-position byte fault — injection position randomized; paper Section 4.4)

Both use a stage-wise single-round key guess; multi-group active bits of the
7R/6R balanced-property masks make a joint two-round guess infeasible (paper Section 2.4).

| Run | Command | Expected outcome |
| --- | --- | --- |
| Smoke — random byte (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault && ./BAKSHEESH_8round_attack_kifa_byte_fault 4 1` | $N_{mk} = 1$, $\approx 44$s |
| Smoke — random-position byte (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_random_position_byte_fault && ./BAKSHEESH_8round_attack_kifa_random_position_byte_fault 6 1` | $N_{mk} = 1$, $\approx 49$s |
| Paper Table 6 range (random byte) | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_kifa_byte_fault` | rows at NumStr=4,6,8,10,12,16 (Table 6 prints 4–10); 30 seeds each |
| Paper Table 6 range (random-position) | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_kifa_random_position_byte_fault` | rows at NumStr=4,6; 30 seeds each |
| DIFA-Rent 7R baseline | `cd BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault && ./BAKSHEESH_7round_attack_difa_rent_nibble_fault 10 1` | $N_{mk} = 1$, $\approx 2.7$s |

The expected outcomes and timings above are the shipped CSV's row for that
exact `(NumStr, seed)`, measured on Linux.  On another platform the same seed
selects a different random instance (see **Determinism** above), and the time
depends on the machine and its load (see [Run time](#run-time)).

**Paper data source**: `BAKSHEESH/Results/paper/attack_evaluation_acns.csv` —
420 rows in total: 180 for `8round_attack_kifa_byte_fault` and 180 for
`7round_attack_difa_rent_nibble_fault` at NumStr ∈ {4, 6, 8, 10, 12, 16}, and 60
for `8round_attack_kifa_random_position_byte_fault` at NumStr ∈ {4, 6} — 30
seeds per cell throughout, no TIMEOUT rows.  **NumStr = 3 is absent by design**:
at three structures the Stage-2 cross-group search does not converge within any
practical budget, so those runs would carry no information (paper Table 6 starts at
$N_S = 4$).  The 7R nibble attack is a partial exception, measured in `comparison/bak7r_nibble/`
at NumStr = 3.  Every Windows run finished, within 4,629 s.  On Linux 58 of 60
finished, within 9,985 s; the other pair's merge needs about 8 h.
The earlier baseline `attack_evaluation.csv` does include NumStr ∈ {1, 3} rows.
`BAKSHEESH/Results/baseline/ns_trial/{trial,summary}_8r.csv` come from an
earlier version of the attack code and aggregate the random-byte attack across
an older NumStr grid; no paper number comes from them (see
`BAKSHEESH/Results/baseline/README.txt`).

**The 7R nibble attack under DIFA-Rent's 32 and the kernel miner's 48 6-round
properties** (behind the Section 4.4 statement that the kernel miner finds 48 against
DIFA-Rent's 32, and that with them the 7-round attack leaves exactly the same
master-key candidates as with DIFA-Rent's 32).  `comparison/bak7r_nibble/` runs `7round_attack_difa_rent_nibble_fault`
twice on the same 420 instances (NumStr ∈ {3, 4, 6, 8, 10, 12, 16} × seeds 1–30, built
with MinGW and with glibc).  The first run is the shipped source; the second is a copy
whose two property paths point at `kifa_property/6r_nibble_fault/`, in the same frame
and format.  All 48 kernel masks fit the per-R-group Stage 1, and their 16 extra
dimensions are key-dependent.  The two give exactly the same result on each of the 419 of 420 paired
trials that finished: the same $N_{mk}$, hence the same final candidate set, with the correct
key kept in both.  The last pair ends Stage 2 with the same lists in both arms.  The extra
masks shorten the Stage-1 lists of R-groups 4–7 in 91 trials at NumStr 3–4, but only by
candidates that the $X_{R-2}$ ($X_{33}$) checks remove anyway.  The DIFA-Rent runs reproduce
`attack_evaluation_acns.csv` row for row on Linux.  On Windows they reproduce
`attack_evaluation.csv` on every row where that file's earlier attack version stayed
within its capacities and did not time out.  Details, commands and files:
[`comparison/README.md`](comparison/README.md#baksheesh-7-round-nibble-attack-difa-rents-32-against-the-kernels-48-bak7r_nibble).

**Effective-mask counts** (a diagnostic the paper does not quote; Section 4.4
quotes only the structurally usable counts these outputs also print, 28 and 30
for the two halves $\{0, 3, 4, 7\}$ and $\{1, 2, 5, 6\}$ of the R-groups, which the
tools and the attack sources call Combine A and Combine B, or 28 and 16 in the
random-position attack):
```bash
cd BAKSHEESH/Codes/key_recovery_validation
make                                   # builds both tools
./count_effective_bak_stage1 2000      # Stage 1: 32 / 32 effective, i.e. N_g^eff = 4 per R-group
./count_effective_bak_stage2 2000      # Stage 2, random byte attack: Combine A / B / merge
./count_effective_bak_stage2 2000 ../kifa_property/7r_byte_fault/properties_6r_posinv.txt
                                       # Stage 2, random-position attack (112 position-invariant masks)
```
The first argument is $N_{\mathrm{sample}}$, the number of random (master key,
fault structure) pairs used by the effective-mask test; the shipped outputs
use 2000.  `count_effective_bak_stage2` takes an optional second
argument, the Stage-2 property file (usage:
`./count_effective_bak_stage2 [n_seeds [property_file]]`), which defaults to
`../kifa_property/7r_byte_fault/properties_6r_byte_fault.txt`, so
`./count_effective_bak_stage2 2000` still runs the random byte attack's 126
masks.  The shipped outputs, all at $N_{\mathrm{sample}} = 2000$:

| Output file (under `BAKSHEESH/Results/paper/key_recovery_validation/`) | What it reports |
| --- | --- |
| `8r_stage1_ls_n2000_C.txt` | Stage 1: all 32 7-round masks effective, $N_g^{\mathrm{eff}} = 4$ for each of the 8 R-groups |
| `8r_stage2_n2000_C.txt` | random byte attack: $N_A^{\mathrm{eff}} = 21$ of 28, $N_B^{\mathrm{eff}} = 22$ of 30, $N_{\mathrm{merge}}^{\mathrm{eff}} = 94$ of 126 |
| `8r_stage2_posinv_n2000_C.txt` | random-position attack: $N_A^{\mathrm{eff}} = 21$ of 28, $N_B^{\mathrm{eff}} = 8$ of 16, $N_{\mathrm{merge}}^{\mathrm{eff}} = 80$ of 112 |

Each Stage-2 output names its property file in its header and ends with the
reference counts recorded for that file.  That last line is chosen by an exact
match on the property-file string, so pass the path exactly as written above
(another spelling of the same file prints "No reference counts recorded").  Every simulated
structure in both Stage-2 runs faults byte 0 (`FAULT_BYTE = 0`), including the
position-invariant one.  `./reproduce.sh --surviving-analysis` runs all three
commands after the attack runs (and the GIFT-128 and GIFT-64 tools, the GIFT-64
byte-fault check and the DEFAULT property and fault-position checks; with
`--cipher BAKSHEESH`, only the BAKSHEESH attacks and these three tools run) and
prints to the terminal; it does not rewrite the shipped files.  Because the tools use their own xorshift
generator, the random-position counts and effective-index lists come out
identical on Linux (gcc 11.4) and Windows (MinGW gcc 11.2).

**Per-position kernel-miner scans** (back the Section 4.4 statement that the
kernel miner returns the same number of balanced properties at every byte
position, and the BAKSHEESH half of the corresponding Section 4.2 sentence), in
the six-file format of the GIFT-128 scan, byte fault at $X_{R-8}$ ($X_{27}$):

- `BAKSHEESH/Codes/kifa_property/7r_byte_position_scan/byte{00..15}/`: 32
  7-round properties at every one of the 16 byte positions, the same space at
  every position; it equals `7r_byte_fault/properties_7r_byte_fault.txt`.
- `BAKSHEESH/Codes/kifa_property/6r_byte_position_scan/byte{00..15}/`: 126
  6-round properties at every position.  The spaces differ between positions;
  their 112-dimensional intersection spans the same GF(2) space as
  `7r_byte_fault/properties_6r_posinv.txt`, and position 0 spans the same space
  as `properties_6r_byte_fault.txt`.

At every position and both depths the scan also spans the same space as the
MILP arm's set in `milp/Results/bak/milp_r{6,7}_allpos.json`.
`make -C BAKSHEESH/Codes/kifa_mining scan` (13 to 19 minutes on 20 cores)
reruns both scans into `BAKSHEESH/Results/reproduce/position_scan/`
(gitignored), then runs `diff -r` of each rerun scan folder, `README.txt`
included, against the shipped one; it prints one `IDENTICAL` or `DIFFERS` line
per scan, exits non-zero on a difference and never writes the shipped folders.
The seeds are fixed, so the rerun is byte-identical.
`make -C BAKSHEESH/Codes/kifa_mining scan-inplace` (same run time) rewrites the
shipped folders instead, and `scan-check` repeats only the diff.

**No 7-round property under the nibble fault** (behind the Section 4.4 statement
"no 7-round property exists under this fault").
`BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/nibble{00..31}/` is the kernel
miner, in the same six-file format, 7 rounds after a nibble fault at $X_{R-8}$
($X_{27}$), one round before the fault of the 7R nibble attack, at each of the 32
nibble positions; no attack reads it.  At every position the 1,000 discovery rows have
rank 128, so no nonzero mask of $X_{R-1}$ ($X_{34}$), of any weight, sums to zero on
all of them.  Each row is the XOR-sum over a real fault structure under a random key,
so no 7-round balanced property exists at any nibble position: the validated kernel is
$\{0\}$ and the kernel files hold only their header (the scan's `README.txt`).  DiFA's
bit-level MILP search in the same setting (`python3 milp/nibble_difa.py --cipher
baksheesh --mine`, 4,096 CBC solves) proves no bit balanced at any of the 32
positions; `python3 milp/nibble_difa.py --cipher baksheesh` (seconds, no solver; also
run by `make milp-nibble`) prints the comparison and rewrites
`milp/Results/bak/nibble7_compare.log`, which ends in `PAPER SECTION 4.4 SENTENCE
(...): REPRODUCED`.  `make -C BAKSHEESH/Codes/kifa_mining scan-nibble` (about 2
minutes on 20 cores) reruns the scan into
`BAKSHEESH/Results/reproduce/position_scan/` and diffs it against the shipped folder
(`IDENTICAL`); `scan-nibble-inplace` rewrites the shipped folder and
`scan-nibble-check` repeats only the diff.  `make scan` does not run this scan, so the
two byte scans and their `README.txt` are unchanged.

### GIFT-128 (paper Section 4.2)

40-round cipher on 128-bit blocks, LS-free S-box, sparse round-key
$(V_i, U_i)$ per nibble.  The KIFA attacks, the paper's 7-round nibble attack and
8-round byte attack, use a **joint two-round key guess** per QR group (Sections 2.4
and 4.2 of the paper) to reach FP = 7 under a nibble fault and FP = 8 under a byte
fault.  The paper counts the states from the end ($R = 40$): $X_{R-8}$, $X_{R-7}$,
$X_{R-6}$, $X_{R-3}$ and $X_{R-2}$ are $X_{32}$, $X_{33}$, $X_{34}$, $X_{37}$ and
$X_{38}$ here.

**Attack code**:
- `GIFT128/Codes/key_recovery_attack/7round_attack_kifa_nibble_fault/GIFT128_7round_attack_kifa_nibble_fault.c` (the 7-round nibble attack, FP = 7, nibble fault at nibble 0 of $X_{R-7}$ ($X_{33}$))
- `GIFT128/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/GIFT128_8round_attack_kifa_byte_fault.c` (the 8-round byte attack, FP = 8, byte fault at byte 0 of $X_{R-8}$ ($X_{32}$))

Fault-position note (paper Section 4.2): for the byte fault, the number of
6-round balanced properties is position-dependent, ranging from 20 to 38 across
the 16 byte positions and maximal (38) at byte 0 (paper Appendix C, Table 15); the
full per-position mining
scan is in `GIFT128/Codes/kifa_property/6r_byte_position_scan/` (16 positions,
one folder each; see its `README.txt`). The nibble-fault properties are the same
division properties DiFA analyzes.  The 7R attack loads all 80 5-round
properties at nibble 0 (paper Section 4.2, Appendix C), whose bit
positions before the permutation are DiFA's 5-round set A for an active nibble
in N_0 .. N_15 (DiFA Appendix A), and applies them with the fault injected one
round earlier than DiFA, at $X_{R-7}$ ($X_{33}$), under a joint guess of the last two equivalent
round-keys per QR group.  The effective-mask diagnostic below keeps 64 of them,
the bit positions 4i and 4i+1 before the permutation, which are exactly DiFA's
fault-invariant set A ∩ B.  The 7R attack is run at nibble 0.  Fixing the fault position matters for the 8R byte
attack, whose properties are position-dependent.

**Per-position kernel-miner scans** (back the paper Section 4.2 statements that
the number of 6-round properties under a byte fault varies from 20 to 38 across the
16 byte positions and is 38 at byte 0, the position the 8-round byte attack fixes,
and that under the nibble fault every nibble position gives the same number of
properties; the other two scans show that position 0 also attains the maximum at
each attack's second depth), in the six-file format of the 6-round byte
scan, one folder per position with a `README.txt` per scan:

- `GIFT128/Codes/kifa_property/6r_byte_position_scan/byte{00..15}/`: 6-round
  properties under a byte fault (the 8R byte attack's Stage-1 depth, $X_{R-2}$
  ($X_{38}$) in the attack): 20 to 38, 38 at bytes 0, 1, 8 and 9 (paper
  Section 4.2 and Appendix C, Table 15).  This is
  the reference scan; the script below does not rewrite it.
- `GIFT128/Codes/kifa_property/5r_byte_position_scan/byte{00..15}/`: 5-round
  properties at $X_{R-3}$ ($X_{37}$) under a byte fault at $X_{R-8}$ ($X_{32}$) (the 8R byte attack's Stage-2 depth):
  124 at bytes 0, 1, 4, 5, 8, 9, 12 and 13 and 120 at the other eight; the spaces
  differ between positions and share a 64-dimensional common subspace.
- `GIFT128/Codes/kifa_property/5r_nibble_position_scan/nibble{00..31}/`: 5-round
  properties at $X_{R-2}$ ($X_{38}$) under a nibble fault at $X_{R-7}$ ($X_{33}$) (the
  7R nibble attack's Stage-1 depth): 80 at every one of the 32 nibble positions; nibbles 0–15 give one space and
  nibbles 16–31 another, sharing a 64-dimensional subspace.
- `GIFT128/Codes/kifa_property/4r_nibble_position_scan/nibble{00..31}/`: 4-round
  properties at $X_{R-3}$ ($X_{37}$) under the same fault (Stage-2 depth): 128 at every
  position, every state bit being balanced.

So position 0 attains the maximum count in all four scans.  At position 0 each of
the three new scans spans the same GF(2) space as the property file the attack
loads (`6r_byte_fault/properties_5r_byte_fault.txt`,
`5r_nibble_fault/properties_5r_nibble_fault.txt` and
`5r_nibble_fault/properties_4r_nibble_fault.txt`; ranks in each scan's
`README.txt`).  `make -C GIFT128/Codes/kifa_mining scan` (about 19 minutes on 20
cores, per its Makefile) builds `kmine_gift128.c`, which includes the artifact's
own `GIFT128/Codes/cipher_ref/gift128_ref.c`, reruns the three new scans into
`GIFT128/Results/reproduce/position_scan/` (gitignored) and runs `diff -r` of each
against the shipped folder, `README.txt` included, printing one `IDENTICAL` or
`DIFFERS` line per scan; `scan-inplace` rewrites the shipped folders instead.
The seeds are fixed, so the rerun is byte-identical.

**Effective-mask counts** (a diagnostic the paper does not quote; Appendix C
lists all 80, 128, 38 and 124 properties, in Tables 13, 14, 16 and 17):
`count_effective_gift128 5r 2000` (7R nibble attack) and
`count_effective_gift128 6r 2000` (8R byte attack), both run by
`./reproduce.sh --surviving-analysis` from
`GIFT128/Codes/key_recovery_validation/`, produce
`GIFT128/Results/paper/key_recovery_validation/5r_effective_masks_C_n2000.txt`
(64 of 80, 64 of 128) and `6r_effective_masks_C_n2000.txt` (38 of 38, 80 of
124).  The tool does not use the attacks' fault round.  It injects the fault
one round later, at $X_{R-6}$ ($X_{34}$) for the nibble fault and $X_{R-7}$ ($X_{33}$)
for the byte fault (the `fault_round=34` / `33` in each output header), so a Stage-1 mask
is checked after peeling one round and a Stage-2 mask after peeling two.  For
each mask it changes one nibble of $\bar K$ of the innermost peeled round at a
time, with every other round key correct, and counts the mask as effective if
some such change alters the parity on at least one of the 2000 structures.
The attacks fault $X_{R-7}$ ($X_{33}$) / $X_{R-8}$ ($X_{32}$) and apply the same masks
(their sources treat them as round-position-invariant) at $X_{R-2}$ ($X_{38}$) for
Stage 1 and $X_{R-3}$ ($X_{37}$) for Stage 2, under the joint
guess of $(\bar K_{R-1}, \bar K_{R-2})$, the candidate space over which the
attacks filter.  For Stage 1 the two frames were compared with a
check built from this tool's own primitives (2000 structures, not shipped):
with the fault at the attacks' $X_{R-7}$ / $X_{R-8}$, a two-round peel and one
nibble of $\bar K_{R-2}$ changed while $\bar K_{R-1}$ stays correct, it gives
64 of 80 with the same effective-index list and 38 of 38, matching the shipped
files.  The GIFT-64 tools follow the same one-round-later convention
(`fault_round=23` / `22`, against the attacks' 22 / 21).  The BAKSHEESH tools,
by contrast, fault the attacks' own round ($X_{R-8}$, i.e. $X_{27}$).

| Run | Command | Expected outcome |
| --- | --- | --- |
| 7R nibble smoke | `./GIFT128_7round_attack_kifa_nibble_fault 20 1` (in `7round_attack_kifa_nibble_fault/`) | `Stage 2 surviving mk: 1` on Linux (the `mk_keyspace length` line above it is the Stage-1 count) |
| 8R byte smoke | `./GIFT128_8round_attack_kifa_byte_fault 10 1` (in `8round_attack_kifa_byte_fault/`) | `Stage 2 surviving mk: 1` on Linux |
| Paper Table 3 trial | `python3 scripts/run_attack_evaluation.py --cipher GIFT128 --timeout 21600` | per-attack NumStr ranges |

**Paper Table 3 (GIFT-128 results) source**: `GIFT128/Results/paper/attack_evaluation_acns.csv` — 723 rows: `7round_attack_kifa_nibble_fault` at NumStr ∈ {1, 2, 5, 6, 7, 8, 9, 10, 15, 20, 30, 50} and `8round_attack_kifa_byte_fault` at NumStr ∈ {1, 2, 3, 4, 5, 6, 7, 8, 10, 15, 20, 30}, 30 seeds per cell, no TIMEOUT rows.  The grid is finer than the earlier baseline's around the transition (it adds NumStr 6–9 for the 7R nibble attack and 6–8 for the 8R byte attack), which is where the success rate moves.  The 8R byte NumStr = 4 cell holds 33 rows for 30 seeds — see [Which CSV the paper quotes](#which-csv-the-paper-quotes).  **Pass `--timeout 21600`** when re-measuring: the low-NumStr cells can exceed the 1-hour default.  Paper Table 4, which compares the 8-round byte attack under each miner's properties, is a separate measurement and lives in [`comparison/`](comparison/README.md).

### GIFT-64 (paper Section 4.3)

28-round cipher on 64-bit blocks with the LS-free GIFT S-box and a sparse round key:
$V_i$ and $U_i$ enter bits $4i$ and $4i+1$ of nibble $i$.  The two KIFA attacks of the
paper, its 7-round byte attacks (the random byte attack and the random-position byte
attack), fault one byte of $X_{R-7}$ ($X_{21}$, $R = 28$) and cover the last 7 rounds
(FP = 7, input-structure
size $2^8 = 256$), one round beyond the prior best FP 6.  Both guess two equivalent round
keys jointly per QR group in each of two phases (Stages 1 and 2 of paper Section 4.3),
as the GIFT-128 attacks do, and both
leave $N_{mk} = 2^{32}$ in all 30 trials at NumStr 64 (100,288 CCP injections; the two
GIFT-64 KIFA rows of paper Table 1 with $N_{mk} = 2^{32}$, and the bold rows of paper
Table 5).  Their two-fault-set versions add a second set of byte
structures two rounds earlier, at $X_{R-9}$ ($X_{19}$), as DiFA does; it pins
$\bar K_{R-4}$ ($\bar K_{24}$), and the master key is recovered uniquely in all 30 trials
with NumStr $64 + 16$ (125,360 CCP injections) for the random byte attack (the paper
Table 1 row KIFA 7‡, random byte, $N_{mk} = 1$) and with $64 + 32$ (150,432) for the
random-position one (see [Two fault sets](#two-fault-sets) below).

**Attack code**:
- `GIFT64/Codes/key_recovery_attack/7round_attack_kifa_byte_fault/GIFT64_7round_attack_kifa_byte_fault.c` (the random byte attack: random byte fault, fixed at byte 0 of $X_{R-7}$ ($X_{21}$); paper Section 4.3 and Table 5)
- `GIFT64/Codes/key_recovery_attack/7round_attack_kifa_random_position_byte_fault/GIFT64_7round_attack_kifa_random_position_byte_fault.c` (the random-position byte attack: random-position byte fault, one of the 8 bytes of $X_{R-7}$ ($X_{21}$), drawn uniformly for each structure; paper Section 4.3 and Table 5)
- `GIFT64/Codes/key_recovery_attack/7round_attack_kifa_byte_fault_two_sets/GIFT64_7round_attack_kifa_byte_fault_two_sets.c` (two fault sets: byte 0 of $X_{R-7}$ ($X_{21}$), then byte 0 of $X_{R-9}$ ($X_{19}$); paper Section 4.3 and the Table 1 row KIFA 7‡, random byte)
- `GIFT64/Codes/key_recovery_attack/7round_attack_kifa_random_position_byte_fault_two_sets/GIFT64_7round_attack_kifa_random_position_byte_fault_two_sets.c` (two fault sets, a random byte of $X_{R-7}$ ($X_{21}$) and then of $X_{R-9}$ ($X_{19}$) for each structure; not a Table 1 row)
- `GIFT64/Codes/key_recovery_attack/6round_attack_kifa_nibble_fault/GIFT64_6round_attack_kifa_nibble_fault.c` (6R, nibble 0 of $X_{22}$), kept from the earlier artifact version; no Table 1 row comes from it

The random-position source is the chosen-position program with a header block, the
Phase-1 property file, the fault position of each structure (`RANDOM_POSITION`,
`pos_rand8()`, `s_f[fpos]`) and a `Fault bytes (random per structure)` line added, as
in the BAKSHEESH and DEFAULT random-position attacks; the attack never reads the
position.  The positions come from a xorshift stream of their own, seeded by `seed`,
so a seed draws the same master key and base plaintexts in both attacks and only the
faulted byte differs.  CLI of both: `./<binary> [num_str [seed]]`; `reproduce.sh`
runs both at NumStr 64 (4 with `--quick`), and the two two-set attacks at $64 + 16$
($4 + 4$ with `--quick`; written `64:16` in its attack list).

**Phases and the property file each reads** (all under
`GIFT64/Codes/kifa_property/5r_byte_fault/`; $X_r$ is the state entering round $r$,
rounds 0..27, so $X_{26}$, $X_{25}$ and $X_{24}$ are the paper's $X_{R-2}$, $X_{R-3}$
and $X_{R-4}$; Phases 1 and 2 are the paper's Stages 1 and 2):

| Phase | Guessed per QR group | State | File (props) |
| --- | --- | --- | --- |
| 1 | $\bar K_{27}$ (R-group) and $\bar K_{26}$ (Q-group), $2^{16}$ | $X_{26}$ | `properties_5r_byte_fault.txt` (30, chosen position) or `properties_5r_posinv.txt` (24, random position) |
| 2 | $\bar K_{25}$ (R-group) and $\bar K_{24}$ (Q-group), $2^{16}$, peeled with the Phase-1 key | $X_{25}$, then $X_{24}$ | `properties_4r_byte_fault.txt` (64) at $X_{25}$, `properties_3r_byte_fault.txt` (64) at $X_{24}$ |
| 3 (two-set attacks only) | $\bar K_{24}$ per nibble (2 bits), for each Phase-2 pair; set 2 peeled with the Phase-1 and Phase-2 keys | $X_{24}$ of set 2 (fault at $X_{19}$) | `properties_5r_byte_fault.txt` (30, chosen position) or `properties_5r_posinv.txt` (24, random position) |

`properties_5r_posinv.txt` holds the 24 masks balanced at every byte position of
$X_{21}$: the intersection of the 8 per-position spaces of
`5r_byte_position_scan/` (below), 24 of the 30 byte-0 masks (paper Appendix D
(GIFT-64), Table 18, lists the 30 and marks the 24 in bold).  The 4-round and 3-round files (and
`properties_2r_byte_fault.txt`, which neither attack reads) list all 64 state bits,
and every bit of $X_{R-3}$ ($X_{25}$), $X_{R-4}$ ($X_{24}$) and $X_{R-5}$ ($X_{23}$) is
balanced at every one of the 8 byte positions of the fault (`check_gift64_byte_fault`,
below: 1,000 keys × 1,000 structures per key at each position, no exception), so the
random-position attack reads them as they stand.

**The $2^{32}$ floor comes from $\bar K_{R-4}$ ($\bar K_{24}$).**  The 3-round
properties at $X_{R-4}$ ($X_{24}$) hold for every guess of $\bar K_{R-4}$, because every
nibble value of $X_{R-4}$ occurs an even number of times in every fault structure, at
every byte position: `check_gift64_byte_fault` finds no exception on any of its
$8 \times 10^6$ structures, and on none of them does a wrong guess of a
$\bar K_{24}$ nibble ($\delta \in \{1, 2, 3\}$ on its two key bits) give a nonzero
bit sum at $X_{24}$.  At $X_{R-3}$ ($X_{25}$) the bits are balanced without that: some
nibble of $X_{25}$ takes a value an odd number of times on about 69 % of the
structures (692,689 to 694,868 of $10^6$ per position), and a wrong $\bar K_{25}$
nibble guess is rejected by some bit sum at $X_{25}$ on about 56 %.  A wrong
$\bar K_{24}$ nibble maps the multiset of $X_{24}$ values to another multiset with
even multiplicities, so no bit sum at $X_{24}$ can reject it, all 256 $\bar K_{24}$
values of each group survive (`r2_keyspace length: 256 256 256 256`), and the 32 bits
of $\bar K_{R-4}$ cannot be filtered.  The 4-round properties at $X_{25}$
do filter: in every one of the 181 runs of the 420 below that report $2^{32}$ (80
chosen position, 101 random position), Phase 1 left one candidate per group and
Phase 2 one $\bar K_{25}$ value and all 256 $\bar K_{24}$ values per group (checked
with a copy of the two sources that also prints the distinct values per group; it
gives the same `mk_keyspace` as the shipped sources in all 420 runs).  So from
$2^{32}$ on, $K_{27}$, $K_{26}$ and $K_{25}$ are known, and the GIFT-64 key schedule
makes $K_{24}..K_{27}$ the whole 128-bit key state.

<a id="two-fault-sets"></a>**Two fault sets** (`7round_attack_kifa_byte_fault_two_sets/`,
`7round_attack_kifa_random_position_byte_fault_two_sets/`; paper Section 4.3 and the
Table 1 row KIFA 7‡, random byte).  The last four rounds are peeled from the outside
in with two sets of byte-fault structures:

- **Set 1**, NumStr $N_{S,1}$ (`num_str`): byte 0 (random position: a random byte per
  structure) of $X_{R-7}$ ($X_{21}$).  Phases 1 and 2 are those of the one-set attack,
  run on the same `rand()` (and position) draws, so they print the same `r1_keyspace` and
  `r2_keyspace` lines for a seed.  They fix $\bar K_{R-1}$, $\bar K_{R-2}$, $\bar K_{R-3}$
  ($\bar K_{27}$, $\bar K_{26}$, $\bar K_{25}$) and leave the $2^{32}$ values of
  $\bar K_{R-4}$ ($\bar K_{24}$), printed as `set-1 key space after Phases 1-2`.
- **Set 2**, NumStr $N_{S,2}$ (`num_str2`): byte 0 (random position: a random byte per
  structure) of $X_{R-9}$ ($X_{19}$), two rounds earlier.  Its 5-round properties hold at
  $X_{R-4}$ ($X_{24}$), where set 1's 3-round properties pass every guess.  **Phase 3**
  decrypts the set-2 ciphertexts through the three recovered rounds to
  $S(X_{24}) \oplus \bar K_{24}$ and guesses $\bar K_{24}$ per nibble (its two bits
  $\bar V$, $\bar U$): a guess survives if every property supported in that nibble sums
  to 0 over every set-2 structure.  Of the $(\bar K_{25}, \bar K_{24})$ pairs Phase 2
  left in each QR group, those whose $\bar K_{24}$ part survives are kept
  (`r3_keyspace length`), and $N_{mk}$ is the Phase-1 count times their product
  (`mk_keyspace length`).
- A **unique candidate** is turned into the master key (reverse key schedule from
  $K_{24}..K_{27}$), printed (`recovered master key`) and checked by a full 28-round
  encryption of one known pair, the fault-free base plaintext of set-1 structure 0 and its
  ciphertext (`28-round encryption check ... -> PASS`); only after that is it compared
  with the master key drawn for the seed.

*FP convention.*  FP 7 is counted from the first fault set, at $X_{R-7}$ ($X_{21}$).  The
second set is two rounds deeper into the cipher, at $X_{R-9}$ ($X_{19}$), as in DiFA,
whose first set gives its FP 6 on GIFT-64 and whose second set is injected two rounds
earlier (the ‡ of paper Table 1).  The fault count covers both sets:
$(N_{S,1} + N_{S,2}) \times 1{,}567$ CCP injections.

*Property files.*  Set 2 reads the file Phase 1 reads, now at $X_{24}$:
`properties_5r_byte_fault.txt` (30) in the chosen-position attack and
`properties_5r_posinv.txt` (24) in the random-position one.  The kernel-miner scan of all
8 byte positions of $X_{19}$, `GIFT64/Codes/kifa_property/5r_byte_position_scan_x19/`
(below), backs both: 30 properties at every position, byte 0 spanning the same space as
`properties_5r_byte_fault.txt` (ranks 30/30/30), and the 24-dimensional subspace
balanced at every position the same space as `properties_5r_posinv.txt` (24/24/24).
Every run also prints a self-check that reads the real $X_{24}$ (the attack does not use
it): `the 30 props hold on 16 of 16 set-2 structures` (24 props in the random-position
attack).  The 24 properties leave a single bit in 8 of the 16 nibbles of $X_{24}$
(nibbles 4–7 and 12–15, against nibbles 4 and 7 for the 30), so a wrong $\bar K_{24}$
nibble is rejected less often per structure and the random-position attack needs more
set-2 structures.

*CLI and sources.*  `./<binary> [num_str [num_str2 [seed]]]`, defaults 64 and 16;
`num_str2 = 0` gives the one-set attack's $2^{32}$.  Set 2 is drawn after every set-1
draw (plaintexts from `rand()`, positions from the one-set random-position attack's
xorshift stream), so set 1 is the one-set instance of the seed.  The random-position
two-set source is the chosen-position one with the property files, the fault position
of each structure and the `Fault bytes` lines changed; its header lists every
difference.  On 240 runs (both attacks, NumStr 8, 16, 24 and 64, seeds 1–30) the
`r1_keyspace` and `r2_keyspace` lines, set 1's `Fault bytes` line and the set-1 count
equal the lines and the `mk_keyspace length` of the one-set binaries.

*Results* (`GIFT64/Results/paper/attack_evaluation_acns.csv`, `num_str = 64`,
`attack = <attack directory>_ns2_<NS2>`, 30 seeds per cell; the mean is over the 30
values of $N_{mk}$, as in the other tables):

| NS2 | #Faults (CCP) | random byte: mean $N_{mk}$ | $N_{mk} = 1$ | random-position byte: mean $N_{mk}$ | $N_{mk} = 1$ |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 106,556 | 12.9 | 2/30 | 273.6 | 0/30 |
| 8 | 112,824 | 1.53 | 21/30 | 4.10 | 12/30 |
| **16** | **125,360** | **1** | **30/30** | 1.43 | 26/30 |
| 32 | 150,432 | 1 | 30/30 | **1** | **30/30** |

All 240 runs have `status = OK` and `mk_correct = yes`; the largest $N_{mk}$ per cell
is 96, 6, 1, 1 (random byte) and 5,184, 18, 9, 1 (random position).  Each of the 151
runs with $N_{mk} = 1$, rerun on its own, prints `-> PASS` and recovers exactly the
master key drawn for its seed.  The random byte row at NS2 = 16 is the Table 1 row KIFA
7‡, random byte ($N_{mk} = 1$ at 125,360 faults).

**Paper data source**: `GIFT64/Results/paper/attack_evaluation_acns.csv`, 660 rows:
the 240 of the two-set attacks (above) and 420 for both one-set 7R attacks at NumStr
∈ {4, 8, 16, 24, 32, 48, 64}, 30 seeds per cell, all `status = OK`, and the real master
key inside the reported key space (`mk_correct = yes`) in all 660.  No one-set run goes
below $2^{32}$.  The one-set rows are **paper Table 5**, which prints NumStr 16 to 64
(the random byte attack is the chosen-position column, the random-position byte attack
the random-position one) and gives the $N_{mk} = 2^{32}$ column as a percentage: 3.3,
23.3, 50.0, 90.0 and 100 % for the random byte attack and 13.3, 56.7, 70.0, 96.7 and
100 % for the random-position byte attack:

| NumStr | #Faults (CCP) | chosen position: mean $N_{mk}$ | $N_{mk} = 2^{32}$ | random position: mean $N_{mk}$ | $N_{mk} = 2^{32}$ |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 6,268 | $2^{57.85}$ | 0/30 | $2^{58.25}$ | 0/30 |
| 8 | 12,536 | $2^{45.22}$ | 0/30 | $2^{46.84}$ | 0/30 |
| 16 | 25,072 | $2^{38.32}$ | 1/30 | $2^{37.84}$ | 4/30 |
| 24 | 37,608 | $2^{34.06}$ | 7/30 | $2^{34.53}$ | 17/30 |
| 32 | 50,144 | $2^{32.80}$ | 15/30 | $2^{32.96}$ | 21/30 |
| 48 | 75,216 | $2^{32.10}$ | 27/30 | $2^{32.05}$ | 29/30 |
| **64** | **100,288** | $\mathbf{2^{32}}$ | **30/30** | $\mathbf{2^{32}}$ | **30/30** |

The mean is over the 30 values of $N_{mk}$ (the log2 of the mean, as in the other
tables).  Below NumStr 24, Phase 1 does not always leave a single candidate; the
attack then runs Phase 2 from the real Phase-1 key and reports the product of the two
phases' counts as an estimate (the `r2_keyspace` line says which case applies).
`GIFT64/Results/paper/attack_evaluation.csv` is the earlier baseline: the 6R nibble
attack (which bottoms out at about $2^{46.8}$ and never reaches $N_{mk} = 1$) and the
chosen-position 7R attack at NumStr 1 to 128, whose 150 rows at NumStr 4, 8, 16, 32
and 64 agree seed by seed with the `_acns` file.

| Run | Command | Expected outcome |
| --- | --- | --- |
| Chosen position (1 seed) | `cd GIFT64/Codes/key_recovery_attack/7round_attack_kifa_byte_fault && ./GIFT64_7round_attack_kifa_byte_fault 64 1` | `r1_keyspace length: 1 1 1 1`, `r2_keyspace length: 256 256 256 256`, `mk in mk_keyspace`, `mk_keyspace length: 4294967296`, under a second |
| Random position (1 seed) | `cd GIFT64/Codes/key_recovery_attack/7round_attack_kifa_random_position_byte_fault && ./GIFT64_7round_attack_kifa_random_position_byte_fault 64 1` | the same with `Props 5R/4R/3R = 24/64/64` and a `Fault bytes (random per structure)` line, under a second |
| Two fault sets, random byte (1 seed) | `cd GIFT64/Codes/key_recovery_attack/7round_attack_kifa_byte_fault_two_sets && ./GIFT64_7round_attack_kifa_byte_fault_two_sets 64 16 1` | `r1_keyspace length: 1 1 1 1`, `r2_keyspace length: 256 256 256 256`, `r3_keyspace length: 1 1 1 1`, `mk in mk_keyspace`, `mk_keyspace length: 1`, `recovered master key: 2923be84e16cd6ae529049f1f1bbe9eb`, `-> PASS`, under a second |
| Two fault sets, random position (1 seed) | `cd GIFT64/Codes/key_recovery_attack/7round_attack_kifa_random_position_byte_fault_two_sets && ./GIFT64_7round_attack_kifa_random_position_byte_fault_two_sets 64 16 1` | the same with `Props 5R/4R/3R = 24/64/64`, `Props set 2 (5R at X_24) = 24` and two `Fault bytes` lines, under a second |
| Both grids | `python3 scripts/run_attack_evaluation.py --cipher GIFT64 --attack <attack>` | 30 seeds per NumStr of the grid above |
| Both two-set grids | `python3 scripts/run_attack_evaluation.py --cipher GIFT64 --attack <two-set attack directory>` | NumStr 64 with NS2 ∈ {4, 8, 16, 32}, 30 seeds each (the two-set table above) |
| Byte-fault check (Section 4.3) | `cd GIFT64/Codes/key_recovery_validation && make check && ./check_gift64_byte_fault` | `ALL CHECKS PASS`; the shipped `GIFT64/Results/paper/key_recovery_validation/gift64_byte_fault_check.txt` apart from `Time:`; about 2.5 min on 20 threads |
| Finish the $2^{32}$ (optional) | `cd GIFT64/Codes/key_recovery_validation && make && ./bf_k24_gift64 --seed 1` | `K_24 guesses that encrypt P to C: 1`, `RECOVERED EXACTLY THE MASTER KEY DRAWN FOR THE SEED.`, about 26 s on 20 threads |

The outcomes are those of the shipped `expected_result.txt` files (NumStr 64, for the
two-set attacks $64 + 16$, seed 1), recorded on Windows (MinGW gcc 11.2); on another
platform `rand()` selects a different instance for the same seed (see **Determinism**
above).

**Finishing the $2^{32}$ candidates** (optional; the paper's $N_{mk}$ is the count
before this step).  `GIFT64/Codes/key_recovery_validation/bf_k24_gift64.c` tries all
$2^{32}$ values of $K_{24} = (V_{24}, U_{24})$ with one known plaintext–ciphertext pair
and prints every master key that encrypts $P$ to $C$.  It takes $K_{25}$, $K_{26}$,
$K_{27}$ and the pair as hex arguments (`./bf_k24_gift64 K25 K26 K27 P C`), or, with
`--seed S`, rebuilds the instance both 7R attacks draw for seed $S$ (the master key and
the base plaintext of structure 0 from `rand()`; $C$ its fault-free ciphertext) and
takes $K_{25..27}$ from the key schedule, the values the attacks recover whenever they
report $2^{32}$; the search itself never reads the master key, which is compared with
the result afterwards.  It runs the artifact's reference cipher
(`GIFT64/Codes/cipher_ref/gift64_ref.c`, whose three official test vectors it checks
first) and a table-based copy of it for the search.  Its Makefile builds it with `-O3`
and OpenMP where the compiler accepts it (no `-march=native`); without OpenMP it builds
and runs on one thread.  Measured for this version on Windows (MinGW gcc 11.2): with
`--seed 1`, `--seed 2`, `--seed 11` and the explicit-argument call for seed 1, exactly
one $K_{24}$ guess passed every time and it gave exactly the real master key drawn for
the seed, in 25.0 to 26.3 s on 20 threads; the one-thread build (no OpenMP) gave the
same output for seed 1 in 380 s.  The seed-1 output is shipped as
`GIFT64/Results/paper/key_recovery_validation/bf_k24_seed1.txt`.  `make validation`
builds it; `reproduce.sh` does not run it.

**Byte-fault check** (backs the Section 4.3 statements on $X_{R-3}$ and $X_{R-4}$).
`GIFT64/Codes/key_recovery_validation/check_gift64_byte_fault.c` runs the artifact's
reference cipher (`GIFT64/Codes/cipher_ref/gift64_ref.c`, included by relative path;
its three official test vectors are checked first) with a byte fault at each of the 8
bytes of $X_{R-7}$ ($X_{21}$): 1,000 random master keys × 1,000 structures per key per
position, each structure a fresh base plaintext with the faulted byte swept over all
256 values ($8 \times 10^6$ structures).  Per position it counts the structures on
which some bit of $X_{R-5}$ ($X_{23}$), $X_{R-4}$ ($X_{24}$) or $X_{R-3}$ ($X_{25}$)
has a nonzero XOR, on which some nibble of $X_{24}$ takes a value an odd number of
times, and on which a wrong $\bar K_{24}$ nibble guess is rejected by a bit sum at
$X_{24}$: 0 in every column at every position.  Two controls must fail and do: some
nibble of $X_{R-2}$ ($X_{26}$) has a value of odd multiplicity on all $10^6$ structures
of every position, and some bit of $X_{R-1}$ ($X_{27}$) is unbalanced on 999,984 to
999,996.  It also checks the property files the attacks read: the 2R, 3R and 4R files
list exactly the 64 single bits, the bits of $X_{26}$ balanced on every structure at
byte 0 are exactly the 30 of `properties_5r_byte_fault.txt`, and those balanced at
every position exactly the 24 of `properties_5r_posinv.txt` (30 at each position).
The PRNG is the fixed-seed xorshift of the DEFAULT checks, so the counts do not depend
on the platform or the thread count; built by `make` (or `make check`) with `-O3` and
OpenMP where available, no `-march=native`.  Measured on Windows (MinGW gcc 11.2):
`ALL CHECKS PASS` in 140.5 s on 20 threads; a one-thread run of 1/40 of the work
(`-k 25`) took 31 s, so the full run on one thread is about 21 minutes (not measured).
Output: `GIFT64/Results/paper/key_recovery_validation/gift64_byte_fault_check.txt`;
`./reproduce.sh --surviving-analysis` runs it.

**DiFA's method finds the same properties.**  The bit-level balanced-bit search of
DiFA (ACNS 2023), run with the artifact's division-property MILP model extended to
GIFT-64 (`milp/mine_gift64/mine.py`; CBC, 1,536 solves, 70 s on 20 processes), proves
exactly the kernel miner's 30 bits of $X_{R-2}$ ($X_{26}$) five rounds after a byte
fault at byte 0 of $X_{R-7}$ ($X_{21}$), and no other bit; at every other byte position
it proves exactly that position's 30 kernel-miner bits, so its position-invariant set
is the same 24; and it proves all 64 bits of $X_{R-3}$ ($X_{25}$) and of $X_{R-4}$
($X_{24}$) at every position.  So on GIFT-64 the two 7R byte attacks get the same
property sets from DiFA's method as from the kernel miner: their FP 7 comes from the
byte fault, not from the miner.  Arm A is in
`GIFT64/Codes/difa_property/7r_byte_fault/` (read by no attack);
`python3 milp/mine_gift64/compare.py --check` (seconds, no solver; also run by
`make arms`) prints the comparison and diffs arm A against the shipped files.  Details
in [`milp/README.md`](milp/README.md) section 5.

**Under a nibble fault as well** (behind the first sentence of Section 4.3, "Under a
nibble fault the kernel miner returns only balanced properties that DiFA already
reports").  Five rounds after a nibble fault at $X_{R-7}$ ($X_{21}$), the depth a 7R
nibble attack would read, the kernel miner returns 16 properties of $X_{R-2}$
($X_{26}$) at every one of the 16 nibble positions
(`GIFT64/Codes/kifa_property/5r_nibble_position_scan/`, below): single bits, bit 0 of
every nibble (bits $4i$, in the PRE-P and the POST-P frame alike), the same 16 at every
position.  DiFA's bit-level MILP search (`python3 milp/nibble_difa.py --cipher gift64
--mine`; CBC, 2,048 solves, 196 s on 20 processes) proves exactly these 16 bits at
every position, and after four rounds of a nibble fault at $X_{R-6}$ ($X_{22}$), the
6R nibble attack's depth, all 64 bits of $X_{26}$ at every position, the 64 of the
kernel miner's `4r_nibble_position_scan/`.  At both depths and all 16 positions the
kernel miner's space is therefore exactly the span of the bits DiFA's method proves.
`python3 milp/nibble_difa.py --cipher gift64` (seconds, no solver; also run by
`make milp-nibble`) prints the per-position comparison and rewrites
`milp/Results/gift64/nibble_compare.log`, which ends in `PAPER SECTION 4.3 SENTENCE
(...): REPRODUCED`.

The validation tools `count_effective_gift64` and `surviving_gift64` under
`GIFT64/Codes/key_recovery_validation/` run via `./reproduce.sh --surviving-analysis`;
they are diagnostics the paper does not quote, and they fault byte 0 (or nibble 0) one
round later than the attacks (see the GIFT-128 note above).

**Per-position kernel-miner scans** (back the GIFT-64 half of the paper
Section 4.2 sentence "Unlike on GIFT-64 and BAKSHEESH, where the kernel miner
returns the same number of balanced properties at every byte position" and the
Section 4.3 statement "every byte position giving the same number of properties",
the position-invariant set the random-position attack reads, the set-2 property files
of the two two-set attacks, and the nibble-fault sentence of Section 4.3), in the
six-file format of the GIFT-128 scan:

- `GIFT64/Codes/kifa_property/4r_nibble_position_scan/nibble{00..15}/`: 4-round
  properties at $X_{R-2}$ ($X_{26}$) under a nibble fault at $X_{R-6}$ ($X_{22}$) (the
  6R nibble attack's depth).
  64 at every one of the 16 nibble positions: every discovery row is zero, so
  all 64 bits are balanced.  The paper's same-count statement is about byte
  positions, so this scan's `README.txt` claims nothing about it; the scan backs the
  nibble-fault sentence of Section 4.3 (all 64 bits, the same as DiFA's).
- `GIFT64/Codes/kifa_property/5r_byte_position_scan/byte{00..07}/`: 5-round
  properties at $X_{R-2}$ ($X_{26}$) under a byte fault at $X_{R-7}$ ($X_{21}$) (the
  Phase-1 depth of the four 7R byte attacks).  30 at every one of the 8 byte
  positions, all single bits; the sets differ between positions and share a
  24-dimensional common subspace, which spans the same GF(2) space as
  `5r_byte_fault/properties_5r_posinv.txt` (ranks 24/24/24).  The 6 byte-0 bits
  outside it are bits 21, 25, 49, 53, 57 and 61 of $X_{26}$.
- `GIFT64/Codes/kifa_property/5r_byte_position_scan_x19/byte{00..07}/`: 5-round
  properties at $X_{R-4}$ ($X_{24}$) under a byte fault at $X_{R-9}$ ($X_{19}$) (the
  second fault set of the two two-set attacks).  30 at every one of the 8 byte positions;
  byte 0 spans the same GF(2) space as `5r_byte_fault/properties_5r_byte_fault.txt`
  (30/30/30) and the 24-dimensional common subspace the same space as
  `5r_byte_fault/properties_5r_posinv.txt` (24/24/24), so each two-set attack reads its
  Phase-1 file for set 2 as well.  Its seeds are offset (`seed_off` in
  `scripts/kernel_position_scan.py`) from those of the $X_{21}$ scan.
- `GIFT64/Codes/kifa_property/5r_nibble_position_scan/nibble{00..15}/`: 5-round
  properties at $X_{R-2}$ ($X_{26}$) under a nibble fault at $X_{R-7}$ ($X_{21}$),
  read by no attack (the nibble-fault comparison with DiFA above).  16 at every one of
  the 16 nibble positions, the same 16 single bits at every position.  At nibbles 5, 9
  and 14 the discovery rows leave a 17-dimensional candidate space, and validation
  removes the 17th dimension; this is a sampling effect of the 1,000 discovery rows
  (with another discovery seed other positions show it), not a property.  Rerun by `make -C GIFT64/Codes/kifa_mining scan-nibble`
  (under a minute on 20 cores), not by `make scan`; its seeds are offset from those of
  the other scans.

At position 0 each of the first three scans spans the same GF(2) space as the property file
the chosen-position attacks load (64/64/64 and 30/30/30 for the ranks of scan, file
and union; see each scan's `README.txt`).
`make -C GIFT64/Codes/kifa_mining scan` (about 5.5 minutes on 20 cores) reruns
the three scans into `GIFT64/Results/reproduce/position_scan/` (gitignored), then
runs `diff -r` of each rerun scan folder, `README.txt` included, against the
shipped one; it prints one `IDENTICAL` or `DIFFERS` line per scan, exits
non-zero on a difference and never writes the shipped folders.  The seeds are
fixed, so the rerun is byte-identical.
`make -C GIFT64/Codes/kifa_mining scan-inplace` (same run time) rewrites the
shipped folders instead, and `scan-check` repeats only the diff.  The method is
the one behind the GIFT-128 scan, described in the header of
`scripts/kernel_position_scan.py`.  That
script carries its own verbatim copy of the null-space routine
`milp/mine_gift/kernel.py:nullspace`, so the scans of both ciphers need
nothing from `milp/`.  For the nibble scan, `scan-nibble`, `scan-nibble-check` and
`scan-nibble-inplace` are the three targets above; `make scan` does not run it, so
the three other scans and their `README.txt` are unchanged.

### DEFAULT (paper Section 4.1)

80-round cipher $E_{\mathsf{DL}} \circ E_{\mathsf{DC}} \circ E_{\mathsf{DL}}$; the
DEFAULT-LAYER S-box has $|\mathrm{LS}| = 4$ ($d = 2$, output linear structures
$\{0, 5, a, f\}$).  Every attack below faults the last DEFAULT-LAYER (28 rounds,
counted 0..27 as in the sources) and leaves DEFAULT-CORE untouched.  The paper
counts these states from the end of the cipher: $X_{27}$, $X_{26}$, $X_{25}$,
$X_{19}$ and $X_{18}$ here are $X_{R-1}$, $X_{R-2}$, $X_{R-3}$, $X_{R-9}$ and
$X_{R-10}$ there ($R = 80$; the layer is rounds $R-28$ to $R-1$).  The paper calls the
random-position FP-9 and FP-10 attacks below the 9-round nibble attack and the
10-round byte attack, and their Stages 1–3 are the stages of paper Section 4.1.  Two
key schedules are implemented:

- **rotating** (the published DEFAULT): $K_0 = K$, $K_{i+1} = R'^4(K_i)$, round
  $r$ of each layer uses $K_{r \bmod 4}$ (`default_key_schedule()`).  Round 26
  therefore uses a second unknown, linked to the last round key only through
  $R'^4$, which mixes all 128 bits.
- **simple** (DEFAULT's first preprint version, as Nageler et al. describe it,
  and as MIFA and DIFA-Rent also state): every round key of the layer is the master key
  (`simple_key_schedule()`; the simulation uses it for DEFAULT-CORE too, which
  the attacks never peel).

The unknown is always $\bar K = P^{-1}$ of the last round key, the equivalent
key the 8-round attacks peel with.  Under the simple schedule the same $\bar K$
enters rounds 27, 26 and 25 and the master key is the byte reversal of
$P(\bar K)$; under the rotating schedule $K_3 = R'^{12}(K)$ is a bijection of the
master key, so a count of $\bar K$ candidates is a count of master keys.

**Attack code** (one directory each under `DEFAULT/Codes/key_recovery_attack/`,
CLI `./<binary> [num_str [seed]]`, default `num_str` = the last column, which
`reproduce.sh` also uses; for the eight FP-9 / FP-10 attacks it is the first NumStr
of the grid at which all 30 trials reach the final key space, for the paper's four
the NumStr Table 2 marks in bold):

| Directory | FP | Fault | Key schedule | Stages | Default NumStr |
| --- | ---: | --- | --- | --- | ---: |
| `8round_attack_difa_rent_nibble_fault/` | 8 | nibble 0 of $X_{20}$ | rotating | DIFA-Rent reproduction, 1 stage | 10 |
| `8round_attack_kifa_nibble_fault/` | 8 | nibble 0 of $X_{20}$ | rotating | KIFA, 1 stage | 8 |
| `9round_attack_kifa_random_position_nibble_fault/` (paper) | **9** | a random nibble of $X_{19}$ per structure | rotating | Stage 1 (+ r2 check) | 16 |
| `9round_attack_kifa_random_position_nibble_fault_simple_ks/` (paper) | **9** | a random nibble of $X_{19}$ per structure | simple | Stages 1–3 | 20 |
| `10round_attack_kifa_random_position_byte_fault/` (paper) | **10** | a random byte of $X_{18}$ per structure | rotating | Stage 1 (+ r2 check) | 12 |
| `10round_attack_kifa_random_position_byte_fault_simple_ks/` (paper) | **10** | a random byte of $X_{18}$ per structure | simple | Stages 1–3 | 8 |
| `9round_attack_kifa_nibble_fault/` (companion) | **9** | nibble 0 of $X_{19}$ | rotating | Stage 1 (+ r2 check) | 16 |
| `9round_attack_kifa_nibble_fault_simple_ks/` (companion) | **9** | nibble 0 of $X_{19}$ | simple | Stages 1–3 | 28 |
| `10round_attack_kifa_byte_fault/` (companion) | **10** | byte 0 of $X_{18}$ | rotating | Stage 1 (+ r2 check) | 12 |
| `10round_attack_kifa_byte_fault_simple_ks/` (companion) | **10** | byte 0 of $X_{18}$ | simple | Stages 1–3 | 6 |

The eight FP-9 / FP-10 sources are one program: they differ only in the
configuration block at the top (`ATTACK_ROUNDS`, `FAULT_BITS`, `SIMPLE_KS`,
`RANDOM_POSITION`, the Stage-1 property file and the default NumStr) and in their
header comment, which describes each stage in detail.  The primitives are lines
8–29 of `DEFAULT_8round_attack_kifa_nibble_fault.c`, copied verbatim, and the round
loops are those of the 8-round attacks.

**Random-position fault and the chosen-position companions.**  The paper's
DEFAULT attacks inject a random-position fault at $X_{R-9}$ or $X_{R-10}$: the
four `*_random_position_*` programs have `RANDOM_POSITION = 1`, so the fault
position is uncontrolled, each structure faulting a nibble of $X_{19}$ (one of 32)
or a byte of $X_{18}$ (one of 16) drawn uniformly by `rand()` after its base
plaintext, as in the BAKSHEESH random-position attack.  The attack never reads the
position; it only prints it (`Fault nibbles` / `Fault bytes` line).  The four
companions without `random_position_` in their name have `RANDOM_POSITION = 0`
and fault nibble 0 or byte 0 of every structure; the paper does not report them.
Both read the same property files at the same stages.  For the random-position
attacks this rests on the paper's statement (Section 4.1) that the spaces for a
fault at any other position contain the position-0 ones, which the fault-position
check below backs: at every position the balanced spaces at $X_{25}$, $X_{26}$ and
$X_{27}$ contain the position-0 ones, their intersection over all positions is
exactly the position-0 space, and every prop is balanced on 1,000 random keys ×
1,000 structures per key at every position.  The simple-schedule attacks leave a
single master-key candidate in all 30 trials from NumStr 20 for the nibble fault
(1,060 CCP injections) and NumStr 8 for the byte fault (12,536), and the rotating
ones exactly $2^{64}$ from NumStr 16 and 12 (paper Table 2); the companions reach
the single candidate from NumStr 28 and 6 and $2^{64}$ from the same 16 and 12.

**Stages and the property file each reads** (all under
`DEFAULT/Codes/kifa_property/`; `README.txt` there has the same table):

| Stage | State | File (props) | What it does |
| --- | --- | --- | --- |
| 1 | $X_{27}$ | `8r_nibble_fault/properties_8r_nibble_fault.txt` (FP 9) or `9r_byte_fault/properties_9r_byte_fault.txt` (FP 10), 32 each, the same space | The 32 props span a 32-dimensional space whose key-dependent part (nibble components $u$ with $u \cdot S^{-1}$ not affine) has rank 32, so Gaussian elimination gives one mask per $\bar K$ nibble whose only key-dependent component is that nibble: filtering with them equals filtering with all 32 props and costs 16 guesses per nibble.  Each nibble keeps at least its LS coset $k \oplus \{0,5,a,f\}$, so the lower bound is 4 per nibble, $2^{64}$ in total.  The 12 weight-4 props (bit 2 of four nibbles) are also run on their own and their survivor counts printed (at least 256 of 65,536 four-nibble guesses each, the LS-coset combinations of its four nibbles). |
| 2 (simple) | $X_{26}$ | `7r_nibble_fault/properties_7r_nibble_fault.txt` (64); 7 rounds after the nibble fault, 8 rounds after the byte fault, where it holds too | The same reduction gives 32 single-nibble masks.  $X_{26}$ nibble $m$ reads one bit of each $X_{27}$ nibble of R-group $j = m \gg 2$, i.e. of $\bar K$ nibbles $\{j, j+8, j+16, j+24\}$, and its own key nibble only through its coset, so each R-group is filtered on its own (256 candidates).  16 survive per R-group, $2^{32}$ in total, in all 270 chosen-position nibble-fault runs and in every chosen-position byte-fault run from NumStr 6 on; of the companion byte-fault runs at NumStr 3 to 5 that reach Stage 2, 12 keep 32 in one R-group (10 runs) or in two (2 runs), and the 2 runs in which two coset patterns survive keep 16 per R-group in each ($2^{33}$ in total): the linear-structure shifts of $\bar K$ that pass $X_{26}$ form 4 dimensions per R-group, so two filtering rounds cannot go below $2^{32}$. |
| 3 (simple) | $X_{25}$ | `6r_nibble_fault/properties_6r_nibble_fault.txt` (64 unit bits $4i$, $4i+2$); 6 rounds after the nibble fault, 7 after the byte fault | The 32 bit-2 masks (bit 0 is affine through $S^{-1}$, so its test is an $X_{26}$ test).  Mask $p$ reads 4 or 5 R-groups; every joint Stage-2 candidate of them is tested, and an exact backtracking search over the 8 R-groups counts the keys that pass all 32. |
| check (rotating) | $X_{26}$ | the 7r file | With $\bar K_{R-2}$ free per nibble, every R-group candidate of $\bar K_{R-1}$ keeps a passing $\bar K_{R-2}$ value: 256 of 256 survive in every R-group (printed as `r2 check`), so the second round gives no filtering without the key schedule. |

Every final candidate of a simple-schedule run is then checked on the full
state against every prop of the three files (`full-state check` line), and
`mk_keyspace` counts the candidates that pass.  Each passing candidate is also
re-encrypted on one known plaintext–ciphertext pair, but that count is only
printed (`re-encrypting` line) and does not enter `mk_keyspace`, the CSV or the
paper's $N_{mk}$.  In all 1,590 shipped runs, the random-position ones included,
the real key is inside the reported key space (`mk_correct = yes`).

**Off the lower bound.**  With few structures a Stage-1 list can hold two or more
LS cosets.  Every list is a union of cosets, so the simple-schedule attacks
enumerate every choice of one coset per nibble (a *coset pattern*), run Stage 2
and Stage 3 on each and add the counts; the real key lies in exactly one pattern.
Of the 600 chosen-position simple-schedule runs, 112 have 2 to 1,024 patterns and 19 more
than 1,024; in 110 of the 112 only the real key's pattern survives Stage 2, in 2
(byte fault, NumStr 3) two patterns do.  More than 1,024
patterns, or more than $2^{28}$ joint Stage-3 candidates, and the run prints an
`OVER_BUDGET:` line and reports the smallest exact upper bound it has;
`scripts/run_attack_evaluation.py` records such a run with `status = OVER_BUDGET`
(19 of the 930 chosen-position rows, all in the 10R simple cells at NumStr 3 and 4,
and 1 of the 660 random-position rows, 10R simple at NumStr 4, with $2^{11}$
patterns).  The
rotating attacks need no budget: their key space is the exact Stage-1 count.

**Output.**  The FP-9 / FP-10 attacks print each key space as the exact decimal
count, with its log2 above $2^{20}$, e.g.
`mk_keyspace length: 18446744073709551616 (= 2^64.00)`.  The FP-8 attacks print
`> 2^64` whenever their 64-bit product overflows, which happens both at exactly
$2^{64}$ (every Stage-1 group at its lower bound) and above it, so the `> 2^64`
rows of the FP-8 CSV (`mk_log2 = 64.5`) do not tell the two apart; the KIFA 8R
attack's `~ 2^80` to `~ 2^128` rows at NumStr 4 and 8 are runs in which its
search cap skipped groups, each counted as 16 values per nibble.

| Run | Command | Expected outcome |
| --- | --- | --- |
| FP 9, random position, simple (1 seed) | `cd DEFAULT/Codes/key_recovery_attack/9round_attack_kifa_random_position_nibble_fault_simple_ks && ./DEFAULT_9round_attack_kifa_random_position_nibble_fault_simple_ks 20 1` | a `Fault nibbles (random per structure)` line, `r1` 256 per R-group, `r2` 16 per R-group, `mk_keyspace length: 1`, `UNIQUE MASTER KEY RECOVERED.`, 2.4 s |
| FP 10, random position, simple (1 seed) | `cd DEFAULT/Codes/key_recovery_attack/10round_attack_kifa_random_position_byte_fault_simple_ks && ./DEFAULT_10round_attack_kifa_random_position_byte_fault_simple_ks 8 1` | the same with a `Fault bytes` line, 4.3 s |
| FP 9 / FP 10, random position, rotating | `./DEFAULT_9round_attack_kifa_random_position_nibble_fault 16 1`, `./DEFAULT_10round_attack_kifa_random_position_byte_fault 12 1` (in their directories) | `mk_keyspace length: 18446744073709551616 (= 2^64.00)`, `r2 check` 256 of 256 per R-group, under a second |
| Companions, simple (1 seed) | `./DEFAULT_9round_attack_kifa_nibble_fault_simple_ks 28 1`, `./DEFAULT_10round_attack_kifa_byte_fault_simple_ks 6 1` (in their directories) | `r2` 16 per R-group, `mk_keyspace length: 1`, `UNIQUE MASTER KEY RECOVERED.`, 3 to 7 s |
| Companions, rotating | `./DEFAULT_9round_attack_kifa_nibble_fault 16 1`, `./DEFAULT_10round_attack_kifa_byte_fault 12 1` (in their directories) | `mk_keyspace length: 18446744073709551616 (= 2^64.00)`, `r2 check` 256 of 256 per R-group, under a second |
| All eight grids | `python3 scripts/run_attack_evaluation.py --cipher DEFAULT --attack <attack>` | 30 seeds per NumStr of the grids below |
| Property check | `cd DEFAULT/Codes/key_recovery_validation && make && ./check_default_properties` | `ALL CHECKS PASS`, `Stage-1 algebra: ALL HOLD`, the shipped `default_property_check.txt`, about 75 s on 20 threads with `-march=native` (the Makefile's local default), about 110 s without it (the shipped output; OpenMP; `OMP_NUM_THREADS` sets the count, the output is the same) |
| Fault-position check | `cd DEFAULT/Codes/key_recovery_validation && make && ./check_default_positions` | `ALL POSITIONS PASS`, the shipped `default_position_check.txt`, about 20 min on 20 threads (the output is the same on any number) |
| DiFA and DIFA-Rent | `python3 milp/mine_default/compare.py --check` (no solver; re-mining: `python3 milp/mine_default/mine.py --solver cbc`) | `PAPER SECTION 4.1 SENTENCE (...): REPRODUCED`, `REBUILD REPRODUCES THE SHIPPED DEFAULT ARM FILES: True`, seconds (re-mining about 2 min on 20 processes) |
| Nibble-21 experiment | `cd DEFAULT/Codes/nibble21_experiment && make && ./check_nibble21_properties`; `python3 run_nibble21.py`, then `--compare` | `ALL CHECKS PASS`, the shipped `property_check.txt`, about 8 s on 20 threads; the 1,260 runs of `attack_evaluation_nibble21.csv`, about 9 min on 20 processes |

The outcomes are those of the shipped `expected_result.txt` files, recorded on
Windows (MinGW gcc 11.2); on another platform `rand()` selects a different
instance for the same seed (see **Determinism** above).

**Paper data source**: `DEFAULT/Results/paper/attack_evaluation_acns.csv`, 1,590
rows, 30 seeds per cell, no TIMEOUT rows: first the 930 rows of the four
chosen-position companions, which the paper does not report, then the 660 of the
four random-position attacks, which are paper Table 2.  Number of runs of 30 with
a single master-key candidate (simple) or with exactly $2^{64}$ candidates
(rotating), per NumStr:

| Attack | NumStr: count of 30 |
| --- | --- |
| `9round_attack_kifa_random_position_nibble_fault_simple_ks` (Table 2) | 8: 15, 12: 25, 16: 29, 20 to 40: 30 (mean $N_{mk}$ 3.30, 1.17, 1.03, then 1) |
| `10round_attack_kifa_random_position_byte_fault_simple_ks` (Table 2) | 4: 23 (1 over budget; the cell Table 2 omits), 5: 28 (mean $N_{mk}$ 1.13), 6: 29 (mean 1.03), 8 to 12: 30 (mean 1); NumStr 7 was not run |
| `9round_attack_kifa_random_position_nibble_fault` (Table 2) | 12: 29 (the rest $2^{65}$), 16 to 24: 30 |
| `10round_attack_kifa_random_position_byte_fault` (Table 2) | 8: 26 (the rest $2^{65}$ or $2^{66}$), 12 to 20: 30 |
| `9round_attack_kifa_nibble_fault_simple_ks` | 8: 7, 10: 14, 12: 23, 16: 28, 20: 28, 24: 29, 28: 30, 32: 30, 40: 30 (mean $N_{mk}$ 24.97, 5.40, 1.63, 1.33, 1.13, 1.03, then 1) |
| `10round_attack_kifa_byte_fault_simple_ks` | 3: 5 (18 over budget), 4: 22 (1 over budget), 5: 28 (mean $N_{mk}$ 1.07), 6 to 24: 30 (mean 1) |
| `9round_attack_kifa_nibble_fault` | 8: 20 (the rest $2^{65}$ or $2^{66}$), 12: 29, 16 to 32: 30 |
| `10round_attack_kifa_byte_fault` | 6: 6 (the rest $2^{65}$ to $2^{68}$), 8: 22, 12 to 20: 30 |

The CCP fault count is $N_S \times 53$ for the nibble fault and $N_S \times 1{,}567$
for the byte fault: 1,060 at FP 9 and 12,536 at FP 10 for the unique key under the
simple schedule, 848 and 18,804 for $2^{64}$ under the rotating one (the Table 1
rows); the companions need 1,484 and 9,402 for the unique key and the same 848 and
18,804 for $2^{64}$.  The byte grids start at NumStr 4 (random position) and 3
(companion) to find where 30 of 30 starts.
The FP-8 attacks' rows are in `DEFAULT/Results/paper/attack_evaluation.csv` (300
rows, earlier version of this artifact, older schema; read with
`analyze_attack_evaluation.py --baseline`).

**Property check** (`DEFAULT/Results/paper/key_recovery_validation/default_property_check.txt`,
from `check_default_properties`, which uses its own xorshift generator and so
gives the same counts on every platform).  For both fault models and both key
schedules, the balanced space measured the kernel miner's way (1,000 structures,
a fresh key each) has dimension 96, 64 and 32 at $X_{25}$, $X_{26}$ and $X_{27}$;
every prop of the file each stage reads lies in it; no prop is unbalanced on
1,000 random keys × 1,000 fault structures per key ($10^6$ structures, the
validation protocol of the BAKSHEESH and GIFT-128 kernel miner) for either
fault, while the control bits $4i+1$ and $4i+3$ at $X_{25}$ are.  It also
reports the smallest number of nibbles that carries a nonzero balanced mask: 1 at $X_{25}$, 2 at $X_{26}$ (1 in
the S-box-output frame of the previous round), and **4 at $X_{27}$ in both
frames**.  A balanced individual bit (what DiFA finds) or a linear relation of
one S-box's output bits (DIFA-Rent's one-round extension) lives on a single
nibble of the S-box-output frame, so neither exists at $X_{27}$, the state the
FP-9 and FP-10 attacks start from; DIFA-Rent's own distinguisher covers 7
rounds after the nibble fault (its 6-round BIZ bits $N_{i,0}$, $N_{i,2}$, which
are the $X_{25}$ file here, plus one LS round), i.e. FP 8.  All of this is for
the fault at nibble 0 or byte 0.

**Stage-1 algebra** (paper Section 4.1, the paragraph on Stage 1; the block
`Stage-1 algebra at X_27` of the same `default_property_check.txt`, pure algebra on the
S-box and the 32 $X_{27}$ props, the same on every run).  The components $u$ with
$u \cdot S^{-1}$ of degree at most 1 are exactly $\{0,1,6,7,8,9,e,f\}$, closed under
XOR, a 3-dimensional subspace, with linear parts $1 \to e$, $6 \to f$, $7 \to 1$,
$8 \to b$, $9 \to 5$, $e \to 4$, $f \to a$; $u \cdot S^{-1}$ is not affine exactly
when $u_1 \oplus u_2 = 1$, so the key-dependent part of a nibble mask is that one bit,
and over the 32 props these bits have rank 32 (the "key-dependent image rank" 32/32 of
the `span dim` line); Gauss-Jordan elimination gives, for each of the 32 nibbles, a
combination of 6 to 10 props (weight 27 each) whose only non-affine component is that
nibble; exactly 12 props have weight 4, each on bit 2 of four nibbles in 2 Q-groups
(nibble / 4) and 4 R-groups (nibble mod 8), $\{0,3,4,7\}$ among them; and no nonzero
mask of the span lies within 3 or fewer nibbles, the smallest support being 4 nibbles on
24 four-nibble sets, the same as the measured $X_{27}$ kernels in all four blocks (the
closing `Stage-1 algebra vs the measured X_27 kernels` line).

**DiFA and DIFA-Rent** (paper Section 4.1, its last paragraph).  `milp/mine_default/` runs DiFA's method, the bit-level
division-property search, on the DEFAULT-LAYER (registry entry `default` of
`milp/dp_core.py`, CBC): after the nibble fault at nibble 0 of $X_{19}$ it proves the
64 bits $4i$, $4i+2$ of $X_{25}$ balanced after 6 rounds and no bit after 7 or 8; after
the byte fault at byte 0 of $X_{18}$ the same 64 after 7 rounds and none after 8 or 9.
DIFA-Rent's one-round extension of those bits gives 32 masks after 7 rounds (exactly
the 32 of `difa_rent_property/7r_nibble_fault/`) and none after 8, and for the byte
fault the same 32 after 8 rounds and none after 9.  They lie in the kernel miner's
spaces, of dimension 96, 64 and 32 after 6, 7 and 8 rounds (7, 8 and 9 for the byte
fault): the 64 bits are the $X_{25}$ file, the 32 masks lie in the span of the $X_{26}$
file.  That no bit of $X_{26}$ or $X_{27}$ is balanced at all, not merely unproved by
the MILP, follows from the smallest-support lines of the property check: the measured
spaces there have no mask on fewer than 2 and 4 nibbles.
`python3 milp/mine_default/compare.py --check` prints all of it and diffs the
shipped arm-A files under `DEFAULT/Codes/difa_property/`; `milp/README.md` section 5
has the table.

**Fault-position check** (`DEFAULT/Results/paper/key_recovery_validation/default_position_check.txt`,
from `check_default_positions`, same generator and protocol; it backs the paper's
Section 4.1 statements that the spaces for a fault at any other position contain
the position-0 ones and that every property is balanced at every fault position).  For each of the 32 nibble positions of $X_{19}$ and the
16 byte positions of $X_{18}$ and both key schedules it measures the balanced
spaces at $X_{25}$, $X_{26}$ and $X_{27}$ as above (1,000 structures per
position).  At every position they contain the position-0 spaces, with dimension
96 to 99, 64 to 67 and 32 to 35 for the nibble fault (above
96, 64 and 32 at 11 of the 32 nibble positions) and exactly 96, 64 and 32 at
every byte position; every prop of the file each stage reads lies in them and none is
unbalanced on 1,000 random keys × 1,000 fault structures per key at that position
($96 \times 10^6$ structures in all), while at every position some control bit
$4i+1$ or $4i+3$ at $X_{25}$ is.  The intersection of the spaces over all positions
has dimension 96, 64 and 32 for both faults and both key schedules, i.e. it is
exactly the position-0 space.

**Fixed-position experiment (nibble 21)** — `DEFAULT/Codes/nibble21_experiment/`,
results in `DEFAULT/Results/paper/nibble21_experiment/`.  It supports a single
sentence of paper Section 4.1, that fixing the fault at a position whose balanced
spaces are larger does not help the attack; nothing else in the paper rests on it.
Nibble 21 is the one position of $X_{19}$ whose spaces exceed the nibble-0 ones by 3
dimensions at every state (99, 67 and 35 at $X_{25}$, $X_{26}$, $X_{27}$, fault-position
check above).  `check_nibble21_properties` (`property_check.txt`) measures those spaces
under both key schedules, checks that they contain the nibble-0 spaces and that the
nibble-21 files (the nibble-0 files plus the extra dimensions) lie in and span them,
and shows that the extra dimensions are key-independent: the key-dependent image rank
stays 32, every extra mask has all nibble components affine through $S^{-1}$, and the
extras lift round by round to 3 balanced ciphertext masks, which involve no key; every
prop is balanced on $10^6$ structures per schedule at nibble 21, and the extras fail at
nibble 0.  With the fault at nibble 21, the nibble-21 files and the nibble-0 files give
the same $N_{mk}$ on all 330 simple-schedule and all 90 rotating-schedule (NumStr,
seed) pairs (`attack_evaluation_nibble21.csv`, `summary.txt`): the extra dimensions add
nothing.  The position does change the data: under the simple schedule the nibble-21
attack leaves a single candidate in 10 of 30 trials at NumStr 12 against 23 of 30 at
nibble 0, and in all 30 only from NumStr 64 against 28; under the rotating schedule it
reaches $2^{64}$ in all 30 from NumStr 12 against 16 at nibble 0 (29 of 30 at 12).  The
nibble-0 runs of the experiment reproduce the paper CSV's companion rows seed by seed.

---

## Paper Tables ↔ Artifact Mapping

Table, section and appendix numbers below are those of the paper:
Table 1 compares with prior work, Table 2 is the DEFAULT results, Table 3
the GIFT-128 results, Table 4 the miner comparison on GIFT-128, Table 5 the
GIFT-64 results, Table 6 the BAKSHEESH results; Appendix A lists the S-boxes of
DEFAULT, GIFT-128 (also used by GIFT-64) and BAKSHEESH (Tables 7–9), Appendix B the
DEFAULT masks (Tables 10–12), Appendix C the GIFT-128 masks (Tables 13–17, Table 15
being the number of 6-round properties at each byte position), Appendix D the GIFT-64
masks (Table 18) and Appendix E the BAKSHEESH masks (Tables 19 and 20).  Figure 1 is
the bit permutation $P_{128}$.  Sections 4.1–4.4 treat DEFAULT, GIFT-128, GIFT-64 and
BAKSHEESH, and the paper counts states and round keys from the end of the cipher
($X_{R-k}$, $\bar K_{R-k}$, with $R = 80$, 40, 28 and 35).  Every
fault count of a KIFA row in Table 1 and every `#Faults` cell of Tables 2–6 is $N_S \times 1{,}567$ for a
byte fault or $N_S \times 53$ for a nibble fault (paper Sections 1 and 2.4).

The BAKSHEESH and GIFT-128 attack-result numbers in Tables 1, 3 and 6 come from
the two re-measured CSVs, `BAKSHEESH/Results/paper/attack_evaluation_acns.csv`
(420 rows) and `GIFT128/Results/paper/attack_evaluation_acns.csv` (723 rows, 720
distinct trials); the DEFAULT numbers of Tables 1 and 2 and Section 4.1 come from
`DEFAULT/Results/paper/attack_evaluation_acns.csv` (its last 660 rows, the
random-position attacks; the first 930 are the chosen-position companions, which
the paper does not report); the GIFT-64 numbers of Tables 1 and 5 and Section 4.3 come from
`GIFT64/Results/paper/attack_evaluation_acns.csv` (660 rows: both 7R byte attacks and
their two-fault-set versions).
Two commands
read them, both from the artifact root, in seconds (for DEFAULT or GIFT-64, add
`'DEFAULT'` or `'GIFT64'` to the tuple of the second one, or see the DEFAULT and
GIFT-64 tables below):

```bash
# N_mk = 1 percentage per cell (succ_unique_pct column), plus medians
python3 scripts/analyze_attack_evaluation.py

# mean N_mk and the N_mk = 1 count per cell -- the two numbers Tables 1, 2, 3 and 6 print
# (Table 5 and the rotating half of Table 2 print, instead of the N_mk = 1 share, the
#  share of rows with mk_log2 = 32.0 / 64.0, which this one-liner does not count)
python3 -c "import pandas as pd; pd.options.display.float_format='{:.3g}'.format; d=pd.concat([pd.read_csv(c+'/Results/paper/attack_evaluation_acns.csv') for c in ('BAKSHEESH','GIFT128')]).drop_duplicates(['cipher','attack','num_str','seed']); d['Nmk']=2.0**d.mk_log2; print(d.groupby(['cipher','attack','num_str']).Nmk.agg(trials='size', mean_Nmk='mean', Nmk_eq_1=lambda s: int((s < 2**0.5).sum())).to_string())"
```

The one-liner drops the three repeated GIFT-128 rows the same way
`analyze_attack_evaluation.py` does, and takes $N_{mk} = 2^{\texttt{mk\_log2}}$
(the `64.5` sentinel for `> 2^64` therefore enters as $2^{64.5}$, which only
affects cells that are not in the paper).  To re-measure instead of reading the
shipped CSVs: `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --build`
and `python3 scripts/run_attack_evaluation.py --cipher GIFT128 --build --timeout 21600`
(output under `<cipher>/Results/reproduce/`; about 4.5 and 12 CPU-hours).

**Table 1, KIFA rows** (the other rows are the figures reported in the cited
works; the artifact does not re-derive them):

| Table 1 row (the DEFAULT rows are also Table 2 cells, the GIFT-128 rows Table 3 cells, the one-set GIFT-64 rows Table 5 cells and the BAKSHEESH rows Table 6 cells) | #Faults | Mean $N_{mk}$ | CSV rows it is read from (30 each) | In the CSV |
| --- | ---: | ---: | --- | --- |
| BAKSHEESH, KIFA, FP 8, random byte | 6,268 | 1.13 | BAKSHEESH, `attack = 8round_attack_kifa_byte_fault`, `num_str = 4` | mean 1.133, 28/30 with $N_{mk} = 1$ |
| BAKSHEESH, KIFA, FP 8, random byte | 15,670 | 1 | BAKSHEESH, `8round_attack_kifa_byte_fault`, `num_str = 10` | mean 1.000, 30/30 |
| BAKSHEESH, KIFA, FP 8, random-position byte | 6,268 | 1.13 | BAKSHEESH, `8round_attack_kifa_random_position_byte_fault`, `num_str = 4` | mean 1.133, 26/30 |
| BAKSHEESH, KIFA, FP 8, random-position byte | 9,402 | 1 | BAKSHEESH, `8round_attack_kifa_random_position_byte_fault`, `num_str = 6` | mean 1.000, 30/30 |
| GIFT-128, KIFA, FP 7, random nibble | 795 | 1.10 | GIFT128, `7round_attack_kifa_nibble_fault`, `num_str = 15` | mean 1.100, 28/30 |
| GIFT-128, KIFA, FP 7, random nibble | 1,590 | 1 | GIFT128, `7round_attack_kifa_nibble_fault`, `num_str = 30` | mean 1.000, 30/30 |
| GIFT-128, KIFA, FP 8, random byte | 9,402 | 1 | GIFT128, `8round_attack_kifa_byte_fault`, `num_str = 6` | mean 1.000, 30/30 |
| DEFAULT, simple key schedule, KIFA, FP 9, random-position nibble | 636 | 1.17 | DEFAULT, `9round_attack_kifa_random_position_nibble_fault_simple_ks`, `num_str = 12` | mean 1.167, 25/30 |
| DEFAULT, simple key schedule, KIFA, FP 9, random-position nibble | 1,060 | 1 | DEFAULT, `9round_attack_kifa_random_position_nibble_fault_simple_ks`, `num_str = 20` | mean 1.000, 30/30 (the smallest NumStr of the grid with 30/30) |
| DEFAULT, simple key schedule, KIFA, FP 10, random-position byte | 7,835 | 1.13 | DEFAULT, `10round_attack_kifa_random_position_byte_fault_simple_ks`, `num_str = 5` | mean 1.133, 28/30 |
| DEFAULT, simple key schedule, KIFA, FP 10, random-position byte | 12,536 | 1 | DEFAULT, `10round_attack_kifa_random_position_byte_fault_simple_ks`, `num_str = 8` | mean 1.000, 30/30 (the smallest NumStr of the grid with 30/30; NumStr 7 is not in the grid) |
| DEFAULT, rotating key schedule, KIFA, FP 9, random-position nibble | 848 | $2^{64}$ | DEFAULT, `9round_attack_kifa_random_position_nibble_fault`, `num_str = 16` | exactly $2^{64}$ in 30/30 |
| DEFAULT, rotating key schedule, KIFA, FP 10, random-position byte | 18,804 | $2^{64}$ | DEFAULT, `10round_attack_kifa_random_position_byte_fault`, `num_str = 12` | exactly $2^{64}$ in 30/30 |
| GIFT-64, KIFA, FP 7, random byte | 100,288 | $2^{32}$ | GIFT64, `7round_attack_kifa_byte_fault`, `num_str = 64` | exactly $2^{32}$ in 30/30 (`mk_log2 = 32.0`), `mk_correct = yes` in 30/30 |
| GIFT-64, KIFA, FP 7, random-position byte | 100,288 | $2^{32}$ | GIFT64, `7round_attack_kifa_random_position_byte_fault`, `num_str = 64` | exactly $2^{32}$ in 30/30, `mk_correct = yes` in 30/30 |
| GIFT-64, KIFA, FP 7‡, random byte (‡: a second fault set at $X_{R-9}$ ($X_{19}$), two rounds before the first at $X_{R-7}$ ($X_{21}$), as in DiFA) | 125,360 | 1 | GIFT64, `7round_attack_kifa_byte_fault_two_sets_ns2_16`, `num_str = 64` ($64 + 16$ structures) | mean 1.000, 30/30 with $N_{mk} = 1$, `mk_correct = yes` in 30/30 |

Table 1's BAKSHEESH DIFA-Rent row ($N_{mk} = 1$ at 318 faults, i.e. $N_S = 6$
nibble structures) is, as its footnote says, DIFA-Rent's original-paper claim,
and so is its DEFAULT DIFA-Rent row ($2^{64}$ at 318 faults, rotating key
schedule).  The MIFA rows are MIFA's Table 1 figures.  The
artifact's own DIFA-Rent 7R re-implementation
(`7round_attack_difa_rent_nibble_fault`, same CSV) reaches $N_{mk} = 1$ in
8 of 30 trials at $N_S = 6$ and 29 of 30 at $N_S = 16$.

**Tables 2–6:**

| Paper object | Backing file | What to read there | Command |
| --- | --- | --- | --- |
| **Table 2**, simple key schedule: 9-round nibble attack $N_S$ = 8 / 12 / 16 / 20 / 24 / 28 / 32 / 40 → mean $N_{mk}$ 3.30 / 1.17 / 1.03 / 1.00 / 1.00 / 1.00 / 1.00 / 1.00, $N_{mk} = 1$ in 50.0 / 83.3 / 96.7 / 100 / 100 / 100 / 100 / 100 %; 10-round byte attack $N_S$ = 5 / 6 → 1.13 / 1.03, 93.3 / 96.7 %, and 8 / 10 / 12 → 1.00, 100 % | `DEFAULT/Results/paper/attack_evaluation_acns.csv` | `attack` = `9round_attack_kifa_random_position_nibble_fault_simple_ks`, `10round_attack_kifa_random_position_byte_fault_simple_ks` (the 10-round byte attack's cell at `num_str` 4, with 1 `OVER_BUDGET` row, is not in Table 2) | the two commands above, with `'DEFAULT'` added to the tuple of the second |
| **Table 2**, rotating key schedule: 9-round nibble attack $N_S$ = 12 → mean $2^{64.05}$, exactly $2^{64}$ in 96.7 %, and 16 / 20 / 24 → $2^{64}$, 100 %; 10-round byte attack $N_S$ = 8 → $2^{64.34}$, 86.7 %, and 12 / 16 / 20 → $2^{64}$, 100 % | same file | `attack` = `9round_attack_kifa_random_position_nibble_fault`, `10round_attack_kifa_random_position_byte_fault`; the share at exactly $2^{64}$ is the share of rows with `mk_log2 = 64.0` | the second command with `'DEFAULT'` added (it prints the mean, whose log2 Table 2 shows) |
| **Table 3**, 7-round nibble attack: $N_S$ = 15 / 20 / 30 / 50 → 1.10 / 1.03 / 1.00 / 1.00, 93.3 / 96.7 / 100 / 100 % | `GIFT128/Results/paper/attack_evaluation_acns.csv` | `attack = 7round_attack_kifa_nibble_fault`, `num_str` ∈ {15, 20, 30, 50} | the two commands above |
| **Table 3**, 8-round byte attack: $N_S$ = 6 / 7 / 8 / 10 / 15 / 20 / 30 → 1.00 and 100 % in every row | same file | `attack = 8round_attack_kifa_byte_fault`, `num_str` ∈ {6, 7, 8, 10, 15, 20, 30} | the two commands above |
| **Table 4**, the GIFT-128 8-round byte attack under DiFA's 36 vs the kernel miner's 38 properties: $N_S$ = 4 → 11/30 with 19/30 timeouts vs 22/30 with 8/30; 5 → 24/30 with 6/30 vs 29/30 with 1/30; 6 → 29/30 with 1/30 vs 30/30 with 0/30; 7 → 30/30 both, no timeouts (a timeout is a trial whose Stage-1 space exceeds $2^{22}$, so Stage 2 is not run) | `comparison/Results/runs.csv` (2,520 runs) + `comparison/Results/per_run_logs.tar.gz`, rolled up in `comparison/Results/cells.csv` | arms `A-DiFA` and `C-kernel`, cipher GIFT128, `num_str` 4–7; `B-DIFA-Rent` equals `A-DiFA` in every cell (Section 4.2: both prior methods return the same 36 properties) | `cd comparison && python3 analyze_comparison.py --table4` (alias `--table3`; prints $N_S$ = 3–10; Table 4 shows 4–7) — see [`comparison/README.md`](comparison/README.md) |
| **Table 5**, random byte attack: $N_S$ = 16 / 24 / 32 / 48 / 64 → mean $N_{mk}$ $2^{38.32}$ / $2^{34.06}$ / $2^{32.80}$ / $2^{32.10}$ / $2^{32}$, exactly $2^{32}$ in 3.3 / 23.3 / 50.0 / 90.0 / 100 % | `GIFT64/Results/paper/attack_evaluation_acns.csv` | `attack = 7round_attack_kifa_byte_fault`, `num_str` ∈ {16, 24, 32, 48, 64} (the CSV also has 4 and 8); the share at exactly $2^{32}$ is the share of rows with `mk_log2 = 32.0` | the second command with `'GIFT64'` added (it prints the mean, whose log2 Table 5 shows); the counts are in the one-set table under [GIFT-64](#gift-64-paper-section-43) |
| **Table 5**, random-position byte attack: $N_S$ = 16 / 24 / 32 / 48 / 64 → $2^{37.84}$ / $2^{34.53}$ / $2^{32.96}$ / $2^{32.05}$ / $2^{32}$, 13.3 / 56.7 / 70.0 / 96.7 / 100 % | same file | `attack = 7round_attack_kifa_random_position_byte_fault`, the same `num_str` | as above |
| **Table 6**, random byte attack: $N_S$ = 4 / 6 / 8 / 10 → mean $N_{mk}$ 1.13 / 1.03 / 1.03 / 1.00, $N_{mk} = 1$ in 93.3 / 96.7 / 96.7 / 100 % | `BAKSHEESH/Results/paper/attack_evaluation_acns.csv` | `attack = 8round_attack_kifa_byte_fault`, `num_str` ∈ {4, 6, 8, 10} (the CSV also has 12 and 16) | the two commands above |
| **Table 6**, random-position byte attack: $N_S$ = 4 / 6 → 1.13 / 1.00, 86.7 / 100 % | same file | `attack = 8round_attack_kifa_random_position_byte_fault`, `num_str` ∈ {4, 6} | the two commands above |

The same numbers appear in the introduction's contribution list and in the text of
Sections 4.1–4.4 (e.g. Section 4.4: "28 of 30 trials (93.3 %) at $N_S = 4$ … all 30
trials at $N_S = 10$" and "26 of 30 trials (86.7 %) at $N_S = 4$ … all 30 trials at
$N_S = 6$"); they are the Table 2, 3, 5 and 6 cells above, except the two-fault-set
result of Section 4.3 ($N_{mk} = 1$ in all 30 trials at about 125,360 injections), which
is the Table 1 row KIFA 7‡.  The Conclusion quotes only the largest fault count,
125,360, and the abstract only the fault penetrations and the final key spaces.

**Numbers in the text of Sections 2.2, 3.2 and 4.1–4.4 and the appendices:**

| Paper claim | Backing file | Command |
| --- | --- | --- |
| §2.2: the S-box linear structures: $d = 2$ for DEFAULT-LAYER with $\mathrm{LS}(S) = \{0, 6, 9, f\}$ and $\mathrm{LS}(S^{-1}) = \{0, 5, a, f\}$, $d = 1$ for BAKSHEESH, $d = 0$ for GIFT | `DEFAULT_S` in `milp/dp_core.py` (the `default_layer_sbox[]` of the DEFAULT sources); for BAKSHEESH (`[0, 8]`) and GIFT-128 (`[0]`) the `S-BOX LINEAR-STRUCTURE FACTS` block of `milp/Results/arms/build.log` | `make milp-selftest` (section 6 prints `PASS  LS(S) == {0,6,9,f}` and `PASS  LS(S^-1) == {0,5,a,f}`; seconds, no solver); `make arms` for BAKSHEESH and GIFT-128 |
| §4.4: each BAKSHEESH 7-round property lies in a single R-group, so Stage 1 recovers $\bar K_{R-1}$ group by group | the kernel-miner files under `BAKSHEESH/Codes/kifa_property/` (supports with $P^{-1}$ applied) | `python3 milp/props.py`: `single-nibble(pre-P)` equals `n` for every set, i.e. each mask lies in one nibble before the P-layer, and $P_{128}$ sends the 4 bits of a nibble of Q-group $g$ into R-group $g$, so its bits lie in one R-group.  The same holds for the GIFT-128 sets it prints, the two weight-2 masks included, whose bits lie in one R-group but span two Q-groups of $X_{R-2}$ (§4.2) |
| §4.4: 32 7-round properties at $X_{R-1}$ ($X_{34}$), 126 6-round at $X_{R-2}$ ($X_{33}$), a 112-dimensional common subspace (Appendix E (BAKSHEESH), Tables 19 and 20) | `BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_7r_byte_fault.txt` (32), `properties_6r_byte_fault.txt` (126), `properties_6r_posinv.txt` (112) | `python3 milp/props.py` (prints the size and weights of every kernel-miner set under `BAKSHEESH/Codes/kifa_property/` and `GIFT128/Codes/kifa_property/{5r_nibble_fault,6r_byte_fault}/` and of the two DIFA-Rent BAKSHEESH nibble sets; not the DiFA / DIFA-Rent byte-fault arms, GIFT-64 or DEFAULT) |
| §4.4: under the 7-round nibble fault the kernel miner finds 48 6-round properties against DIFA-Rent's 32 | `BAKSHEESH/Codes/kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt` (48), `BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt` (32) | `python3 milp/props.py` |
| §4.4: no 7-round property exists under the nibble fault (7 rounds after a nibble fault at $X_{R-8}$ ($X_{27}$), one round before the 7R nibble attack's fault) | `BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/README.txt` (discovery rank 128 and validated kernel $\{0\}$ at all 32 nibble positions); `milp/Results/bak/milp_difa_nibble7_bits.json` (DiFA proves no bit of $X_{R-1}$ ($X_{34}$) at any position); `milp/Results/bak/nibble7_compare.log` (`PAPER SECTION 4.4 SENTENCE (...): REPRODUCED`) | `make milp-nibble` (seconds, no solver); `make -C BAKSHEESH/Codes/kifa_mining scan-nibble` (about 2 min; `IDENTICAL`); re-mining: `python3 milp/nibble_difa.py --cipher baksheesh --mine --solver cbc` |
| §4.4: with the kernel miner's 48 the 7-round nibble attack leaves exactly the same master-key candidates as with DIFA-Rent's 32 | `comparison/Results/bak7r_nibble/summary.txt` (419 of 420 paired trials finished, $N_{mk}$ equal in all 419; the last with equal Stage-2 lists), `span_check.txt` (span 32 ⊂ 48, key-dependent image rank 32 against 48, the same 128 Stage-2 masks) | `cd comparison/bak7r_nibble && python3 span_check.py && python3 run_bak7r.py --summarize ../Results/bak7r_nibble/runs_bak7r.csv` (seconds); rerun: `make && python3 run_bak7r.py --jobs 16` |
| §4.4: Stage 2 filters the two halves $\{0, 3, 4, 7\}$ and $\{1, 2, 5, 6\}$ of the R-groups with the 28 and 30 properties whose key nibbles each determines, or 28 and 16 in the random-position byte attack (the tools and the attack sources call the two halves Combine A and Combine B) | the `Combine A: … structurally usable` and `Combine B: … structurally usable` lines of `BAKSHEESH/Results/paper/key_recovery_validation/8r_stage2_n2000_C.txt` and `8r_stage2_posinv_n2000_C.txt` | see [Effective-mask counts](#baksheesh-paper-section-44) above (the two lines are printed before the effective-mask counts), or `./reproduce.sh --surviving-analysis` |
| §4.4: DiFA finds no 7-round property under a byte fault, so the 8-round attack cannot be built from it; DIFA-Rent's 6-round set spans the kernel miner's space (rank 126 fixed-position, 112 random-position) and gives the same attack result | `BAKSHEESH/Codes/difa_property/7r_byte_fault/` (Stage-1 file has 0 properties), `BAKSHEESH/Codes/difa_rent_property/7r_byte_fault/`; per-seed agreement in `comparison/Results/separation.csv` (`seeds_Nmk_differ` = 0 for B-DIFA-Rent vs C-kernel in every BAKSHEESH cell) | `make arms` (runs `python3 milp/arms/build_arms.py --check`, then the GIFT-64 and DEFAULT `compare.py --check`; seconds, no solver); `cd comparison && python3 build_arm_trees.py && bash gate.sh` |
| §4.2: 80 5-round properties at $X_{R-2}$ + 128 4-round at $X_{R-3}$ for the 7-round nibble attack; 38 6-round at $X_{R-2}$ (36 weight-1 + the weight-2 $\{24,57\}$, $\{25,120\}$) + 124 5-round at $X_{R-3}$ for the 8-round byte attack (Appendix C, Tables 13, 14, 16 and 17) | `GIFT128/Codes/kifa_property/5r_nibble_fault/`, `GIFT128/Codes/kifa_property/6r_byte_fault/` | `python3 milp/props.py` |
| §4.2: the 6-round byte-fault count varies 20–38 over the 16 byte positions, 38 at position 0 (Appendix C, Table 15) | `GIFT128/Codes/kifa_property/6r_byte_position_scan/byte{00..15}/summary.txt` (`validated_basis_masks`) | read the files (kernel-miner output) |
| §4.2, §4.3 and §4.4: for GIFT-64 and BAKSHEESH the kernel miner returns the same number of balanced properties at every byte position (BAKSHEESH: 32 7-round and 126 6-round at all 16 positions, the 6-round spaces meeting in the 112-dimensional common subspace; GIFT-64: 30 5-round at all 8 byte positions, of $X_{R-7}$ ($X_{21}$) and also of $X_{R-9}$ ($X_{19}$), the second fault set) | `BAKSHEESH/Codes/kifa_property/{7r,6r}_byte_position_scan/`, `GIFT64/Codes/kifa_property/5r_byte_position_scan/` and `5r_byte_position_scan_x19/` (count table in each `README.txt`; per position `summary.txt`, `validated_basis_masks`); for BAKSHEESH also the MILP arm's per-position sets `milp/Results/bak/milp_r{6,7}_allpos.json`, which span the same space as the scan at every position and both depths | `make -C BAKSHEESH/Codes/kifa_mining scan` (13–19 min), `make -C GIFT64/Codes/kifa_mining scan` (about 5.5 min): both rerun `scripts/kernel_position_scan.py` into `<cipher>/Results/reproduce/position_scan/` and `diff -r` each scan against the shipped folder (`IDENTICAL` or `DIFFERS`, non-zero exit on a difference); `scan-inplace` (same times) rewrites the shipped folders instead |
| §4.3 and Appendix D (GIFT-64), Table 18: 30 5-round properties at $X_{R-2}$ ($X_{26}$) under the byte fault at byte 0 of $X_{R-7}$ ($X_{21}$), 24 of them balanced at every one of the 8 byte positions, which the random-position byte attack uses | `GIFT64/Codes/kifa_property/5r_byte_fault/properties_5r_byte_fault.txt` (30), `properties_5r_posinv.txt` (24); `GIFT64/Codes/kifa_property/5r_byte_position_scan/README.txt` (30 at every position, a 24-dimensional common subspace spanning the same space as `properties_5r_posinv.txt`) | `make -C GIFT64/Codes/kifa_mining scan` (about 5.5 min; `IDENTICAL`) |
| §4.3: under a nibble fault the kernel miner returns only balanced properties that DiFA already reports (5 rounds after a nibble fault at $X_{R-7}$ ($X_{21}$): 16 single bits of $X_{26}$ at every nibble position; 4 rounds after one at $X_{R-6}$ ($X_{22}$): all 64 bits) | `GIFT64/Codes/kifa_property/5r_nibble_position_scan/README.txt` (16 at every one of the 16 positions, all weight 1, the same space everywhere) and `4r_nibble_position_scan/README.txt` (64); `milp/Results/gift64/milp_difa_nibble_bits.json` (DiFA's bits, 32 settings); `milp/Results/gift64/nibble_compare.log` (kernel space = span of DiFA's bits at 32 of 32 settings; `PAPER SECTION 4.3 SENTENCE (...): REPRODUCED`) | `make milp-nibble` (seconds, no solver); `make -C GIFT64/Codes/kifa_mining scan-nibble` (under a minute; `IDENTICAL`); re-mining: `python3 milp/nibble_difa.py --cipher gift64 --mine --solver cbc` (about 200 s on 20 processes) |
| §4.3: both 7-round byte attacks leave $2^{32}$: Stage 1 (Phase 1) and the 4-round properties at $X_{R-3}$ ($X_{25}$) fix $K_{27}$, $K_{26}$, $K_{25}$, and the 3-round properties at $X_{R-4}$ ($X_{24}$) pass every $K_{24}$ guess (256 per group), since every nibble value of $X_{R-4}$ occurs an even number of times in a structure | `GIFT64/Results/paper/key_recovery_attack/7round_attack_kifa{,_random_position}_byte_fault/expected_result.txt` (`r1_keyspace length: 1 1 1 1`, `r2_keyspace length: 256 256 256 256`); `GIFT64/Results/paper/attack_evaluation_acns.csv` | run either 7R attack at NumStr 64; see [GIFT-64](#gift-64-paper-section-43) |
| §4.3: an exhaustive search over the $2^{32}$ remaining values with one known plaintext–ciphertext pair gives the master key | `GIFT64/Results/paper/key_recovery_validation/bf_k24_seed1.txt` (`K_24 guesses that encrypt P to C: 1`, `RECOVERED EXACTLY THE MASTER KEY DRAWN FOR THE SEED.`; the seed-1 instance of Windows `rand()`, MinGW gcc 11.2, like the GIFT-64 `expected_result.txt` files) | `cd GIFT64/Codes/key_recovery_validation && make && ./bf_k24_gift64 --seed 1` (about 26 s on 20 threads; 30.1 s in the shipped file, other jobs running); see [Finishing the $2^{32}$ candidates](#gift-64-paper-section-43) |
| §4.3, two fault sets: a second set of byte faults at $X_{R-9}$ ($X_{19}$), two rounds before the first set at $X_{R-7}$ ($X_{21}$), as in DiFA (FP 7 counted from the first set); its 5-round properties hold at $X_{R-4}$ ($X_{24}$) and filter $\bar K_{R-4}$ per nibble, so the master key is recovered: $N_{mk} = 1$ in 30 of 30 trials with $64 + 16$ structures (125,360 faults) for the random byte attack, the correct key in every trial | `GIFT64/Results/paper/attack_evaluation_acns.csv` (`attack` = `7round_attack_kifa_byte_fault_two_sets_ns2_{4,8,16,32}` and the random-position `..._two_sets_ns2_*`, `num_str = 64`); `GIFT64/Results/paper/key_recovery_attack/7round_attack_kifa{,_random_position}_byte_fault_two_sets/expected_result.txt` (`r3_keyspace length: 1 1 1 1`, the recovered master key, `-> PASS`); `GIFT64/Codes/kifa_property/5r_byte_position_scan_x19/README.txt` (30 5-round properties at every byte position of $X_{19}$; byte 0 = the space of `properties_5r_byte_fault.txt`, the common subspace = that of `properties_5r_posinv.txt`) | run either two-set attack with `64 16 1`; `make -C GIFT64/Codes/kifa_mining scan` (about 5.5 min; `IDENTICAL`); see [Two fault sets](#two-fault-sets) |
| §4.2–§4.4: the position each random-model attack fixes, nibble 0 or byte 0, gives as many balanced properties as any other position (GIFT-128, §4.2 and Table 15: 38 6-round at bytes 0, 1, 8, 9 against 20 to 34 elsewhere, and under the nibble fault the same number at every nibble position, 80 5-round and 128 4-round; not in the paper: 124 5-round at bytes 0, 1, 4, 5, 8, 9, 12, 13 against 120 elsewhere; GIFT-64 and BAKSHEESH, §4.3 and §4.4: the same count at every byte position, row above) | `GIFT128/Codes/kifa_property/{6r_byte,5r_byte,5r_nibble,4r_nibble}_position_scan/` (count table in each `README.txt`; per position `summary.txt`, `validated_basis_masks`); `BAKSHEESH/Codes/kifa_property/{7r,6r}_byte_position_scan/`; `GIFT64/Codes/kifa_property/5r_byte_position_scan/` | `make -C GIFT128/Codes/kifa_mining scan` (about 19 min; the 6r byte scan is not rerun), `make -C BAKSHEESH/Codes/kifa_mining scan`, `make -C GIFT64/Codes/kifa_mining scan` |
| §4.2: both prior methods return the same 36 properties, against the kernel miner's 38 | `GIFT128/Codes/difa_property/6r_byte_fault/`, `GIFT128/Codes/difa_rent_property/6r_byte_fault/` (36 each), `GIFT128/Codes/kifa_property/6r_byte_fault/` (38) | `make arms` (prints `n= 36` for arms A and B and `n= 38` for the kernel; also in `milp/Results/arms/build.log`); `python3 milp/props.py` prints the kernel's 38 only |
| §4.1: for a fault at nibble 0 or byte 0, the balanced spaces measured the kernel miner's way have dimension 96, 64 and 32 at $X_{R-3}$, $X_{R-2}$ and $X_{R-1}$ for both faults and both key schedules; the kernel miner's files hold 32 8-round (nibble fault) and 32 9-round (byte fault) properties at $X_{R-1}$, the same space, and 64 at $X_{R-2}$ (Appendix B, Tables 10 and 11; Table 12 lists the 64 unit bits at $X_{R-3}$, of which Stage 3 uses the 32 bits $4i+2$, printed in bold); every prop the attacks read lies in the measured space and is balanced on $1000$ random keys with $1000$ structures per key ($10^6$ structures) for each fault and each key schedule; no single bit of $X_{R-2}$ or $X_{R-1}$ is balanced, and every balanced mask at $X_{R-1}$ spans at least 4 nibbles in both frames (24 four-nibble sets); 12 of the shipped props have weight 4 (bit 2 of four nibbles); the key-dependent part of every file has rank 32 | `DEFAULT/Codes/kifa_property/{8r_nibble_fault,9r_byte_fault,7r_nibble_fault,6r_nibble_fault}/`; `DEFAULT/Results/paper/key_recovery_validation/default_property_check.txt` | `cd DEFAULT/Codes/key_recovery_validation && make && ./check_default_properties` (about 75 s on 20 threads), or `./reproduce.sh --cipher DEFAULT --surviving-analysis` |
| §4.1: the spaces for a fault at any other position contain the position-0 spaces, so the random-position attacks need not know which nibble or byte is faulted, and every property is balanced on $1000$ random keys with $1000$ structures per key at every fault position (at each of the 32 nibble positions of $X_{R-9}$ and the 16 byte positions of $X_{R-10}$, both key schedules; the intersection of the spaces over all positions is exactly the position-0 space) | `DEFAULT/Results/paper/key_recovery_validation/default_position_check.txt` | `cd DEFAULT/Codes/key_recovery_validation && make && ./check_default_positions` (about 20 min on 20 threads), or `./reproduce.sh --cipher DEFAULT --surviving-analysis` |
| §3.2 and §4.1: Stage 1 leaves at least $L^{\min} = 2^{64}$ (4 values per nibble), Stage 2 at least $2^{32}$ (16 per R-group), and Stage 3 can leave a single candidate; under the rotating key schedule $\bar K_{R-2}$, treated as independent, lets all 256 Stage-1 candidates of every R-group pass $X_{R-2}$ (`r2 check` lines) | the `expected_result.txt` files under `DEFAULT/Results/paper/key_recovery_attack/{9,10}round_attack_kifa_random_position_*/` (and those of the companions) | run any FP-9 / FP-10 attack |
| (not a paper claim) why Table 2 has no NumStr = 4 row for the 10-round byte attack under the simple key schedule: in 1 of the 30 trials Stage 1 leaves more candidates than the simulation enumerates (more than 1,024 LS-coset patterns, so Stages 2 and 3 are not run) | `PATTERN_BUDGET` in the eight FP-9 / FP-10 sources; the `status` and `trunc` columns of `DEFAULT/Results/paper/attack_evaluation_acns.csv` (`10round_attack_kifa_random_position_byte_fault_simple_ks`, `num_str = 4`, seed 6: `OVER_BUDGET: 2^11.00 Stage-1 coset patterns > 1024`) | read the source header ("Off the lower bound"); `grep OVER_BUDGET` the CSV |
| Every prior-work arm row is balanced, checked by brute force (backs the arm sets used above) | `milp/Results/arms/{arms_summary.json,validate.json,build.log,validate.log}`, `milp/Results/arms/negative_control/` | `make validate-arms` (= `python3 milp/arms/validate_arms.py 10000`, about 3 minutes, no solver; rewrites `validate.json` / `validate.log` in place) |

**Shipped evidence the paper does not quote.**  These support the artifact's
own claims; no number in the paper is taken from them:

| Claim | Backing file | Command |
| --- | --- | --- |
| A full single-S-box MILP sweep returns the same sets as the kernel miner wherever both are shipped: all 32 GIFT-128 settings (16 fault positions × 2 depths) and, for BAKSHEESH, the byte-0 6R and 7R sets and the position-invariant 6R set (`milp/Results/bak/per_position_vs_kernel.log` compares each position only against the byte-0 kernel file; the kernel-miner position scans in `BAKSHEESH/Codes/kifa_property/{6r,7r}_byte_position_scan/` span the same space as the MILP set at all 16 positions and both depths) — so the prior methods' shortfall is their restriction to individual output bits, not solver strength | `milp/Results/bak/milp_r{6,7}_allpos.json`, `milp/Results/gift/milp_gurobi.json`, `milp/Results/bak/milp_property/` | `python3 milp/mine_bak/setdiff.py` and `python3 milp/mine_gift/analyze.py` — seconds, no solver (`analyze.py` rewrites `milp/Results/gift/compare.json`) |
| Solver independence: GLPK and CBC reach the same verdicts as Gurobi at every setting tested | `milp/Results/gift/{milp_glpk.json,milp_gurobi.json}`, `milp/Results/bak/solver_crosscheck.log`, `milp/Results/validation/cc4.log` | `python3 milp/cc4.py` (needs both `glpsol` and CBC); the `GLPK agrees` column of `python3 milp/mine_gift/analyze.py` |
| DiFA's and DIFA-Rent's own published tables reproduced by the model | `milp/Results/validation/{val1_gift.json,val23_bak.json,val23.log}` | `python3 milp/val1_gift.py`, `python3 milp/val23_bak.py` (need a solver; long) |
| Per-$\bar K$-nibble surviving-keyspace counts, GIFT-128 and GIFT-64 | `GIFT128/Results/paper/key_recovery_validation/{5R_S1,5R_S2,6R_S1}_surviving_C_n2000.txt`, `GIFT64/Results/paper/key_recovery_validation/{4,5}r_S{1..4}_surviving_C_n2000.txt` | `./reproduce.sh --surviving-analysis` |
| GIFT-64 effective-mask counts (the paper quotes none of them) | `GIFT64/Results/paper/key_recovery_validation/{4r,5r}_effective_masks_C_n2000.txt` | `./reproduce.sh --surviving-analysis` |
| BAKSHEESH effective-mask counts: Stage 1 32 of 32 ($N_g^{\mathrm{eff}} = 4$); random byte $N_A^{\mathrm{eff}}$ 21/28, $N_B^{\mathrm{eff}}$ 22/30, $N_{\mathrm{merge}}^{\mathrm{eff}}$ 94/126; random position 21/28, 8/16, 80/112 | `BAKSHEESH/Results/paper/key_recovery_validation/8r_stage1_ls_n2000_C.txt`, `8r_stage2_n2000_C.txt`, `8r_stage2_posinv_n2000_C.txt` | see [Effective-mask counts](#baksheesh-paper-section-44) above, or `./reproduce.sh --surviving-analysis` |
| GIFT-128 effective-mask counts: 64 of 80, 64 of 128, 38 of 38, 80 of 124 (the full sets are in Appendix C) | `GIFT128/Results/paper/key_recovery_validation/5r_effective_masks_C_n2000.txt`, `6r_effective_masks_C_n2000.txt` | `./reproduce.sh --surviving-analysis` (runs `count_effective_gift128 5r 2000` and `6r 2000`) |
| DEFAULT chosen-position companions (fault at nibble 0 or byte 0, the same property files): under the simple key schedule a single master-key candidate in all 30 trials from NumStr 28 (nibble fault, 1,484 CCP injections) and NumStr 6 (byte fault, 9,402), mean $N_{mk}$ 1.33 at NumStr 16 and 1.07 at NumStr 5; under the rotating one exactly $2^{64}$ in all 30 trials from NumStr 16 and 12 | `DEFAULT/Results/paper/attack_evaluation_acns.csv`, `attack` = `9round_attack_kifa_nibble_fault{,_simple_ks}`, `10round_attack_kifa_byte_fault{,_simple_ks}` (its first 930 rows); `DEFAULT/Results/paper/key_recovery_attack/{9round_attack_kifa_nibble_fault,10round_attack_kifa_byte_fault}{,_simple_ks}/expected_result.txt` | `python3 scripts/analyze_attack_evaluation.py`; the mean-$N_{mk}$ one-liner above with `'DEFAULT'` added to its tuple |
| The earlier `attack_evaluation.csv` baselines | `BAKSHEESH/Results/paper/attack_evaluation.csv`, `GIFT128/Results/paper/attack_evaluation.csv`, `DEFAULT/Results/paper/attack_evaluation.csv` (the FP-8 attacks), `GIFT64/Results/paper/attack_evaluation.csv` (the 6R nibble attack and an earlier 7R byte grid) | `python3 scripts/analyze_attack_evaluation.py --baseline` |
| The earlier `ns_trial` sweeps | `<cipher>/Results/baseline/ns_trial/{trial,summary}_*.csv` (BAKSHEESH, GIFT-128, GIFT-64; see each `Results/baseline/README.txt`) | none; read the CSVs directly |

---

## Reproducing Cross-cipher Results

The paper's per-(cipher, attack, NumStr) results are derived from each
cipher's paper-side CSV.  `scripts/analyze_attack_evaluation.py` concatenates
all four ciphers — tolerating the two schemas described above — and prints a
cross-cipher summary table.  Abridged actual output:

```text
$ python3 scripts/analyze_attack_evaluation.py
[source] re-measured CSVs where present (the numbers this paper quotes)
[load]  420 rows from BAKSHEESH/Results/paper/attack_evaluation_acns.csv
[load] 1590 rows from DEFAULT/Results/paper/attack_evaluation_acns.csv
[load]  723 rows from GIFT128/Results/paper/attack_evaluation_acns.csv
[load]  660 rows from GIFT64/Results/paper/attack_evaluation_acns.csv
[dedup] 3 duplicate (cipher, attack, num_str, seed) row(s) dropped, keeping the first of each:
        GIFT128 8round_attack_kifa_byte_fault num_str=4 seed=14
        GIFT128 8round_attack_kifa_byte_fault num_str=4 seed=1
        GIFT128 8round_attack_kifa_byte_fault num_str=4 seed=24

cipher     attack                                                         num_str  n_seeds  succ_unique_pct  log2_mk_median
BAKSHEESH  7round_attack_difa_rent_nibble_fault                                 4       30              3.3            6.58
BAKSHEESH  7round_attack_difa_rent_nibble_fault                                16       30             96.7            0.00
BAKSHEESH  8round_attack_kifa_byte_fault                                        4       30             93.3            0.00   ← paper Table 6 (random byte)
BAKSHEESH  8round_attack_kifa_byte_fault                                        6       30             96.7            0.00
BAKSHEESH  8round_attack_kifa_byte_fault                                       10       30            100.0            0.00
BAKSHEESH  8round_attack_kifa_random_position_byte_fault                        4       30             86.7            0.00   ← paper Table 6 (random-position)
BAKSHEESH  8round_attack_kifa_random_position_byte_fault                        6       30            100.0            0.00
DEFAULT    10round_attack_kifa_random_position_byte_fault                      12       30              0.0           64.00   ← paper Tables 1 and 2 (rotating)
DEFAULT    10round_attack_kifa_random_position_byte_fault_simple_ks             5       30             93.3            0.00   ← paper Tables 1 and 2 (simple)
DEFAULT    10round_attack_kifa_random_position_byte_fault_simple_ks             8       30            100.0            0.00   ← paper Tables 1 and 2 (simple)
DEFAULT    9round_attack_kifa_nibble_fault_simple_ks                           28       30            100.0            0.00   ← chosen-position companion, not in the paper
DEFAULT    9round_attack_kifa_random_position_nibble_fault                     16       30              0.0           64.00   ← paper Tables 1 and 2 (rotating)
DEFAULT    9round_attack_kifa_random_position_nibble_fault_simple_ks           12       30             83.3            0.00   ← paper Tables 1 and 2 (simple)
DEFAULT    9round_attack_kifa_random_position_nibble_fault_simple_ks           20       30            100.0            0.00   ← paper Tables 1 and 2 (simple)
GIFT128    7round_attack_kifa_nibble_fault                                     15       30             93.3            0.00   ← paper Table 3
GIFT128    7round_attack_kifa_nibble_fault                                     20       30             96.7            0.00
GIFT128    7round_attack_kifa_nibble_fault                                     30       30            100.0            0.00
GIFT128    8round_attack_kifa_byte_fault                                        4       30             73.3            0.00
GIFT128    8round_attack_kifa_byte_fault                                        6       30            100.0            0.00   ← paper Table 3
GIFT128    8round_attack_kifa_byte_fault                                       30       30            100.0            0.00
GIFT64     7round_attack_kifa_byte_fault                                       64       30              0.0           32.00   ← paper Tables 1 and 5
GIFT64     7round_attack_kifa_byte_fault_two_sets_ns2_8                        64       30             70.0            0.00
GIFT64     7round_attack_kifa_byte_fault_two_sets_ns2_16                       64       30            100.0            0.00   ← paper Table 1 (KIFA 7‡)
GIFT64     7round_attack_kifa_random_position_byte_fault                       64       30              0.0           32.00   ← paper Tables 1 and 5
GIFT64     7round_attack_kifa_random_position_byte_fault_two_sets_ns2_16       64       30             86.7            0.00
GIFT64     7round_attack_kifa_random_position_byte_fault_two_sets_ns2_32       64       30            100.0            0.00
```

Each row is reproducible from its cipher's paper-side CSV alone; the
cross-cipher summary is convenience aggregation.  The real output has five
more columns (`succ_mk_le_2_pct`, `succ_enum_pct`, the quartiles `log2_mk_q1` /
`log2_mk_q3`, and `time_median_s`) and one row
per cell; on Windows the `[load]` paths print with backslashes.  Pass
`--baseline` to see the same table built from the earlier baseline CSVs
instead.

One cross-check worth noting: the GIFT-128 8R byte row at NumStr = 4 above reads
73.3 %, i.e. 22 of 30 — the same 22/30 that paper Table 4 reports for the kernel
miner. That figure is produced twice by independent paths (the single-arm sweep
in `scripts/`, and the three-arm sweep in `comparison/`), and the two agree at
NumStr = 4, 5, 6 and 7.

---

## Miner Comparison (paper Table 4)

`comparison/` holds the three-arm comparison: the same attacks, the same master
keys and the same fault structures, run under the balanced properties each
mining method produces, so the only thing that varies is the property set.

| Arm | Method | Properties |
| --- | --- | --- |
| A-DiFA | DiFA (ACNS 2023) — balanced individual output bits | `<cipher>/Codes/difa_property/` |
| B-DIFA-Rent | DIFA-Rent (ePrint 2025/2053) — plus a one-round linear-structure extension | `<cipher>/Codes/difa_rent_property/` |
| C-kernel | this work's kernel miner | `<cipher>/Codes/kifa_property/` |

Four more arms are controls (`B-prev` and three `ctrl-S2mNN`) that exist to show
the comparison can detect a weaker property set; `comparison/README.md` explains
them.

```bash
cd comparison
python3 analyze_comparison.py --table4     # paper Table 4 (--table3 still works), a few seconds, no attack run
python3 build_arm_trees.py                 # ~2 s, builds the 7 arm trees (needed by gate.sh and run_comparison.py)
bash gate.sh                               # ~1 min on Linux, several minutes under Git Bash on Windows; proves the arms differ ONLY in their property files
python3 run_comparison.py --grid smoke     # 8 runs, under a minute, end-to-end check
```

Headline results, all reproducible from the shipped `comparison/Results/`:

* **BAKSHEESH** — DiFA finds no 7-round property under a byte fault (its Stage-1
  file is empty by construction), so the 8-round attack cannot be built from it.
  DIFA-Rent spans the same space as the kernel miner and the attack behaves
  identically, on every seed of every cell.
* **BAKSHEESH, 7-round nibble attack** (`comparison/bak7r_nibble/`) — here the kernel
  miner's 48 6-round properties strictly contain DIFA-Rent's 32, and the 16 extra
  dimensions are key-dependent, so Stage 1 filters more.  Yet the attack ends with the same $N_{mk}$ on each of the
  419 of 420 paired trials that finished (NumStr 3–16, 30 seeds, MinGW and glibc), with the
  correct key kept, and the last pair ends Stage 2 identically.  The extra masks remove
  only candidates that the $X_{R-2}$ ($X_{33}$) checks remove anyway.
* **GIFT-128** — the S-box is LS-free, so both prior methods return 36 properties
  against the kernel miner's 38. At NumStr = 4 the 36-property set leaves a
  single master-key candidate in **11 of 30** trials against **22 of 30** for the
  kernel set.

Full detail, per-file glossary and runtimes: [`comparison/README.md`](comparison/README.md).
The full sweep is 2,520 runs and about 248 CPU-hours — read the runtime table
there before starting anything larger than `--grid smoke`.

---

## Balanced-property Mining (`milp/`)

`milp/` holds the bit-based division-property MILP model, the two miners that
produced the `kifa_property/` masks, the construction of the three comparison
arms, and the brute-force validation of every shipped property row against the
artifact's own reference ciphers.  Nothing in it re-implements a cipher or keeps
a private copy of a property file: `cref/harness.c` and `mine_gift/kmine.c`
`#include` the `cipher_ref/` sources by relative path, and `props.py` resolves
every property-set name to the real file the attack binaries load.

**You do not need Gurobi.**  Either GLPK's `glpsol` or PuLP's bundled CBC is
enough, and only re-mining needs a solver at all — the arm rebuild, the
miner comparisons and the validation read the shipped JSONs.

```bash
make -C milp selftest                       # acceptance gate, no solver, seconds
python3 milp/mine_bak/setdiff.py            # MILP sets == kernel sets, BAKSHEESH
python3 milp/mine_gift/analyze.py           # same, GIFT-128, all 32 settings (rewrites milp/Results/gift/compare.json)
python3 milp/arms/build_arms.py --check     # rebuild the three arms into milp/Results/arms/rebuilt/, diff vs shipped
python3 milp/mine_gift64/compare.py --check # GIFT-64: DiFA's bit-level search == kernel miner, arm A rebuilt and diffed
python3 milp/mine_default/compare.py --check # DEFAULT: DiFA 64/0/0 bits, DIFA-Rent 32/0 masks, inside the kernel spaces
python3 milp/arms/validate_arms.py 10000    # brute-force every shipped row, ~3 min (rewrites milp/Results/arms/validate.{json,log})
```

Two results the paper leans on (Sections 4.2 and 4.4), both printed by
`build_arms.py --check`:

* **GIFT-128, 36 vs 38** — the S-box is LS-free (`LS space = {0x0}`, `d = 0`, no
  exactly-affine component), so DIFA-Rent's one-round extension has nothing to
  extend and arm B collapses onto arm A.  Both stop at 36 against the kernel
  miner's 38; the two extra are weight-2 masks `{24, 57}` and `{25, 120}` whose
  supports cross QR groups.
* **BAKSHEESH, rank 126 and rank 112** — applied at both depths, DIFA-Rent's
  extension spans the same GF(2) space as the kernel miner, and arm A is *empty*
  at 7 rounds, so the 8-round attack cannot be built from DiFA at all.

A third, for GIFT-64 (Section 4.3), is printed by
`python3 milp/mine_gift64/compare.py --check` (also part of `make arms`):

* **GIFT-64, 30 of 30** — DiFA's bit-level search, run on the model extended to
  GIFT-64, proves exactly the kernel miner's 30 bits of $X_{R-2}$ ($X_{26}$) after a
  byte fault at byte 0 of $X_{R-7}$ ($X_{21}$), the same 30 as the kernel at every
  byte position (hence the same 24 position-invariant bits), and all 64 bits of
  $X_{R-3}$ ($X_{25}$) and $X_{R-4}$ ($X_{24}$).

A fourth, for DEFAULT (Section 4.1), is printed by
`python3 milp/mine_default/compare.py --check` (also part of `make arms`):

* **DEFAULT, 64 / 0 / 0 and 32 / 0** — DiFA's bit-level search proves 64 bits of
  $X_{R-3}$ ($X_{25}$) balanced after 6 rounds of the nibble fault and none of
  $X_{R-2}$ or $X_{R-1}$ after 7 or 8; DIFA-Rent's one-round extension gives the 32
  masks of `difa_rent_property/7r_nibble_fault/` after 7 and none after 8; the byte
  fault gives the same one round later; all inside the kernel miner's 96-, 64- and
  32-dimensional spaces.

Two more, for the nibble fault on GIFT-64 (Section 4.3) and BAKSHEESH (Section 4.4),
are printed by `make milp-nibble` (`python3 milp/nibble_difa.py --cipher gift64`
and `--cipher baksheesh`; seconds, no solver):

* **GIFT-64, 16 of 16 and 64 of 64** — at every one of the 16 nibble positions,
  DiFA's bit-level search proves exactly the kernel miner's 16 bits of $X_{R-2}$
  ($X_{26}$) five rounds after a nibble fault at $X_{R-7}$ ($X_{21}$), and all 64
  bits four rounds after one at $X_{R-6}$ ($X_{22}$).
* **BAKSHEESH, 0 and 0** — seven rounds after a nibble fault at $X_{R-8}$ ($X_{27}$)
  the kernel miner's discovery rows have full rank 128 at all 32 nibble positions, so
  no mask of $X_{R-1}$ ($X_{34}$) of any weight is balanced, and DiFA's search proves
  no bit.

`arms/validate_arms.py` brute-forces all 15 arm files over 10,000 random
(key, plaintext) pairs and additionally checks a negative control — arm B's set
rebuilt with `P^-1` for `P` — which must *fail*, and does, on 4 of 128 rows.
That is what makes the 15-of-15 pass meaningful.

Full detail, per-file glossary, solver runtimes and the reproduction sequence:
[`milp/README.md`](milp/README.md).

---

## What Was Run for This Version

Every command below was run on this version of the artifact.  Linux is
Ubuntu 22.04 with gcc 11.4, Python 3.10.12, numpy 2.1.3, pandas 2.3.3 and
pulp 3.3.2 (the `Dockerfile` pins); Windows is Windows 11 with MinGW-w64
gcc 11.2 and Python 3.10.  Where both are listed, both gave the same result.

| Command | Outcome | Where |
| --- | --- | --- |
| `make build`; `make validation`; `make milp-tools` (before the DEFAULT FP-9 / FP-10 attacks and `check_default_positions` were added) | exit 0, no compiler warnings | Linux |
| `make milp-selftest`; `make arms` | `SELFTEST PASSED`; `REBUILD REPRODUCES THE SHIPPED PROPERTY SETS: True` | Linux, Windows |
| `make validate-arms`; `cd comparison && python3 build_arm_trees.py && bash gate.sh` | `"all_pass": true`, `"negative_control_rejected": true`; `ALL GATES PASS` | Linux, Windows |
| `make analyze` | the Table 3 and Table 6 percentages; on Windows also the simple-key-schedule percentages of Table 2 | Linux, Windows |
| `cd comparison && python3 analyze_comparison.py --table3` (the option's name before it became `--table4`) | every cell of Table 4 | Linux, Windows |
| the mean-$N_{mk}$ one-liner under [Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping) | every mean in Tables 1, 2, 3 and 6 (for DEFAULT with `'DEFAULT'` added to its tuple) | Windows |
| `python3 milp/props.py` | the property counts of Sections 4.2 and 4.4 | Windows |
| `./reproduce.sh --quick --seed 1` (before the DEFAULT FP-9 / FP-10 attacks were added) | exit 0, all 9 attacks built and run, every run prints `mk in mk_keyspace`; 3 m 11 s on Linux (the Whole-workflows table records 3 m 20 s for the run it timed) | Linux, Windows |
| `python3 scripts/run_attack_evaluation.py --quick` (before the DEFAULT FP-9 / FP-10 attacks were added) | exit 0, 45 runs, 2 m 10 s | Linux |
| `make DEFAULT` (before the random-position attacks were added); `make -C DEFAULT/Codes/key_recovery_validation` (both checks) | exit 0, no compiler warnings | Windows |
| `python scripts/run_attack_evaluation.py --cipher DEFAULT --attack <attack> --jobs 19`, once for each of the four chosen-position companions | 930 runs, 30 seeds per cell, no TIMEOUT, 19 OVER_BUDGET, the real key inside the reported key space in all 930; these are the first 930 rows of `DEFAULT/Results/paper/attack_evaluation_acns.csv`; about 13 minutes | Windows |
| 240 of those runs (8 cells × 30 seeds, both key schedules) and then all 600 simple-schedule runs repeated with the binaries rebuilt from the final sources | identical `mk_raw`, `mk_correct` and `status` in every run; the full-state check never removed a Stage-3 candidate | Windows |
| `python scripts/run_attack_evaluation.py --cipher DEFAULT --attack <attack> --jobs 20`, once for each of the four random-position attacks, with the script's root set to the 8.3 short form of the artifact root (MAX_PATH) | 660 runs, 30 seeds per cell, no TIMEOUT, 1 OVER_BUDGET, the real key inside the reported key space in all 660; appended as the last 660 rows of `DEFAULT/Results/paper/attack_evaluation_acns.csv` | Windows |
| the four random-position attacks compiled with the flags of `reproduce.sh` (from the 8.3 short root: from this checkout's 103-character root `make DEFAULT` stops with "No rule to make target"), each run twice at its default NumStr with seed 1 | no compiler warnings; `result.txt` identical to the shipped `expected_result.txt` apart from the `Time:` line; stdout identical to `result.txt`; 0.02, 2.4, 0.07 and 4.2 s | Windows |
| each chosen-position companion at its default NumStr with seed 1, run twice | `result.txt` identical to the shipped `expected_result.txt` apart from the `Time:` line; stdout identical to `result.txt` | Windows |
| `cd DEFAULT/Codes/key_recovery_validation && ./check_default_properties`, then with `OMP_NUM_THREADS=1` | `ALL CHECKS PASS`; the shipped `default_property_check.txt` (1,000 keys × 1,000 structures per key), both runs identical apart from `Time:`; 74 s on 20 threads, 745 s on one | Windows |
| `./check_default_properties 1000 100000 20000` (the earlier protocol, a fresh key per structure) | the earlier `default_property_check.txt` ($10^5$ nibble-fault, $2 \times 10^4$ byte-fault structures), identical apart from `Time:` | Windows |
| `cd DEFAULT/Codes/key_recovery_validation && ./check_default_positions` | `ALL POSITIONS PASS`; the shipped `default_position_check.txt` (1,000 keys × 1,000 structures per key at each of the 32 nibble and 16 byte positions, both key schedules); 1,191 s on 20 threads.  With `-k 20 -m 50 200` the output is identical apart from `Time:` on 20, 7 and 1 threads and when built without `-fopenmp` | Windows |
| `./reproduce.sh --cipher DEFAULT --attack none --surviving-analysis` (the validation block alone; `--attack none` selects no attack) | exit 0; `ALL CHECKS PASS` and `ALL POSITIONS PASS`, each output identical to the shipped `default_property_check.txt` and `default_position_check.txt` apart from `Time:` (73 s and 1,499 s on 20 threads, with other jobs running) | Windows |
| `./reproduce.sh --quick --cipher DEFAULT --seed 1`; `./reproduce.sh --cipher DEFAULT --seed 1` (before the random-position attacks were added) | exit 0, all six DEFAULT attacks built and run, every run prints `mk in mk_keyspace`; 28 s and 33 s | Windows |
| `python scripts/analyze_attack_evaluation.py`; `--baseline` | reads `DEFAULT/Results/paper/attack_evaluation_acns.csv` (1,590 rows); with `--baseline`, the FP-8 `attack_evaluation.csv` (300 rows) | Windows |
| `./count_effective_bak_stage2 2000`, then with `../kifa_property/7r_byte_fault/properties_6r_posinv.txt` | 21 / 28, 22 / 30, 94 / 126, then 21 / 28, 8 / 16, 80 / 112; about 4 min each | Linux, Windows |
| `./count_effective_bak_stage1 2000` | 32 / 32 | Windows |
| `./count_effective_gift64 4r 2000`; `./count_effective_gift64 5r 2000` | the shipped `{4r,5r}_effective_masks_C_n2000.txt` | Windows |
| `python3 milp/sweep.py gift128 5 nibble:0 --solver cbc`, and with `--solver glpk` | 80 balanced bits with either solver | Linux |
| `python3 milp/mine_gift/analyze.py` (on a copy, since it rewrites `compare.json`) | all 32 GIFT-128 settings `equal`, GLPK agrees | Windows |
| `make -C GIFT64/Codes/kifa_mining scan`; `make -C BAKSHEESH/Codes/kifa_mining scan` | `IDENTICAL` for all four position scans; about 3 min and 15 to 19 min.  Rerun on Windows after the paper-section strings of `scripts/kernel_position_scan.py` and of the shipped scan `README.txt` files were updated: `IDENTICAL` again, 292 s and 992 s with other jobs running | Linux, Windows |
| the two GIFT-64 7R grids (NumStr 4, 8, 16, 24, 32, 48, 64, seeds 1–30) through `run_task` of `scripts/run_attack_evaluation.py` (the script's own command line, environment and parsing), 20 runs in parallel | 420 runs, all `status = OK`, `mk_correct = yes` in all 420, $2^{32}$ in 30 of 30 at NumStr 64 for both attacks; `mk_raw` identical seed by seed to an earlier measurement of the same sources; these are the rows of `GIFT64/Results/paper/attack_evaluation_acns.csv`; 32 s | Windows |
| `make GIFT64`; `make -C GIFT64/Codes/key_recovery_validation`; `bf_k24_gift64.c` also built with `-O3` and no `-fopenmp` | exit 0, no compiler warnings | Windows |
| each GIFT-64 7R attack at NumStr 64 with seed 1, run twice; `./reproduce.sh --cipher GIFT64 --quick --seed 1`; `./reproduce.sh --cipher GIFT64 --seed 1` | the two `result.txt` identical to each other and to the shipped `expected_result.txt` apart from `Time:`; both `reproduce.sh` runs exit 0 with all three GIFT-64 attacks built and run, every run printing `mk in mk_keyspace` | Windows |
| `./bf_k24_gift64 --seed 1`, `--seed 2`, `--seed 11` and the explicit-argument call for seed 1 (20 threads); `--seed 1` with the build without OpenMP | the three official test vectors pass, one $K_{24}$ guess passes every time and gives exactly the master key drawn for the seed; 25.0, 25.8, 26.1 and 26.3 s on 20 threads, 380 s on one | Windows |
| `make -C GIFT64/Codes/kifa_mining scan` after `scripts/kernel_position_scan.py` was given the random-position attack, its 24-mask file and the section number 4.3 | only the two scan `README.txt` differed (section number, second attack, and for the 5-round scan the span line: common subspace = `properties_5r_posinv.txt`, ranks 24/24/24); with those copied into the shipped folders `scan-check` prints `IDENTICAL` for both scans; 183 s | Windows |
| `make -C BAKSHEESH/Codes/kifa_mining scan` after the BAKSHEESH section number in `scripts/kernel_position_scan.py` and in the two shipped scan `README.txt` files was changed to 4.4 | `IDENTICAL` for both scans (97 files each); 850 s | Windows |
| `cd GIFT64/Codes/key_recovery_validation && make && ./check_gift64_byte_fault` | no compiler warnings (`make` builds the whole directory); `ALL CHECKS PASS`, the shipped `gift64_byte_fault_check.txt` (1,000 keys × 1,000 structures per key at each of the 8 byte positions of $X_{R-7}$ ($X_{21}$)); 140.5 s on 20 threads.  With `-k 10 -m 100` the output is identical apart from `Time:` on 20 and 7 threads and when built without `-fopenmp` (also with `-Wextra`, no warnings); `-k 25` on one thread passes in 31 s | Windows |
| `./reproduce.sh --cipher GIFT64 --attack none --surviving-analysis` with the `count_effective_gift64` and `surviving_gift64` lines removed (a copy of the script with `ROOT` set to the artifact root) | exit 0, no compiler warnings; the byte-fault check's output identical to the shipped `gift64_byte_fault_check.txt` apart from `Time:` (150.7 s).  The unmodified script was started too and stopped during `count_effective_gift64 5r`, so the GIFT-64 diagnostics were not rerun | Windows |
| `make milp-selftest`; the LP texts of 168 GIFT-128 and BAKSHEESH models under `milp/dp_core.py` and `milp/dp_milp.py` before and after the GIFT-64 extension; `python3 milp/sweep.py gift128 5 nibble:0 --solver cbc` | `SELFTEST PASSED` (with the new `P64` checks); the 168 texts hash identically; 80 balanced bits, 16 s | Windows |
| `python3 milp/mine_gift64/mine.py --solver cbc --procs 20 --out milp/Results/gift64/milp_difa_bits.json`; `python3 milp/sweep.py gift64 {5,4,3} byte:0 --solver cbc --procs 20` | 1,536 solves in 69.5 s: 30 bits of $X_{R-2}$ ($X_{26}$) and all 64 of $X_{R-3}$ ($X_{25}$) and $X_{R-4}$ ($X_{24}$) at every byte position; `sweep.py` 30, 64, 64 bits at byte 0 in 12, 12 and 10 s.  CBC from PuLP 3.3.2: `glpsol` is not installed on that machine and Gurobi has no licence there | Windows |
| `python3 milp/mine_gift64/compare.py --check`; `make arms` | the same bits as the kernel miner at every depth and byte position; `REBUILD REPRODUCES THE SHIPPED PROPERTY SETS: True` and `REBUILD REPRODUCES THE SHIPPED GIFT-64 ARM-A FILES: True` | Windows |
| the two GIFT-64 two-set attacks: `make GIFT64`; each source also with `-O3 -Wall -Wextra` (no `-march=native`) | exit 0, no compiler warnings; the `-O3` binaries print the shipped `expected_result.txt` apart from `Time:` | Windows |
| each two-set attack against its one-set attack, NumStr 8, 16, 24 and 64 (with `num_str2 = 16`), seeds 1–30 | 240 runs: the `r1_keyspace` / `r2_keyspace` lines, set 1's `Fault bytes` line and the set-1 count equal the one-set binary's lines and `mk_keyspace length` in every run; with `num_str2 = 0` (seed 5) the final count is the one-set $2^{32}$ | Windows |
| the two two-set grids (NumStr 64, NS2 4, 8, 16, 32, seeds 1–30) through `run_task` of `scripts/run_attack_evaluation.py`, 20 runs in parallel | 240 runs, all `status = OK`, `mk_correct = yes` in all 240; $N_{mk} = 1$ in 30/30 at NS2 16 and 32 (random byte) and at NS2 32 (random position); the chosen-position `mk_raw` identical seed by seed to an earlier prototype of the attack; appended as the last 240 rows of `GIFT64/Results/paper/attack_evaluation_acns.csv`; 27 s | Windows |
| each of the 151 grid runs with $N_{mk} = 1$ rerun alone | every one prints `-> PASS` for the 28-round encryption check and `the master key drawn for the seed: yes` | Windows |
| each two-set attack at `64 16 1`, five times; `./reproduce.sh --cipher GIFT64 --seed 1`; `./reproduce.sh --cipher GIFT64 --quick --seed 1` | the `result.txt` identical apart from `Time:` (0.33 and 0.30 s) and equal to the shipped `expected_result.txt`; both `reproduce.sh` runs exit 0 with all five GIFT-64 attacks built and run, every run printing `mk in mk_keyspace`, the four 7R `result.txt` of the default run equal to their `expected_result.txt` apart from `Time:`; 47 s and 32 s | Windows |
| `make -C GIFT64/Codes/kifa_mining scan` with the $X_{19}$ scan added to `scripts/kernel_position_scan.py` | the data files of the two existing scans identical; their `README.txt` differ only in `reruns all 3 scans` and, for the 5-round scan, the two two-set attacks in its attack list; with those two files and the new `5r_byte_position_scan_x19/` copied into the shipped tree, `scan-check` prints `IDENTICAL` for all three scans; 327 s | Windows |
| `scripts/run_attack_evaluation.py --cipher GIFT64` with `--attack <two-set directory>`, `--attack <directory>_ns2_16` and `--quick`, the output CSV redirected to a scratch directory; `python3 scripts/analyze_attack_evaluation.py` | 8, 3 and 5 runs planned and run as expected, their `mk_raw` equal to the grid's, a rerun skips them (resume); the summary reads 660 GIFT-64 rows, lists each NS2 as its own cell in numeric order, and its other rows are those of the previous version of the script | Windows |
| `make milp-selftest`; the LP texts of the 168 GIFT-128 and BAKSHEESH models and of the same set on GIFT-64 (99 texts) under `milp/dp_core.py` and `milp/dp_milp.py` before and after the DEFAULT extension; `python3 milp/mine_default/ineq_default.py`; `python3 milp/sweep.py default 6 nibble:0 --solver cbc --procs 20` | `SELFTEST PASSED` (with the new DEFAULT checks); all three hashes identical; the regenerated `DEFAULT_INEQ` equals the shipped list; 64 balanced bits, 17 s | Windows |
| `python3 milp/mine_default/mine.py --solver cbc --procs 20 --out milp/Results/default/milp_difa_bits.json`, then again into `milp_rerun.json` | 768 solves in 131 s: 64, 0, 0 bits after 6, 7, 8 rounds of the nibble fault and 64, 0, 0 after 7, 8, 9 of the byte fault; the rerun gives the same bits in every setting | Windows |
| `python3 milp/mine_default/compare.py --check`, twice | `PAPER SECTION 4.1 SENTENCE (...): REPRODUCED`, `REBUILD REPRODUCES THE SHIPPED DEFAULT ARM FILES: True`; `compare.log` byte-identical between the runs | Windows |
| `check_default_properties` rebuilt with `make OPTFLAGS=-O3` (no `-march=native`) after the Stage-1 algebra block was added | `ALL CHECKS PASS`, `Stage-1 algebra: ALL HOLD`; every line of the previous `default_property_check.txt` unchanged apart from `Time:` (108 s on 20 threads), the algebra lines added; the algebra lines identical in a second build | Windows |
| `cd DEFAULT/Codes/nibble21_experiment && make && make variants-check && ./check_nibble21_properties`, then with `OMP_NUM_THREADS=4` | no compiler warnings; both variant sources identical to their regeneration; `ALL CHECKS PASS`, the shipped `property_check.txt`, identical apart from `Time:` (8 s on 20 threads) | Windows |
| `python DEFAULT/Codes/nibble21_experiment/run_nibble21.py --jobs 20 --out DEFAULT/Results/paper/nibble21_experiment`; then the rotating configurations again into the default output with `--compare` | 1,260 runs in 530 s, exit 0 and the real key kept in all; the rerun rows identical to the shipped CSV apart from `time_sec` | Windows |
| from the checkout root mapped to a drive letter with `subst` (the root itself exceeds the MAX_PATH limit of the Dependencies note): `make -C` of the DEFAULT 9R random-position simple-schedule attack and `scripts/run_attack_evaluation.py --cipher DEFAULT --attack 9round_attack_kifa_random_position_nibble_fault_simple_ks --seeds 31` (seed 31 only; the reproduce CSV was restored afterwards); `./reproduce.sh --quick --seed 1 --jobs 8`; `./reproduce.sh --seed 1 --jobs 8`; `comparison/build_arm_trees.py`, `bash gate.sh`, `run_comparison.py --grid smoke` | the driver starts the binary from the drive (8 runs `OK`); both `reproduce.sh` runs exit 0 with all 20 attacks built without warnings and run, every run printing `mk in mk_keyspace` (306 s and 164 s with other jobs running); in the default run 16 of the 20 `result.txt` equal their `expected_result.txt` apart from `Time:`, the other 4 being the Ubuntu-recorded BAKSHEESH three and GIFT-128 7R (see **Determinism**); `ALL GATES PASS`; the 8 smoke rows equal `runs.csv` in every result column | Windows |
| `./reproduce.sh --cipher C --attack none --surviving-analysis` for each of the four ciphers, the four at once (20 threads, other jobs running), after the GIFT-64 byte-fault check was moved ahead of the GIFT-64 diagnostics | exit 0 for all four; every tool's output identical to its shipped file under `<cipher>/Results/paper/key_recovery_validation/` apart from timings; 943, 1,721, 3,735 and 5,459 s (BAKSHEESH, DEFAULT, GIFT-128, GIFT-64), the GIFT-64 byte-fault check done after 300 s | Windows |
| `cd comparison/bak7r_nibble && make && python3 make_variant.py --check && python3 span_check.py` | no compiler warnings; the variant `IDENTICAL to the transformation`, 2 lines removed and 2 added (the two property paths); the shipped `span_check.txt` | Linux, Windows |
| `python3 run_bak7r.py --jobs 40` (Linux) and `--jobs 14` (Windows), both arms, NumStr 3–16 × seeds 1–30 | 840 runs; 838 `OK`, and the 2 Linux runs of NumStr 3, seed 10 stopped by hand after 10,102 s (`EXIT-15`); $N_{mk}$ equal in all 419 finished pairs; arm B equal to `attack_evaluation_acns.csv` in 180 of 180 rows (Linux) and to `attack_evaluation.csv` in 201 of 210 (Windows; the other 9 are TIMEOUT rows or exceed the earlier version's caps); output `comparison/Results/bak7r_nibble/`; 1.3 h (Windows, 14 workers) and 2.8 h (Linux, 40 workers) | Linux, Windows |
| `python3 milp/sweep.py gift64 5 nibble:0 --solver cbc --procs 20`; `python3 milp/sweep.py baksheesh 7 nibble:0 --solver cbc --procs 20` (before the nibble-fault evidence was added) | 16 balanced bits (bit 0 of every nibble, PRE-P and POST-P) in 25 s; 0 bits in 24 s | Windows |
| `make -C GIFT64/Codes/kifa_mining scan-nibble-inplace`; `make -C BAKSHEESH/Codes/kifa_mining scan-nibble-inplace` (the first writes of the two nibble-fault scans, `--scan 5r_nibble` / `--scan 7r_nibble` of `scripts/kernel_position_scan.py`) | the new `GIFT64/Codes/kifa_property/5r_nibble_position_scan/` (97 files): 16 validated single bits of $X_{26}$ at every one of the 16 nibble positions of $X_{21}$, the same 16 everywhere; the new `BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/` (193 files): discovery rank 128 and validated kernel $\{0\}$ at all 32 nibble positions of $X_{27}$; 39 s and 98 s | Windows |
| `make -C GIFT64/Codes/kifa_mining scan`; `make -C BAKSHEESH/Codes/kifa_mining scan` with the two extra scans in `scripts/kernel_position_scan.py` | `IDENTICAL` for all five existing scans, `README.txt` included (97, 49 and 49 files; 97 and 97): the extra scans leave the existing outputs byte-identical; 293 s and 935 s | Windows |
| `make -C GIFT64/Codes/kifa_mining scan-nibble`; `make -C BAKSHEESH/Codes/kifa_mining scan-nibble` | `IDENTICAL` for both nibble-fault scans (97 and 193 files); 50 s and 110 s | Windows |
| `python3 milp/nibble_difa.py --cipher gift64 --mine --solver cbc --procs 20 --data milp/Results/gift64/milp_difa_nibble_bits.json`; the same with `--cipher baksheesh` and `--data milp/Results/bak/milp_difa_nibble7_bits.json` (CBC from PuLP 3.3.2; `glpsol` is not installed on that machine) | 2,048 solves in 196 s: 16 bits of $X_{26}$ at every nibble position 5 rounds from $X_{21}$ and 64 at every position 4 rounds from $X_{22}$, the kernel space equal to their span at 32 of 32 settings, `PAPER SECTION 4.3 SENTENCE (...): REPRODUCED`; 4,096 solves in 424 s: no bit of $X_{34}$ at any of the 32 positions 7 rounds from $X_{27}$, `PAPER SECTION 4.4 SENTENCE (...): REPRODUCED`; run logs `milp/Results/{gift64/mine_nibble,bak/mine_nibble7}.log` | Windows |
| `python3 milp/nibble_difa.py --cipher gift64`, `--cipher baksheesh` (no solver), then `make milp-nibble`; `--data` pointing at a copy of the GIFT-64 dataset | exit 0 each time; `nibble_compare.log` and `nibble7_compare.log` byte-identical to the ones the mining runs wrote; 4 s and 9 s; with the copy the log is written next to the copy and the shipped log is not touched | Windows |
| `make -C GIFT64/Codes/kifa_mining scan` after the paper-reference update of `scripts/kernel_position_scan.py` (the GIFT-64 same-count claim cites Sections 4.2 and 4.3, and the 4-round nibble-fault scan, whose positions the paper's byte-position statement does not cover, cites no claim) | only the three scan `README.txt` differed, in exactly those lines; every data file identical; with the three copied into the shipped folders `scan-check` prints `IDENTICAL` for all three scans (97, 49 and 49 files); 303 s | Windows |
| `cd comparison && python3 analyze_comparison.py --table4`, then `--table3`, and `--out` to a scratch file, with the logs read from `Results/per_run_logs.tar.gz` (the module's `LOGS` pointed at a missing directory, since a local `_logs/` left by `--grid smoke` takes precedence) | `--table4` and `--table3` print the same text, every cell of Table 4, equal to the earlier `--table3` output apart from the header line (`Paper Table 4 -- ...`); the scratch `cells.csv` byte-identical to the shipped one | Windows |
| `build_jobs` of `comparison/run_comparison.py` for `--grid table4` and `--grid table3`; `python3 run_comparison.py --help` | the same 360 jobs; `--help` lists both grid names | Windows |
| the mean-$N_{mk}$ one-liner with `'GIFT64'` added to its tuple | the means of Table 5 ($2^{38.32}$ to $2^{32}$, random byte; $2^{37.84}$ to $2^{32}$, random-position byte, to the one-liner's three significant digits) and of the two-set cells | Windows |

**Not run for this version** (their shipped outputs come from the original
runs): `milp/audit/`, `milp/cc4.py` and `milp/crosscheck.py`, which need both
`glpsol` and CBC; `milp/val1_gift.py`, `milp/val23_bak.py`,
`milp/experiment.py` and `milp/final.py`; the full trial `make trial` (3,900 runs; of them only the 1,590
DEFAULT FP-9 / FP-10 runs and the 660 GIFT-64 7R runs were run for this version, see
above) and the full comparison sweep `comparison/run_comparison.py --grid
full` (2,520 runs, about 248 CPU-hours); `make DEFAULT` and `./reproduce.sh` with
the random-position attacks in the tree on Linux (on Windows they were run from a
`subst` drive, row above, since the checkout root of that machine exceeds MAX_PATH);
`make -C GIFT128/Codes/kifa_mining scan`; and macOS.

**Gurobi.**  Nothing needs it.  No script defaults to it: the mining scripts
take `--solver glpk|cbc|gurobi` and otherwise use `KIFA_SOLVER`, which itself
defaults to `glpk`; `gurobi` works only if `gurobipy` is importable.  The mined
sets shipped under `milp/Results/` were produced with Gurobi for speed (except
`milp/Results/gift64/` and `milp/Results/default/`, produced with CBC); see
[`milp/README.md`](milp/README.md) section 1 for the shipped evidence that GLPK
and CBC reach the same sets.  Nothing outside `milp/` uses a MILP solver.

---

## License

This artifact is released under the MIT License (see `LICENSE`).  The
balanced-property masks reproduced from DIFA-Rent (Ghosh et al. 2025/2053)
under `<cipher>/Codes/difa_rent_property/` are reproduced for comparison
and retain attribution to the original authors.
