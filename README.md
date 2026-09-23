# KIFA — Kernel-based Integral Fault Analysis Artifact

Reference C implementations, balanced-property data files, and trial
data for the KIFA paper.  KIFA integrates the kernel-based
balanced-property miner of Hwang et al. into the DiFA framework and
extends the fault penetration (FP — number of rounds covered after the
fault) on BAKSHEESH and GIFT-128.  On GIFT-64 and DEFAULT it does not improve
on prior work (paper Section 4.3).

The artifact covers four ciphers — **BAKSHEESH**, **GIFT-128**,
**GIFT-64**, **DEFAULT** — under a unified equivalent-key K̄ peeling
structure, output format, and CLI
(`./<attack-name> [num_str [seed]]`).

| Cipher    | Prior best       | Prior FP | KIFA attack (this work) | KIFA FP | #Faults (CCP) and mean $N_{mk}$ over 30 trials |
| --------- | ---------------- | -------: | ----------------------- | ------: | ---------------------------------------------- |
| BAKSHEESH | DIFA-Rent (2025) |        7 | 8R, random byte          |   **8** | 6,268 → 1.13;  15,670 → 1 |
|           |                  |          | 8R, random-position byte |   **8** | 6,268 → 1.13;  9,402 → 1  |
| GIFT-128  | ToFA (TCHES 2025) |        5 | 7R, random nibble        |   **7** | 1,590 → 1 |
|           |                  |          | 8R, random byte          |   **8** | 9,402 → 1 |

These are the KIFA rows of paper Table 1; see
[Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping) for the CSV
rows behind each one.

---

## Terminology

| Term | Definition |
| --- | --- |
| **FP** (Fault Penetration) | Number of cipher rounds covered after the fault injection — paper Section 1 |
| **NumStr** / **$N_S$** | Number of independent fault structures used in the attack (one structure per random base plaintext) |
| **CCP** (Coupon-Collector Problem) | Convention for fault counts: building one structure of size $\vert\mathcal{C}\vert$ requires $\vert\mathcal{C}\vert \cdot H_{\vert\mathcal{C}\vert-1}$ fault injections on average ($\approx 53$ for nibble, $\approx 1567$ for byte) — paper Section 2.3 |
| **$N_{mk}$** | Master-key candidate space remaining after the attack; $N_{mk} = 1$ = unique recovery.  The paper's Tables 2–4 and the KIFA rows of Table 1 report its **mean** over 30 trials |
| **$L^{\min}$** | The LS-induced lower bound on the surviving key candidates (paper Section 3.3, "Required $N_S$"): $L_i^{\min} = 2^{d \cdot \vert P_i\vert}$ per part of a partition of the round-key nibbles, $L^{\min} = 2^{d \cdot n}$ overall, where $d$ is the S-box's linear-structure dimension.  BAKSHEESH ($d = 1$): $2^4$ per 4-nibble group, $2^{32}$ over 32 nibbles.  LS-free GIFT-128: $L^{\min} = 1$ |
| **Active bits / weight** | The nonzero coordinates of a balanced-property mask; Hamming weight = count of active bits |
| **Effective mask test** | Per-mask binary classification: does the mask reject at least one wrong key? (paper Section 3.2; $N_{\mathrm{sample}} = 2000$) |
| **Surviving-keyspace test** | `surviving_gift128` / `surviving_gift64` (GIFT-128 and GIFT-64 only): for each round-key nibble of $\bar K$, the number of candidate values that pass every effective mask on all $N_{\mathrm{sample}}$ structures; the product over the nibbles is a floor on the surviving $\bar K$ space at that stage.  The paper names this test only in its Conclusion (Section 5) and quotes no number from it |
| **KIFA** | This work — kernel-mined property extension of DiFA |
| **DIFA-Rent** | Prior work — MILP+LS extension of DiFA (Ghosh et al., ePrint 2025/2053) |

**Note on fault counts.** The simulator builds each fault structure by deterministically
enumerating all values (256 for a byte structure, 16 for a nibble), so it does not incur
the coupon-collector cost. The CCP injection counts above (≈ 53 per nibble structure,
≈ 1,567 per byte structure) are an analytical estimate of the real-hardware cost of
*collecting* those distinct values via random fault injection, applied to the structure
count for the KIFA and DIFA-Rent fault counts in Tables 1–4 — not a quantity the code
itself measures.

---

## Table of Contents

1. [Repository Layout](#repository-layout)
2. [Dependencies](#dependencies)
3. [Usage](#usage)
4. [Per-cipher Details](#per-cipher-details)
   - [BAKSHEESH (paper Section 4.1)](#baksheesh-paper-section-41)
   - [GIFT-128 (paper Section 4.2)](#gift-128-paper-section-42)
   - [GIFT-64 (paper Section 4.3)](#gift-64-paper-section-43)
   - [DEFAULT (paper Section 4.3)](#default-paper-section-43)
5. [Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping)
6. [Reproducing Cross-cipher Results](#reproducing-cross-cipher-results)
7. [Miner Comparison (paper Table 3)](#miner-comparison-paper-table-3)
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
├── Makefile                            # top-level entry point — all common workflows (build / trial / analyze / clean / reproduce)
├── reproduce.sh                        # build + single-seed run of every attack (invoked by `make reproduce`; also runnable directly)
├── scripts/
│   ├── run_attack_evaluation.py        # runs each attack across (N_S × seed) values; writes one CSV per cipher
│   ├── analyze_attack_evaluation.py    # aggregates the four per-cipher CSVs into one summary table
│   └── kernel_position_scan.py         # kernel-miner scans over every fault position (GIFT-64, BAKSHEESH), in the GIFT-128 scan's format
│
├── BAKSHEESH/
│   ├── Codes/
│   │   ├── cipher_ref/baksheesh_ref.c                    # standalone reference cipher (not used by the attacks; verifies primitives)
│   │   ├── kifa_property/                              # KIFA balanced-property masks the attacks read (DEFAULT also ships §4.3 deeper-round reference masks no attack reads — see its entry below); the code that mined them is in milp/ (method: paper Section 3)
│   │   │   ├── 6r_nibble_fault/
│   │   │   │   └── properties_{5,6}r_nibble_fault.txt    # mask supports with inv P applied
│   │   │   ├── {6,7}r_byte_position_scan/byte{00..15}/   # kernel-miner output at every byte position (six files each; counts in README.txt)
│   │   │   └── 7r_byte_fault/
│   │   │       └── properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # _posinv: position-invariant masks read by the random-position byte attack
│   │   ├── kifa_mining/{kmine_bak.c,Makefile}            # row emitter behind the position scans; `make -C BAKSHEESH/Codes/kifa_mining scan` reruns them into Results/reproduce/position_scan/ and diffs, `scan-inplace` rewrites them
│   │   ├── difa_property/                                # arm A of the miner comparison — masks DiFA (ACNS 2023) finds, i.e. balanced INDIVIDUAL OUTPUT BITS
│   │   │   └── 7r_byte_fault/properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # properties_7r_byte_fault.txt is EMPTY BY CONSTRUCTION — see comparison/README.md
│   │   ├── difa_rent_property/                           # masks reproduced from DIFA-Rent (arm B of the miner comparison)
│   │   │   ├── 6r_nibble_fault/properties_{5,6}r_nibble_fault.txt
│   │   │   └── 7r_byte_fault/properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # the one-round LS extension applied at BOTH stage depths
│   │   ├── key_recovery_attack/
│   │   │   ├── 7round_attack_difa_rent_nibble_fault/{BAKSHEESH_7round_attack_difa_rent_nibble_fault.c,Makefile}  # DIFA-Rent 7R baseline
│   │   │   ├── 8round_attack_kifa_byte_fault/{BAKSHEESH_8round_attack_kifa_byte_fault.c,Makefile}            # KIFA 8R random byte (paper Section 4.1)
│   │   │   └── 8round_attack_kifa_random_position_byte_fault/{BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c,Makefile}  # KIFA 8R random-position byte (paper Section 4.1)
│   │   ├── key_recovery_validation/                      # effective-mask tools (paper Sections 3.2 and 4.1)
│   │   │   ├── Makefile
│   │   │   ├── count_effective_bak_stage1.c              # Stage 1: 32 7R masks
│   │   │   └── count_effective_bak_stage2.c              # Stage 2: Combine A / B / merge; optional 2nd argument = property file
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
│           └── attack_evaluation.csv                     # run_attack_evaluation.py: created only after you run it
│
├── GIFT128/ (parallel layout; both attacks are KIFA: 7round_attack_kifa_nibble_fault + 8round_attack_kifa_byte_fault.  difa_property/6r_byte_fault/ and difa_rent_property/6r_byte_fault/ hold the comparison's arm A and arm B — 36 masks each against the kernel miner's 38.  Results/paper/ likewise carries attack_evaluation_acns.csv alongside the superseded attack_evaluation.csv; key_recovery_validation/ holds count_effective_gift128.c + surviving_gift128.c; Results/baseline/ns_trial/ holds earlier 7R/8R sweeps that no paper number comes from)
├── GIFT64/  (parallel layout; no difa_*_property/ — both attacks are KIFA: 6round_attack_kifa_nibble_fault + 7round_attack_kifa_byte_fault.  kifa_property/{4r_nibble,5r_byte}_position_scan/ hold the kernel-miner output at every fault position, produced by kifa_mining/kmine64.c + scripts/kernel_position_scan.py.  Not re-measured for this paper: one attack_evaluation.csv in the older schema.  Results/baseline/ns_trial/ holds earlier sweeps; the paper reports no GIFT-64 sweep)
├── DEFAULT/ (no key_recovery_validation/ or ns_trial/ — paper §4.3 is a structural discussion, not a NumStr sweep; attacks: 8round_attack_difa_rent_nibble_fault + 8round_attack_kifa_nibble_fault; kifa_property/ also ships §4.3 deeper-round reference masks 8r_nibble_fault/ + 9r_byte_fault/ that no attack reads.  Not re-measured for this paper: one attack_evaluation.csv in the older schema)
│
├── comparison/                         # three-arm miner comparison — paper Table 3.  See comparison/README.md
│   ├── README.md                       # the arms, the commands, the runtimes, the Results glossary
│   ├── build_arm_trees.py              # builds the 7 arm trees from the artifact's own sources (only the 2 property-path #defines differ)
│   ├── gate.sh                         # compiles them and PROVES that claim — run before trusting any sweep
│   ├── run_comparison.py               # the (arm × cipher × attack × N_S × seed) sweep driver; --grid smoke|table3|baksheesh|full
│   ├── analyze_comparison.py           # runs.csv + per-run logs -> cells.csv; --table3 prints paper Table 3
│   ├── separation.py                   # paired McNemar arm-vs-kernel test -> separation.csv
│   ├── emit_runs.py                    # cells.csv + separation.csv -> runs_structured.json
│   ├── Results/                        # runs.csv (2,520 runs), cells.csv (84 cells), separation.csv (66 tests),
│   │                                   #   runs_structured.json, per_run_logs.tar.gz (2,520 logs, 91 KB), evidence/
│   └── _trees/, _logs/                 # gitignored scratch — regenerated by build_arm_trees.py / run_comparison.py
│
└── milp/                               # division-property MILP, the balanced-property miners, validation and audit
    ├── README.md                       # what each script does, solver requirements, runtimes, the paper numbers
    ├── Makefile                        # selftest | tools | loadtest-run | check-arms | validate | clean
    ├── dp_core.py                      # S-box ANF, Xiang Algorithm-2 division-trail tables, P128
    ├── dp_milp.py                      # model builder, LP emitter, solver driver (glpsol / CBC)
    ├── props.py                        # property-file parser + name -> <cipher>/Codes/<method>_property/ map
    ├── gsolve.py                       # OPTIONAL Gurobi backend; import is lazy, never required
    ├── selftest.py                     # acceptance gate — run first, needs no solver
    ├── sweep.py                        # weight-1 128-bit sweep for one (cipher, rounds, input structure)
    ├── crosscheck.py  cc4.py           # SizeReduce monotonicity, unreduced table, CBC-vs-GLPK agreement
    ├── val1_gift.py  val23_bak.py      # reproductions of DiFA's and DIFA-Rent's own published tables
    ├── experiment.py  final.py         # cross-cipher summary tables
    ├── cref/harness.c                  # brute-force checker; #includes the artifact's OWN cipher_ref sources
    ├── mine_bak/                       # BAKSHEESH byte-fault miner, kernel comparison, loadtest.c
    ├── mine_gift/                      # GIFT-128 miner + kernel miner re-implementation (kmine.c)
    ├── arms/                           # build_arms.py (--check), validate_arms.py, mine_5r.py
    ├── audit/                          # independent re-implementation used to audit the model (GLPK only)
    └── Results/                        # bak/ gift/ arms/ validation/ — mined sets, property files, logs, verdicts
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
(`Results/reproduce/position_scan/`, BAKSHEESH and GIFT-64).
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
For the kernel-based method itself, see
[Integral-Distinguishers-by-Kernel](https://anonymous.4open.science/r/Integral-Distinguishers-by-Kernel-AF7F/README.md).

All attacks run on a single thread; the trials over seeds run in parallel
via `multiprocessing.Pool`.  No GPU is needed.

**Tested on**: the re-measured attack CSVs and the BAKSHEESH
`expected_result.txt` files were produced on Ubuntu 22.04 LTS with gcc 11.4,
GNU make 4.3 and Python 3.10 (the same machine has pandas 2.3, which only
`analyze_attack_evaluation.py` uses).  This version of the artifact was
also built and partly run on Windows 11 with MinGW-w64 gcc 11.2, GNU make 4.3
and Python 3.10 (details in [What Was Run for This Version](#what-was-run-for-this-version)).
There are no platform-specific code paths, so any Linux system (or WSL on
Windows) with the dependencies above should work; macOS has not been exercised.

**Determinism & cross-platform reproducibility.** Each run draws the random
master key, the base plaintexts, and (for the random-position attack) the
fault byte positions from the C standard-library PRNG — `srand(seed)` /
`rand()`, seeded by the `seed` argument (default: wall-clock time).  Because
libc `rand()` produces different sequences on different platforms and
compilers, a given `seed` selects a *different* random instance on, e.g.,
Linux vs Windows vs macOS.  Consequently the exact per-seed output — the
per-group survivor counts, the intermediate `mk_keyspace length`, the run
time, and hence the byte content of the `expected_result.txt` references — is
platform-specific.  **Platform-independent** are (i) the structural quantities
— the fault penetration and the LS-induced lower bound $L^{\min}$ of paper
Section 3.3 — which are deterministic on any platform, and (ii) the 30-seed
aggregate statistics (mean $N_{mk}$, the $N_{mk} = 1$ rate), which reproduce
up to the sampling variance of drawing a fresh set of random instances.  The
shipped `Results/paper/` reference data corresponds to the Ubuntu run (see
**Tested on**); regenerate an `expected_result.txt` on your own platform for a
byte-exact local comparison, and pass a fixed `--seed` for a reproducible
single run.  The validation tools under `<cipher>/Codes/key_recovery_validation/`
do not use `rand()`: they carry their own xorshift generator, so their counts
do not depend on the platform.

### Docker (pinned environment)

A `Dockerfile` pins the toolchain (Ubuntu 22.04, gcc, make, bash, Python 3
with numpy 2.1.3, pandas 2.3.3 and pulp 3.3.2, and both free MILP solvers,
GLPK's `glpsol` and PuLP's CBC; no Gurobi) so reviewers can build and run the
artifact without installing anything locally:

```bash
docker build -t kifa .       # build the image; compiles all 9 attack binaries and the validation tools
docker run --rm -it kifa     # open a shell at the artifact root, then:
./reproduce.sh --quick       # build + run all 9 attacks (a few minutes, depending on the seed; see Run time)
make analyze                 # reproduce the paper's cross-cipher summary table
```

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
runs in the shipped paper-side CSVs (the re-measured
`attack_evaluation_acns.csv` for BAKSHEESH and GIFT-128, `attack_evaluation.csv`
for DEFAULT and GIFT-64); expect the same order of magnitude elsewhere:

| Attack                        | NumStr | Run time |
| ----------------------------- | -----: | -------: |
| BAKSHEESH 7R DIFA-Rent nibble |     10 |   ~ 2 s  |
| BAKSHEESH 8R KIFA byte      |      8 |  ~ 19 s  |
| BAKSHEESH 8R KIFA random-pos byte | 6 |  ~ 36 s  |
| DEFAULT 8R DIFA-Rent nibble   |     10 |   < 1 s  |
| DEFAULT 8R KIFA nibble      |      8 |   ~ 4 s  |
| GIFT-128 7R KIFA nibble     |     20 |   < 1 s  |
| GIFT-128 8R KIFA byte       |     10 |   ~ 22 s |
| GIFT-64 6R KIFA nibble      |    128 |   < 1 s  |
| GIFT-64 7R KIFA byte        |     32 |   < 1 s  |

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
0.60, but the two attacks split: every 7R nibble cell ran faster in the
re-measured CSV (per-cell median ratios 0.07–0.57), while 7 of the 9 matched
8R byte cells ran slower (1.02–2.35; 0.50 and 0.46 at NumStr 2 and 5).  Low-NumStr cells are far
slower than the table suggests — the slowest single shipped run took 2,522 s.

**Whole workflows.**  These rows show the scripts that are actually executed;
the `make ...` column is just the convenience shortcut for each (the Makefile
runs the script — it does not merely compile).  The first three times were
measured for this README on Ubuntu 22.04 (gcc 11.4, a lightly loaded
multi-core machine), with `--seed 1` for the two `reproduce.sh` runs and the
default `--jobs 4` for the trial:

| Script run                                       | `make` shortcut        | Time      | What it does                                            |
| ------------------------------------------------ | ---------------------- | --------: | ------------------------------------------------------ |
| `./reproduce.sh --quick`                         | `make reproduce-quick` | 3 m 20 s  | build (4 s), then run all 9 attacks once at minimal NumStr (smoke test) |
| `./reproduce.sh`                                 | `make reproduce`       | 1 m 3 s   | build, then run all 9 attacks once at the paper NumStr  |
| `python3 scripts/run_attack_evaluation.py --quick`| `make trial-quick`     | 2 m 10 s  | 45 runs: 5 seeds × largest NumStr per attack           |
| `python3 scripts/run_attack_evaluation.py`        | `make trial`           | ≥ 4 h at `--jobs 4` (estimate) | 1,860 runs: 30 seeds × full NumStr range |
| `python3 scripts/analyze_attack_evaluation.py`    | `make analyze`         | a few seconds | summarize the CSVs into one table                  |

`--quick` is not uniformly faster than the default run: its minimal NumStr
values make some seeds expensive (with `--seed 1`, the BAKSHEESH DIFA-Rent
attack at NumStr = 4 alone took 121 s).  With a random seed either run can take
longer or shorter: two other `--quick` runs of this version took 55 s (Windows,
seed 1408) and 9 min 16 s (Ubuntu 22.04 under a load average of about 8, seed
979615, of which the DIFA-Rent attack at NumStr = 4 took 481 s).  Without
`--seed`, `reproduce.sh` derives the seed from the clock and its process ID and
prints it on every `[run]` line.

Only the full trial is long.  It runs 1,860 attack executions; the shipped
paper-side CSVs record 16.6 CPU-hours for exactly that grid (the GIFT-128 file
has 723 rows because three runs were repeated; see
[Which CSV the paper quotes](#which-csv-the-paper-quotes)), so it takes at least
about 4.1 hours at the default `--jobs 4` and about 1 hour at `--jobs 16` on a
machine as fast as the one that measured them.  The cost is concentrated in
the low-NumStr GIFT-128 cells; pass `--timeout 21600` for that cipher.  It is
**resumable** —
interrupt with Ctrl-C and re-run, and rows already in
`<cipher>/Results/reproduce/attack_evaluation.csv` are skipped, so you can do it in
chunks.  Functional checks usually only need the smoke tests above.  The
`--jobs N` flag (default 4) sets how many runs go at once; see the note
below.

### Build and run

Compile the binaries (no attacks run yet):

```bash
make                          # build all 9 attack binaries
make validation               # build effective-mask / surviving tools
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
make reproduce ARGS="--surviving-analysis"   # also run the effective-mask and surviving-keyspace tools (all three ciphers)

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
all**: all 420 BAKSHEESH and all 723 GIFT-128 runs have `status = OK`, so this
rule changes nothing for the numbers the paper quotes.  It still applies to the
earlier baseline CSVs (readable with `--baseline`), which do contain
TIMEOUT rows, and to any rerun of your own.

Note that Tables 2 and 4 (and the KIFA rows of Table 1) report the **mean**
$N_{mk}$ over the 30 trials, while this script reports the **median** and
quartiles of $\log_2 N_{mk}$.  The column that maps one-to-one onto the paper
is `succ_unique_pct`, the $N_{mk} = 1$ percentage; the one-liner in
[Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping) prints the
means.

### Which CSV the paper quotes

BAKSHEESH and GIFT-128 each ship **two** paper-side CSVs, and the difference
matters:

| File | What it is |
| --- | --- |
| `<cipher>/Results/paper/attack_evaluation_acns.csv` | **the measurement this paper's Tables 1, 2 and 4 quote.** BAKSHEESH 420 runs, GIFT-128 723 runs, measured with the attack logic in this tree.  (Since that measurement the two BAKSHEESH 8R sources have changed only in comments, in variable names, in the removal of a write-only array, and in the wording of the self-check message, which reports failing Stage-2 properties and removes none; the property set each attack uses is unchanged.) |
| `<cipher>/Results/paper/attack_evaluation.csv` | **the earlier baseline**, measured with an earlier version of this artifact. Kept so the two can be compared; **its numbers are not the paper's.** |

The two files genuinely disagree.  For BAKSHEESH the attack sources were
corrected in between — e.g. 8R byte at $N_S = 4$ reads 76.7 % unique recovery
(23/30) in the baseline and 93.3 % (28/30) in the file the paper quotes.  For
GIFT-128 the two files are separate measurement campaigns that differ in a few
cells, e.g. 7R nibble at $N_S = 15$: 29/30 in the baseline, 28/30 in the file
the paper quotes.  `GIFT64/` and `DEFAULT/` were not re-measured and have a
single `attack_evaluation.csv` each.

`scripts/analyze_attack_evaluation.py` prefers `attack_evaluation_acns.csv`
wherever it exists, so its default output is the paper's numbers, and it says
which source it used on the first line. Pass `--baseline` to read the old files
instead.

Two more things a reader should know about the re-measured GIFT-128 file. Its
8R-byte $N_S = 4$ cell contains **33 rows for 30 seeds**: seeds 1, 14 and 24 were
re-run late in the campaign and both copies were kept. The two copies of each
agree on every field except wall time (all three are `mk_raw = 1`,
`mk_correct = yes`), so the outcome is unaffected, but left in they would make
the cell read 33 trials. `analyze_attack_evaluation.py` keeps the first
occurrence of each `(cipher, attack, num_str, seed)` and prints exactly which
rows it dropped. That cell is not one of Table 4's rows in any case — Table 4's
8R byte series starts at $N_S = 6$.

### attack_evaluation.csv schema

Each `<cipher>/Results/{paper,reproduce}/attack_evaluation*.csv` row records one
`(attack, num_str, seed)` run.  **Two schemas are in use**: the re-measured
BAKSHEESH and GIFT-128 files carry two extra columns (`mk_correct`, `trunc`) that
the GIFT-64 and DEFAULT files, which were not re-measured, do not.
`analyze_attack_evaluation.py` concatenates all four and tolerates both, leaving
the added columns empty for the ciphers that lack them.  Columns:

| Column     | Meaning |
| ---------- | ------- |
| `cipher`   | `BAKSHEESH` / `DEFAULT` / `GIFT128` / `GIFT64` |
| `attack`   | attack directory name, e.g. `8round_attack_kifa_byte_fault` |
| `num_str`  | NumStr ($N_S$) — number of independent fault structures |
| `seed`     | PRNG seed (1-indexed) |
| `mk_raw`   | the binary's final keyspace size — from its `mk_keyspace length:` line (for GIFT-128, the Stage-2-verified `Stage 2 surviving mk:` count is used instead when Stage 2 runs; see the Stage-2 note below) — one of: a single integer count (`1`, `256`, `65536`, …), `> 2^64` (keyspace too large to count in 64 bits), or `~ 2^X.Y (> 2^64)` |
| `mk_log2`  | numeric $\log_2 N_{mk}$ derived from `mk_raw`.  Sentinel `64.5` marks a `> 2^64` keyspace |
| `time_sec` | per-run wall clock (binary's own `Time:` line if present, else subprocess wall clock) |
| `status`   | run outcome (table below) |
| `mk_correct` | *(re-measured files only)* did the **real** master key survive into the final candidate set — `yes` / `no` / empty. Empty means the binary took a non-converged branch and printed no membership line, so success is genuinely unknown rather than a failure. A run with $N_{mk} = 1$ and `mk_correct = no` is a *wrong* unique answer, not a success. |
| `trunc`    | *(re-measured files only)* non-empty when the candidate set hit the binary's `MAX_CAND` capacity, in which case a missing real key is a capacity artefact rather than an attack failure. Empty in every shipped row. |

`status` values:

| Value         | When |
| ------------- | ---- |
| `OK`          | binary exited 0 and `mk_keyspace` line parsed |
| `TIMEOUT`     | exceeded `--timeout` (default 1 hour) — recorded for completeness |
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
attacker brute-forces the Stage-1 survivors directly.  The BAKSHEESH, DEFAULT,
and GIFT-64 attacks do not use this step.

**Timeout criterion.**  Each individual run is given **3600 s (1 hour)**;
if the attack binary has not finished by then it is killed and the row is
recorded as `TIMEOUT` with `mk_raw=TIMEOUT`, `mk_log2` empty, and
`time_sec=3600`.  Change the limit with `--timeout <seconds>` (e.g.
`python3 scripts/run_attack_evaluation.py --timeout 600`).  A `TIMEOUT`
therefore means "no result within the time limit," not a failure of the
attack.  These rows cluster at the smallest NumStr values — chiefly
BAKSHEESH, where too few fault structures leave the per-group key space
unfilterable, so the Stage-2 cross-group search blows up (paper Section
4.1).  **The re-measured CSVs contain no TIMEOUT rows**: the grid now starts at
$N_S = 4$ for BAKSHEESH precisely because $N_S = 3$ did not converge, and all
420 BAKSHEESH and 723 GIFT-128 runs completed.  The earlier baseline CSVs
(readable with `--baseline`) do carry them: 27 rows for BAKSHEESH (22 for the
8R byte attack at NumStr = 1, 4 for the 7R DIFA-Rent attack at NumStr = 4 and
1 at NumStr = 3) and 2 for GIFT-128 (7R nibble at NumStr = 1, 8R byte at
NumStr = 5).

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

### BAKSHEESH (paper Section 4.1)

35-round cipher on 128-bit blocks, S-box has linear-structure subspace
$|\mathrm{LS}(\mathrm{S})| = 2$ (dimension $d = 1$).  The KIFA attacks
target the last 8 rounds (FP = 8, input-structure size $2^8 = 256$) under
two byte fault models: a **random byte** fault fixed at byte 0 of $X_{27}$,
and a **random-position byte** fault whose injection position is also randomized.

**Attack code**:
- `BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/BAKSHEESH_8round_attack_kifa_byte_fault.c` (random byte fault, fixed at byte 0 of $X_{27}$; paper Section 4.1)
- `BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_random_position_byte_fault/BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c` (random-position byte fault — injection position randomized; paper Section 4.1)

Both use a stage-wise single-round key guess; multi-group active bits of the
7R/6R balanced-property masks make a joint two-round guess infeasible (paper Section 4.1).

| Run | Command | Expected outcome |
| --- | --- | --- |
| Smoke — random byte (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault && ./BAKSHEESH_8round_attack_kifa_byte_fault 4 1` | $N_{mk} = 1$, $\approx 44$s |
| Smoke — random-position byte (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_random_position_byte_fault && ./BAKSHEESH_8round_attack_kifa_random_position_byte_fault 6 1` | $N_{mk} = 1$, $\approx 49$s |
| Paper Table 2 range (random byte) | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_kifa_byte_fault` | rows at NumStr=4,6,8,10,12,16 (Table 2 prints 4–10); 30 seeds each |
| Paper Table 2 range (random-position) | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_kifa_random_position_byte_fault` | rows at NumStr=4,6; 30 seeds each |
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
practical budget, so those runs would carry no information (paper Section 4.1).
The earlier baseline `attack_evaluation.csv` does include NumStr ∈ {1, 3} rows.
`BAKSHEESH/Results/baseline/ns_trial/{trial,summary}_8r.csv` come from an
earlier version of the attack code and aggregate the random-byte attack across
an older NumStr grid; no paper number comes from them (see
`BAKSHEESH/Results/baseline/README.txt`).

**Effective-mask counts** (test defined in paper Section 3.2, results in
Section 4.1):
```bash
cd BAKSHEESH/Codes/key_recovery_validation
make                                   # builds both tools
./count_effective_bak_stage1 2000      # Stage 1: 32 / 32 effective, i.e. N_g^eff = 4 per R-group
./count_effective_bak_stage2 2000      # Stage 2, random byte attack: Combine A / B / merge
./count_effective_bak_stage2 2000 ../kifa_property/7r_byte_fault/properties_6r_posinv.txt
                                       # Stage 2, random-position attack (112 position-invariant masks)
```
The first argument is $N_{\mathrm{sample}}$, the number of random (master key,
fault structure) pairs used by the effective-mask test; the paper uses 2000
(paper Section 3.2).  `count_effective_bak_stage2` takes an optional second
argument, the Stage-2 property file (usage:
`./count_effective_bak_stage2 [n_seeds [property_file]]`), which defaults to
`../kifa_property/7r_byte_fault/properties_6r_byte_fault.txt`, so
`./count_effective_bak_stage2 2000` still runs the random byte attack's 126
masks.  The shipped outputs, all at $N_{\mathrm{sample}} = 2000$:

| Output file (under `BAKSHEESH/Results/paper/key_recovery_validation/`) | Paper claim it backs (Section 4.1) |
| --- | --- |
| `8r_stage1_ls_n2000_C.txt` | Stage 1: all 32 7-round masks effective, $N_g^{\mathrm{eff}} = 4$ for each of the 8 R-groups |
| `8r_stage2_n2000_C.txt` | random byte attack: $N_A^{\mathrm{eff}} = 21$ of 28, $N_B^{\mathrm{eff}} = 22$ of 30, $N_{\mathrm{merge}}^{\mathrm{eff}} = 94$ of 126 |
| `8r_stage2_posinv_n2000_C.txt` | random-position attack: $N_A^{\mathrm{eff}} = 21$ of 28, $N_B^{\mathrm{eff}} = 8$ of 16, $N_{\mathrm{merge}}^{\mathrm{eff}} = 80$ of 112 |

Each Stage-2 output names its property file in its header and ends with the
paper claim it corresponds to.  That last line is chosen by an exact match on
the property-file string, so pass the path exactly as written above (another
spelling of the same file prints "No paper claim recorded").  Every simulated
structure in both Stage-2 runs faults byte 0 (`FAULT_BYTE = 0`), including the
position-invariant one.  `./reproduce.sh --surviving-analysis` runs all three
commands after the attack runs (and the GIFT-128 and GIFT-64 tools; with
`--cipher BAKSHEESH`, only the BAKSHEESH attacks and these three tools run) and
prints to the terminal; it does not rewrite the shipped files.  Because the tools use their own xorshift
generator, the random-position counts and effective-index lists come out
identical on Linux (gcc 11.4) and Windows (MinGW gcc 11.2).

**Per-position kernel-miner scans** (back the Section 4.1 statement that the
kernel miner returns the same number of balanced properties at every byte
position, and the BAKSHEESH half of the corresponding Section 4.2 sentence), in
the six-file format of the GIFT-128 scan, byte fault at $X_{27}$:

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
`make -C BAKSHEESH/Codes/kifa_mining scan` (13 to 17 minutes on 20 cores)
reruns both scans into `BAKSHEESH/Results/reproduce/position_scan/`
(gitignored), then runs `diff -r` of each rerun scan folder, `README.txt`
included, against the shipped one; it prints one `IDENTICAL` or `DIFFERS` line
per scan, exits non-zero on a difference and never writes the shipped folders.
The seeds are fixed, so the rerun is byte-identical.
`make -C BAKSHEESH/Codes/kifa_mining scan-inplace` (same run time) rewrites the
shipped folders instead, and `scan-check` repeats only the diff.

### GIFT-128 (paper Section 4.2)

40-round cipher on 128-bit blocks, LS-free S-box, sparse round-key
$(V_i, U_i)$ per nibble.  The KIFA attack uses a **joint two-round
key guess** per QR group (Section 4.2 of the paper) to reach FP = 7
under a nibble fault and FP = 8 under a byte fault.

**Attack code**:
- `GIFT128/Codes/key_recovery_attack/7round_attack_kifa_nibble_fault/GIFT128_7round_attack_kifa_nibble_fault.c` (FP = 7, nibble fault at nibble 0 of $X_{33}$)
- `GIFT128/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/GIFT128_8round_attack_kifa_byte_fault.c` (FP = 8, byte fault at byte 0 of $X_{32}$)

Fault-position note (paper Section 4.2): for the byte fault, the number of
6-round balanced properties is position-dependent, ranging from 20 to 38 across
the 16 byte positions and maximal (38) at byte 0; the full per-position mining
scan is in `GIFT128/Codes/kifa_property/6r_byte_position_scan/` (16 positions,
one folder each; see its `README.txt`). The nibble-fault properties are the same
division properties DiFA analyzes; fixing the fault position makes the
position-specific properties effective (paper Section 4.2), and the 7R attack
fixes nibble 0 (there is no separate per-position scan for the nibble fault).

**Effective-mask counts** (paper Section 4.2, Appendix C):
`count_effective_gift128 5r 2000` (7R nibble attack) and
`count_effective_gift128 6r 2000` (8R byte attack), both run by
`./reproduce.sh --surviving-analysis` from
`GIFT128/Codes/key_recovery_validation/`, produce
`GIFT128/Results/paper/key_recovery_validation/5r_effective_masks_C_n2000.txt`
(64 of 80, 64 of 128) and `6r_effective_masks_C_n2000.txt` (38 of 38, 80 of
124).  The tool does not use the attacks' fault round.  It injects the fault
one round later, at $X_{34}$ for the nibble fault and $X_{33}$ for the byte
fault (the `fault_round=34` / `33` in each output header), so a Stage-1 mask
is checked after peeling one round and a Stage-2 mask after peeling two.  For
each mask it changes one nibble of $\bar K$ of the innermost peeled round at a
time, with every other round key correct, and counts the mask as effective if
some such change alters the parity on at least one of the 2000 structures.
The attacks fault $X_{33}$ / $X_{32}$ and apply the same masks (their sources
treat them as round-position-invariant) at $X_{38}$ / $X_{37}$ under the joint
guess of $(\bar K_{R-1}, \bar K_{R-2})$, the candidate space over which the
paper defines effectiveness.  For Stage 1 the two frames were compared with a
check built from this tool's own primitives (2000 structures, not shipped):
with the fault at the attacks' $X_{33}$ / $X_{32}$, a two-round peel and one
nibble of $\bar K_{R-2}$ changed while $\bar K_{R-1}$ stays correct, it gives
64 of 80 with the same effective-index list and 38 of 38, matching the shipped
files.  The GIFT-64 tools follow the same one-round-later convention
(`fault_round=23` / `22`, against the attacks' 22 / 21).  The BAKSHEESH tools,
by contrast, fault the attacks' own round ($X_{27}$).

| Run | Command | Expected outcome |
| --- | --- | --- |
| 7R nibble smoke | `./GIFT128_7round_attack_kifa_nibble_fault 20 1` (in `7round_attack_kifa_nibble_fault/`) | `Stage 2 surviving mk: 1` on Linux (the `mk_keyspace length` line above it is the Stage-1 count) |
| 8R byte smoke | `./GIFT128_8round_attack_kifa_byte_fault 10 1` (in `8round_attack_kifa_byte_fault/`) | `Stage 2 surviving mk: 1` on Linux |
| Paper Table 4 trial | `python3 scripts/run_attack_evaluation.py --cipher GIFT128 --timeout 21600` | per-attack NumStr ranges |

**Paper Table 4 (GIFT-128 results) source**: `GIFT128/Results/paper/attack_evaluation_acns.csv` — 723 rows: `7round_attack_kifa_nibble_fault` at NumStr ∈ {1, 2, 5, 6, 7, 8, 9, 10, 15, 20, 30, 50} and `8round_attack_kifa_byte_fault` at NumStr ∈ {1, 2, 3, 4, 5, 6, 7, 8, 10, 15, 20, 30}, 30 seeds per cell, no TIMEOUT rows.  The grid is finer than the earlier baseline's around the transition (it adds NumStr 6–9 for the 7R nibble attack and 6–8 for the 8R byte attack), which is where the success rate moves.  The 8R byte NumStr = 4 cell holds 33 rows for 30 seeds — see [Which CSV the paper quotes](#which-csv-the-paper-quotes).  **Pass `--timeout 21600`** when re-measuring: the low-NumStr cells can exceed the 1-hour default.  Paper Table 3, which compares this attack under each miner's properties, is a separate measurement and lives in [`comparison/`](comparison/README.md).

### GIFT-64 (paper Section 4.3)

28-round cipher on 64-bit blocks.  On GIFT-64 the kernel miner returns only the
balanced properties DiFA already reports, and the byte fault gives nothing
further, so KIFA offers no improvement (paper Section 4.3, which reports no
GIFT-64 numbers).  This artifact ships the two attack variants for
completeness rather than as a headline result:

- `GIFT64/Codes/key_recovery_attack/7round_attack_kifa_byte_fault/` (7R, byte fault)
- `GIFT64/Codes/key_recovery_attack/6round_attack_kifa_nibble_fault/` (6R, nibble fault)

Build and run them like the other attacks (`make`, `./reproduce.sh`, or each
directory's own `Makefile`); the validation tools under
`GIFT64/Codes/key_recovery_validation/` run via `./reproduce.sh --surviving-analysis`.
No number in the paper comes from `GIFT64/Results/` (neither `paper/` nor
`baseline/`).  In the shipped `attack_evaluation.csv` no GIFT-64 run reaches
$N_{mk} = 1$: the 7R byte attack bottoms out at $N_{mk} = 2^{32}$ and the 6R
nibble attack at about $2^{46.8}$.

**Per-position kernel-miner scans** (back the GIFT-64 half of the paper
Section 4.2 sentence "Unlike BAKSHEESH and GIFT-64, where the kernel miner
returns the same number of balanced properties at every position"), in the
six-file format of the GIFT-128 scan:

- `GIFT64/Codes/kifa_property/4r_nibble_position_scan/nibble{00..15}/`: 4-round
  properties under a nibble fault at $X_{22}$ (the 6R nibble attack's depth).
  64 at every one of the 16 nibble positions: every discovery row is zero, so
  all 64 bits are balanced.
- `GIFT64/Codes/kifa_property/5r_byte_position_scan/byte{00..07}/`: 5-round
  properties under a byte fault at $X_{21}$ (the 7R byte attack's Stage-1
  depth).  30 at every one of the 8 byte positions; the sets differ between
  positions and share a 24-dimensional common subspace.

At position 0 each scan spans the same GF(2) space as the property file
the attack loads (64/64/64 and 30/30/30 for the ranks of scan, file and union;
see each scan's `README.txt`).
`make -C GIFT64/Codes/kifa_mining scan` (about 3 minutes on 20 cores) reruns
both scans into `GIFT64/Results/reproduce/position_scan/` (gitignored), then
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
nothing from `milp/`.

### DEFAULT (paper Section 4.3)

80-round cipher $E_{\mathsf{DL}} \circ E_{\mathsf{DC}} \circ E_{\mathsf{DL}}$ with $|\mathrm{LS}|=4$
($d = 2$).  The best prior fault attacks on DEFAULT already reach 8 rounds, and
KIFA offers no improvement (paper Section 4.3).  The kernel miner also returns
32 8-round and 32 9-round balanced properties at $X_{R-1}$ that would set up
attacks at FP = 9 and FP = 10, but their active bits span all 32 nibbles, so
filtering would require guessing all 32 round-key nibbles jointly ($2^{128}$
candidates); KIFA does not produce a practical 9R/10R attack and they are not
included as compilable code.

**Attack code** (8R variants only — 9R/10R KIFA does not produce a
practical attack per Section 4.3, so no source is included):
- `DEFAULT/Codes/key_recovery_attack/8round_attack_difa_rent_nibble_fault/DEFAULT_8round_attack_difa_rent_nibble_fault.c` (DIFA-Rent 8R baseline)
- `DEFAULT/Codes/key_recovery_attack/8round_attack_kifa_nibble_fault/DEFAULT_8round_attack_kifa_nibble_fault.c` (KIFA 8R chained-search variant)

Both 8R variants stay above $N_{mk} = 2^{64}$ in every shipped run (all 300
rows of `DEFAULT/Results/paper/attack_evaluation.csv` have `mk_log2` $\ge$ 64.5,
the `> 2^64` sentinel); the paper's introduction cites DIFA-Rent's own result
as a key space of $2^{64}$ at FP 8.  This is a property of the attack, not an
artifact bug.  The 8-round and 9-round masks ship as reference data for the
counts quoted in the paper's Section 4.3 and Conclusion, under
`DEFAULT/Codes/kifa_property/`: `8r_nibble_fault/` (32 8-round masks, the
FP = 9 setup) and `9r_byte_fault/` (32 9-round byte-fault masks, the FP = 10
setup), each with `nullity: 32` in its summary file; the KIFA 8R attack itself
reads only `7r_nibble_fault/` (64 masks).

---

## Paper Tables ↔ Artifact Mapping

Table, section and appendix numbers below are those of the paper:
Table 1 compares with prior work, Table 2 is the BAKSHEESH results, Table 3
the miner comparison on GIFT-128, Table 4 the GIFT-128 results; Appendix A
lists the S-boxes, Appendix B the BAKSHEESH masks and Appendix C the GIFT-128
masks.  Every fault count of a KIFA row in Table 1 and every `#Faults (CCP)`
cell of Tables 2–4 is $N_S \times 1{,}567$ for a byte fault or $N_S \times 53$
for a nibble fault (paper Section 2.3).

All attack-result numbers in Tables 1, 2 and 4 come from the two re-measured
CSVs, `BAKSHEESH/Results/paper/attack_evaluation_acns.csv` (420 rows) and
`GIFT128/Results/paper/attack_evaluation_acns.csv` (723 rows, 720 distinct
trials).  Two commands read them, both from the artifact root, in seconds:

```bash
# N_mk = 1 percentage per cell (succ_unique_pct column), plus medians
python3 scripts/analyze_attack_evaluation.py

# mean N_mk and the N_mk = 1 count per cell -- the two numbers Tables 1, 2 and 4 print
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

| Table 1 row | #Faults | Mean $N_{mk}$ | CSV rows it is read from (30 each) | In the CSV |
| --- | ---: | ---: | --- | --- |
| BAKSHEESH, KIFA, FP 8, random byte | 6,268 | 1.13 | BAKSHEESH, `attack = 8round_attack_kifa_byte_fault`, `num_str = 4` | mean 1.133, 28/30 with $N_{mk} = 1$ |
| BAKSHEESH, KIFA, FP 8, random byte | 15,670 | 1 | BAKSHEESH, `8round_attack_kifa_byte_fault`, `num_str = 10` | mean 1.000, 30/30 |
| BAKSHEESH, KIFA, FP 8, random-position byte | 6,268 | 1.13 | BAKSHEESH, `8round_attack_kifa_random_position_byte_fault`, `num_str = 4` | mean 1.133, 26/30 |
| BAKSHEESH, KIFA, FP 8, random-position byte | 9,402 | 1 | BAKSHEESH, `8round_attack_kifa_random_position_byte_fault`, `num_str = 6` | mean 1.000, 30/30 |
| GIFT-128, KIFA, FP 7, random nibble | 1,590 | 1 | GIFT128, `7round_attack_kifa_nibble_fault`, `num_str = 30` | mean 1.000, 30/30 |
| GIFT-128, KIFA, FP 8, random byte | 9,402 | 1 | GIFT128, `8round_attack_kifa_byte_fault`, `num_str = 6` | mean 1.000, 30/30 |

Table 1's DIFA-Rent row ($N_{mk} = 1$ at 318 faults, i.e. $N_S = 6$ nibble
structures) is, as its footnote says, DIFA-Rent's original-paper claim.  The
artifact's own DIFA-Rent 7R re-implementation
(`7round_attack_difa_rent_nibble_fault`, same CSV) reaches $N_{mk} = 1$ in
8 of 30 trials at $N_S = 6$ and 29 of 30 at $N_S = 16$.

**Tables 2–4:**

| Paper object | Backing file | What to read there | Command |
| --- | --- | --- | --- |
| **Table 2**, random byte attack: $N_S$ = 4 / 6 / 8 / 10 → mean $N_{mk}$ 1.13 / 1.03 / 1.03 / 1.00, $N_{mk} = 1$ in 93.3 / 96.7 / 96.7 / 100 % | `BAKSHEESH/Results/paper/attack_evaluation_acns.csv` | `attack = 8round_attack_kifa_byte_fault`, `num_str` ∈ {4, 6, 8, 10} (the CSV also has 12 and 16) | the two commands above |
| **Table 2**, random-position byte attack: $N_S$ = 4 / 6 → 1.13 / 1.00, 86.7 / 100 % | same file | `attack = 8round_attack_kifa_random_position_byte_fault`, `num_str` ∈ {4, 6} | the two commands above |
| **Table 3**, GIFT-128 8R byte under DiFA's 36 vs the kernel miner's 38 properties: $N_S$ = 4 → 11/30 at $2^{29.1}$ vs 22/30 at $2^{26.9}$; 5 → 24/30, $2^{22.3}$ vs 29/30, $2^{18.7}$; 6 → 29/30, $2^{18.7}$ vs 30/30, 1; 7 → 30/30 both | `comparison/Results/runs.csv` (2,520 runs) + `comparison/Results/per_run_logs.tar.gz`, rolled up in `comparison/Results/cells.csv` | arms `A-DiFA` and `C-kernel`, cipher GIFT128, `num_str` 4–7; `B-DIFA-Rent` equals `A-DiFA` in every cell (Table 3 footnote) | `cd comparison && python3 analyze_comparison.py --table3` (prints $N_S$ = 3–10; Table 3 shows 4–7) — see [`comparison/README.md`](comparison/README.md) |
| **Table 4**, 7R nibble attack: $N_S$ = 15 / 20 / 30 / 50 → 1.10 / 1.03 / 1.00 / 1.00, 93.3 / 96.7 / 100 / 100 % | `GIFT128/Results/paper/attack_evaluation_acns.csv` | `attack = 7round_attack_kifa_nibble_fault`, `num_str` ∈ {15, 20, 30, 50} | the two commands above |
| **Table 4**, 8R byte attack: $N_S$ = 6 / 7 / 8 / 10 / 15 / 20 / 30 → 1.00 and 100 % in every row | same file | `attack = 8round_attack_kifa_byte_fault`, `num_str` ∈ {6, 7, 8, 10, 15, 20, 30} | the two commands above |

The same numbers appear in the abstract, the introduction's contribution list,
Section 4.1 ("28 of 30 (93.3 %) at $N_S = 4$ … all 30 at $N_S = 10$";
"26 of 30 (86.7 %) at $N_S = 4$ … all 30 at $N_S = 6$") and the Conclusion; they
are the Table 2 and Table 4 cells above.

**Numbers in the text of Sections 4.1–4.3 and the appendices:**

| Paper claim | Backing file | Command |
| --- | --- | --- |
| §4.1: 32 7-round properties at $X_{34}$, 126 6-round at $X_{33}$, a 112-dimensional common subspace (Appendix B, Tables 7 and 8) | `BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_7r_byte_fault.txt` (32), `properties_6r_byte_fault.txt` (126), `properties_6r_posinv.txt` (112) | `python3 milp/props.py` (prints the size and weights of every kernel-miner set under `BAKSHEESH/Codes/kifa_property/` and `GIFT128/Codes/kifa_property/{5r_nibble_fault,6r_byte_fault}/` and of the two DIFA-Rent BAKSHEESH nibble sets; not the DiFA / DIFA-Rent byte-fault arms, GIFT-64 or DEFAULT) |
| §4.1: under the 7-round nibble fault the kernel miner finds 48 6-round properties against DIFA-Rent's 32 | `BAKSHEESH/Codes/kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt` (48), `BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt` (32) | `python3 milp/props.py` |
| §4.1 effective masks: Stage 1 32 of 32 ($N_g^{\mathrm{eff}} = 4$); random byte $N_A^{\mathrm{eff}}$ 21/28, $N_B^{\mathrm{eff}}$ 22/30, $N_{\mathrm{merge}}^{\mathrm{eff}}$ 94/126; random position 21/28, 8/16, 80/112 | `BAKSHEESH/Results/paper/key_recovery_validation/8r_stage1_ls_n2000_C.txt`, `8r_stage2_n2000_C.txt`, `8r_stage2_posinv_n2000_C.txt` | see [Effective-mask counts](#baksheesh-paper-section-41) above, or `./reproduce.sh --surviving-analysis` |
| §4.1: DiFA finds no 7-round property under a byte fault, so the 8-round attack cannot be built from it; DIFA-Rent's 6-round set spans the kernel miner's space (rank 126 fixed-position, 112 random-position) and gives the same attack result | `BAKSHEESH/Codes/difa_property/7r_byte_fault/` (Stage-1 file has 0 properties), `BAKSHEESH/Codes/difa_rent_property/7r_byte_fault/`; per-seed agreement in `comparison/Results/separation.csv` (`seeds_Nmk_differ` = 0 for B-DIFA-Rent vs C-kernel in every BAKSHEESH cell) | `make arms` (= `python3 milp/arms/build_arms.py --check`, seconds, no solver); `cd comparison && bash gate.sh` |
| §4.2: 80 5-round + 128 4-round properties for the 7R nibble attack; 38 6-round (36 weight-1 + the weight-2 $\{24,57\}$, $\{25,120\}$) + 124 5-round for the 8R byte attack | `GIFT128/Codes/kifa_property/5r_nibble_fault/`, `GIFT128/Codes/kifa_property/6r_byte_fault/` | `python3 milp/props.py` |
| §4.2: the 6-round byte-fault count varies 20–38 over the 16 byte positions, 38 at position 0 (Appendix C, Table 11) | `GIFT128/Codes/kifa_property/6r_byte_position_scan/byte{00..15}/summary.txt` (`validated_basis_masks`) | read the files (kernel-miner output) |
| §4.1 and §4.2: for BAKSHEESH and GIFT-64 the kernel miner returns the same number of balanced properties at every fault position (BAKSHEESH byte fault: 32 7-round and 126 6-round at all 16 positions, the 6-round spaces meeting in the 112-dimensional common subspace; GIFT-64: 64 4-round at all 16 nibble positions, 30 5-round at all 8 byte positions) | `BAKSHEESH/Codes/kifa_property/{7r,6r}_byte_position_scan/`, `GIFT64/Codes/kifa_property/{4r_nibble,5r_byte}_position_scan/` (count table in each `README.txt`; per position `summary.txt`, `validated_basis_masks`); for BAKSHEESH also the MILP arm's per-position sets `milp/Results/bak/milp_r{6,7}_allpos.json`, which span the same space as the scan at every position and both depths | `make -C BAKSHEESH/Codes/kifa_mining scan` (13–17 min), `make -C GIFT64/Codes/kifa_mining scan` (about 3 min): both rerun `scripts/kernel_position_scan.py` into `<cipher>/Results/reproduce/position_scan/` and `diff -r` each scan against the shipped folder (`IDENTICAL` or `DIFFERS`, non-zero exit on a difference); `scan-inplace` (same times) rewrites the shipped folders instead |
| §4.2 effective masks: 64 of 80, 64 of 128, 38 of 38, 80 of 124 (Appendix C, Tables 9, 10, 12, 13) | `GIFT128/Results/paper/key_recovery_validation/5r_effective_masks_C_n2000.txt`, `6r_effective_masks_C_n2000.txt` | `./reproduce.sh --surviving-analysis` (runs `count_effective_gift128 5r 2000` and `6r 2000`) |
| §4.2: both prior methods return the same 36 properties, against the kernel miner's 38 | `GIFT128/Codes/difa_property/6r_byte_fault/`, `GIFT128/Codes/difa_rent_property/6r_byte_fault/` (36 each), `GIFT128/Codes/kifa_property/6r_byte_fault/` (38) | `make arms` (prints `n= 36` for arms A and B and `n= 38` for the kernel; also in `milp/Results/arms/build.log`); `python3 milp/props.py` prints the kernel's 38 only |
| §4.3 and Conclusion: DEFAULT's kernel miner returns 32 8-round and 32 9-round properties at $X_{R-1}$ | `DEFAULT/Codes/kifa_property/8r_nibble_fault/`, `9r_byte_fault/` (32 each, `nullity: 32`) | read the files |
| Every prior-work arm row is balanced, checked by brute force (backs the arm sets used above) | `milp/Results/arms/{arms_summary.json,validate.json,build.log,validate.log}`, `milp/Results/arms/negative_control/` | `make validate-arms` (= `python3 milp/arms/validate_arms.py 10000`, about 3 minutes, no solver; rewrites `validate.json` / `validate.log` in place) |

**Shipped evidence the paper does not quote.**  These support the artifact's
own claims; no number in the paper is taken from them:

| Claim | Backing file | Command |
| --- | --- | --- |
| A full single-S-box MILP sweep returns the same sets as the kernel miner wherever both are shipped: all 32 GIFT-128 settings (16 fault positions × 2 depths) and, for BAKSHEESH, the byte-0 6R and 7R sets and the position-invariant 6R set (`milp/Results/bak/per_position_vs_kernel.log` compares each position only against the byte-0 kernel file; the kernel-miner position scans in `BAKSHEESH/Codes/kifa_property/{6r,7r}_byte_position_scan/` span the same space as the MILP set at all 16 positions and both depths) — so the prior methods' shortfall is their restriction to individual output bits, not solver strength | `milp/Results/bak/milp_r{6,7}_allpos.json`, `milp/Results/gift/milp_gurobi.json`, `milp/Results/bak/milp_property/` | `python3 milp/mine_bak/setdiff.py` and `python3 milp/mine_gift/analyze.py` — seconds, no solver (`analyze.py` rewrites `milp/Results/gift/compare.json`) |
| Solver independence: GLPK and CBC reach the same verdicts as Gurobi at every setting tested | `milp/Results/gift/{milp_glpk.json,milp_gurobi.json}`, `milp/Results/bak/solver_crosscheck.log`, `milp/Results/validation/cc4.log` | `python3 milp/cc4.py` (needs both `glpsol` and CBC); the `GLPK agrees` column of `python3 milp/mine_gift/analyze.py` |
| DiFA's and DIFA-Rent's own published tables reproduced by the model | `milp/Results/validation/{val1_gift.json,val23_bak.json,val23.log}` | `python3 milp/val1_gift.py`, `python3 milp/val23_bak.py` (need a solver; long) |
| Per-$\bar K$-nibble surviving-keyspace counts, GIFT-128 and GIFT-64 | `GIFT128/Results/paper/key_recovery_validation/{5R_S1,5R_S2,6R_S1}_surviving_C_n2000.txt`, `GIFT64/Results/paper/key_recovery_validation/{4,5}r_S{1..4}_surviving_C_n2000.txt` | `./reproduce.sh --surviving-analysis` |
| GIFT-64 effective-mask counts (the paper reports no GIFT-64 numbers) | `GIFT64/Results/paper/key_recovery_validation/{4r,5r}_effective_masks_C_n2000.txt` | `./reproduce.sh --surviving-analysis` |
| The earlier `attack_evaluation.csv` baselines | `BAKSHEESH/Results/paper/attack_evaluation.csv`, `GIFT128/Results/paper/attack_evaluation.csv` | `python3 scripts/analyze_attack_evaluation.py --baseline` |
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
[load]  300 rows from DEFAULT/Results/paper/attack_evaluation.csv
[load]  723 rows from GIFT128/Results/paper/attack_evaluation_acns.csv
[load]  420 rows from GIFT64/Results/paper/attack_evaluation.csv
[dedup] 3 duplicate (cipher, attack, num_str, seed) row(s) dropped, keeping the first of each:
        GIFT128 8round_attack_kifa_byte_fault num_str=4 seed=14
        GIFT128 8round_attack_kifa_byte_fault num_str=4 seed=1
        GIFT128 8round_attack_kifa_byte_fault num_str=4 seed=24

cipher     attack                                         num_str  n_seeds  succ_unique_pct  log2_mk_median
BAKSHEESH  7round_attack_difa_rent_nibble_fault                 4       30              3.3            6.58
BAKSHEESH  7round_attack_difa_rent_nibble_fault                16       30             96.7            0.00
BAKSHEESH  8round_attack_kifa_byte_fault                        4       30             93.3            0.00   ← paper Table 2 (random byte)
BAKSHEESH  8round_attack_kifa_byte_fault                        6       30             96.7            0.00
BAKSHEESH  8round_attack_kifa_byte_fault                       10       30            100.0            0.00
BAKSHEESH  8round_attack_kifa_random_position_byte_fault        4       30             86.7            0.00   ← paper Table 2 (random-position)
BAKSHEESH  8round_attack_kifa_random_position_byte_fault        6       30            100.0            0.00
GIFT128    7round_attack_kifa_nibble_fault                     15       30             93.3            0.00   ← paper Table 4
GIFT128    7round_attack_kifa_nibble_fault                     20       30             96.7            0.00
GIFT128    7round_attack_kifa_nibble_fault                     30       30            100.0            0.00
GIFT128    8round_attack_kifa_byte_fault                        4       30             73.3            0.00
GIFT128    8round_attack_kifa_byte_fault                        6       30            100.0            0.00   ← paper Table 4
GIFT128    8round_attack_kifa_byte_fault                       30       30            100.0            0.00
```

Each row is reproducible from its cipher's paper-side CSV alone; the
cross-cipher summary is convenience aggregation.  The real output has three
more columns (`succ_mk_le_2_pct`, `succ_enum_pct`, the quartiles) and one row
per cell; on Windows the `[load]` paths print with backslashes.  Pass
`--baseline` to see the same table built from the earlier baseline CSVs
instead.

One cross-check worth noting: the GIFT-128 8R byte row at NumStr = 4 above reads
73.3 %, i.e. 22 of 30 — the same 22/30 that paper Table 3 reports for the kernel
miner. That figure is produced twice by independent paths (the single-arm sweep
in `scripts/`, and the three-arm sweep in `comparison/`), and the two agree at
NumStr = 4, 5, 6 and 7.

---

## Miner Comparison (paper Table 3)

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
python3 analyze_comparison.py --table3     # paper Table 3, a few seconds, no attack run
bash gate.sh                               # proves the arms differ ONLY in their property files
python3 run_comparison.py --grid smoke     # 8 runs, under a minute, end-to-end check
```

Headline results, all reproducible from the shipped `comparison/Results/`:

* **BAKSHEESH** — DiFA finds no 7-round property under a byte fault (its Stage-1
  file is empty by construction), so the 8-round attack cannot be built from it.
  DIFA-Rent spans the same space as the kernel miner and the attack behaves
  identically, on every seed of every cell.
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
python3 milp/arms/validate_arms.py 10000    # brute-force every shipped row, ~3 min (rewrites milp/Results/arms/validate.{json,log})
```

Two results the paper leans on (Sections 4.1 and 4.2), both printed by
`build_arms.py --check`:

* **GIFT-128, 36 vs 38** — the S-box is LS-free (`LS space = {0x0}`, `d = 0`, no
  exactly-affine component), so DIFA-Rent's one-round extension has nothing to
  extend and arm B collapses onto arm A.  Both stop at 36 against the kernel
  miner's 38; the two extra are weight-2 masks `{24, 57}` and `{25, 120}` whose
  supports cross QR groups.
* **BAKSHEESH, rank 126 and rank 112** — applied at both depths, DIFA-Rent's
  extension spans the same GF(2) space as the kernel miner, and arm A is *empty*
  at 7 rounds, so the 8-round attack cannot be built from DiFA at all.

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
| `make build`; `make validation`; `make milp-tools` | exit 0, no compiler warnings | Linux |
| `make milp-selftest`; `make arms` | `SELFTEST PASSED`; `REBUILD REPRODUCES THE SHIPPED PROPERTY SETS: True` | Linux, Windows |
| `make validate-arms`; `cd comparison && python3 build_arm_trees.py && bash gate.sh` | `"all_pass": true`, `"negative_control_rejected": true`; `ALL GATES PASS` | Linux, Windows |
| `make analyze` | the Table 2 and Table 4 percentages | Linux, Windows |
| `cd comparison && python3 analyze_comparison.py --table3` | every cell of Table 3 | Linux, Windows |
| the mean-$N_{mk}$ one-liner under [Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping) | every mean in Tables 1, 2 and 4 | Windows |
| `python3 milp/props.py` | the property counts of Sections 4.1 and 4.2 | Windows |
| `./reproduce.sh --quick --seed 1` | exit 0, all 9 attacks built and run, every run prints `mk in mk_keyspace`; 3 m 11 s on Linux | Linux, Windows |
| `python3 scripts/run_attack_evaluation.py --quick` | exit 0, 45 runs, 2 m 10 s | Linux |
| `./count_effective_bak_stage2 2000`, then with `../kifa_property/7r_byte_fault/properties_6r_posinv.txt` | 21 / 28, 22 / 30, 94 / 126, then 21 / 28, 8 / 16, 80 / 112 (Section 4.1); about 4 min each | Linux, Windows |
| `./count_effective_bak_stage1 2000` | 32 / 32 | Windows |
| `./count_effective_gift64 4r 2000`; `./count_effective_gift64 5r 2000` | the shipped `{4r,5r}_effective_masks_C_n2000.txt` | Windows |
| `python3 milp/sweep.py gift128 5 nibble:0 --solver cbc`, and with `--solver glpk` | 80 balanced bits with either solver | Linux |
| `python3 milp/mine_gift/analyze.py` (on a copy, since it rewrites `compare.json`) | all 32 GIFT-128 settings `equal`, GLPK agrees | Windows |
| `make -C GIFT64/Codes/kifa_mining scan`; `make -C BAKSHEESH/Codes/kifa_mining scan` | `IDENTICAL` for all four position scans; about 3 min and 15 to 19 min | Linux, Windows |

**Not run for this version** (their shipped outputs come from the original
runs): `milp/audit/`, `milp/cc4.py` and `milp/crosscheck.py`, which need both
`glpsol` and CBC; `milp/val1_gift.py`, `milp/val23_bak.py`,
`milp/experiment.py` and `milp/final.py`; the GIFT-64 surviving-count tool
`surviving_gift64`; the full trial `make trial` (1,860 runs, about 16.6
CPU-hours) and the full comparison sweep `comparison/run_comparison.py --grid
full` (2,520 runs, about 248 CPU-hours); and macOS.

**Gurobi.**  Nothing needs it.  No script defaults to it: the mining scripts
take `--solver glpk|cbc|gurobi` and otherwise use `KIFA_SOLVER`, which itself
defaults to `glpk`; `gurobi` works only if `gurobipy` is importable.  The mined
sets shipped under `milp/Results/` were produced with Gurobi for speed; see
[`milp/README.md`](milp/README.md) section 1 for the shipped evidence that GLPK
and CBC reach the same sets.  Nothing outside `milp/` uses a MILP solver.

---

## License

This artifact is released under the MIT License (see `LICENSE`).  The
balanced-property masks reproduced from DIFA-Rent (Ghosh et al. 2025/2053)
under `<cipher>/Codes/difa_rent_property/` are reproduced for comparison
and retain attribution to the original authors.
