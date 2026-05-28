# K-DIFA — Kernel-based DIFA Artifact

Reference C implementations, balanced-property data files, and trial
data for the K-DIFA paper.  K-DIFA integrates the kernel-based
balanced-property miner of Hwang et al. into the DIFA framework and
extends the fault penetration (FP — number of rounds covered after the
fault) on every GIFT-family cipher analysed.

The artifact covers four ciphers — **BAKSHEESH**, **GIFT-128**,
**GIFT-64**, **DEFAULT** — under a unified equivalent-key K̄ peeling
structure, unified output format, and unified CLI
(`./<attack-name> [num_str [seed]]`).

| Cipher    | Prior best       | Prior FP | K-DIFA (this work)    | K-DIFA FP | $N_{\overline{mk}}^\infty$ |
| --------- | ---------------- | -------: | --------------------- | --------: | ------------: |
| BAKSHEESH | DIFA-Rent (2025) |        7 | 8R                    |     **8** |             1 |
| GIFT-128  | ToFA (CHES 2025) |        5 | 7R nibble / 8R byte   |   **7/8** |             1 |
| GIFT-64   | ToFA (CHES 2025) |        4 | 7R byte               |     **7** |        $2^{32}$ |
| DEFAULT   | MIFA (CHES 2026) |        8 | 8R reproduces baseline; 9R / 10R require a multi-group joint search ($\approx 2^{128}$) and remain impractical | 8 | — |

---

## Terminology

| Term | Definition |
| --- | --- |
| **FP** (Fault Penetration) | Number of cipher rounds covered after the fault injection — paper Section 1 |
| **NumStr** / **$N_S$** | Number of independent fault structures used in the attack (one structure per random base plaintext) |
| **CCP** (Coupon-Collector Problem) | Convention for fault counts: building one structure of size $|\mathcal{C}|$ requires $|\mathcal{C}| \cdot H_{|\mathcal{C}|-1}$ fault injections on average ($\approx 53$ for nibble, $\approx 1567$ for byte) |
| **$N_{\overline{mk}}$** | Master-key candidate space remaining after the attack; $N_{\overline{mk}} = 1$ = unique recovery |
| **$N_{\overline{mk}}^\infty$** | Lower bound on $N_{\overline{mk}}$ as $\mathsf{NumStr} \to \infty$ |
| **Active bits / weight** | The nonzero coordinates of a balanced-property mask; Hamming weight = count of active bits |
| **Effective mask test** | Per-mask binary classification: does the mask reject at least one wrong key? (paper Section 3.2) |
| **$N_{\overline{mk}}^\infty$ test** | Joint key-candidate-space enumeration: returns the surviving-keyspace size (paper Section 3.3.2) |
| **K-DIFA** | This work — kernel-mined property extension of DIFA |
| **DIFA-Rent** | Prior work — MILP+LS extension of DIFA (Ghosh et al., ePrint 2025/2053) |

---

## Table of Contents

1. [Repository Layout](#repository-layout)
2. [Dependencies](#dependencies)
3. [Usage](#usage)
4. [Per-cipher Details](#per-cipher-details)
   - [BAKSHEESH (paper Section 4.1)](#baksheesh-paper-section-41)
   - [GIFT-128 (paper Section 4.2)](#gift-128-paper-section-42)
   - [GIFT-64 (paper Section 4.3)](#gift-64-paper-section-43)
   - [DEFAULT (paper Section 5 discussion)](#default-paper-section-5-discussion)
5. [Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping)
6. [Reproducing Cross-cipher Results](#reproducing-cross-cipher-results)
7. [License](#license)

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
│   └── analyze_attack_evaluation.py    # aggregates the four per-cipher CSVs into one summary table
│
├── BAKSHEESH/
│   ├── Codes/
│   │   ├── cipher_ref/baksheesh_ref.c                    # standalone reference cipher (not used by the attacks; verifies primitives)
│   │   ├── k_difa_property/                              # K-DIFA balanced-property masks the attacks read; the mining code that produced them is not included (its method is paper Section 3)
│   │   │   ├── 6r_nibble_fault/
│   │   │   │   └── properties_{5,6}r_nibble_fault.txt    # mask supports with inv P applied
│   │   │   └── 7r_byte_fault/
│   │   │       └── properties_{6,7}r_byte_fault.txt
│   │   ├── difa_rent_property/                           # masks reproduced from DIFA-Rent
│   │   │   └── 6r_nibble_fault/properties_{5,6}r_nibble_fault.txt
│   │   ├── key_recovery_attack/
│   │   │   ├── 7round_attack_difa_rent_nibble_fault/{BAKSHEESH_7round_attack_difa_rent_nibble_fault.c,Makefile}  # DIFA-Rent 7R baseline
│   │   │   └── 8round_attack_k_difa_byte_fault/{BAKSHEESH_8round_attack_k_difa_byte_fault.c,Makefile}            # K-DIFA 8R (paper Section 4.1)
│   │   ├── key_recovery_validation/                      # effective-mask + surviving-keyspace tools
│   │   │   ├── Makefile
│   │   │   ├── count_effective_bak_stage1.c
│   │   │   └── count_effective_bak_stage2.c
│   │   └── ns_trial/ns_trial.py                          # per-attack runner that iterates N_S values
│   └── Results/
│       ├── paper/                                        # READ-ONLY — original paper-run data (do not overwrite)
│       │   ├── attack_evaluation.csv                            # paper Section 4.1 source (attack × N_S × seed)
│       │   ├── key_recovery_attack/<attack>/             # expected_result.txt
│       │   ├── key_recovery_validation/                  # effective-mask + surviving outputs
│       │   └── ns_trial/                                 # trial_*.csv, summary_*.csv
│       └── reproduce/                                    # gitignored — starts empty; each tool below adds its own output
│           ├── 20260514-134823/                          # reproduce.sh: one directory per run (named YYYYMMDD-HHMMSS)
│           │   └── <attack>/                             #   result.txt + optimal_order_analysis.txt for each attack
│           ├── ns_trial/20260514-134823/                 # ns_trial.py: created only after you run ns_trial.py
│           └── attack_evaluation.csv                     # run_attack_evaluation.py: created only after you run it
│
├── GIFT128/ (parallel layout; no difa_rent_property/ — both attacks are K-DIFA: 7round_attack_k_difa_nibble_fault + 8round_attack_k_difa_byte_fault)
├── GIFT64/  (parallel layout; no difa_rent_property/ — both attacks are K-DIFA: 6round_attack_k_difa_nibble_fault + 7round_attack_k_difa_byte_fault)
└── DEFAULT/ (no key_recovery_validation/ or ns_trial/ — paper §5 is a structural discussion, not a NumStr sweep; attacks: 8round_attack_difa_rent_nibble_fault + 8round_attack_k_difa_nibble_fault)
```

The `Codes/` subtree holds source code together with the balanced-property
`.txt` files the attacks read.  `Results/paper/` holds the original
paper-run baseline (do not overwrite).  `Results/reproduce/` is gitignored
and collects locally-generated outputs: `reproduce.sh` output copies, new
`ns_trial.py` runs, and `scripts/run_attack_evaluation.py` measurements.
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
| **gcc** | 13.2.0 (or any C99-capable) | building attack binaries |
| **GNU make** | 4.x | top-level + per-attack `Makefile` |
| **bash** | 5.x | `reproduce.sh` (alternative entry point) |
| **Python** | 3.10+ | `ns_trial.py`, `scripts/run_attack_evaluation.py`, `scripts/analyze_attack_evaluation.py` |
| `pandas` | ≥ 1.5 | `scripts/analyze_attack_evaluation.py` |

Install the Python dep with `pip install pandas`.  The example commands
below use `python3`; the top-level `Makefile` auto-detects `python3` or
`python` (override with `make PYTHON=...`).  The balanced-property
masks are already provided as plain `.txt` in each cipher's
`Codes/k_difa_property/<attack>/`.  To mine such properties from scratch
with the kernel-based method, see
[Integral-Distinguishers-by-Kernel](https://anonymous.4open.science/r/Integral-Distinguishers-by-Kernel-AF7F/README.md).

All attacks run on a single thread; the trials over seeds run in parallel
via `multiprocessing.Pool`.  No GPU is needed.

**Tested on**: Ubuntu 22.04 LTS (native and WSL2 on Windows 11),
gcc 13.2.0, GNU make 4.3, Python 3.10, pandas 2.x.  There are no
platform-specific code paths, so any Linux or macOS system (including
WSL on Windows) with the dependencies above should work.

---

## Usage

`make` is the primary entry point for all common workflows.
The end-to-end "build + run every attack at the paper-default $N_S$,
then copy each result aside" pipeline lives in `reproduce.sh`; `make
reproduce` calls it under the hood, and you can also invoke
`./reproduce.sh` directly with the same flags.

### Run time

**A single attack** runs in seconds — one execution at the paper NumStr
with one seed (measured on a laptop; expect a similar order of magnitude
elsewhere):

| Attack                        | NumStr | Run time |
| ----------------------------- | -----: | -------: |
| BAKSHEESH 7R DIFA-Rent nibble |     10 |   < 1 s  |
| BAKSHEESH 8R K-DIFA byte      |      8 |  ~ 15 s  |
| DEFAULT 8R DIFA-Rent nibble   |     10 |   < 1 s  |
| DEFAULT 8R K-DIFA nibble      |     10 |   ~ 5 s  |
| GIFT-128 7R K-DIFA nibble     |     20 |   < 1 s  |
| GIFT-128 8R K-DIFA byte       |     10 |   ~ 5 s  |
| GIFT-64 6R K-DIFA nibble      |    128 |   < 1 s  |
| GIFT-64 7R K-DIFA byte        |     32 |   < 1 s  |

**Whole workflows** (measured; `--jobs 4` where runs go in parallel).
These rows show the scripts that are actually executed; the `make ...`
column is just the convenience shortcut for each (the Makefile runs the
script — it does not merely compile):

| Script run                                       | `make` shortcut        | Time      | What it does                                            |
| ------------------------------------------------ | ---------------------- | --------: | ------------------------------------------------------ |
| `./reproduce.sh --quick`                         | `make reproduce-quick` | ~45 s     | build, then run all 8 attacks once at minimal NumStr (smoke test) |
| `./reproduce.sh`                                 | `make reproduce`       | ~40 s     | build, then run all 8 attacks once at the paper NumStr  |
| `python3 scripts/run_attack_evaluation.py --quick`| `make trial-quick`     | ~1 min    | 5 seeds × largest NumStr per attack                    |
| `python3 scripts/run_attack_evaluation.py`        | `make trial`           | ~1 – 2 hr | 30 seeds × full NumStr range (rough estimate)          |
| `python3 scripts/analyze_attack_evaluation.py`    | `make analyze`         | ~3 s      | summarize the CSVs into one table                      |

Only the full trial is long: it runs the binaries ~1.6k times, and some
low-NumStr BAKSHEESH / DEFAULT cells are slow.  It is **resumable** —
interrupt with Ctrl-C and re-run, and rows already in
`Results/reproduce/attack_evaluation.csv` are skipped, so you can do it in
chunks.  Functional checks usually only need the smoke tests above.  The
`--jobs N` flag (default 4) sets how many runs go at once; see the note
below.

### Build and run

Compile the binaries (no attacks run yet):

```bash
make                          # build all 8 attack binaries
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
make reproduce-quick          # ./reproduce.sh --quick — verifies pipeline in ~1 minute
make reproduce ARGS="--surviving-analysis"   # also run Section 3.3 surviving-keyspace tools

# equivalent direct calls:
./reproduce.sh
./reproduce.sh --quick
./reproduce.sh --surviving-analysis
```

Useful subset flags (pass via `ARGS=` to make, or directly to `reproduce.sh`):

```bash
./reproduce.sh --cipher BAKSHEESH      # restrict to one cipher
./reproduce.sh --attack 8round_attack_k_difa_byte_fault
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
`GIFT128/Results/reproduce/attack_evaluation.csv`).  The original
paper-run copies live at `<cipher>/Results/paper/attack_evaluation.csv`
and are never overwritten.

### Cross-cipher summary table

Reads `<cipher>/Results/paper/attack_evaluation.csv` × 4 (original paper-run data) by default:

```bash
make analyze                                       # paper data
make analyze-reproduce                             # use locally-generated CSVs

# equivalent direct calls:
python3 scripts/analyze_attack_evaluation.py
python3 scripts/analyze_attack_evaluation.py --reproduce
```

The summary has one row per `(cipher, attack, num_str)`.  Column meanings:

| Column | Meaning |
| --- | --- |
| `n_seeds` | total runs in the cell (**includes** any `TIMEOUT` / unparsed rows) |
| `succ_unique_pct` | % of *parsed* runs with $N_{\overline{mk}} = 1$ (i.e. $\log_2 N_{\overline{mk}} < 0.5$) |
| `succ_mk_le_2_pct` | % of *parsed* runs with $N_{\overline{mk}} \le 2$ |
| `succ_enum_pct` | % of *parsed* runs with $N_{\overline{mk}} \le 2^{20}$ (brute-forceable) |
| `log2_mk_median` / `_q1` / `_q3` | median / quartiles of $\log_2 N_{\overline{mk}}$ over parsed runs |
| `time_median_s` | median per-run wall clock |

**Denominator note.** The `succ_*` percentages are computed over runs whose
`mk_keyspace` line parsed; `TIMEOUT` rows (empty `mk_log2`) are still counted
in `n_seeds` but excluded from the percentages.  So in a cell that contains
TIMEOUT rows — only the very-low-NumStr BAKSHEESH / GIFT-128 cells —
`succ_unique_pct` describes the runs that *finished*, not all `n_seeds`.  At
every NumStr the paper actually reports there are no TIMEOUTs, so the two
denominators coincide there.

### attack_evaluation.csv schema

Each `<cipher>/Results/{paper,reproduce}/attack_evaluation.csv` row records one
`(attack, num_str, seed)` run.  Columns:

| Column     | Meaning |
| ---------- | ------- |
| `cipher`   | `BAKSHEESH` / `DEFAULT` / `GIFT128` / `GIFT64` |
| `attack`   | attack directory name, e.g. `8round_attack_k_difa_byte_fault` |
| `num_str`  | NumStr ($N_S$) — number of independent fault structures |
| `seed`     | PRNG seed (1-indexed) |
| `mk_raw`   | the binary's raw `mk_keyspace length:` line — one of: integer count (`1`, `16 64`, …), `> 2^64` (keyspace too large to count in 64 bits), or `~ 2^X.Y` |
| `mk_log2`  | numeric $\log_2 N_{\overline{mk}}$ derived from `mk_raw`.  Sentinel `64.5` marks a `> 2^64` keyspace |
| `time_sec` | per-run wall clock (binary's own `Time:` line if present, else subprocess wall clock) |
| `status`   | run outcome (table below) |

`status` values:

| Value         | When |
| ------------- | ---- |
| `OK`          | binary exited 0 and `mk_keyspace` line parsed |
| `TIMEOUT`     | exceeded `--timeout` (default 1 hour) — recorded for completeness |
| `EXIT<N>`     | non-zero exit code `N` |
| `PARSE_FAIL`  | exited 0 but `mk_keyspace` line not found in stdout |
| `NO_BINARY`   | binary not built (run `make` first) |
| `ERROR`       | other subprocess exception |

**Timeout criterion.**  Each individual run is given **3600 s (1 hour)**;
if the attack binary has not finished by then it is killed and the row is
recorded as `TIMEOUT` with `mk_raw=TIMEOUT`, `mk_log2` empty, and
`time_sec=3600`.  Change the limit with `--timeout <seconds>` (e.g.
`python3 scripts/run_attack_evaluation.py --timeout 600`).  A `TIMEOUT`
therefore means "no result within the time limit," not a failure of the
attack.  These rows cluster at the smallest NumStr values — chiefly
BAKSHEESH, where too few fault structures leave the per-group key space
unfilterable, so the Stage-2 cross-group search blows up (paper Section
4.1).  In the shipped paper data this is 27 rows for BAKSHEESH and 2 for
GIFT-128; the higher-NumStr rows that the paper actually reports all
complete well under the limit.

`analyze_attack_evaluation.py` keeps `TIMEOUT` rows (informative — they
mark the very-low-NumStr cells) and defensively discards any `ERROR` row.
A clean run produces no `ERROR` rows — the shipped paper data has none —
so that filter only guards against an unexpected crash during a local
re-run.

---

## Per-cipher Details

### BAKSHEESH (paper Section 4.1)

35-round cipher on 128-bit blocks, S-box has linear-structure subspace
$|\mathrm{LS}(\mathrm{S})| = 2$ (dimension $d = 1$).  The K-DIFA attack
targets the last 8 rounds with a random byte fault at byte 0 of $X_{27}$
(input-structure size $2^8 = 256$).

**Attack code**: `BAKSHEESH/Codes/key_recovery_attack/8round_attack_k_difa_byte_fault/BAKSHEESH_8round_attack_k_difa_byte_fault.c`
(stage-wise single-round key guess; multi-group active bits of the
7R/6R balanced-property masks make a joint two-round guess infeasible — paper Section 4.1).

| Run | Command | Expected outcome |
| --- | --- | --- |
| Smoke (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_k_difa_byte_fault && ./BAKSHEESH_8round_attack_k_difa_byte_fault 4 1` | $N_{\overline{mk}} = 1$, $\approx 14$s |
| Paper Section 4.1 NumStr range | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_k_difa_byte_fault` | rows at NumStr=3,4,6,8,10,12,16; 30 seeds each |
| DIFA-Rent 7R baseline | `cd BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault && ./BAKSHEESH_7round_attack_difa_rent_nibble_fault 10 1` | $N_{\overline{mk}} = 1$, $\approx 0.8$s |

**Paper data source**: `BAKSHEESH/Results/paper/attack_evaluation.csv` — 232 rows for
`8round_attack_k_difa_byte_fault` at NumStr ∈ {3, 4, 6, 8, 10, 12, 16}, 30 seeds each.
The `Results/paper/ns_trial/{trial,summary}_8r.csv` files hold additional
NumStr=1 measurements (mostly TIMEOUT — paper-irrelevant boundary check
showing the attack cannot filter the key space with too little data).  DEFAULT has no
`ns_trial/` directory because paper §5 reports only the structural
discussion, not a NumStr sweep.

**Surviving-keyspace analysis** (paper Section 3.3):
```bash
cd BAKSHEESH/Codes/key_recovery_validation
./count_effective_bak_stage1 2000    # Stage 1 effective-mask count
./count_effective_bak_stage2 2000    # Stage 2 substages (Combine A / B / merge)
```
The argument is $N_{\mathrm{sample}}$, the number of random (master key,
fault structure) pairs used by the effective-mask test; the paper uses
2000 (paper Section 3.2).  Outputs in
`BAKSHEESH/Results/paper/key_recovery_validation/8r_stage*_n2000_C.txt`.

### GIFT-128 (paper Section 4.2)

40-round cipher on 128-bit blocks, LS-free S-box, sparse round-key
$(V_i, U_i)$ per nibble.  The K-DIFA attack uses a **joint two-round
key guess** per QR group (Section 4.2 of the paper) to reach FP = 7
under a nibble fault and FP = 8 under a byte fault.

**Attack code**:
- `GIFT128/Codes/key_recovery_attack/7round_attack_k_difa_nibble_fault/GIFT128_7round_attack_k_difa_nibble_fault.c` (FP = 7, nibble fault at nibble 0 of $X_{33}$)
- `GIFT128/Codes/key_recovery_attack/8round_attack_k_difa_byte_fault/GIFT128_8round_attack_k_difa_byte_fault.c` (FP = 8, byte fault at byte 0 of $X_{32}$)

Fault-position note (paper Section 4.2): nibble 0 / byte 0 yield the largest
number of balanced properties across all 32 / 16 candidate positions
(see paper Section 4.2 Table 2 for the per-position counts).

| Run | Command | Expected outcome |
| --- | --- | --- |
| 7R nibble smoke | `./GIFT128_7round_attack_k_difa_nibble_fault 20 1` (in `7round_attack_k_difa_nibble_fault/`) | $N_{\overline{mk}} = 1$ |
| 8R byte smoke | `./GIFT128_8round_attack_k_difa_byte_fault 10 1` (in `8round_attack_k_difa_byte_fault/`) | $N_{\overline{mk}} = 1$ |
| Paper Section 4.2 trial | `python3 scripts/run_attack_evaluation.py --cipher GIFT128` | per-attack NumStr ranges |

**Paper Table 2 source**: `GIFT128/Results/paper/attack_evaluation.csv` — `7round_attack_k_difa_nibble_fault` at NumStr ∈ {1, 2, 5, 10, 15, 20, 30, 50}, `8round_attack_k_difa_byte_fault` at NumStr ∈ {1, 2, 3, 4, 5, 10, 15, 20, 30}, 30 seeds each.

### GIFT-64 (paper Section 4.3)

28-round cipher on 64-bit blocks, LS-free S-box, sparse round-key
$(V_i, U_i)$.  The key schedule requires four consecutive round keys.
The K-DIFA attack uses a **two-phase joint two-round key guess** —
Phase 1 recovers $(\bar{K}_{R-1}, \bar{K}_{R-2})$, Phase 2 recovers
$(\bar{K}_{R-3}, \bar{K}_{R-4})$ — reaching FP = 7 under a byte fault.

**Attack code**:
- `GIFT64/Codes/key_recovery_attack/7round_attack_k_difa_byte_fault/GIFT64_7round_attack_k_difa_byte_fault.c` (paper main; byte fault at byte 0 of $X_{21}$)
- `GIFT64/Codes/key_recovery_attack/6round_attack_k_difa_nibble_fault/GIFT64_6round_attack_k_difa_nibble_fault.c` (paper-excluded 6R nibble variant — outside practical brute-force range; included here for completeness)

Fault-position note: as for BAKSHEESH, the kernel miner returns the same
number of balanced properties at every byte position; we fix position 0
for consistency with the other attacks.

**Stage 3+4 (Phase 2) note.** By default the GIFT-64 binaries run the full
two-phase attack and print `mk_keyspace length:` as the **product** Combine-A
(Phase 1) × Combine-B (Phase 2) — e.g. $\approx 2^{32}$ for 7R byte at
NumStr $\ge 32$ (the $N_{\overline{mk}}^\infty$ floor, $256^4 = 2^{32}$).
Phase 1 (Stage 1+2, Combine-A) is what narrows with NumStr; the Phase-2 deeper
props (3R/2R/1R) are key-independent (trivially balanced after `inv_S` under a
single fault) and contribute the essentially constant $N_{\overline{mk}}^\infty$
floor.  To characterize Phase 1 alone (faster; this is the Combine-A saturation
the NumStr plots show), set `GIFT_SKIP_STAGE34=1` — the binary then prints only
the Combine-A count and labels the line `Stage 3+4 SKIPPED`
(`GIFT_SKIP_STAGE34=1 ./reproduce.sh` passes it through).  The Phase-2 floor is
also measured directly by the surviving-keyspace tools below
(`./reproduce.sh --surviving-analysis`).

| Run | Command | Expected outcome |
| --- | --- | --- |
| 7R byte smoke | `./GIFT64_7round_attack_k_difa_byte_fault 32 1` (in `7round_attack_k_difa_byte_fault/`) | $N_{\overline{mk}} \approx 2^{32}$ (the $N_{\overline{mk}}^\infty$ floor — does not shrink further) |
| 6R nibble (variant) | `./GIFT64_6round_attack_k_difa_nibble_fault 128 1` (in `6round_attack_k_difa_nibble_fault/`) | $N_{\overline{mk}} \approx 2^{47}$ (floor; paper-excluded) |
| Paper Section 4.3 trial | `python3 scripts/run_attack_evaluation.py --cipher GIFT64` | NumStr ranges |

**Paper Table 3 source**: `GIFT64/Results/paper/attack_evaluation.csv` and
`GIFT64/Results/ns_trial/{trial,summary}_{6r_nibble,7r_byte}.csv`.

**Surviving-keyspace analysis** (paper Section 3.3):
```bash
cd GIFT64/Codes/key_recovery_validation
./surviving_gift64 4r 1 2000   # 6R nibble Phase 1 Stage 1
./surviving_gift64 4r 2 2000   # 6R nibble Phase 1 Stage 2
./surviving_gift64 4r 3 2000   # 6R nibble Phase 2 Stage 3
./surviving_gift64 4r 4 2000   # 6R nibble Phase 2 Stage 4
./surviving_gift64 5r 1 2000   # 7R byte  Phase 1 Stage 1
./surviving_gift64 5r 2 2000   # 7R byte  Phase 1 Stage 2
./surviving_gift64 5r 3 2000   # 7R byte  Phase 2 Stage 3
./surviving_gift64 5r 4 2000   # 7R byte  Phase 2 Stage 4
```
Each call reports per-K-bar-nibble surviving counts at the indicated stage.
The paper's full-attack lower bound $N_{\overline{mk}}^\infty = 2^{32}$ is the
joint Phase 2 product across the four QR groups (analytic: $256^4 = 2^{32}$),
and is also confirmed empirically by the trial in `attack_evaluation.csv`
converging to $\log_2 N_{\overline{mk}} = 32$ at $\mathsf{NumStr} \ge 64$.
Outputs in `GIFT64/Results/paper/key_recovery_validation/{4r,5r}_S{1..4}_surviving_*_n2000.txt`.

### DEFAULT (paper Section 5 discussion)

80-round cipher $E_{\mathsf{DL}} \circ E_{\mathsf{DC}} \circ E_{\mathsf{DL}}$ with $|\mathrm{LS}|=4$
($d = 2$).  K-DIFA finds 8R balanced properties at $X_{R-1}$ matching the
DIFA-Rent 8R baseline.  Deeper-round masks (9R / 10R) exist but their
multi-group supports require a 32-nibble joint search ($2^{128}$ guesses)
— K-DIFA does not produce a practical 9R/10R attack and they are not
included as compilable code.

**Attack code** (8R variants only — 9R/10R K-DIFA does not produce a
practical attack per Section 5, so no source is included):
- `DEFAULT/Codes/key_recovery_attack/8round_attack_difa_rent_nibble_fault/DEFAULT_8round_attack_difa_rent_nibble_fault.c` (DIFA-Rent 8R baseline)
- `DEFAULT/Codes/key_recovery_attack/8round_attack_k_difa_nibble_fault/DEFAULT_8round_attack_k_difa_nibble_fault.c` (K-DIFA 8R chained-search variant)

Both 8R variants stay at $N_{\overline{mk}} \ge 2^{64}$ across all tested seeds —
this is the structural limit discussed in paper Section 5, not an artifact bug.
The deeper-round (9R/10R) K-DIFA masks discussed in the same section
exist but their multi-group supports require a 32-nibble joint search
($\approx 2^{128}$ guesses), so they are documented in the paper but not
implemented here.

---

## Paper Tables ↔ Artifact Mapping

| Paper claim | Artifact source | Reproduce command |
| --- | --- | --- |
| Table 1 (comparison): K-DIFA $N_{\overline{mk}}$ + FP for each cipher | (this README, *Highlights table*) | aggregated from per-cipher `Results/paper/attack_evaluation.csv` |
| Section 4.1 BAK 8R: NumStr=3 → 56.7%, NumStr=4 → 76.7%, NumStr=6 → 100% | `BAKSHEESH/Results/paper/attack_evaluation.csv` filtered by `attack=8round_attack_k_difa_byte_fault` | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH` |
| Section 4.2 GIFT-128 7R nibble: NumStr=5 → $N_{\overline{mk}} \approx 2^{29}$, NumStr=10 → 73.3%, NumStr=20 → 100% | `GIFT128/Results/paper/attack_evaluation.csv` filtered by `attack=7round_attack_k_difa_nibble_fault` | `python3 scripts/run_attack_evaluation.py --cipher GIFT128` |
| Section 4.2 GIFT-128 8R byte: NumStr=3 → $N_{\overline{mk}} \approx 2^{30}$, NumStr=4 → 80%, NumStr=10 → 100% | same, filtered by `attack=8round_attack_k_difa_byte_fault` | (above) |
| Section 4.3 GIFT-64 7R byte: NumStr=32 → $N_{\overline{mk}}^\infty = 2^{32}$ | `GIFT64/Results/paper/ns_trial/summary_7r_byte.csv` + `GIFT64/Results/paper/attack_evaluation.csv` | `python3 GIFT64/Codes/ns_trial/ns_trial.py 7r_byte` |
| Section 3.2 effective-mask test results (per cipher) | `<cipher>/Results/paper/key_recovery_validation/*_effective_masks_*.txt` | `./reproduce.sh --surviving-analysis` |
| Section 3.3 $N_{\overline{mk}}^\infty$ test | `GIFT128/Results/paper/key_recovery_validation/{5,6}R_S{1,2}_surviving_*.txt`; `GIFT64/Results/paper/key_recovery_validation/{4,5}r_S{1..4}_surviving_*.txt` | `./reproduce.sh --surviving-analysis` |

---

## Reproducing Cross-cipher Results

The paper's per-(cipher, attack, NumStr) results are derived from each
cipher's `Results/paper/attack_evaluation.csv`.  The `scripts/analyze_attack_evaluation.py`
script concatenates these and prints a cross-cipher summary table:

```text
   cipher                   attack  num_str  n_seeds  succ_unique_pct  log2_mk_median
BAKSHEESH      7round_attack_difa_rent_nibble_fault        3       30              3.4           11.00
BAKSHEESH      7round_attack_difa_rent_nibble_fault       10       30             66.7            0.00
BAKSHEESH      7round_attack_difa_rent_nibble_fault       16       30             96.7            0.00
BAKSHEESH        8round_attack_k_difa_byte_fault        3       30             56.7            0.00     ← paper Section 4.1
BAKSHEESH        8round_attack_k_difa_byte_fault        4       30             76.7            0.00
BAKSHEESH        8round_attack_k_difa_byte_fault        6       30            100.0            0.00
  GIFT128 7round_attack_k_difa_nibble_fault        5       30              3.3           29.00     ← paper Section 4.2
  GIFT128 7round_attack_k_difa_nibble_fault       10       30             73.3            0.00
  GIFT128 7round_attack_k_difa_nibble_fault       20       30            100.0            0.00
  GIFT128        8round_attack_k_difa_byte_fault        3       30              0.0           30.30     ← paper Section 4.2
  GIFT128        8round_attack_k_difa_byte_fault        4       30             80.0            0.00
  GIFT128        8round_attack_k_difa_byte_fault       10       30            100.0            0.00
   GIFT64        7round_attack_k_difa_byte_fault       32       30              0.0           32.16     ← paper Section 4.3
   GIFT64        7round_attack_k_difa_byte_fault       64       30              0.0           32.00     ($N_{\overline{mk}}^\infty = 2^{32}$)
   GIFT64        7round_attack_k_difa_byte_fault      128       30              0.0           32.00
```

Each row above is reproducible from its cipher's `paper/attack_evaluation.csv` alone;
the cross-cipher summary is just convenience aggregation.

---

## License

This artifact is released under the MIT License (see `LICENSE`).  The
balanced-property masks reproduced from DIFA-Rent (Ghosh et al. 2025/2053)
under `<cipher>/Codes/difa_rent_property/` are reproduced for comparison
and retain attribution to the original authors.
