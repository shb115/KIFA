# Miner comparison — which balanced properties each method finds, and what they are worth

This directory answers one question empirically: **if you hold the attack, the
master keys, the fault structures and the fault position fixed, and change
nothing but the set of mined balanced properties, does the attack still work?**

Prior work mines balanced properties two ways, and this artifact's kernel miner
a third. The three property sets are run through the *same* attack binaries
over the *same* seeds, so every comparison below is paired seed by seed.

| Arm | Method | Where its properties live |
| --- | --- | --- |
| **A-DiFA** | DiFA (ACNS 2023) — searches individual output bits for balancedness | `BAKSHEESH/Codes/difa_property/`, `GIFT128/Codes/difa_property/` |
| **B-DIFA-Rent** | DIFA-Rent (ePrint 2025/2053) — arm A plus a one-round linear-structure extension, applied at **both** stage depths | `BAKSHEESH/Codes/difa_rent_property/7r_byte_fault/`, `GIFT128/Codes/difa_rent_property/` |
| **C-kernel** | this work's kernel miner — the sets the artifact ships and the attacks use by default | `<cipher>/Codes/kifa_property/` |

Four more arms exist, and they are controls rather than clutter:

| Control arm | What it is | Why it is here |
| --- | --- | --- |
| **B-prev** | arm B's Stage 1 with arm A's Stage 2 | the one-round extension applied at only *one* depth. It is how arm B looks if the extension is assumed rather than measured, and it doubles as an exact-size positive control (124 Stage-2 rows against the kernel's 126). |
| **ctrl-S2m10 / m20 / m40** | kernel Stage 1, kernel Stage 2 minus 10 / 20 / 40 basis vectors dropped at random under a fixed seed | they show the comparison **can** detect a weaker property set. Without them, "arm B ties the kernel miner on BAKSHEESH" is indistinguishable from "this test cannot tell property sets apart." |

The control arms are deterministic: `build_arm_trees.py` drops basis vector `k`
under seed `20260922 + k`, so a rebuild reproduces them exactly.

---

## What the comparison found

**BAKSHEESH, arm A produces nothing at all.** At 7 rounds under a byte fault the
MILP proves 32 of 480 single-S-box masks balanced, and every one of them has
weight 3 — no *single output bit* of `X_34` is balanced. DiFA decides individual
output bits, so its Stage-1 set is empty and the 8-round attack cannot be built
from it. The empty file
`BAKSHEESH/Codes/difa_property/7r_byte_fault/properties_7r_byte_fault.txt` is not
a packaging mistake; it is the measurement, and its header says so. What an
attack does with an empty Stage 1 is in
`Results/evidence/ARM-A_emptyStage1_*.log`: the binary loads 0 properties and
every key candidate survives (`r1_keyspace length: 65536 × 8`). Arm A therefore
does not appear in any BAKSHEESH cell of the sweep.

**BAKSHEESH, arm B ties the kernel miner exactly.** With the extension applied at
both depths, arm B has 32 Stage-1 rows and 126 Stage-2 rows (112 in the
position-invariant subspace) — the same ranks as the kernel miner's sets. Equal
span means the same filter, and the sweep bears it out: in
`Results/separation.csv`, `seeds_Nmk_differ` is **0 in every BAKSHEESH cell** for
B-DIFA-Rent versus C-kernel, i.e. not merely equal on average but identical on
every single seed. The same column is non-zero for B-prev and for all three
ctrl arms, which is what shows the test has power. On BAKSHEESH this work's
advantage is over DiFA, not over DIFA-Rent.

**GIFT-128 is where the miners separate.** GIFT-128's S-box is LS-free, so
DIFA-Rent's one-round extension has nothing to extend with and arm B returns
exactly arm A's 36 properties — against the kernel miner's 38. The two extra are
weight-2 masks (`{24, 57}` and `{25, 120}`) whose supports cross QR groups, which
a search over individual output bits cannot produce. **At NumStr = 4 the
36-property set leaves a single master-key candidate in 11 of 30 trials against
22 of 30 for the kernel set** (McNemar exact p = 0.00098; 19 of the 30 seeds end
at a different `N_mk`).

---

## Reproducing paper Table 3

Table 3 is read straight off the shipped sweep — no attack run required:

```bash
cd comparison
python3 analyze_comparison.py --table3
```

Runs in a few seconds.  After two lines naming its inputs (the `runs.csv` path
and `Results/per_run_logs.tar.gz (2520 logs)`), it prints:

```
Paper Table 3 -- KIFA 8R byte attack on GIFT-128 under each miner
       #Faults      DiFA (36 props)    KIFA (38 props)
NumStr (CCP)        Nmk=1   MeanNmk    Nmk=1   MeanNmk
--------------------------------------------------------------
3      4,701        0/30    2^35.46    0/30    2^31.16
4      6,268        11/30   2^29.11    22/30   2^26.94
5      7,835        24/30   2^22.27    29/30   2^18.68
6      9,402        29/30   2^18.68    30/30   1
7      10,969       30/30   1          30/30   1
8      12,536       30/30   1          30/30   1
9      14,103       30/30   1          30/30   1
10     15,670       30/30   1          30/30   1
--------------------------------------------------------------
arm B (DIFA-Rent) matches arm A on every NumStr: yes
  GIFT-128's S-box is LS-free, so DIFA-Rent's one-round extension
  has nothing to extend and returns exactly DiFA's 36 properties.
```

Paper Table 3 prints the NumStr = 4–7 rows, rounded to one decimal in the
exponent.  `MeanNmk` is $\log_2$ of the arithmetic mean of $N_{mk}$ over the 30
seeds, not a mean of logarithms.  The script reads `Results/runs.csv` plus
`Results/per_run_logs.tar.gz` directly; nothing has to be unpacked. Arm B is
checked against arm A cell by cell and the script reports whether they agree
(they do, at every NumStr).

To re-measure Table 3 from the attack binaries instead of reading the shipped
CSV:

```bash
cd comparison
python3 build_arm_trees.py           # ~2 s   builds the 7 arm trees
bash gate.sh                         # ~1 min compiles them and checks the integrity claims
python3 run_comparison.py --grid table3   # 360 runs — see runtimes below
python3 analyze_comparison.py --runs runs_rerun.csv --table3
```

`run_comparison.py` writes to `Results/runs_rerun.csv` by default, so a rerun
can never silently overwrite the shipped `Results/runs.csv`. It is resumable:
a `(arm, cipher, attack, num_str, seed)` already in the output CSV is skipped,
so an interrupted sweep restarts by rerunning the same command.

### gate.sh is the integrity argument

Run it before trusting any sweep. Its GATE 4 checks that each arm's attack
sources differ from the artifact's own sources in **exactly the two
`#define DEFAULT_PROP*` lines and nothing else**, so any difference in outcome
is attributable to the property sets alone. GATE 5 prints the property counts as
the binaries actually load them; on a correct tree they read

```
A-DiFA       BAKSHEESH  0 / 124 / 96        GIFT128  36 / 124
B-DIFA-Rent  BAKSHEESH  32 / 126 / 112      GIFT128  36 / 124
C-kernel     BAKSHEESH  32 / 126 / 112      GIFT128  38 / 124
```

(Stage 1 / Stage 2 / Stage 2 position-invariant.) `gate.sh` ends in
`ALL GATES PASS`; anything else means the sweep would not measure what it claims.

---

## Paper Tables 2 and 4

Tables 2 and 4 are single-arm results — the shipped attack under the shipped
kernel properties — so they come from `scripts/`, not from this directory. Both
read `<cipher>/Results/paper/attack_evaluation_acns.csv`:

```bash
# from the artifact root — reads the shipped CSVs, a few seconds
python3 scripts/analyze_attack_evaluation.py
```

This prints one row per `(cipher, attack, NumStr)`. The `succ_unique_pct` column
is the `N_mk = 1 %` column of Tables 2 and 4 directly:

| Paper row | Command output |
| --- | --- |
| Table 2, BAKSHEESH 8R byte, NumStr = 4 | `93.3` (28/30) |
| Table 2, BAKSHEESH random-position, NumStr = 4 / 6 | `86.7` / `100.0` |
| Table 4, GIFT-128 7R nibble, NumStr = 15 / 30 | `93.3` / `100.0` |
| Table 4, GIFT-128 8R byte, NumStr = 6 | `100.0` |

The `Mean N_mk` column of those tables is the arithmetic mean of the `mk_raw`
column over the 30 seeds of the cell (1.13, 1.03, 1.00, …); the script reports
medians and quartiles of `log2(N_mk)` rather than that mean.  The top-level
[`README.md`](../README.md#paper-tables--artifact-mapping) gives a one-line
command that prints the means, and the CSV rows behind every Table 1, 2 and 4
cell.

To re-measure them from the binaries rather than reading the CSVs:

```bash
# from the artifact root.  --build compiles the binaries first (via reproduce.sh
# --no-run); --jobs defaults to 4, so raise it on a bigger machine.
python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --build --jobs 16
python3 scripts/run_attack_evaluation.py --cipher GIFT128  --build --jobs 16 --timeout 21600
```

`run_attack_evaluation.py` writes to `<cipher>/Results/reproduce/`, which is
gitignored, so it never overwrites the paper-side CSVs.

**Pass `--timeout` for GIFT-128.** The default per-run timeout is 3,600 s. The
slowest run in the shipped GIFT-128 CSV took 2,522 s, which fits — but only just,
and only on an unloaded machine. The same GIFT-128 NumStr = 4 cell, run under
worker contention during the comparison sweep, took up to 6,059 s for the kernel
arm and up to 8,805 s for the 36-property arms; the longest run of the whole
sweep, 10,383 s (2.9 h), is arm A at NumStr = 5 (seed 12). Anything at NumStr ≤ 5 on
GIFT-128 needs a per-run timeout well above an hour; `--timeout 21600` is what
the comparison driver uses and is the safe choice. BAKSHEESH is far cheaper and
the default is ample.

---

## Runtimes

All figures below are measured from the shipped data, not estimated: the
"summed run time" column is `wall_sec` totalled over the grid's rows in
`Results/runs.csv`, and the "longest single run" is the maximum of the same
column. The per-worker columns assume perfect packing and are therefore a lower
bound — the longest single run sets a floor that no amount of parallelism
removes.

| `--grid` | Runs | Summed run time | Longest single run | ≥, 16 workers | ≥, 48 workers |
| --- | ---: | ---: | ---: | ---: | ---: |
| `smoke` | 8 | 0.11 h | 66 s | ~66 s | ~66 s |
| `table3` (GIFT-128, 3 arms, NumStr 4–7) | 360 | 143.3 h | **10,383 s (2.9 h)** | 9.0 h | 3.0 h |
| `baksheesh` (6 arms, both attacks, NumStr 4–8) | 1,800 | 71.7 h | 2,973 s (0.8 h) | 4.5 h | 1.5 h |
| `full` (everything behind `runs.csv`) | 2,520 | 248.3 h | 10,383 s (2.9 h) | 15.5 h | 5.2 h |

What the shipped sweep actually cost, from the timestamps inside
`Results/per_run_logs.tar.gz`: the whole campaign of 2,520 runs completed in a
**4.2-hour window**, at an average of about 57 runs in flight. Its BAKSHEESH
portion spans roughly 3.4 hours of that window, and the 360-run supplementary
BAKSHEESH sweep (`source_csv = runs_bak7.csv`) took 91 minutes at an average of
about 7 runs in flight. The member timestamps mark run *completion*, so these
are close lower bounds rather than exact wall times. They are stored relative to
the first completed log, which is dated 1970-01-01 00:00:00 UTC; only the
differences between them carry information.

The GIFT-128 grid is the expensive one: 360 runs cost twice the CPU of 1,800
BAKSHEESH runs, because the 36-property arms do not converge quickly at low
NumStr — which is the finding, not an inefficiency. `run_comparison.py` defaults
to a 21,600 s per-run timeout for that reason. No run in the shipped sweep timed
out, was truncated, or hit the candidate cap.

Start with `--grid smoke` (8 runs, about a minute) to confirm the trees build and
the binaries run before committing to anything larger.

---

## What is in `Results/`

| File | What it is |
| --- | --- |
| `runs.csv` | all 2,520 runs, one row each, 19 columns. The union of the three sweeps that produced it; the `source_csv` column records which sweep each row came from (2,070 + 360 + 90). This is the canonical per-run record — there is deliberately no second, overlapping CSV to quote by mistake. |
| `cells.csv` | 84 cells = `(cipher, attack, NumStr, arm)` with its 30 seeds rolled up. Table 3 reads off this. Regenerated byte-for-byte by `analyze_comparison.py`. |
| `separation.csv` | 66 paired arm-vs-kernel tests. `seeds_Nmk_differ` is the sharp column: two property sets with the same GF(2) span must agree on *every* seed, not on average. |
| `runs_structured.json` | `cells.csv` + `separation.csv` as one annotated JSON, with each cell's caveats spelled out in a `flags` string. Produced by `emit_runs.py`; it is what the paper's prose was written against. |
| `per_run_logs.tar.gz` | all 2,520 per-run stdout logs, 91 KB compressed (1.6 MB of log text). `analyze_comparison.py` reads it directly, so the shipped `cells.csv` is reproducible with nothing unpacked. |
| `evidence/ARM-A_emptyStage1_*.log` | arm A on both BAKSHEESH attacks with its empty Stage 1 — the direct demonstration of the claim above. |
| `evidence/gate_run.log` | a recorded `gate.sh` run, ending in `ALL GATES PASS`. It lists the per-file source-diff verdict for all 21 arm sources and shows one representative diff in full, so the "only the two `#define` lines differ" claim is visible rather than merely asserted. |

Two absences in `runs.csv` are findings, not gaps, and both are also noted in
`run_comparison.py`:

* **Arm A is absent from every BAKSHEESH cell** — its Stage-1 set is empty, so
  there is no attack to run.
* **BAKSHEESH NumStr = 3 is absent** — at three structures the Stage-2 search does
  not converge within any practical time budget, in every arm, so the runs would
  carry no information. The same exclusion applies to the Table 2 grid in
  `scripts/run_attack_evaluation.py`.

Two definitions in `cells.csv` are worth reading before quoting a number, and
`analyze_comparison.py`'s docstring gives them in full: `unique_recovery` counts
a run only if `N_mk == 1` **and** the real master key is the survivor (a unique
but wrong answer is counted separately as `false_unique`, and is 0 everywhere in
both shipped sweeps), and `declined_by_budget` marks a run that hit one of the
attack sources' own search-budget cutoffs and honestly reported a non-unique
lower bound instead of enumerating. Those cutoffs live in the shipped attack
sources and `gate.sh` proves they are identical across arms.

---

## Not shipped, and why

* **The built arm trees** (`_trees/`, gitignored). Seven near-verbatim copies of
  the artifact's own attack sources differing in two `#define` lines each, plus
  their binaries — about 41 MB. `build_arm_trees.py` regenerates all seven in a
  couple of seconds, and `gate.sh` verifies them.
* **The raw per-run logs** (`_logs/`, gitignored). 11 MB; the 91 KB tarball of
  the same 2,520 logs ships instead and is what the analysis reads.
* **A reader's own rerun output** (`Results/*_rerun.csv`, gitignored), so the
  shipped record cannot be clobbered by accident.

## Requirements

Python 3.10+ (matching the rest of the artifact) and a C compiler. Every script
here uses only the standard library — no NumPy, no SciPy, no pandas. `gate.sh`
needs bash.

The shipped sweep was produced on Linux. The port to this directory was
re-verified on Windows with MinGW gcc 11.2: `build_arm_trees.py`, `gate.sh`
(all gates pass) and `run_comparison.py --grid smoke` were run there, and all
eight smoke rows reproduced the corresponding rows of the shipped `runs.csv`
exactly, including `mk_correct`, `s2_real` and `cap_flag`. There are no
platform-specific code paths, but macOS has not been exercised.

`build_arm_trees.py` deliberately does not mirror the
`Codes/key_recovery_attack/` levels (on every platform), which keeps the deepest
path inside Windows' 260-character limit; if you still hit it, pass `--out` a
short directory.  One visible consequence: the `stage1_path` / `stage2_path`
columns of a rerun read `../armX_property/…`, while the shipped `runs.csv`,
produced from the full layout, reads `../../armX_property/…`.  The result
columns are unaffected.

The shipped `Results/*.csv` and `runs_structured.json` are written with LF line
endings and the scripts reproduce them byte-for-byte on any platform; verify
with `cmp` rather than eyeballing.
