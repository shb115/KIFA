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

**BAKSHEESH 7-round nibble attack: the kernel's 48 properties give exactly DIFA-Rent's
result.** Under the nibble fault the kernel miner finds 48 6-round properties against
DIFA-Rent's 32, and the extra 16 dimensions are key-dependent.  Yet the attack ends with
the same $N_{mk}$ on each of the 419 of 420 paired trials that finished, and the last pair
ends Stage 2 with the same lists.  See
[the section below](#baksheesh-7-round-nibble-attack-difa-rents-32-against-the-kernels-48-bak7r_nibble).

DEFAULT is not part of this comparison.  There DiFA's bit-level search and DIFA-Rent's
one-round extension, as published, give no property at $X_{R-1}$, since no
single bit of $X_{R-1}$ is balanced and every balanced mask there spans at least
four nibbles in both frames (paper Section 4.1;
`DEFAULT/Codes/key_recovery_validation/check_default_properties.c`, shipped output
`DEFAULT/Results/paper/key_recovery_validation/default_property_check.txt`).

---

## Reproducing paper Table 4

Table 4 (the 8-round byte attack on GIFT-128 under each miner's properties) is read
straight off the shipped sweep — no attack run required:

```bash
cd comparison
python3 analyze_comparison.py --table4      # --table3, the option's earlier name, still works
```

Runs in a few seconds.  After two lines naming its inputs (the `runs.csv` path
and `Results/per_run_logs.tar.gz (2520 logs)`), it prints:

```
Paper Table 4 -- KIFA 8-round byte attack on GIFT-128 under each miner
       #Faults      DiFA (36 props)    KIFA (38 props)
NumStr (CCP)        Nmk=1   Timeout    Nmk=1   Timeout
--------------------------------------------------------------
3      4,701        0/30    30/30      0/30    30/30
4      6,268        11/30   19/30      22/30   8/30
5      7,835        24/30   6/30       29/30   1/30
6      9,402        29/30   1/30       30/30   0/30
7      10,969       30/30   0/30       30/30   0/30
8      12,536       30/30   0/30       30/30   0/30
9      14,103       30/30   0/30       30/30   0/30
10     15,670       30/30   0/30       30/30   0/30
--------------------------------------------------------------
arm B (DIFA-Rent) matches arm A on every NumStr: yes
  GIFT-128's S-box is LS-free, so DIFA-Rent's one-round extension
  has nothing to extend and returns exactly DiFA's 36 properties.
```

Paper Table 4 prints the NumStr = 4–7 rows.  `Timeout` counts the trials
whose Stage-1 candidate space exceeds $2^{22}$, the Stage-2 budget of the
simulation, so Stage 2 is not run (`declined_by_budget` in `cells.csv`); every
trial either leaves a single candidate or times out.  The script reads `Results/runs.csv` plus
`Results/per_run_logs.tar.gz` directly; nothing has to be unpacked. Arm B is
checked against arm A cell by cell and the script reports whether they agree
(they do, at every NumStr).

To re-measure Table 4 from the attack binaries instead of reading the shipped
CSV:

```bash
cd comparison
python3 build_arm_trees.py           # ~2 s   builds the 7 arm trees
bash gate.sh                         # ~1 min on Linux (several minutes under Git Bash on Windows); compiles them and checks the integrity claims
python3 run_comparison.py --grid table4   # 360 runs — see runtimes below (table3: same grid)
python3 analyze_comparison.py --runs runs_rerun.csv --table4
```

`run_comparison.py` writes to `Results/runs_rerun.csv` by default, so a rerun
can never silently overwrite the shipped `Results/runs.csv`. It is resumable:
a `(arm, cipher, attack, num_str, seed)` already in the output CSV with status
`OK` (or `TIMEOUT` under a `--timeout` at least the current one) is skipped, so an
interrupted sweep restarts by rerunning the same command.  A run recorded as
`NO_BINARY`, `ERROR`, `PARSE_FAIL`, `EXIT<n>` or a shorter `TIMEOUT` is run again and
its old row is removed first, so no key is counted twice.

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

## Paper Tables 2, 3, 5 and 6

Tables 2, 3, 5 and 6 are single-arm results, the shipped attack under the shipped
kernel properties, so they come from `scripts/`, not from this directory.  All
four read `<cipher>/Results/paper/attack_evaluation_acns.csv`:

```bash
# from the artifact root — reads the shipped CSVs, a few seconds
python3 scripts/analyze_attack_evaluation.py
```

This prints one row per `(cipher, attack, NumStr)`. The `succ_unique_pct` column
is the `N_mk = 1 %` column of Tables 3 and 6 and of the simple-key-schedule half
of Table 2 directly:

| Paper row | Command output |
| --- | --- |
| Table 2, DEFAULT 9-round nibble attack, simple key schedule, NumStr = 12 / 20 | `83.3` / `100.0` |
| Table 2, DEFAULT 10-round byte attack, simple key schedule, NumStr = 5 / 8 | `93.3` / `100.0` |
| Table 3, GIFT-128 7-round nibble attack, NumStr = 15 / 30 | `93.3` / `100.0` |
| Table 3, GIFT-128 8-round byte attack, NumStr = 6 | `100.0` |
| Table 6, BAKSHEESH random byte attack, NumStr = 4 | `93.3` (28/30) |
| Table 6, BAKSHEESH random-position byte attack, NumStr = 4 / 6 | `86.7` / `100.0` |

The DEFAULT rows of Table 2 are the `*_random_position_*` attacks; the DEFAULT file
also holds their chosen-position companions, which the paper does not report (see
the top-level README).

Under the rotating key schedule Table 2 gives the share of trials at exactly
$2^{64}$ instead, the share of rows with `mk_log2 = 64.0`, and Table 5 (the two GIFT-64
7-round byte attacks) the share at exactly $2^{32}$, the rows with `mk_log2 = 32.0`;
this script prints neither (its `log2_mk_median` reads 64.00 and 32.00 in the cells
where every trial is at the bound).

The `Mean N_mk` column of those tables is the arithmetic mean of the `mk_raw`
column over the 30 seeds of the cell (1.13, 1.03, 1.00, …); the script reports
medians and quartiles of `log2(N_mk)` rather than that mean.  The top-level
[`README.md`](../README.md#paper-tables--artifact-mapping) gives a one-line
command that prints the means, and the CSV rows behind every Table 1, 2, 3, 5 and
6 cell.

To re-measure them from the binaries rather than reading the CSVs:

```bash
# from the artifact root.  --build compiles the binaries first (via reproduce.sh
# --no-run); --jobs defaults to 4, so raise it on a bigger machine.
python3 scripts/run_attack_evaluation.py --cipher DEFAULT   --build --jobs 16
python3 scripts/run_attack_evaluation.py --cipher GIFT128  --build --jobs 16 --timeout 21600
python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --build --jobs 16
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
| `table4` (= `table3`; GIFT-128, 3 arms, NumStr 4–7) | 360 | 143.3 h | **10,383 s (2.9 h)** | 9.0 h | 3.0 h |
| `baksheesh` (6 arms, both attacks, NumStr 4–8) | 1,800 | 71.7 h | 2,973 s (0.8 h) | 4.5 h | 1.5 h |
| `full` (everything behind `runs.csv`) | 2,520 | 248.3 h | 10,383 s (2.9 h) | 15.5 h | 5.2 h |

What the shipped sweep actually cost, from the timestamps inside
`Results/per_run_logs.tar.gz`: the whole campaign of 2,520 runs completed in a
**4.2-hour window**, at an average of about 60 runs in flight (about 57 for the
2,160 runs outside the supplementary BAKSHEESH sweep, which ran inside the same
window). Its BAKSHEESH
portion spans roughly 3.4 hours of that window, and the 360-run supplementary
BAKSHEESH sweep (`source_csv = runs_bak7.csv`) took 91 minutes at an average of
about 7 runs in flight. The member timestamps mark run *completion*, so these
are close lower bounds rather than exact wall times. They are stored relative to
the first completed log, which is dated 1970-01-01 00:00:00 UTC; only the
differences between them carry information.

The GIFT-128 grid is the expensive one: 360 runs cost twice the CPU of 1,800
BAKSHEESH runs, because the 36-property arms do not converge quickly at low
NumStr — which is the finding, not an inefficiency. `run_comparison.py` defaults
to a 21,600 s per-run timeout for that reason. No shipped run reached the
per-run wall-clock limit (the `timeouts` column of `cells.csv` is 0
in every cell), was truncated, or reached the candidate limit.  The Timeout
column of paper Table 4 counts the runs whose Stage-1 space exceeds $2^{22}$
(`declined_by_budget`).

Start with `--grid smoke` (8 runs, about a minute) to confirm the trees build and
the binaries run before committing to anything larger.

---

## What is in `Results/`

| File | What it is |
| --- | --- |
| `runs.csv` | all 2,520 runs, one row each, 19 columns. The union of the three sweeps that produced it; the `source_csv` column records which sweep each row came from (2,070 + 360 + 90). This is the canonical per-run record — there is deliberately no second, overlapping CSV to quote by mistake. |
| `cells.csv` | 84 cells = `(cipher, attack, NumStr, arm)` with its 30 seeds rolled up. Table 4 reads off this. Regenerated byte-for-byte by `analyze_comparison.py`. |
| `separation.csv` | 66 paired arm-vs-kernel tests. `seeds_Nmk_differ` is the sharp column: two property sets with the same GF(2) span must agree on *every* seed, not on average. |
| `runs_structured.json` | `cells.csv` + `separation.csv` as one annotated JSON, with each cell's caveats spelled out in a `flags` string. Produced by `emit_runs.py`; it is what the paper's prose was written against. |
| `per_run_logs.tar.gz` | all 2,520 per-run stdout logs, 91 KB compressed (1.6 MB of log text). `analyze_comparison.py` reads it directly, so the shipped `cells.csv` is reproducible with nothing unpacked. |
| `evidence/ARM-A_emptyStage1_*.log` | arm A on both BAKSHEESH attacks with its empty Stage 1 — the direct demonstration of the claim above. |
| `evidence/gate_run.log` | a recorded `gate.sh` run, ending in `ALL GATES PASS`. It lists the per-file source-diff verdict for all 21 arm sources and shows one representative diff in full, so the "only the two `#define` lines differ" claim is visible rather than merely asserted. |
| `bak7r_nibble/` | the separate BAKSHEESH 7R nibble comparison (840 runs, not part of `runs.csv`); its files are listed in [its section](#baksheesh-7-round-nibble-attack-difa-rents-32-against-the-kernels-48-bak7r_nibble) |

Two absences in `runs.csv` are findings, not gaps, and both are also noted in
`run_comparison.py`:

* **Arm A is absent from every BAKSHEESH cell** — its Stage-1 set is empty, so
  there is no attack to run.
* **BAKSHEESH NumStr = 3 is absent** — at three structures the Stage-2 search does
  not converge within any practical time budget, in every arm, so the runs would
  carry no information. The same exclusion applies to the Table 6 grid in
  `scripts/run_attack_evaluation.py`.  This is about the 8R attacks of the sweep.  The 7R
  nibble comparison in `bak7r_nibble/` does run NumStr = 3, and all but one of its pairs
  finish.

Two definitions in `cells.csv` are worth reading before quoting a number, and
`analyze_comparison.py`'s docstring gives them in full: `unique_recovery` counts
a run only if `N_mk == 1` **and** the real master key is the survivor (a unique
but wrong answer is counted separately as `false_unique`, and is 0 everywhere in
both shipped sweeps), and `declined_by_budget` marks a run that hit one of the
attack sources' own search-budget cutoffs and honestly reported a non-unique
lower bound instead of enumerating, which is not a truncation and not a
wall-clock timeout; paper Table 4 and `--table4` count it in the Timeout column.
Those cutoffs live in the shipped attack
sources and `gate.sh` proves they are identical across arms.

---

## BAKSHEESH 7-round nibble attack: DIFA-Rent's 32 against the kernel's 48 (`bak7r_nibble/`)

Under a nibble fault at $X_{28}$, DIFA-Rent's 7-round attack
(`BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault/`) filters
with 32 6-round masks at $X_{34}$ in Stage 1, one R-group at a time, and with the 128
single bits of $X_{33}$ in Stage 2 and the merge.  The kernel miner finds 48 masks at
$X_{34}$, whose span contains DIFA-Rent's 32, and the same 128 bits at $X_{33}$
(`BAKSHEESH/Codes/kifa_property/6r_nibble_fault/`).  `bak7r_nibble/` runs the shipped
attack (arm B) and a copy whose two property paths point at the kernel files (arm C;
`make_variant.py --check` shows that the sources differ in those two lines only) on the
same instances: NumStr ∈ {3, 4, 6, 8, 10, 12, 16} × seeds 1–30, once built with MinGW and
once with glibc, since `rand()` draws a different instance per C library.  That makes
420 paired trials.

**The same result on every trial.** 419 of the 420 pairs finished in both arms.  In all 419, $N_{mk}$ is
equal and the real key is in r1, r2 and the final set of both runs.  The last pair (Linux,
NumStr 3, seed 10) was stopped by hand after 10,102 s, in the $A \times B$ merge of
$65{,}536 \times 32{,}768$ candidate pairs (about 8 h).  Rerun under `stdbuf -oL`, the same
binaries end Stage 2 with the same lists in both arms (`Results/bak7r_nibble/evidence/`),
so its final set is the same too.  The trials with $N_{mk} = 1$
(and the correct key) are the same in both arms:

| NumStr | 3 | 4 | 6 | 8 | 10 | 12 | 16 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| $N_{mk} = 1$, Windows (arm B = arm C) | 0/30 | 2/30 | 6/30 | 14/30 | 20/30 | 24/30 | 29/30 |
| $N_{mk} = 1$, Linux (arm B = arm C) | 1/29 | 1/30 | 8/30 | 13/30 | 19/30 | 23/30 | 29/30 |

This is not because the extra masks are redundant (`span_check.py`).  All 48 kernel masks
lie inside one R-group, so the per-group Stage 1 applies every one of them: the same 4 as
DIFA-Rent in R-groups 0–3, and 8 against 4 in R-groups 4–7.  Stage 1 guesses each nibble of
$U^{35}$ through $S^{-1}$, and $u \cdot S^{-1}$ is affine only for $u \in \{0, 8\}$.  The
key-dependent image rank is therefore 48 against DIFA-Rent's 32: all 16 extra dimensions
are key-dependent, where in DEFAULT they were key-independent.  For example, the mask
`[16, 115]` is a single-nibble test on $U^{35}$ nibble 4.  Stage 1 does filter more.
The Stage-1 lists of R-groups 4–7 are shorter with the kernel
masks in 91 of the 419 finished pairs, all at NumStr 3 and 4; R-groups 0–3 never differ.  A
Stage-2 combination list is shorter in 3 pairs.  But the $X_{33}$ checks of Stage 2 and the merge remove every candidate
the extra masks remove.  The kernel arm's lists are subsets of DIFA-Rent's at every stage (span
containment, and the same Stage-2 file), so an equal $N_{mk}$ means the same final
candidate set.  From NumStr 8 on, every R-group ends at 16 candidates in both arms.  That
is the floor: $S^{-1}(y \oplus \mathtt{f}) = S^{-1}(y) \oplus \mathtt{8}$, so no $X_{34}$
mask separates a nibble guess $k$ from $k \oplus \mathtt{f}$.  Run time is the only
difference, and only at NumStr 3, where the shorter Stage-1 lists cut the Stage-2
enumeration: the median drops from 254 s to 91 s on Windows and from 239 s to 131 s on Linux.

**Arm B reproduces the shipped CSVs.**
- *Linux:* all 180 rows of
  `BAKSHEESH/Results/paper/attack_evaluation_acns.csv` (NumStr 4–16).
- *Windows:* the earlier baseline `attack_evaluation.csv`.  Its $N_{mk}$ equals ours on
  all 150 rows at NumStr 6–16, on 26 of the 30 at NumStr 4 and on 25 of the 30 at
  NumStr 3.  The other nine rows:
  - Five are TIMEOUT rows.  That campaign stopped runs at 90 s at NumStr 4 and at 3,600 s
    at NumStr 3; ours took 186–489 s and 4,629 s.
  - Four are NumStr-3 rows (seeds 5, 15, 21, 24) whose instance exceeds a capacity of the
    earlier attack version that wrote the file: 256 Stage-1 candidates per R-group, and
    65,536 Stage-2 and merge survivors.  There the baseline reads 1,024, 0, 65,536 and
    65,536; the current attack, which has neither cap, gives 2,048, 128, 4,194,304 and
    131,072.
  - Three more rows exceed a cap without changing $N_{mk}$, and no row under the caps
    differs.

```bash
cd comparison/bak7r_nibble
make && python3 make_variant.py --check     # both arms (-O2); the variant is the 2-line transformation
python3 span_check.py                       # spans, R-group fit, key-dependent ranks (a second)
python3 run_bak7r.py --summarize ../Results/bak7r_nibble/runs_bak7r.csv   # the comparison, no attack run
python3 run_bak7r.py --jobs 16              # rerun the 420 runs of your platform -> ../Results/bak7r_nibble/runs_rerun.csv
```

Runtime: NumStr 4–16 take seconds to minutes per run (longest 489 s on Windows,
2,551 s on Linux).  NumStr 3 dominates: runs take up to 4,629 s on Windows and 9,985 s on
Linux, and one Linux pair needs about 8 h, beyond the default 6 h per-run limit
(`--timeout`, in seconds).  The shipped runs took 1.3 h of wall time on Windows
(14 workers) and 2.8 h on Linux (40 workers), or 9.7 and 29.3 run-hours.

| File (in `Results/bak7r_nibble/`) | What it is |
| --- | --- |
| `runs_bak7r.csv` | 840 runs, one row each (platform, arm, NumStr, seed, loaded property counts, r1 per R-group, r2 per combination, $N_{mk}$, whether the real key is in r1, r2 and the final set, time, status) |
| `summary.txt` | `run_bak7r.py --summarize runs_bak7r.csv`: arm B against the shipped CSV of its platform, arm B against arm C per cell, every pair whose Stage-1 counts differ |
| `span_check.txt` | `span_check.py` |
| `per_run_logs.tar.gz` | the per-run stdout logs |
| `run.log` | the runner's progress lines, with wall times |
| `evidence/linux-glibc_*_n3_s10_to_r2.log` | the pair stopped in the merge (Linux, NumStr 3, seed 10), rerun with the same binaries under `stdbuf -oL`: r1 and r2 of both arms |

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
* **In `bak7r_nibble/`**, the two built binaries, the per-run logs `_logs/`
  (shipped as `Results/bak7r_nibble/per_run_logs.tar.gz`) and a rerun's
  `Results/bak7r_nibble/runs_rerun.csv` (all gitignored).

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
