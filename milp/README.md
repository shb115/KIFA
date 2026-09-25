# `milp/` — division-property mining, the three miner arms, and their validation

This directory holds the property-mining side of the paper: the bit-based division
property MILP model, the two miners that produce balanced-property sets for
BAKSHEESH and GIFT-128, the construction of the three comparison arms (DiFA,
DIFA-Rent, kernel miner), DiFA's bit-level search on GIFT-64 (`mine_gift64/`,
section 5), DiFA's search and DIFA-Rent's extension on DEFAULT (`mine_default/`,
section 5), DiFA's search under a nibble fault on GIFT-64 and BAKSHEESH
(`nibble_difa.py`, section 5), and the brute-force validation of every shipped
arm property row of Table 4 against the artifact's own reference ciphers.

Nothing here re-implements a cipher. `cref/harness.c` and `mine_gift/kmine.c`
`#include` the artifact's own `BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c` and
`GIFT128/Codes/cipher_ref/gift128_ref.c` by relative path, and `props.py`
resolves every property-set name to the real file under
`<cipher>/Codes/<method>_property/` that the attack binaries load. There is no
second, private copy of any cipher or any property file in this tree.

All paths are relative to the artifact root or come from a command-line argument.
Scripts may be run from anywhere; they locate the artifact from their own
location.

---

## 1. What you need

| | |
|---|---|
| Python | 3.10 or newer (the version tested). Standard library only, except when you choose the CBC solver. |
| C compiler | Any C99 compiler, for the three small tools under `cref/`, `mine_gift/` and `mine_bak/`. |
| MILP solver | **One of** GLPK's `glpsol`, **or** CBC via PuLP. Both are free. |

```
apt-get install glpk-utils        # provides glpsol           -> --solver glpk
pip install pulp                  # bundles a CBC binary      -> --solver cbc
```

Nothing in this directory needs a solver unless you are re-mining. The arm
construction, the arm/kernel comparisons, the property-file writers and the
brute-force validation all read the JSON files already in `Results/` and need
only Python and a C compiler.

### Gurobi is optional, and nothing in the paper depends on it

The mined sets shipped in `Results/` were produced with Gurobi, for speed
only (except `Results/gift64/` and `Results/default/`, which were mined with CBC). **A reader without
Gurobi reaches the same sets.** `--solver` is
accepted by every mining script and **defaults to `glpk`**;
`gurobi` is available only if `gurobipy` is importable, and the import is lazy,
so `gsolve.py` and `mine_gift/gcommon.py` load fine on a machine with no Gurobi
installed and no licence. No licence material of any kind is in this repository.

If you have CBC but not GLPK, set the solver once for everything, including the
scripts that take no `--solver` flag:

```
export KIFA_SOLVER=cbc            # dp_milp.DEFAULT_SOLVER; an explicit --solver still wins
```

What changes without Gurobi is **speed, not verdicts**. Three independent pieces
of evidence for that, all shipped:

* `Results/gift/milp_glpk.json` and `Results/gift/milp_gurobi.json` are the same
  GIFT-128 sweep run under the two solvers. `mine_gift/analyze.py` reports
  `GLPK agrees: yes` at all 32 GIFT-128 settings.
* `Results/bak/solver_crosscheck.log` re-decides five BAKSHEESH settings with
  GLPK: identical to Gurobi at every one.
* `Results/validation/cc4.log` re-decides six full 128-bit sweeps with CBC and
  with GLPK: identical at every one.

The speed gap is real and worth knowing before you start a full sweep. Per fault
position, 480 solves:

| setting | Gurobi, 32 procs | GLPK, 32 procs | CBC, 8 procs (laptop) |
|---|---|---|---|
| GIFT-128 6R byte | 0.3 s | 1.2 s | 39 s |
| GIFT-128 5R byte | 0.4 s | 0.5 s | — |
| BAKSHEESH 6R byte | 0.2 s | 1.0 s | — |
| BAKSHEESH 7R byte | 0.4 s | **62–74 s** | 72 s |

BAKSHEESH at 7 rounds is the one setting where the free solvers are much slower;
a full 16-position sweep there is minutes with Gurobi and a few hours with GLPK
or CBC. Everything else is cheap. If a solver is missing, the scripts say which
one and what to install rather than failing with a bare `FileNotFoundError`.

---

## 2. Quick start

```
make -C milp selftest          # model acceptance tests, no solver, seconds
make -C milp tools             # build harness, kmine, loadtest
make -C milp check-arms        # rebuild the three arms, GIFT-64 arm A and DEFAULT arms A/B, diff against the shipped files
make -C milp check-nibble      # DiFA's bits under a nibble fault vs the kernel scans, GIFT-64 and BAKSHEESH (seconds)
make -C milp validate          # brute-force every shipped arm row (~3 min)
```

`make -C milp help` lists the rest. Mining is deliberately not part of any
default target; see section 4.

---

## 3. The model

| file | what it is |
|---|---|
| `dp_core.py` | S-box ANF, Xiang et al. Algorithm-2 division-trail tables, the exact inequality systems, `P128`, `P64` with the `gift64` registry entry (the GIFT S-box on 16 S-boxes), and the DEFAULT-LAYER S-box with the `default` registry entry. |
| `dp_milp.py` | Model builder, LP emitter, and the solver driver (`glpsol` / CBC). |
| `props.py` | Parser for the artifact's property files, POST-P to PRE-P translation, and the name-to-path map into the cipher trees. |
| `gsolve.py` | Optional Gurobi backend. Monkey-patches `dp_milp.solve_lp` to add `solver="gurobi"`; the `gurobipy` import is lazy, so importing this module never requires Gurobi. |
| `selftest.py` | Acceptance gate. Nothing else should be trusted until it passes. |

Apart from the state-width generalisation of `build_chain` / `make_model` described
under GIFT-64 below (no change for the two 128-bit ciphers), `dp_milp.py` differs in
three ways from the module that produced the data in `Results/`, all of them about
usability rather than about the model: the
`DEFAULT_SOLVER` / `KIFA_SOLVER` hook described above, `solver=None` defaults on
the four entry points so that hook is reachable, and two actionable error
messages when `glpsol` or PuLP is missing. No decision path and no verdict
changed; `props.py` and `gsolve.py` are unchanged, and `dp_core.py` only gained
the GIFT-64 and DEFAULT entries described next.

**GIFT-64 (added in this version).** `dp_core.py` gained `perm64`, `P64`,
`P64_INV` (the formula of `GIFT64/Codes/cipher_ref/gift64_ref.c`; the table equals
what `GIFT64/Codes/kifa_mining/kmine64 perm` prints from the reference cipher) and the
registry entry `CIPHERS["gift64"]`: the GIFT S-box with its trail table and
inequalities (GIFT-64 and GIFT-128 share the S-box), `n = 64`, `perm = P64`.
`dp_milp.build_chain` takes the state size and the inverse permutation (defaults
128 bits and `P128_INV`), `make_model` reads both from the registry, and
`bit_balanced`, `product_mask_balanced` and `linear_mask_balanced` loop over the
model's own width; `sweep.py` sizes its input vector and its POST-P mapping from the
registry. For the two 128-bit ciphers nothing changed: 168 LP texts (GIFT-128 and
BAKSHEESH; 3, 5 and 6 rounds; nibble-0, byte-0 and byte-5 inputs; `bit_balanced`,
`product_mask_balanced`, `linear_mask_balanced` and the unreduced table) hash
identically under the modules before and after the change, `selftest.py` passes
(it now also checks `P64`), and `sweep.py gift128 5 nibble:0 --solver cbc` still
returns 80 bits.

**DEFAULT (added in this version).** `dp_core.py` gained `DEFAULT_S`, the DEFAULT-LAYER
S-box `0,3,7,e,d,4,a,9,c,f,1,8,b,2,6,5` (`default_layer_sbox[]` of the DEFAULT
sources), its exact inequality system `DEFAULT_INEQ` (10 inequalities for the 53
size-reduced division trails), and the registry entry `CIPHERS["default"]`: that
S-box on 32 S-boxes with `P128` (DEFAULT's `default_bit_perm[]` is GIFT-128's
permutation, the table `BAK_PERM` already asserts).  `DEFAULT_INEQ` is the facet list
of the convex hull of the 53 trail points reduced greedily;
`python3 milp/mine_default/ineq_default.py` regenerates it and checks it equals the
list in `dp_core.py` (seconds; only this regeneration needs `pycddlib`).
`selftest.py` now also checks the trail count, the exactness of `DEFAULT_INEQ` over
`{0,1}^8`, the two zero-propagation premises and the SizeReduce monotonicity lemma
for this S-box, its affine components (`u.S^-1` of degree at most 1 exactly for
`u` in `{0,1,6,7,8,9,e,f}`, and `ANF(y1+y2+y3) = x0`, the fact DIFA-Rent's
extension uses), and its linear structures (`LS(S) = {0,6,9,f}` and
`LS(S^-1) = {0,5,a,f}`, paper Section 2.2).  No other module changed and nothing changed for the other three
ciphers: the 168 LP texts of the check above (GIFT-128 and BAKSHEESH) and the same
set on GIFT-64's 64-bit state (99 LP texts) hash identically under the modules before
and after the change (SHA-256 `4bf360f8...` GIFT-128, `b95c75fa...` BAKSHEESH,
`a372f696...` GIFT-64), and `selftest.py` passes.

`python3 milp/selftest.py` — seconds, no solver. It checks the trail tables
against Xiang et al.'s published Table 4 and Table 5 row by row, checks that the
S-box inequality systems are exact over `{0,1}^8`, checks the permutation
identities, and checks the BAKSHEESH linear-mask absorption fact
(`y0+y1+y2 = x3`) the DIFA-Rent extension rests on.

`python3 milp/props.py` — seconds, no solver. Prints the size, weight
distribution and pre-P structure of thirteen entries covering eleven distinct
property files (two entries are aliases of BAKSHEESH 7R-byte files): every
kernel-miner set under `BAKSHEESH/Codes/kifa_property/` and
`GIFT128/Codes/kifa_property/{5r_nibble_fault,6r_byte_fault}/`, and the two
DIFA-Rent BAKSHEESH nibble sets.  It does not cover the DiFA / DIFA-Rent byte-fault arm
sets (`make check-arms` reports those), GIFT-64 or DEFAULT. This is the quickest
way to see the paper's counts (Sections 4.2 and 4.4).  Five of its thirteen
lines, trimmed after the weight column:

```
BAK_difarent_6r_nibble.txt                 n= 32  weights={3: 32}
BAK_kifa_6r_nibble.txt                     n= 48  weights={3: 32, 2: 16}
GIFT_kifa_6r_byte.txt                      n= 38  weights={1: 36, 2: 2}
kernel_properties_6r_byte_fault.txt        n=126  weights={1: 124, 2: 2}
kernel_properties_6r_posinv.txt            n=112  weights={1: 96, 2: 16}
```

---

## 4. Mining

Both miners decide, for each of 32 output S-boxes and each of the 15 nonzero
linear masks `lambda`, whether that single-S-box mask is balanced — 480
feasibility solves per setting. INFEASIBLE proves balanced for every key;
FEASIBLE proves nothing. The method is sound but not complete, so what is
recorded is what MILP mines, not everything that is balanced.

| command | what it reproduces | time |
|---|---|---|
| `python3 milp/sweep.py gift128 5 nibble:0 --solver cbc` | Table 3 of the DiFA paper: 80 balanced bits at GIFT-128 5R, 128 at 4R | 12 s |
| `python3 milp/mine_gift/mine.py --rounds 6 --pos 0 --solver cbc --out /tmp/g.json` | `Results/gift/milp_gurobi.json` key `r6_b0`: 52 masks, rank 38 | 39 s |
| `python3 milp/mine_bak/mine.py 7 --pos 0 --solver cbc --out /tmp/b.json` | `Results/bak/milp_r7_allpos.json` position 0: 32 masks, all weight-3 | 72 s |
| `python3 milp/arms/mine_5r.py 5 --pos 0 --solver cbc --out /tmp/b5.json` | `Results/arms/milp_r5_allpos.json` position 0: 480/480, rank 128 | (not timed; cheaper than 7R) |
| `python3 milp/sweep.py gift64 5 byte:0 --solver cbc` | GIFT-64, DiFA's bit-level search, byte fault at byte 0 of `X_{R-7}` (`X_21`): 30 balanced bits of `X_{R-2}` (`X_26`), key `r5_b0` of `Results/gift64/milp_difa_bits.json` | 12 s (20 procs, Windows) |
| `python3 milp/mine_gift64/mine.py --solver cbc --out /tmp/g64.json` | `Results/gift64/milp_difa_bits.json`: the same search at depths 3, 4, 5 and all 8 byte positions (1536 solves) | 70 s (20 procs, Windows) |
| `python3 milp/nibble_difa.py --cipher gift64 --mine --solver cbc` | `Results/gift64/milp_difa_nibble_bits.json`: DiFA's search on GIFT-64 under a nibble fault at each of the 16 nibbles, 5 rounds from `X_{R-7}` (`X_21`) and 4 rounds from `X_{R-6}` (`X_22`), bits of `X_26` (2048 solves): 16 and 64 bits at every position | 196 s (20 procs, Windows) |
| `python3 milp/nibble_difa.py --cipher baksheesh --mine --solver cbc` | `Results/bak/milp_difa_nibble7_bits.json`: DiFA's search on BAKSHEESH 7 rounds after a nibble fault at each of the 32 nibbles of `X_{R-8}` (`X_27`), bits of `X_34` (4096 solves): no bit at any position | 424 s (20 procs, Windows) |
| `python3 milp/sweep.py default 6 nibble:0 --solver cbc` | DEFAULT, DiFA's bit-level search, nibble fault at nibble 0 of `X_{R-9}` (`X_19`): the 64 balanced bits `4i`, `4i+2` of `X_{R-3}` (`X_25`), key `r6_n0` of `Results/default/milp_difa_bits.json` | 17 s (20 procs, Windows) |
| `python3 milp/mine_default/mine.py --solver cbc --out /tmp/d.json` | `Results/default/milp_difa_bits.json`: the same search after the nibble fault at depths 6, 7, 8 and after a byte fault at byte 0 of `X_{R-10}` (`X_18`) at depths 7, 8, 9 (768 solves) | 131 s (20 procs, Windows; 16 to 32 s per depth, the 9-round byte depth the slowest) |

Without `--data`, the two `nibble_difa.py --mine` lines write the git-ignored
`milp_rerun_nibble.json` / `milp_rerun_nibble7.json` next to the shipped dataset (and
a `*_compare.log` beside it), so a rerun never replaces the shipped data; pass the
shipped file as `--data` to regenerate it.

Drop `--pos` to sweep all 16 fault positions (16x the time). `--procs` defaults
to the core count. The GIFT-64 lines, the BAKSHEESH nibble line and the two
DEFAULT lines are not single-S-box sweeps: they run DiFA's own search, one solve
per output bit (64 per setting on GIFT-64, 128 on BAKSHEESH and DEFAULT), which is
arm A.

The two BAKSHEESH miners write to `Results/{bak,arms}/milp_rerun_r<R>.json` by
default, which is git-ignored, so trying them on one position cannot replace the
shipped 16-position datasets that `arms/build_arms.py` consumes. To regenerate
those for real, sweep all 16 positions and pass the shipped name explicitly:

```
python3 milp/mine_bak/mine.py 6 --out milp/Results/bak/milp_r6_allpos.json
python3 milp/arms/mine_5r.py 5 --out milp/Results/arms/milp_r5_allpos.json
```

Supporting scripts, none of which need a solver:

| file | what it does |
|---|---|
| `mine_bak/write_props.py` | Writes the mined BAKSHEESH sets as artifact-format property files into `Results/bak/milp_property/`. |
| `mine_bak/setdiff.py` | **Are the MILP-mined files set-identical to the kernel-miner files?** Prints the verdict for all three BAKSHEESH sets. |
| `mine_bak/compare.py`, `mine_bak/kern.py` | Structure of both miners' sets in the PRE-P frame; per-position counts and ranks. |
| `mine_bak/posdep.py` | Where the mined set depends on the fault byte position. |
| `mine_bak/dumpraw.py` | Regenerates the human-readable `milp_r{6,7}_allmasks.txt` dumps. |
| `mine_bak/bf.py`, `bf2.py` | Brute-force cross-check against `cref/harness` (needs the built harness). |
| `mine_bak/xsolver.py` | Re-decides five settings with GLPK and diffs against the shipped Gurobi sets. |
| `mine_gift/write_props.py` | Writes the 66 GIFT-128 property files and checks the POST-P convention against the artifact's own kernel scan. |
| `mine_gift/analyze.py` | **MILP arm vs kernel arm at all 32 GIFT-128 settings**, with the GLPK-agreement column. Rewrites `Results/gift/compare.json`, which is its output — the shipped copy is the reference, so expect `git status` to show it after a run. |
| `mine_gift/kernel.py`, `kmine.c`, `kmine_run.py` | The kernel miner re-implemented here, so both arms run under identical conditions. |
| `mine_gift/xcheck.py` | Brute-force cross-check of the MILP arm on fresh seeds. |
| `mine_bak/loadtest.c` | Feeds the mined files to the attack's own `load_props()`, confirming the shipped format is the format the attacks read. |
| `mine_gift64/compare.py` | **DiFA's method vs the kernel miner on GIFT-64**, every depth and byte position; writes GIFT-64 arm A (`--check` diffs it against `GIFT64/Codes/difa_property/7r_byte_fault/`). Rewrites `Results/gift64/compare.log`. |
| `mine_default/compare.py` | **DiFA's method and DIFA-Rent's extension vs the kernel miner on DEFAULT**, both fault models; writes DEFAULT arm A and the rebuilt arm B (`--check` diffs arm A against `DEFAULT/Codes/difa_property/` and arm B against `DEFAULT/Codes/difa_rent_property/7r_nibble_fault/`). Rewrites `Results/default/compare.log`. |
| `mine_default/ineq_default.py` | Regenerates `dp_core.DEFAULT_INEQ` from the trail table (needs `pycddlib`) and checks it against the shipped list. |
| `nibble_difa.py` | **DiFA's method vs the kernel miner under a nibble fault**: GIFT-64 5R (`X_21`) and 4R (`X_22`) at all 16 nibbles (`--cipher gift64`, Section 4.3) and BAKSHEESH 7R (`X_27`) at all 32 (`--cipher baksheesh`, Section 4.4), against the scans `GIFT64/Codes/kifa_property/{5r,4r}_nibble_position_scan/` and `BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/`. Seconds and no solver without `--mine`; rewrites `Results/gift64/nibble_compare.log` or `Results/bak/nibble7_compare.log`. `make -C milp check-nibble` runs both. |

`python3 milp/mine_bak/setdiff.py` and `python3 milp/mine_gift/analyze.py` are
the two worth running first: between them they are the evidence that a full
single-S-box MILP sweep and the kernel miner return the same sets wherever both
are shipped: all 32 GIFT-128 settings (16 fault positions x 2 depths), and for
BAKSHEESH the byte-0 6R and 7R sets and the position-invariant 6R set.
`Results/bak/per_position_vs_kernel.log` compares each position only with the
byte-0 kernel file: at 6R it reports byte 4 as equal and the other 14 non-zero
positions as incomparable, and at 7R it lists byte 1 only.  The kernel-miner
output at every BAKSHEESH byte position is in
`BAKSHEESH/Codes/kifa_property/{6r,7r}_byte_position_scan/` (written by
`scripts/kernel_position_scan.py`); its validated space equals the span of the
MILP set of `Results/bak/milp_r{6,7}_allpos.json` at all 16 positions and both
depths.

Note what that does and does not say. The paper does not claim this equality —
it is supporting evidence for the artifact, and it is what makes the comparison
in section 5 below a statement about *what prior work searches* rather than
about solver strength. DiFA and DIFA-Rent do not run this sweep: DiFA searches
individual output bits, which is a strict subset of the 480 masks, and that
restriction, not the solver, is where their shortfall comes from.

---

## 5. The three arms, and the paper numbers they back

`arms/build_arms.py` rebuilds the three comparison arms from the mined data:

* **Arm A — DiFA** (Kundu et al., ACNS 2023): the balanced **weight-1** masks,
  i.e. individual output bits.
* **Arm B — DIFA-Rent** (ePrint 2025/2053): arm A at depth `r`, unioned with the
  one-round linear-structure extension of the balanced bits at depth `r-1`,
  applied at **both** depths.
* **Arm C — kernel miner**: the property files the artifact ships.

```
python3 milp/arms/build_arms.py --check
```

Seconds, no solver. It writes the rebuild to `Results/arms/rebuilt/`
(git-ignored, so a rerun can never overwrite the property files the paper used)
and then diffs it against the shipped files. Expected last line:

```
REBUILD REPRODUCES THE SHIPPED PROPERTY SETS: True
```

It also recomputes the S-box facts the comparison turns on, from the artifact's
own tables: BAKSHEESH has `LS space = {0x0, 0x8}` (`d = 1`) with the single
exactly-affine output component `lambda = 0x7`; GIFT-128 has `LS space = {0x0}`
(`d = 0`) and no exactly-affine component at all.

### The numbers

**GIFT-128, 36 versus 38** (paper Section 4.2 and Table 4; the 38 are listed in
Appendix C, Table 16). GIFT-128's
S-box is LS-free, so DIFA-Rent's one-round extension has nothing to extend and
arm B collapses onto arm A. Both prior methods return **36** properties at 6
rounds under a byte fault at position 0, against the kernel miner's **38**:

```
GIFT-128 6R byte (Stage 1)   A DiFA        n= 36 rank= 36   vs kernel: strict subset
GIFT-128 6R byte (Stage 1)   B DIFA-Rent   n= 36 rank= 36   vs kernel: strict subset
GIFT-128 6R byte (Stage 1)   C kernel      n= 38 rank= 38   vs kernel: equal
```

The two the prior methods miss are weight-2, with active bits `{24, 57}` and
`{25, 120}`, whose supports cross QR groups — out of reach of any search over
individual output bits. What those two are worth in key recovery (a single
master-key candidate in 11 of 30 trials at `N_S = 4` against 22) is measured by
the sibling `comparison/` directory, not here.

**BAKSHEESH, rank 126 and rank 112** (paper Section 4.4). Applied at both
depths, DIFA-Rent's extension spans the same GF(2) space as the kernel miner:

```
BAKSHEESH 6R byte   (Stage 2)  B DIFA-Rent  n=126 rank=126  vs kernel: equal
BAKSHEESH 6R posinv (Stage 2)  B DIFA-Rent  n=112 rank=112  vs kernel: equal
BAKSHEESH 7R byte   (Stage 1)  A DiFA       n=  0 rank=  0  vs kernel: strict subset
```

Same span, different rows: the kernel states the two extra byte-0 dimensions as
the weight-2 masks `[14, 109]` and `[77, 110]`, DIFA-Rent reaches them as
weight-3 LS extensions. The four bits a bit-level miner cannot state at 6R byte 0
are exactly 14, 77, 109 and 110.

**GIFT-64, 30 of 30** (paper Section 4.3). DiFA's own method (the bit-level
balanced-bit search with the division property from the byte-fault input, one MILP
solve per output bit) run on GIFT-64 by `mine_gift64/mine.py` under CBC, for a byte
fault at each of the 8 bytes of `X_{R-7}` (`X_21`), R = 28, and compared with the
kernel miner by `python3 milp/mine_gift64/compare.py --check` (seconds, no solver):

```
5R byte 0   X_{R-2} (X_26)  A DiFA  n= 30  vs kernel (properties_5r_byte_fault.txt): same 30 bits
5R posinv   X_{R-2} (X_26)  A DiFA  n= 24  vs kernel (properties_5r_posinv.txt):     same 24 bits
4R byte 0   X_{R-3} (X_25)  A DiFA  n= 64  vs kernel (properties_4r_byte_fault.txt): same 64 bits
3R byte 0   X_{R-4} (X_24)  A DiFA  n= 64  vs kernel (properties_3r_byte_fault.txt): same 64 bits
```

At 5 rounds DiFA proves exactly the kernel miner's 30 bits at every one of the 8
byte positions (the per-position sets of
`GIFT64/Codes/kifa_property/5r_byte_position_scan/byteNN/`), so their intersection is
the kernel's 24 position-invariant bits; it proves no other bit, and at 4 and 3
rounds it proves all 64 bits at every position. The kernel miner's 30 are all single
bits and span its whole validated space, so on GIFT-64 the two methods give the two
7R byte attacks the same property sets: the FP 7 of those attacks comes from the byte
fault, not from the miner. The S-box is GIFT-128's (LS-free), so DIFA-Rent's
extension adds nothing and arm B would equal arm A. Arm A is shipped in
`GIFT64/Codes/difa_property/7r_byte_fault/` (`properties_{5r,4r,3r}_byte_fault.txt`,
`properties_5r_posinv.txt`); no attack reads it, and `build_arms.py` and
`comparison/` do not cover GIFT-64 (with identical sets the attacks would run
identically).

**GIFT-64 under a nibble fault, 16 of 16 and 64 of 64** (paper Section 4.3, "Under a
nibble fault the kernel miner returns only balanced properties that DiFA already
reports"). The same bit-level search, run by `nibble_difa.py --cipher gift64 --mine`
under CBC for a nibble fault at each of the 16 nibbles, 5 rounds from `X_{R-7}`
(`X_21`) and 4 rounds from `X_{R-6}` (`X_22`), both ending at `X_26`, and compared by
`python3 milp/nibble_difa.py --cipher gift64` (seconds, no solver) with the kernel
miner's scans `GIFT64/Codes/kifa_property/5r_nibble_position_scan/` and
`4r_nibble_position_scan/`:

```
5R  X_21 -> X_26  DiFA 16 bits (bit 0 of every nibble), kernel 16, equal at 16/16 positions
4R  X_22 -> X_26  DiFA 64 bits,                         kernel 64, equal at 16/16 positions
PAPER SECTION 4.3 SENTENCE (...): REPRODUCED
```

"Equal" is checked as spaces: every proved bit lies in the kernel space and the kernel
space has the dimension of the proved bits, so the kernel miner's space is exactly
their span. At 5 rounds the kernel's 16 are single bits and the same 16 at every
position (`Results/gift64/nibble_compare.log`).

**BAKSHEESH 7R under a nibble fault, 0 and 0** (paper Section 4.4, "no 7-round
property exists under this fault"). `nibble_difa.py --cipher baksheesh --mine` runs
the search 7 rounds after a nibble fault at each of the 32 nibbles of `X_{R-8}`
(`X_27`), one round before the fault of the 7R nibble attack, and
`python3 milp/nibble_difa.py --cipher baksheesh` compares it with
`BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/`:

```
7R  X_27 -> X_34  DiFA 0 bits at every position; kernel {0} at every position, discovery rank 128
PAPER SECTION 4.4 SENTENCE (...): REPRODUCED
```

The kernel side is the stronger statement: at every position the 1,000 discovery rows
already have rank 128, so no mask of `X_34` of any weight sums to zero on all of them,
and since every row is a real fault structure no balanced property of any weight
exists there. The MILP side covers single bits only (`Results/bak/nibble7_compare.log`).

**DEFAULT, 64 / 0 / 0 and 32 / 0** (paper Section 4.1).  DiFA's method run on DEFAULT
by `mine_default/mine.py` under CBC (registry entry `default`, R = 28 rounds of the last
DEFAULT-LAYER), and DIFA-Rent's one-round extension built from it and compared with the
kernel miner by `python3 milp/mine_default/compare.py --check` (seconds, no solver):

```
nibble fault at nibble 0 of X_19:  after 6 / 7 / 8 rounds (X_25 / X_26 / X_27)
  DiFA (arm A)       64 / 0 / 0 balanced bits   (the 64 are the unit bits 4i and 4i+2 of X_25)
  DIFA-Rent (arm B)   - / 32 / 0                (extension of the 64 bits at 6R; nothing to extend at 7R)
  kernel miner       96 / 64 / 32               (default_property_check.txt)
byte fault at byte 0 of X_18:      after 7 / 8 / 9 rounds, the same numbers at the same states
```

Arm B at 7R is exactly the 32 masks of
`DEFAULT/Codes/difa_rent_property/7r_nibble_fault/properties_7r_nibble_fault.txt`
(`{P(4n+1), P(4n+2), P(4n+3)}` for every S-box `n`: the output component `e` is affine,
`y1+y2+y3 = x0 + c`, and `x0` is balanced at 6R; the other affine components need a
balanced `x1` or `x3`, which DiFA does not prove), and the byte fault gives the same 32
at 8R.  Containment in the kernel spaces is checked over the kernel files: arm A at
`X_25` is the 6r kifa file itself (64 unit bits, inside the measured 96-dimensional
space), arm B at `X_26` lies in the span of the 7r kifa file, which spans the measured
64-dimensional space, and both arms are empty at `X_27`, where the kernel space has
dimension 32.  Arm A is shipped in `DEFAULT/Codes/difa_property/9r_nibble_fault/`
(`properties_{6r,7r,8r}_nibble_fault.txt`) and `10r_byte_fault/`
(`properties_{7r,8r,9r}_byte_fault.txt`); the 7R/8R and 8R/9R files are empty lists
with an explanatory header, as for BAKSHEESH 7R.  No attack reads them, and
`build_arms.py` and `comparison/` do not cover DEFAULT.

**Arm A is empty at BAKSHEESH 7R** — that is the third line above, and it is a
measurement, not a packaging mistake. All 32 masks MILP proves balanced at 7
rounds are weight-3 (`lambda = 0x7`); not one single output bit of `X_34`
(`N^34` in the file headers) is
balanced. `BAKSHEESH/Codes/difa_property/7r_byte_fault/properties_7r_byte_fault.txt`
is therefore an empty property list with an explanatory header, and no
substitute set has been put in it. The 8-round attack cannot be built from DiFA.

### Validation

```
python3 milp/arms/validate_arms.py 10000
```

About 3 minutes, no solver, needs `cref/harness`. It brute-forces every row of
every shipped arm file against the artifact's own reference ciphers over 10000
random (key, plaintext) pairs, in two channels: post-P per-bit balance for the
weight-1 rows, and pre-P single-S-box mask balance for every row including the
weight-3 ones, which the per-bit channel cannot see. Position-invariant files
and the arm-B Stage-1 set are checked at all 16 fault positions. Expected:

```
ALL ARM FILES PASS: True
negative control REJECTED as required: True  (4 of 128 rows fail)
```

The negative control is `Results/arms/negative_control/properties_6r_byte_fault_PINV.txt`:
arm B's BAKSHEESH 6R byte set rebuilt with `P^-1` substituted for `P` in the
extension. It must **fail**, and it does, 4 of 128 rows. That is what makes the
15-of-15 pass meaningful. It is filed under `Results/` and not in any property
tree so that it can never be fed to an attack by accident.

---

## 6. `Results/`

Everything here is machine-generated and was produced by the scripts above.

| path | contents |
|---|---|
| `Results/bak/` | BAKSHEESH mined sets at depths 6 and 7, all 16 positions (`milp_r*_allpos.json`, `milp_r*_posinv.json`), the readable `milp_r*_allmasks.txt` dumps, the mined sets written in artifact property format under `milp_property/`, and eleven run logs; DiFA's bit-level search 7 rounds after a nibble fault at all 32 nibbles of `X_27` under CBC (`milp_difa_nibble7_bits.json`, written by `nibble_difa.py --mine`), its run log (`mine_nibble7.log`) and its comparison with the 7-round nibble-fault scan (`nibble7_compare.log`). |
| `Results/gift/` | GIFT-128 mined sets under Gurobi **and** under GLPK, the 200k-structure kernel-arm null space, the arm comparison and brute-force verdicts, 66 per-position property files, and seven logs. |
| `Results/arms/` | The BAKSHEESH 5R mining the arm-B construction rests on, the arm sizes/ranks/weights (`arms_summary.json`), the validation verdicts (`validate.json`), the negative control, and the build/validate/mine logs. |
| `Results/gift64/` | DiFA's bit-level search on GIFT-64 under CBC, depths 3, 4, 5 at all 8 byte positions (`milp_difa_bits.json`, written by `mine_gift64/mine.py`), its run log (`mine.log`), and the comparison with the kernel miner (`compare.log`, written by `mine_gift64/compare.py`); the same search under a nibble fault, 5R from `X_21` and 4R from `X_22` at all 16 nibble positions (`milp_difa_nibble_bits.json`, written by `nibble_difa.py --mine`), its run log (`mine_nibble.log`) and its comparison with the nibble-fault scans (`nibble_compare.log`). |
| `Results/default/` | DiFA's bit-level search on DEFAULT under CBC, nibble fault at depths 6, 7, 8 and byte fault at depths 7, 8, 9 (`milp_difa_bits.json`, written by `mine_default/mine.py`), its run log (`mine.log`), and the comparison of arms A and B with the kernel miner (`compare.log`, written by `mine_default/compare.py`). |
| `Results/validation/` | Reproductions of DiFA's and DIFA-Rent's own published tables (`val1_gift.json`, `val23_bak.json`, `val23.log`) and the CBC-versus-GLPK agreement log (`cc4.log`). `audit/` holds the independent re-implementation's verdicts. |

Several scripts regenerate their own shipped outputs in place rather than
writing somewhere new: `mine_bak/write_props.py` and `mine_gift/write_props.py`
rewrite the property files under `Results/*/milp_property/`, `mine_gift/analyze.py`
rewrites `compare.json`, `mine_gift/xcheck.py` rewrites `xcheck.json`, and
`mine_gift/kmine_run.py` rewrites `kernel_<trials>.json`,
`arms/validate_arms.py` rewrites `Results/arms/validate.json` and
`validate.log`, `mine_gift64/compare.py` rewrites `Results/gift64/compare.log`, `mine_default/compare.py` rewrites `Results/default/compare.log`, and `nibble_difa.py` (on the shipped dataset) rewrites `Results/gift64/nibble_compare.log` and `Results/bak/nibble7_compare.log`. That is deliberate: the
check is that the file is **byte-identical afterwards**. Re-mining is the
exception and never overwrites the shipped datasets (see section 4).

`Results/bak/milp_property/` is evidence, not attack input: it is the MILP side
of the set-identity check in `mine_bak/setdiff.py`. The files the attacks load
live under `<cipher>/Codes/<method>_property/`, and there is deliberately no
second copy of them here.

---

## 7. Validation against prior work, and the independent audit

| command | what it reproduces | notes |
|---|---|---|
| `python3 milp/val1_gift.py` | the DiFA paper's own Table 3 and Appendix A for GIFT-128 (4R: 128 balanced bits; 5R: 80, in the two sets A and B) | 8192 solves; not timed |
| `python3 milp/val23_bak.py` | DIFA-Rent's own BAKSHEESH results | not timed |
| `python3 milp/final.py`, `experiment.py` | The summary tables over both ciphers; `experiment.py` reads the two JSONs the two scripts above write | not timed |
| `python3 milp/crosscheck.py`, `python3 milp/cc4.py` | SizeReduce monotonicity, unreduced trail table, and the CBC-versus-GLPK agreement in `Results/validation/cc4.log` | these two compare the solvers, so they need **both** `glpsol` and CBC |

These take no `--solver` flag; they follow `KIFA_SOLVER` (default `glpk`), except
`crosscheck.py` and `cc4.py`, whose whole purpose is to run both solvers.

`audit/` is a **second, independent** implementation of the same model, written
without importing `dp_core.py` or `dp_milp.py`: its own ANF and Algorithm-2
tables, its own no-good cut encoding, its own solver calls. Because it shares
no code with the primary model it also does not share the solver hook:
`audit/audit_dp.py` calls `glpsol` directly and is **GLPK-only**, so
`KIFA_SOLVER=cbc` does not apply to anything under `audit/`. It exists to audit
the primary model rather than to be used for mining. `audit/mutate.py`
deliberately breaks the model in several ways and confirms the agreement with
DiFA's published set disappears, which is what shows the audit can detect an
injected error rather than agreeing by construction. Its verdicts are in
`Results/validation/audit/`.
The other scripts in `audit/` (`equiv.py`, `equiv5.py`: reduced vs unreduced S-box
table; `bytechk.py`, `bytecmp.py`, `bytew2.py`: byte-width wiring checks; `mybak.py`,
`prop48.py`: BAKSHEESH checks; `mysweep.py`: GIFT-128 sweeps to `my_gift_r{4,5,6}.json`;
`xchk.py`: PRESENT/RECTANGLE tables cross-checked against `selftest.py`) are the
audit's intermediate checks, not run for this version; `my_` marks this
re-implementation's own results.

---

## 8. What is not in this directory, and why

* **No copies of the artifact's own files.** The working trees the results were
  produced in carried ten renamed copies of the property files, a copy of the
  GIFT-128 kernel scan, and
  extra copies of the reference ciphers. All were verified byte-identical to the
  artifact's originals by md5 and then dropped; `props.py`, `harness.c`,
  `kmine.c`, `analyze.py` and `write_props.py` read the real files instead.
* **One copy of each shared module.** `dp_core.py`, `dp_milp.py` and `props.py`
  existed in four separate working trees and `gsolve.py` in two, byte-identical
  in every case. A single canonical copy of each lives at the top of `milp/` and
  every subdirectory imports it.
* **No compiled binaries.** `harness`, `kmine` and `loadtest` are build products;
  `make -C milp tools` produces them and `.gitignore` keeps them out.
* **No superseded runs.** Earlier runs of the mining and of the arm
  construction are not included. The arm-B construction in particular was
  rebuilt for this version after the BAKSHEESH 5R depth was actually mined; the
  earlier version assumed all 32 linear-structure extensions were available
  rather than measuring it. The two turn out to be set-identical, but what
  ships here rests on the measurement, which is `Results/arms/milp_r5_allpos.json`
  (480 of 480 masks balanced at every one of the 16 fault positions).
* **No solver licence material of any kind.**

---

## 9. Reproduction sequence

```
make -C milp selftest                       # gate
make -C milp tools                          # harness, kmine, loadtest
python3 milp/props.py                       # the shipped property counts
python3 milp/mine_bak/setdiff.py            # MILP == kernel, BAKSHEESH
python3 milp/mine_gift/analyze.py           # MILP == kernel, GIFT-128, 32 settings
python3 milp/arms/build_arms.py --check     # the three arms, rebuilt and diffed
python3 milp/mine_gift64/compare.py --check # DiFA == kernel, GIFT-64, arm A rebuilt and diffed
python3 milp/mine_default/compare.py --check # DiFA / DIFA-Rent vs kernel, DEFAULT, arms A and B rebuilt and diffed
python3 milp/nibble_difa.py --cipher gift64    # DiFA == kernel under a nibble fault, GIFT-64 5R and 4R, 16 positions
python3 milp/nibble_difa.py --cipher baksheesh # no 7R property under a nibble fault, BAKSHEESH, 32 positions
python3 milp/arms/validate_arms.py 10000    # every shipped row, brute-forced
```

Under ten minutes end to end, and no MILP solver is needed for any of it. Add
`--solver cbc` (or `glpk`) only when re-running the mining itself.
