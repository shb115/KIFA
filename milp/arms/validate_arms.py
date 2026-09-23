#!/usr/bin/env python3
"""
Brute-force validation of every mask in every shipped arm property file, plus
the P-versus-P-inverse negative control, using milp/cref/harness (which compiles
the artifact's own baksheesh_ref.c / gift128_ref.c by relative #include).

The files checked are the ones the attack binaries actually load, under
<cipher>/Codes/{difa,difa_rent,kifa}_property/ -- not a private copy.

Two channels per file:
  (1) POST-P frame ('post'): 'alive' = post-P single bits balanced in every trial.
      Every weight-1 row must appear there.
  (2) PRE-P frame: MASKS = single-S-box masks (nb, lambda) balanced in every trial.
      Every row is mapped back with P^-1, must land inside ONE nibble, and the
      resulting (nb, lambda) must appear there.  This is the channel that covers
      the weight-3 LS rows, which channel (1) cannot see.
"""
import json, os, re, subprocess, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
from dp_core import P128, P128_INV

CREF    = os.path.join(MILP, "cref")
HARNESS = os.environ.get("HARNESS", os.path.join(CREF, "harness"))
OUT     = os.path.join(MILP, "Results", "arms")
TRIALS  = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
SEED    = int(sys.argv[2]) if len(sys.argv) > 2 else 424242

#: arm label -> the shipped property directory it names, per cipher
ARM_DIR = {
    ("A-DiFA", "BAKSHEESH"):      "BAKSHEESH/Codes/difa_property/7r_byte_fault",
    ("B-DIFA-Rent", "BAKSHEESH"): "BAKSHEESH/Codes/difa_rent_property/7r_byte_fault",
    ("C-kernel", "BAKSHEESH"):    "BAKSHEESH/Codes/kifa_property/7r_byte_fault",
    ("A-DiFA", "GIFT128"):        "GIFT128/Codes/difa_property/6r_byte_fault",
    ("B-DIFA-Rent", "GIFT128"):   "GIFT128/Codes/difa_rent_property/6r_byte_fault",
    ("C-kernel", "GIFT128"):      "GIFT128/Codes/kifa_property/6r_byte_fault",
}


def arm_file(arm, cipher, name):
    """Path of one shipped arm property file, relative to the artifact root.

    Kept in forward-slash form so the transcript reads the same on any platform.
    """
    return ARM_DIR[(arm, cipher)] + "/" + name

log = []
def P(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    log.append(s)

def run(ciph, fstate, nr, pos, trials, seed, post):
    cmd = [HARNESS, ciph, str(fstate), str(nr), "byte", str(pos), str(trials), str(seed)]
    if post: cmd.append("post")
    r = subprocess.run(cmd, cwd=CREF, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.strip().split("\n")
    head = lines[0].split(":")
    alive = set(int(x) for x in head[1].split()) if head[1].strip() else set()
    mtok = lines[1][len("MASKS:"):].split()
    masks = set(tuple(int(y) for y in t.split(",")) for t in mtok)
    return alive, masks

def parse_props(fn):
    out = []
    for line in open(fn):
        m = re.search(r"support=\[([^\]]*)\]", line)
        if m:
            out.append(sorted(int(x) for x in m.group(1).replace(" ", "").split(",") if x))
    return out

def pre_mask_of(post_support):
    pre = sorted(P128_INV[b] for b in post_support)
    nbs = {b // 4 for b in pre}
    if len(nbs) != 1: return None
    nb = nbs.pop()
    lam = 0
    for b in pre: lam |= 1 << (b % 4)
    return (nb, lam)

cache = {}
def cached(ciph, fs, nr, pos, post):
    k = (ciph, fs, nr, pos, post)
    if k not in cache:
        cache[k] = run(ciph, fs, nr, pos, TRIALS, SEED + pos, post)
    return cache[k]

ALL16 = list(range(16))
CASES = []
for arm in ("A-DiFA", "B-DIFA-Rent", "C-kernel"):
    CASES += [
      (arm_file(arm, "BAKSHEESH", "properties_7r_byte_fault.txt"), "bak", 27, 7, [0]),
      (arm_file(arm, "BAKSHEESH", "properties_7r_byte_fault.txt"), "bak", 27, 7, ALL16),
      (arm_file(arm, "BAKSHEESH", "properties_6r_byte_fault.txt"), "bak", 27, 6, [0]),
      (arm_file(arm, "BAKSHEESH", "properties_6r_posinv.txt"),     "bak", 27, 6, ALL16),
      (arm_file(arm, "GIFT128",   "properties_6r_byte_fault.txt"), "gift", 32, 6, [0]),
      (arm_file(arm, "GIFT128",   "properties_5r_byte_fault.txt"), "gift", 32, 5, [0]),
    ]

def check(rel, ciph, fs, nr, positions, quiet=False):
    fn = os.path.join(ROOT, rel)
    props = parse_props(fn)
    tag = rel + ("  [all 16 pos]" if len(positions) > 1 else "  [byte 0]")
    if not props:
        if not quiet: P("%-72s EMPTY SET - nothing to validate (arm cannot supply this stage)" % tag)
        return True, 0, 0
    bad1 = []
    if all(len(p) == 1 for p in props):
        inter = None
        for pos in positions:
            alive, _ = cached(ciph, fs, nr, pos, True)
            inter = alive if inter is None else (inter & alive)
        bad1 = [p for p in props if p[0] not in inter]
        ch1 = "post-P alive: %d bits survive %dx%d trials; all %d shipped bits present: %s" % (
            len(inter), TRIALS, len(positions), len(props), not bad1)
    else:
        ch1 = "post-P alive channel N/A (weights %s)" % dict(sorted(Counter(len(p) for p in props).items()))
    inter2 = None
    for pos in positions:
        _, masks = cached(ciph, fs, nr, pos, False)
        inter2 = masks if inter2 is None else (inter2 & masks)
    bad2, unmapped = [], []
    for p in props:
        nl = pre_mask_of(p)
        if nl is None: unmapped.append(p)
        elif nl not in inter2: bad2.append((p, nl))
    ch2 = "pre-P MASKS: %d of 480 survive; all %d rows map into one nibble: %s; all present: %s" % (
        len(inter2), len(props), not unmapped, not bad2)
    ok = not bad1 and not bad2 and not unmapped
    nfail = len(bad1) + len(bad2) + len(unmapped)
    if not quiet:
        P("%-72s n=%3d  %s" % (tag, len(props), "PASS" if ok else "*** FAIL (%d rows) ***" % nfail))
        P("    " + ch1)
        P("    " + ch2)
        if bad1: P("    NOT BALANCED (post-P): %s" % bad1)
        if bad2: P("    NOT BALANCED (pre-P) : %s" % bad2[:8] + (" ..." if len(bad2) > 8 else ""))
        if unmapped: P("    NOT A SINGLE-S-BOX MASK: %s" % unmapped[:8])
    return ok, len(props), nfail

P("=" * 100)
P("STEP 4 -- BRUTE-FORCE VALIDATION against the artifact reference C code")
P("harness=%s  trials=%d  seed base=%d"
  % (os.path.relpath(HARNESS, ROOT), TRIALS, SEED))
P("=" * 100)
results, allok = [], True
for rel, ciph, fs, nr, pos in CASES:
    ok, n, nf = check(rel, ciph, fs, nr, pos)
    allok &= ok
    results.append(dict(file=rel, n=n, positions=len(pos), ok=ok, failures=nf))
P("")
P("ALL ARM FILES PASS: %s" % allok)
P("")

P("=" * 100)
P("NEGATIVE CONTROL -- P versus P^-1")
P("=" * 100)
P("Arm B's BAKSHEESH 6R byte set rebuilt with P^-1 substituted for P in the LS extension.")
P("The 124 weight-1 rows are untouched, so only the 2 weight-3 rows can move; if the")
P("coordinate frame is real, brute force must reject them.")
ok, n, nf = check("milp/Results/arms/negative_control/"
                  "properties_6r_byte_fault_PINV.txt", "bak", 27, 6, [0])
neg_ok = (not ok)
P("")
P("negative control REJECTED as required: %s  (%d of %d rows fail)" % (neg_ok, nf, n))
if not neg_ok:
    P("*** the negative control PASSED -- the validation is blind to the coordinate frame ***")
P("")

P("brute-force reference picture (trials=%d, byte 0):" % TRIALS)
for ciph, fs, nr in (("bak", 27, 5), ("bak", 27, 6), ("bak", 27, 7), ("gift", 32, 5), ("gift", 32, 6)):
    alive, _ = cached(ciph, fs, nr, 0, True)
    _, pre = cached(ciph, fs, nr, 0, False)
    P("  %-4s %dR byte0 : %3d of 128 post-P single bits balanced, %3d of 480 pre-P single-S-box masks balanced"
      % (ciph, nr, len(alive), len(pre)))
P("")
P("BAKSHEESH 5R byte, all 16 positions (the Step-1 cross-check):")
for pos in ALL16:
    alive, _ = cached("bak", 27, 5, pos, True)
    _, pre = cached("bak", 27, 5, pos, False)
    P("  byte %2d : %3d of 128 post-P bits, %3d of 480 pre-P masks   [MILP said 128 / 480]" % (pos, len(alive), len(pre)))

os.makedirs(OUT, exist_ok=True)
open(os.path.join(OUT, "validate.log"), "w").write("\n".join(log) + "\n")
json.dump(dict(arms=results, all_pass=allok, negative_control_rejected=neg_ok),
          open(os.path.join(OUT, "validate.json"), "w"), indent=1)
sys.exit(0 if (allok and neg_ok) else 1)
