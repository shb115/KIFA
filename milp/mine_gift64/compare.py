#!/usr/bin/env python3
"""
GIFT-64 arm A (DiFA's method) versus the kernel miner, and the arm-A property files.

Reads milp/Results/gift64/milp_difa_bits.json (written by mine.py: the bits DiFA's
bit-level division-property search proves balanced at depths 3, 4, 5 after a byte fault
at each of the 8 bytes of X_{R-7} = X_21) and compares them, all in the POST-P frame
(bit j of X_{21+r}), with what the artifact ships for the two 7R byte attacks:

  GIFT64/Codes/kifa_property/5r_byte_fault/properties_5r_byte_fault.txt  X_{R-2} = X_26, byte 0
  GIFT64/Codes/kifa_property/5r_byte_fault/properties_5r_posinv.txt      X_26, every byte position
  GIFT64/Codes/kifa_property/5r_byte_fault/properties_4r_byte_fault.txt  X_{R-3} = X_25
  GIFT64/Codes/kifa_property/5r_byte_fault/properties_3r_byte_fault.txt  X_{R-4} = X_24
  GIFT64/Codes/kifa_property/5r_byte_position_scan/byteNN/                the kernel miner at X_26,
                                                                          byte position NN (PRE-P
                                                                          masks, mapped by P64)

and writes arm A in the artifact's property-file format (the format of
<cipher>/Codes/difa_property/): to milp/Results/gift64/rebuilt/ by default (git-ignored),
or to --out.  With --check it then diffs the property data against the shipped arm-A files
GIFT64/Codes/difa_property/7r_byte_fault/.  The comparison is printed and written to
milp/Results/gift64/compare.log.  Seconds, no solver.
"""
import argparse
import csv
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
RES = os.path.join(MILP, "Results", "gift64")
if MILP not in sys.path:
    sys.path.insert(0, MILP)
from dp_core import P64                            # noqa: E402

KP = "GIFT64/Codes/kifa_property/5r_byte_fault"
SCAN = "GIFT64/Codes/kifa_property/5r_byte_position_scan"
SHIPPED = "GIFT64/Codes/difa_property/7r_byte_fault"
DATA = "milp/Results/gift64/milp_difa_bits.json"
TOKEN = "support" + "=["

log = []


def P(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    log.append(s)


def rel(p):
    return os.path.relpath(p, ROOT).replace(os.sep, "/")


def parse_props(fn):
    out = []
    for line in open(fn, encoding="utf-8"):
        m = re.search(r"support=\[([^\]]*)\]", line)
        if m:
            out.append(sorted(int(x) for x in m.group(1).replace(" ", "").split(",") if x))
    return out


def unit_bits(props, fn):
    assert all(len(p) == 1 for p in props), "%s: not all single bits" % fn
    return sorted(p[0] for p in props)


def scan_bits(pos):
    """kernel-miner masks at X_26 for byte position pos, PRE-P -> POST-P by P64"""
    fn = os.path.join(ROOT, SCAN, "byte%02d" % pos, "kernel_basis_masks.csv")
    rows = list(csv.DictReader(open(fn, encoding="utf-8")))
    sups = [[int(x) for x in r["support_full_64"].split()] for r in rows]
    assert all(len(s) == 1 for s in sups), fn
    return sorted(P64[s[0]] for s in sups)


def fmt(bits):
    return "[" + ", ".join(str(b) for b in bits) + "]"


def write_file(path, header, bits):
    for h in header:
        assert TOKEN not in h, "header would be mis-parsed as a property: " + h
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        for h in header:
            f.write(("# " + h).rstrip() + "\n")
        f.write("\n")
        for i, b in enumerate(bits):
            f.write("[Prop %d] weight=1\n" % i)
            f.write("    %s%d]\n" % (TOKEN, b))
    got = sum(1 for line in open(path) if TOKEN in line)
    assert got == len(bits), "%s: loader would see %d, not %d" % (path, got, len(bits))
    return path


COMMON = ["",
          "Supports are POST-P bit indices, i.e. bit j of the state named above, the",
          "coordinate of the kernel-miner file of the same name under",
          "GIFT64/Codes/kifa_property/5r_byte_fault/.  Every row is a single bit the MILP",
          "proved balanced (bit-level two-subset division property, the search DiFA runs;",
          "sound, so each row holds for every key).  Loader contract: the GIFT-64 attacks'",
          "load_props, MAX_PROPS = 256, one support line per property.  No attack reads this",
          "file; no comment line in this header contains the loader's token."]


def main(out):
    d = json.load(open(os.path.join(ROOT, DATA), encoding="utf-8"))
    bits = {(v["rounds"], v["pos"]): v["post"] for k, v in d.items() if not k.startswith("_")}
    solvers = sorted(set(v["solver"] for k, v in d.items() if not k.startswith("_")))
    assert sorted(bits) == [(r, p) for r in (3, 4, 5) for p in range(8)], "need depths 3-5 x 8 positions"

    kf = {name: os.path.join(ROOT, KP, "properties_%s.txt" % name)
          for name in ("5r_byte_fault", "5r_posinv", "4r_byte_fault", "3r_byte_fault")}
    kern = {name: unit_bits(parse_props(fn), fn) for name, fn in kf.items()}
    scan = {p: scan_bits(p) for p in range(8)}
    state = {5: "X_{R-2} = X_26", 4: "X_{R-3} = X_25", 3: "X_{R-4} = X_24"}

    P("=" * 96)
    P("GIFT-64 -- DiFA's method (bit-level division-property MILP) vs the kernel miner")
    P("byte fault at X_{R-7} = X_21, R = 28; POST-P bit indices; data %s (solver %s)" % (DATA, ", ".join(solvers)))
    P("=" * 96)
    frame = scan[0] == kern["5r_byte_fault"]
    P("frame check: P64(kernel scan byte00, PRE-P) == %s/properties_5r_byte_fault.txt: %s" % (KP, frame))
    assert frame
    P("")
    P("per depth and byte position: DiFA bits, kernel bits, found = DiFA & kernel,")
    P("extra = DiFA bits outside the kernel set, missed = kernel bits DiFA does not prove")
    P("  depth  state            pos  DiFA  kernel  found  extra  missed  kernel source")
    ok = True
    for r in (5, 4, 3):
        for p in range(8):
            if r == 5:
                kb, src = scan[p], "%s/byte%02d" % (SCAN.split("/")[-1], p)
            else:
                kb, src = kern["%dr_byte_fault" % r], "properties_%dr_byte_fault.txt (every bit)" % r
            db = set(bits[(r, p)])
            found, extra, missed = db & set(kb), sorted(db - set(kb)), sorted(set(kb) - db)
            ok &= not extra
            P("  %dR     %-15s  %3d  %4d  %6d  %5d  %5d  %6d  %s"
              % (r, state[r], p, len(db), len(kb), len(found), len(extra), len(missed), src))
            if extra:
                P("         EXTRA (a frame or model bug: MILP is sound): %s" % fmt(extra))
            if missed:
                P("         missed: %s" % fmt(missed))
    inter = sorted(set.intersection(*(set(bits[(5, p)]) for p in range(8))))
    P("")
    P("5R at byte 0     : DiFA %d bits, kernel file %d; identical: %s"
      % (len(bits[(5, 0)]), len(kern["5r_byte_fault"]), bits[(5, 0)] == kern["5r_byte_fault"]))
    P("  %s" % fmt(bits[(5, 0)]))
    P("5R every position: DiFA %d bits (intersection over the 8 positions), kernel posinv file %d; identical: %s"
      % (len(inter), len(kern["5r_posinv"]), inter == kern["5r_posinv"]))
    P("  %s" % fmt(inter))
    for r in (4, 3):
        allp = all(bits[(r, p)] == list(range(64)) for p in range(8))
        P("%dR (%s): DiFA proves all 64 bits at every byte position: %s; kernel file lists all 64: %s"
          % (r, state[r], allp, kern["%dr_byte_fault" % r] == list(range(64))))
    same = (all(sorted(bits[(5, p)]) == scan[p] for p in range(8))
            and all(bits[(r, p)] == kern["%dr_byte_fault" % r] for r in (4, 3) for p in range(8)))
    P("")
    P("DiFA's method finds exactly the kernel miner's balanced bits at every depth and position: %s" % same)
    P("")

    w = []
    w.append(write_file(os.path.join(out, "properties_5r_byte_fault.txt"), [
        "ARM A (DiFA, ACNS 2023) -- GIFT-64 5R, byte fault at X_21 = X_{R-7}, byte 0.  PHASE 1,",
        "applied at X_26 = X_{R-2}.",
        "Balanced single bits from %s key r5_b0." % DATA,
        "Count %d = rank %d, all weight 1." % (len(bits[(5, 0)]), len(bits[(5, 0)])),
        "Same set as the kernel-miner file %s/properties_5r_byte_fault.txt: %s."
        % (KP, "yes" if bits[(5, 0)] == kern["5r_byte_fault"] else "NO"),
    ] + COMMON, bits[(5, 0)]))
    w.append(write_file(os.path.join(out, "properties_5r_posinv.txt"), [
        "ARM A (DiFA, ACNS 2023) -- GIFT-64 5R, byte fault at X_21 = X_{R-7}, POSITION-INVARIANT.",
        "PHASE 1 of the random-position attack, applied at X_26 = X_{R-2}.",
        "Single bits proved balanced for EVERY one of the 8 fault byte positions (intersection",
        "of keys r5_b0 .. r5_b7 of %s)." % DATA,
        "Count %d = rank %d, all weight 1." % (len(inter), len(inter)),
        "Same set as the kernel-miner file %s/properties_5r_posinv.txt: %s."
        % (KP, "yes" if inter == kern["5r_posinv"] else "NO"),
    ] + COMMON, inter))
    for r in (4, 3):
        b = bits[(r, 0)]
        allp = all(bits[(r, p)] == b for p in range(8))
        w.append(write_file(os.path.join(out, "properties_%dr_byte_fault.txt" % r), [
            "ARM A (DiFA, ACNS 2023) -- GIFT-64 %dR, byte fault at X_21 = X_{R-7}, byte 0.  PHASE 2," % r,
            "applied at %s." % {4: "X_25 = X_{R-3}", 3: "X_24 = X_{R-4}"}[r],
            "Balanced single bits from %s key r%d_b0; the same %d bits at every" % (DATA, r, len(b)),
            "byte position (keys r%d_b0 .. r%d_b7): %s." % (r, r, "yes" if allp else "NO"),
            "Count %d = rank %d, all weight 1." % (len(b), len(b)),
            "Same set as the kernel-miner file %s/properties_%dr_byte_fault.txt: %s."
            % (KP, r, "yes" if b == kern["%dr_byte_fault" % r] else "NO"),
        ] + COMMON, b))
    P("arm-A files written (%d):" % len(w))
    for p in w:
        P("  " + rel(p))
    open(os.path.join(RES, "compare.log"), "w", newline="\n").write("\n".join(log) + "\n")
    print("log -> %s" % rel(os.path.join(RES, "compare.log")))
    return ok


def check(out):
    print("")
    print("CHECK -- rebuilt arm A vs %s" % SHIPPED)
    good = True
    for fn in sorted(os.listdir(out)):
        a, b = os.path.join(out, fn), os.path.join(ROOT, SHIPPED, fn)
        if not os.path.exists(b):
            print("  %-40s no shipped counterpart" % fn); good = False; continue
        same = sorted(parse_props(a)) == sorted(parse_props(b))
        text = open(a, "rb").read() == open(b, "rb").read()
        good &= same
        print("  %-40s data identical: %-5s  byte-identical: %s" % (fn, same, text))
    print("REBUILD REPRODUCES THE SHIPPED GIFT-64 ARM-A FILES: %s" % good)
    return good


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--out", default=os.path.join(RES, "rebuilt"),
                    help="where to write the arm-A files (default milp/Results/gift64/rebuilt)")
    ap.add_argument("--check", action="store_true",
                    help="after writing, diff against the shipped arm-A files")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    ok = main(out)
    if a.check:
        ok = check(out) and ok
    sys.exit(0 if ok else 1)
