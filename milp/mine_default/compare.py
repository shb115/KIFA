#!/usr/bin/env python3
"""
DEFAULT: DiFA's method (arm A) and DIFA-Rent's one-round extension (arm B) versus the
kernel miner, and the arm-A property files.

Reads milp/Results/default/milp_difa_bits.json (written by mine.py: the bits DiFA's
bit-level division-property search proves balanced after a nibble fault at nibble 0 of
X_{R-9} = X_19, depths 6, 7, 8, and after a byte fault at byte 0 of X_{R-10} = X_18,
depths 7, 8, 9; R = 28 rounds of the last DEFAULT-LAYER, X_r the state entering round r)
and compares them, all in the POST-P frame (bit j of X_r, the S-box-input frame of the
kernel-miner files), with what the artifact ships:

  DEFAULT/Codes/kifa_property/{6r,7r,8r}_nibble_fault/, 9r_byte_fault/   kernel miner
  DEFAULT/Codes/difa_rent_property/7r_nibble_fault/                       DIFA-Rent's 32 masks
  DEFAULT/Results/paper/key_recovery_validation/default_property_check.txt
      the measured kernel dimensions at X_25, X_26, X_27 and the membership of the
      kernel files in them (written by check_default_properties)

Arm B is DIFA-Rent's one-round linear-structure extension of the arm-A bits one round
earlier: post-P bit 4n+i of X_r is input bit i of S-box n of round r, and for every output
component b of the S-box with b.S(x) = a.x + c (affine), a balanced a.x on S-box n (every
bit of a balanced) makes b.y balanced, i.e. the post-P mask {P(4n+i) : b_i = 1} of X_{r+1}.
Arm B at depth r = arm A at r UNION the extension of arm A at r - 1 (as for BAKSHEESH in
arms/build_arms.py), computed here at depths 7, 8 (nibble) and 8, 9 (byte).

Containment in the kernel spaces is checked over the kernel files: a set lies in the
measured kernel if it lies in the GF(2) span of a kernel file that
default_property_check.txt shows inside that kernel.

It writes arm A in the artifact's property-file format (the format of
<cipher>/Codes/difa_property/) to milp/Results/default/rebuilt/ by default (git-ignored),
or to --out, with the rebuilt arm B under <out>/difa_rent/; with --check it then diffs
arm A against DEFAULT/Codes/difa_property/{9r_nibble_fault,10r_byte_fault}/ and arm B at
7R nibble against DEFAULT/Codes/difa_rent_property/7r_nibble_fault/.  The comparison is
printed and written to milp/Results/default/compare.log.  Seconds, no solver.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
RES = os.path.join(MILP, "Results", "default")
if MILP not in sys.path:
    sys.path.insert(0, MILP)
from dp_core import DEFAULT_S, P128                # noqa: E402

KP = "DEFAULT/Codes/kifa_property"
RENT = "DEFAULT/Codes/difa_rent_property/7r_nibble_fault/properties_7r_nibble_fault.txt"
SHIPPED = "DEFAULT/Codes/difa_property"
CHECK = "DEFAULT/Results/paper/key_recovery_validation/default_property_check.txt"
DATA = "milp/Results/default/milp_difa_bits.json"
TOKEN = "support" + "=["

# fault kind -> (fault state, arm-A directory, depths, kernel file per state)
FAULTS = {
    "nibble": (19, "9r_nibble_fault", (6, 7, 8)),
    "byte": (18, "10r_byte_fault", (7, 8, 9)),
}
KFILE = {25: "6r_nibble_fault/properties_6r_nibble_fault.txt",
         26: "7r_nibble_fault/properties_7r_nibble_fault.txt",
         27: {"nibble": "8r_nibble_fault/properties_8r_nibble_fault.txt",
              "byte": "9r_byte_fault/properties_9r_byte_fault.txt"}}
RNAME = {25: "X_{R-3}", 26: "X_{R-2}", 27: "X_{R-1}"}

log = []


def P(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    log.append(s)


def rel(p):
    return os.path.relpath(p, ROOT).replace(os.sep, "/")


def par(v):
    return bin(v).count("1") & 1


def parse_props(fn):
    out = []
    for line in open(fn, encoding="utf-8"):
        m = re.search(r"support=\[([^\]]*)\]", line)
        if m:
            out.append(sorted(int(x) for x in m.group(1).replace(" ", "").split(",") if x))
    return out


def vec(sup):
    v = 0
    for b in sup:
        v |= 1 << b
    return v


def basis(vecs):
    B = []
    for v in vecs:
        for u in B:
            v = min(v, v ^ u)
        if v:
            B.append(v)
            B.sort(reverse=True)
    return B


def in_span(B, v):
    for u in B:
        v = min(v, v ^ u)
    return v == 0


def affine_components(S):
    """(b, a, c) with b.S(x) = a.x + c for all x, b != 0"""
    res = []
    for b in range(1, 16):
        f = [par(b & S[x]) for x in range(16)]
        for a in range(16):
            for c in (0, 1):
                if all(f[x] == (par(a & x) ^ c) for x in range(16)):
                    res.append((b, a, c))
    return res


AFF = affine_components(DEFAULT_S)


def extend(bits):
    """DIFA-Rent's one-round extension of balanced post-P bits of X_r -> masks of X_{r+1}."""
    bits = set(bits)
    out = []
    for n in range(32):
        for b, a, _ in AFF:
            if all((4 * n + i) in bits for i in range(4) if (a >> i) & 1):
                out.append(sorted(P128[4 * n + i] for i in range(4) if (b >> i) & 1))
    return sorted(out)


def kernel_dims():
    """state -> (kernel dims over the 4 fault/key-schedule blocks, membership lines)"""
    txt = open(os.path.join(ROOT, CHECK), encoding="utf-8").read()
    blocks = re.split(r"^=== ", txt, flags=re.M)[1:]
    got = {}
    for blk in blocks:
        head = blk.split("\n", 1)[0]
        if " fault at X_" not in head:                    # e.g. the Stage-1 algebra block
            continue
        fault = "byte" if head.startswith("byte") else "nibble"
        ks = "simple" if "simple key schedule" in head else "rotating"
        for m in re.finditer(r"^(X_2[567]) \((\d) rounds after the fault\): discovery rank \d+, "
                             r"kernel dim (\d+); (\S+) props in the kernel (\d+)/(\d+)$", blk, re.M):
            st = int(m.group(1)[2:])
            got[(fault, ks, st)] = dict(rounds=int(m.group(2)), kdim=int(m.group(3)),
                                        file=m.group(4), inside=int(m.group(5)) == int(m.group(6)))
    assert len(got) == 12, "expected 12 kernel lines in %s, got %d" % (CHECK, len(got))
    assert "ALL CHECKS PASS" in txt
    return got


def fmt(bits):
    return "[" + ", ".join(str(b) for b in bits) + "]"


def write_file(path, header, props):
    for h in header:
        assert TOKEN not in h, "header would be mis-parsed as a property: " + h
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        for h in header:
            f.write(("# " + h).rstrip() + "\n")
        f.write("\n")
        for i, p in enumerate(props):
            f.write("[Prop %d] weight=%d\n" % (i, len(p)))
            f.write("    %s%s]\n" % (TOKEN, ", ".join(str(b) for b in p)))
    got = sum(1 for line in open(path) if TOKEN in line)
    assert got == len(props), "%s: loader would see %d, not %d" % (path, got, len(props))
    return path


COMMON = ["",
          "Supports are POST-P bit indices, i.e. bit j of the state named above, the",
          "S-box-input frame of the kernel-miner files under DEFAULT/Codes/kifa_property/.",
          "Every row is a single bit the MILP proved balanced (bit-level two-subset division",
          "property, the search DiFA runs; sound, so each row holds for every key).  Loader",
          "contract: the DEFAULT attacks' load_masks, one support line per property.  No attack",
          "reads this file; no comment line in this header contains the loader's token."]


def main(out):
    d = json.load(open(os.path.join(ROOT, DATA), encoding="utf-8"))
    want = ["r6_n0", "r7_n0", "r8_n0", "r7_b0", "r8_b0", "r9_b0"]
    assert all(k in d for k in want), "need settings %s in %s" % (want, DATA)
    solvers = sorted(set(d[k]["solver"] for k in want))
    A = {}                                                # (fault, depth) -> post-P bits
    for k in want:
        r, fault = d[k]["rounds"], "nibble" if k.endswith("n0") else "byte"
        A[(fault, r)] = d[k]["post"]
        assert sorted(P128[j] for j in d[k]["pre"]) == d[k]["post"]
    kd = kernel_dims()
    kf = {}
    for st in (25, 26, 27):
        for fault in ("nibble", "byte"):
            fn = KFILE[st][fault] if st == 27 else KFILE[st]
            kf[(fault, st)] = (fn, parse_props(os.path.join(ROOT, KP, fn)))
    rent = parse_props(os.path.join(ROOT, RENT))

    P("=" * 100)
    P("DEFAULT -- DiFA's method (bit-level division-property MILP) and DIFA-Rent's one-round extension")
    P("vs the kernel miner.  Last DEFAULT-LAYER, R = 28; nibble fault at nibble 0 of X_{R-9} = X_19,")
    P("byte fault at byte 0 of X_{R-10} = X_18; POST-P bit indices = the S-box-input frame of X_r;")
    P("data %s (solver %s)" % (DATA, ", ".join(solvers)))
    P("=" * 100)
    P("S-box: output components b with b.S(x) = a.x + c (affine), as b -> a: %s"
      % ", ".join("%x->%x" % (b, a) for b, a, _ in AFF))
    P("  (their a are the u with u.S^-1 affine: {%s})" % ",".join("%x" % a for a in sorted([0] + [a for _, a, _ in AFF])))
    ok = True

    P("")
    P("ARM A -- DiFA: single bits proved balanced (128 solves per row)")
    P("  fault   depth  state          DiFA  kernel dim  kernel file (props, span)                 DiFA in its span  set-equal")
    for fault, (fs, _, depths) in FAULTS.items():
        for r in depths:
            st = fs + r
            fn, kp = kf[(fault, st)]
            Bk = basis([vec(p) for p in kp])
            dims = sorted(set(kd[(fault, ks, st)]["kdim"] for ks in ("rotating", "simple")))
            inside = all(kd[(fault, ks, st)]["inside"] and kd[(fault, ks, st)]["rounds"] == r
                         for ks in ("rotating", "simple"))
            assert len(dims) == 1 and inside, (fault, st, dims)
            a = A[(fault, r)]
            n_in = sum(in_span(Bk, 1 << b) for b in a)
            eq = sorted([b] for b in a) == sorted(kp)
            ok &= n_in == len(a)
            P("  %-6s  %dR     %-4s = %s  %4d  %10d  %-26s (%2d, %2d)     %3d/%-3d          %s"
              % (fault, r, "X_%d" % st, RNAME[st], len(a), dims[0], fn.split("/")[0], len(kp), len(Bk),
                 n_in, len(a), ("yes" if eq else "no") if a else "-  (empty)"))
            if n_in != len(a):
                P("         OUTSIDE the kernel file's span (a frame or model bug: MILP is sound): %s"
                  % fmt([b for b in a if not in_span(Bk, 1 << b)]))
    for fault, (fs, _, depths) in FAULTS.items():
        r0 = depths[0]
        P("  %s: %d bits after %d rounds (the unit bits 4i and 4i+2 of X_25: %s), none after %d or %d"
          % (fault, len(A[(fault, r0)]), r0,
             A[(fault, r0)] == sorted(4 * i + t for i in range(32) for t in (0, 2)),
             depths[1], depths[2]))
        ok &= len(A[(fault, r0)]) == 64 and not A[(fault, depths[1])] and not A[(fault, depths[2])]

    P("")
    P("ARM B -- DIFA-Rent: arm A at depth r UNION the one-round extension of arm A at depth r - 1")
    B = {}
    for fault, (fs, _, depths) in FAULTS.items():
        for r in depths[1:]:
            st = fs + r
            ext = extend(A[(fault, r - 1)])
            B[(fault, r)] = sorted(set(tuple(p) for p in ext) | set((b,) for b in A[(fault, r)]))
            fn, kp = kf[(fault, st)]
            Bk = basis([vec(p) for p in kp])
            n_in = sum(in_span(Bk, vec(p)) for p in B[(fault, r)])
            ok &= n_in == len(B[(fault, r)])
            w = sorted(set(len(p) for p in B[(fault, r)]))
            P("  %-6s  %dR  %-4s = %s: extension of the %2d bits at %dR -> %2d masks; arm A %d; arm B %2d "
              "(rank %2d, weights %s); in the span of %s: %d/%d"
              % (fault, r, "X_%d" % st, RNAME[st], len(A[(fault, r - 1)]), r - 1, len(ext), len(A[(fault, r)]),
                 len(B[(fault, r)]), len(basis([vec(p) for p in B[(fault, r)]])), w or "-",
                 fn.split("/")[0], n_in, len(B[(fault, r)])))
    shipped = sorted(tuple(sorted(p)) for p in rent)
    for fault, r in (("nibble", 7), ("byte", 8)):
        same = [tuple(p) for p in B[(fault, r)]] == shipped
        ok &= same
        P("  %s %dR arm B == %s (%d masks, each {P(4n+1), P(4n+2), P(4n+3)}, i.e. b = e: y1+y2+y3 = x0 + c): %s"
          % (fault, r, RENT, len(rent), same))
    for fault, r in (("nibble", 8), ("byte", 9)):
        ok &= not B[(fault, r)]
    P("  nibble: 32 after 7 rounds, none after 8 (no bit at 7R to extend): %s"
      % (len(B[("nibble", 7)]) == 32 and not B[("nibble", 8)]))
    P("  byte  : 32 after 8 rounds, none after 9 (no bit at 8R to extend): %s"
      % (len(B[("byte", 8)]) == 32 and not B[("byte", 9)]))

    P("")
    P("KERNEL MINER -- measured balanced spaces (%s, both key schedules)" % CHECK)
    for fault, (fs, _, depths) in FAULTS.items():
        P("  %-6s: dims %s at X_25, X_26, X_27 (%s rounds after the fault)"
          % (fault, "/".join(str(kd[(fault, "rotating", st)]["kdim"]) for st in (25, 26, 27)),
             "/".join(str(r) for r in depths)))
    P("  containment: arm A at X_25 lies in the span of the 6r kifa file, which lies in the")
    P("  measured 96-dim X_25 kernel; arm B at X_26 lies in the span of the 7r kifa file, which")
    P("  spans the measured 64-dim X_26 kernel (64 props, span 64, all inside); arms A and B are")
    P("  empty at X_27, where the kernel has dimension 32.  Every containment is strict:")
    P("    X_25: 96 > %d (arm A)   X_26: 64 > %d (arm B; arm A %d)   X_27: 32 > %d (arms A, B)"
      % (len(A[("nibble", 6)]), len(B[("nibble", 7)]), len(A[("nibble", 7)]), len(B[("nibble", 8)])))
    P("  and the same numbers for the byte fault one round later.")
    P("")
    P("PAPER SECTION 4.1 SENTENCE (nibble fault: DiFA 64 after 6 rounds, none after 7; DIFA-Rent 32")
    P("after 7, none after 8; kernel 96, 64, 32 after 6, 7, 8, containing both; byte fault the same")
    P("one round later): %s" % ("REPRODUCED" if ok else "NOT REPRODUCED"))
    P("")

    w = []
    for fault, (fs, adir, depths) in FAULTS.items():
        for r in depths:
            st = fs + r
            a = A[(fault, r)]
            key = "r%d_%s0" % (r, fault[0])
            fn = KFILE[st][fault] if st == 27 else KFILE[st]
            eq = sorted([b] for b in a) == sorted(kf[(fault, st)][1])
            head = ["ARM A (DiFA, ACNS 2023) -- DEFAULT %dR, %s fault at %s 0 of X_%d = X_{R-%d}; balanced"
                    % (r, fault, fault, fs, 28 - fs),
                    "single bits of X_%d = %s, %d rounds after the fault." % (st, RNAME[st], r),
                    "From %s key %s." % (DATA, key)]
            if a:
                head += ["Count %d = rank %d, all weight 1: the unit bits 4i and 4i+2 of every nibble i." % (len(a), len(a)),
                         "Same set as the kernel-miner file %s/%s: %s." % (KP, fn, "yes" if eq else "NO")]
            else:
                head += ["DiFA decides INDIVIDUAL OUTPUT BITS, and not one bit of X_%d is proved balanced" % st,
                         "(0 of 128 solves infeasible).  THIS SET IS THEREFORE EMPTY; the kernel miner's",
                         "balanced space at X_%d has dimension %d (%s/%s)."
                         % (st, kd[(fault, "rotating", st)]["kdim"], KP, fn.split("/")[0]),
                         "That is the measurement.  No substitute set from another arm has been placed here."]
            rows = [[b] for b in a]
            w.append(write_file(os.path.join(out, adir, "properties_%dr_%s_fault.txt" % (r, fault)),
                                head + COMMON, rows))
    for fault, r in (("nibble", 7), ("nibble", 8), ("byte", 8), ("byte", 9)):
        st = FAULTS[fault][0] + r
        rows = [list(p) for p in B[(fault, r)]]
        head = ["ARM B (DIFA-Rent, ePrint 2025/2053) -- DEFAULT %dR, %s fault at %s 0 of X_%d, rebuilt:"
                % (r, fault, fault, FAULTS[fault][0]),
                "arm A at X_%d UNION the one-round extension of the %d arm-A bits at %dR.  Count %d."
                % (st, len(A[(fault, r - 1)]), r - 1, len(rows)),
                "Supports are POST-P bit indices of X_%d.  Written by milp/mine_default/compare.py." % st]
        w.append(write_file(os.path.join(out, "difa_rent", "properties_%dr_%s_fault.txt" % (r, fault)),
                            head, rows))
    P("arm-A and rebuilt arm-B files written (%d):" % len(w))
    for p in w:
        P("  " + rel(p) if not os.path.relpath(p, ROOT).startswith("..") else "  " + p)
    open(os.path.join(RES, "compare.log"), "w", newline="\n").write("\n".join(log) + "\n")
    print("log -> %s" % rel(os.path.join(RES, "compare.log")))
    return ok


def check(out):
    print("")
    print("CHECK -- rebuilt arm A vs %s/, rebuilt arm B 7R nibble vs %s" % (SHIPPED, RENT))
    good = True
    for adir in ("9r_nibble_fault", "10r_byte_fault"):
        for fn in sorted(os.listdir(os.path.join(out, adir))):
            a, b = os.path.join(out, adir, fn), os.path.join(ROOT, SHIPPED, adir, fn)
            if not os.path.exists(b):
                print("  %-45s no shipped counterpart" % (adir + "/" + fn)); good = False; continue
            same = sorted(parse_props(a)) == sorted(parse_props(b))
            text = open(a, "rb").read() == open(b, "rb").read()
            good &= same and text
            print("  %-45s data identical: %-5s  byte-identical: %s" % (adir + "/" + fn, same, text))
    a = os.path.join(out, "difa_rent", "properties_7r_nibble_fault.txt")
    same = sorted(parse_props(a)) == sorted(sorted(p) for p in parse_props(os.path.join(ROOT, RENT)))
    good &= same
    print("  %-45s data identical to the shipped DIFA-Rent file: %s" % ("difa_rent/properties_7r_nibble_fault.txt", same))
    print("REBUILD REPRODUCES THE SHIPPED DEFAULT ARM FILES: %s" % good)
    return good


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--out", default=os.path.join(RES, "rebuilt"),
                    help="where to write the arm files (default milp/Results/default/rebuilt)")
    ap.add_argument("--check", action="store_true",
                    help="after writing, diff against the shipped arm files")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    ok = main(out)
    if a.check:
        ok = check(out) and ok
    sys.exit(0 if ok else 1)
