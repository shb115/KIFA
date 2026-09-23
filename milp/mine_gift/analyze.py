"""
GIFT-128 byte-fault property mining: MILP arm vs kernel arm, all 16 byte positions.

Frames.  MILP decides masks in the PRE-P frame a^r (the S-box-layer output of the
last propagated round); the kernel miner observes the same frame (the artifact scan
summary.txt records observe_state = pre_permbits).  The comparison below is done in
PRE-P.  Property FILES follow the artifact convention and are POST-P.

Counts.  The MILP arm mines a SET of masks (480 candidates: 32 output S-boxes x 15
nonzero lambda).  The kernel arm mines a SUBSPACE and publishes a basis, so its
"count" is a dimension.  Both are printed, and the directly comparable quantity --
the GF(2) rank of what each arm mines -- is printed for both.
"""
import json
import os
from collections import Counter

import gcommon as G

HERE = os.path.dirname(os.path.abspath(__file__))
FSTATE = 32                      # fault at X_32 (attack FAULT_ROUND = 40 - 8)
KFILE = os.environ.get("KFILE", "kernel_200000.json")


def milp_vecs(masks):
    return [G.vec_of(G.mask_pre_support(nb, lam)) for nb, lam in masks]


def artifact_scan_basis(pos):
    """PRE-P masks from the artifact's own kernel-miner position scan."""
    p = os.path.join(G.ROOT, "GIFT128", "Codes", "kifa_property",
                     "6r_byte_position_scan", "byte%02d" % pos,
                     "kernel_basis_masks.csv")
    out = []
    with open(p) as f:
        ci = f.readline().split(",").index("support_full_128")
        for line in f:
            if line.strip():
                out.append(G.vec_of([int(t) for t in line.split(",")[ci].split()]))
    return out


def artifact_file_pre(name):
    sups = G.parse_property_file(os.path.join(
        G.ROOT, "GIFT128", "Codes", "kifa_property", "6r_byte_fault", name))
    return [G.vec_of(G.pre_of_post(s)) for s in sups]


def main():
    milp = json.load(open(os.path.join(G.RESULTS, "milp_gurobi.json")))
    gp = os.path.join(G.RESULTS, "milp_glpk.json")
    glpk = json.load(open(gp)) if os.path.exists(gp) else None
    kern = json.load(open(os.path.join(G.RESULTS, KFILE)))
    report = {}

    print("=" * 120)
    print("GIFT-128, byte fault at byte b of X_%d." % FSTATE)
    print("MILP arm : two-subset bit-based division property, Gurobi 13.0.3, 480 "
          "feasibility solves per setting")
    print("           (32 output S-boxes x 15 nonzero lambda, linear-mask absorption; "
          "single-S-box masks only).")
    print("Kernel arm: re-mined here from the artifact reference C code, %s "
          "structures/position, PRE-P frame." % kern["r6_b0"]["trials"])
    print("=" * 120)

    for r in (5, 6):
        print()
        print("  r  byte | MILP masks  MILP rank | kernel dim  artifact dim | "
              "span(MILP) vs span(kernel)  rank(union) | GLPK agrees")
        print("  " + "-" * 116)
        for pos in range(16):
            key = "r%d_b%d" % (r, pos)
            masks = [tuple(m) for m in milp[key]["mined"]]
            mv = milp_vecs(masks)
            kb = [G.vec_of(s) for s in kern[key]["basis_pre"]]
            rel, ra, rb, ru = G.span_relation(mv, kb)

            if r == 6:
                av = artifact_scan_basis(pos)
            elif pos == 0:
                av = artifact_file_pre("properties_5r_byte_fault.txt")
            else:
                av = None
            if av is None:
                art = "-"
            else:
                arel, _, arb, _ = G.span_relation(kb, av)
                art = "%d(%s)" % (arb, "=" if arel == "equal" else arel)

            ga = "-"
            if glpk and key in glpk:
                gm = sorted(tuple(m) for m in glpk[key]["mined"])
                ga = "yes" if gm == sorted(masks) else "NO (%d vs %d)" % (len(gm), len(masks))

            print("  %d  %4d | %9d  %9d | %10d  %12s | %-25s %11d | %s"
                  % (r, pos, len(masks), ra, rb, art, rel, ru, ga))
            report[key] = dict(rounds=r, pos=pos,
                               milp_count=len(masks), milp_rank=ra,
                               kernel_count=rb, kernel_rank=rb,
                               span_relation=rel, union_rank=ru,
                               artifact_dim=art, glpk_agrees=ga,
                               milp_masks=[list(m) for m in masks],
                               kernel_basis_pre=kern[key]["basis_pre"],
                               kernel_trace=kern[key]["trace"])

    print()
    print("per-S-box shape of the MILP-mined set")
    for r in (5, 6):
        for pos in (0, 3, 7):
            masks = [tuple(m) for m in milp["r%d_b%d" % (r, pos)]["mined"]]
            by = {}
            for nb, lam in masks:
                by.setdefault(nb, []).append(lam)
            prof = dict(sorted(Counter(len(v) for v in by.values()).items()))
            print("  r=%d byte%02d : %2d of 32 S-boxes carry masks; "
                  "masks-per-S-box histogram %s" % (r, pos, len(by), prof))

    print()
    print("6R mined-count profile across the 16 byte positions")
    print("  position    : " + " ".join("%4d" % p for p in range(16)))
    print("  MILP masks  : " + " ".join("%4d" % report["r6_b%d" % p]["milp_count"]
                                        for p in range(16)))
    print("  MILP rank   : " + " ".join("%4d" % report["r6_b%d" % p]["milp_rank"]
                                        for p in range(16)))
    print("  kernel dim  : " + " ".join("%4d" % report["r6_b%d" % p]["kernel_count"]
                                        for p in range(16)))
    print("5R mined-count profile across the 16 byte positions")
    print("  MILP masks  : " + " ".join("%4d" % report["r5_b%d" % p]["milp_count"]
                                        for p in range(16)))
    print("  MILP rank   : " + " ".join("%4d" % report["r5_b%d" % p]["milp_rank"]
                                        for p in range(16)))
    print("  kernel dim  : " + " ".join("%4d" % report["r5_b%d" % p]["kernel_count"]
                                        for p in range(16)))

    out = os.path.join(G.RESULTS, "compare.json")
    json.dump(report, open(out, "w", newline="\n"), indent=1)
    print()
    print("wrote " + os.path.relpath(out, G.ROOT).replace(os.sep, "/"))
    return report


if __name__ == "__main__":
    main()
