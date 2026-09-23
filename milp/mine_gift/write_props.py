"""
Write the MILP-mined sets as artifact-format property files.

COORDINATE CONVENTION: supports are POST-P, i.e. the bit index after the PermBits
of the last propagated round -- the same convention the artifact's own
GIFT128/Codes/kifa_property/6r_byte_fault/properties_*.txt use (their headers say
"Supports P-translated"; e.g. their first 6R support 64 = P128[8], and 8 is what the
kernel scan's kernel_basis_masks.csv lists in its pre-P support_full_128 column).

Two files per (rounds, position):
  properties_<r>r_byte_fault_byte<NN>.txt      basis form: a maximal GF(2)-independent
        subset of the MILP-mined masks, greedily chosen in (S-box, lambda) order.  Every
        line is a mask MILP actually mined; the span, and hence the filter the attack
        applies, is identical to the full mined set.  This is the form the kernel arm also
        publishes (its files are a kernel BASIS), and it fits the attack MAX_PROPS = 256.
  properties_<r>r_byte_fault_byte<NN>_full.txt every mask MILP mined, for the record.
        At 5R this exceeds MAX_PROPS = 256 and would be silently truncated by load_props(),
        so it is NOT the drop-in file.

properties_5r_byte_fault.txt / properties_6r_byte_fault.txt are the byte-0 basis files
under the artifact's own names, so the attack binary loads them unchanged.
"""
import csv
import csv
import json
import os

import gcommon as G

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(G.MILP, "Results", "gift", "milp_property", "6r_byte_fault")
FSTATE = 32


def independent_subset(masks):
    piv, keep = {}, []
    for nb, lam in masks:
        u = G.vec_of(G.mask_pre_support(nb, lam))
        while u:
            h = u.bit_length() - 1
            if h in piv:
                u ^= piv[h]
            else:
                piv[h] = u
                keep.append((nb, lam))
                break
    return keep


def header(r, pos, n, total, kind):
    return [
        "GIFT-128 %dR balanced properties, byte fault at byte %d of X_%d (%s)."
        % (r, pos, FSTATE, kind),
        "Mined by MILP: two-subset bit-based division property (Xiang et al.",
        "ASIACRYPT 2016 model, linear-mask absorption into the last S-box layer),",
        "Gurobi 13.0.3; 480 feasibility solves (32 output S-boxes x 15 nonzero lambda).",
        "Infeasible => balanced for every key.  The method is sound but not complete,",
        "so this is what MILP mines, not everything that is balanced.",
        "Masks are single-S-box in pre-P coordinates.",
        "Supports are POST-P (P-translated), matching the artifact's own",
        "properties_*_byte_fault.txt convention.",
        "%d of %d mined masks listed (%s)." % (n, total, kind),
    ]


def main():
    os.makedirs(OUT, exist_ok=True)
    milp = json.load(open(os.path.join(G.RESULTS, "milp_gurobi.json")))
    for r in (5, 6):
        for pos in range(16):
            masks = [tuple(m) for m in milp["r%d_b%d" % (r, pos)]["mined"]]
            basis = independent_subset(masks)
            f1 = os.path.join(OUT, "properties_%dr_byte_fault_byte%02d.txt" % (r, pos))
            G.write_property_file(f1, basis, header(r, pos, len(basis), len(masks),
                                                    "GF(2) basis of the mined set"))
            f2 = os.path.join(OUT, "properties_%dr_byte_fault_byte%02d_full.txt" % (r, pos))
            G.write_property_file(f2, masks, header(r, pos, len(masks), len(masks),
                                                    "complete mined set"))
            if pos == 0:
                f3 = os.path.join(OUT, "properties_%dr_byte_fault.txt" % r)
                G.write_property_file(f3, basis, header(r, pos, len(basis), len(masks),
                                                        "GF(2) basis of the mined set"))
            print("r=%d byte%02d : %3d mined -> %3d in the basis file  %s"
                  % (r, pos, len(masks), len(basis), os.path.basename(f1)))

    bad = 0
    for r in (5, 6):
        for pos in range(16):
            masks = sorted(tuple(m) for m in milp["r%d_b%d" % (r, pos)]["mined"])
            f2 = os.path.join(OUT, "properties_%dr_byte_fault_byte%02d_full.txt" % (r, pos))
            got = sorted(G.classify_pre(G.pre_of_post(s))
                         for s in G.parse_property_file(f2))
            if got != masks:
                bad += 1
                print("READ-BACK MISMATCH r=%d pos=%d" % (r, pos))
    print("read-back check over all 32 full files: %d mismatches" % bad)

    p = os.path.join(G.ROOT, "GIFT128", "Codes", "kifa_property",
                     "6r_byte_position_scan", "byte00", "kernel_basis_masks.csv")
    rows = list(csv.DictReader(open(p)))
    km = [G.classify_pre([int(t) for t in row["support_full_128"].split()]) for row in rows]
    post_k = sorted(tuple(G.mask_post_support(nb, lam)) for nb, lam in km)
    art = sorted(tuple(s) for s in G.parse_property_file(
        os.path.join(G.ROOT, "GIFT128", "Codes", "kifa_property", "6r_byte_fault",
                     "properties_6r_byte_fault.txt")))
    print("POST-P convention check: P128(artifact kernel basis, byte00) == artifact "
          "properties_6r_byte_fault.txt : %s" % (post_k == art))


if __name__ == "__main__":
    main()
