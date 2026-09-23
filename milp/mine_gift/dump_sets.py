"""Human-readable dump of every mined set, both arms, both frames."""
import json
import os

import gcommon as G

HERE = os.path.dirname(os.path.abspath(__file__))
milp = json.load(open(os.path.join(G.RESULTS, "milp_gurobi.json")))
kern = json.load(open(os.path.join(G.RESULTS, "kernel_200000.json")))
out = open(os.path.join(G.RESULTS, "raw_sets.txt"), "w")

out.write("GIFT-128, byte fault at byte b of X_32.  Raw mined sets, both arms.\n")
out.write("MILP masks are given as (S-box, lambda) in PRE-P coordinates, then the\n")
out.write("PRE-P bit support, then the POST-P support used in the property files.\n")
out.write("Kernel basis rows are PRE-P bit supports as the miner publishes them.\n\n")
for r in (5, 6):
    for pos in range(16):
        key = "r%d_b%d" % (r, pos)
        masks = [tuple(m) for m in milp[key]["mined"]]
        out.write("=" * 100 + "\n")
        out.write("rounds=%d  fault byte=%d   MILP mined %d of 480 single-S-box masks   "
                  "kernel dim %d\n" % (r, pos, len(masks), kern[key]["dim"]))
        out.write("-" * 100 + "\n")
        out.write("MILP (S-box,lambda): %s\n"
                  % " ".join("(%d,%d)" % m for m in masks))
        out.write("MILP pre-P supports: %s\n"
                  % " ".join(str(G.mask_pre_support(*m)) for m in masks))
        out.write("MILP post-P supports: %s\n"
                  % " ".join(str(G.mask_post_support(*m)) for m in masks))
        out.write("kernel basis pre-P : %s\n"
                  % " ".join(str(s) for s in kern[key]["basis_pre"]))
        out.write("kernel nullity trace (rows, dim): %s\n\n" % kern[key]["trace"])
out.close()
print("wrote results/raw_sets.txt")
