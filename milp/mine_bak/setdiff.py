"""Are the MILP-mined property files set-identical to the kernel files?"""
import os
import sys

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

from props import parse, path as prop_path
M = os.path.join(MILP, "Results", "bak", "milp_property", "7r_byte_fault")
for k, m in (("kernel_properties_6r_byte_fault.txt","properties_6r_byte_fault.txt"),
             ("kernel_properties_7r_byte_fault.txt","properties_7r_byte_fault.txt"),
             ("kernel_properties_6r_posinv.txt","properties_6r_posinv.txt")):
    ks = set(tuple(s) for s in parse(prop_path(k)))
    ms = set(tuple(s) for s in parse(os.path.join(M,m)))
    print("%-38s kernel %3d  MILP %3d  |  SET-IDENTICAL: %s  (kernel-only %d, MILP-only %d)"
          % (m, len(ks), len(ms), ks==ms, len(ks-ms), len(ms-ks)))
    if ks!=ms:
        print("   kernel-only:", sorted(ks-ms)[:10]); print("   MILP-only  :", sorted(ms-ks)[:10])
