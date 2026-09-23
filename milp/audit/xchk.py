import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import re, audit_dp as D
src=open(os.path.join(MILP, 'selftest.py')).read()
ns={}
exec(re.search(r'XIANG_T4_PRESENT = \{.*?\n\}', src, re.S).group(0), ns)
exec(re.search(r'XIANG_T5_RECTANGLE = \{.*?\n\}', src, re.S).group(0), ns)
for nm,S,ref in (("PRESENT",D.PRESENT_S,ns['XIANG_T4_PRESENT']),("RECTANGLE",D.RECT_S,ns['XIANG_T5_RECTANGLE'])):
    T=D.table(S)
    diff=[k for k in range(16) if sorted(T[k])!=sorted(ref[k])]
    print(nm, "my independent table == their Xiang transcription:", not diff, "| differing rows:", diff)
    for k in (0xE,0xB,0xD):
        print("   k=%#x  mine=%s  theirs=%s"%(k,[hex(x) for x in T[k]],[hex(x) for x in ref[k]]))
