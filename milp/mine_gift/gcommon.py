"""
Common plumbing for the GIFT-128 byte-fault MILP mining run.

Reuses the validated two-subset bit-based division property model in milp/
(dp_core.py, dp_milp.py) unchanged -- imported, never modified; adds an optional
Gurobi backend, GF(2) linear algebra, and artifact-format property-file writing.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
RESULTS = os.path.join(MILP, "Results", "gift")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import dp_core                                            # noqa: E402
import dp_milp                                            # noqa: E402
from dp_core import P128, P128_INV                        # noqa: E402,F401
from dp_milp import make_model, bit_balanced, linear_mask_balanced  # noqa: E402,F401

# ------------------------------------------------------------------ Gurobi backend
_ENV = None


def _env():
    global _ENV
    if _ENV is None:
        import gurobipy as gp
        e = gp.Env(empty=True)
        e.setParam("OutputFlag", 0)
        e.start()
        _ENV = e
    return _ENV


def _solve_gurobi(text):
    import gurobipy as gp
    fd, path = tempfile.mkstemp(suffix=".lp")
    os.write(fd, text.encode())
    os.close(fd)
    try:
        m = gp.read(path, env=_env())
        m.Params.OutputFlag = 0
        m.Params.Threads = 1
        m.Params.DualReductions = 0
        m.optimize()
        st = m.Status
        m.dispose()
        if st == gp.GRB.INFEASIBLE:
            return False
        if st == gp.GRB.OPTIMAL:
            return True
        raise RuntimeError("gurobi status %d" % st)
    finally:
        os.unlink(path)


_orig_solve_lp = dp_milp.solve_lp


def solve_lp(text, solver="glpk"):
    """True = FEASIBLE, False = INFEASIBLE.  Adds solver='gurobi'."""
    if solver == "gurobi":
        if text is None:
            return False
        if text == "":
            return True
        return _solve_gurobi(text)
    return _orig_solve_lp(text, solver)


dp_milp.solve_lp = solve_lp

# ------------------------------------------------------------------ masks / frames
ALLMASKS = [(nb, lam) for nb in range(32) for lam in range(1, 16)]


def kin_byte(p):
    """Byte fault at state byte p == active bits 8p..8p+7 (harness s[p], getbit order)."""
    k = [0] * 128
    for j in range(8):
        k[8 * p + j] = 1
    return k


def mask_pre_support(nb, lam):
    """PRE-P support (S-box-layer output of the last propagated round)."""
    return sorted(4 * nb + t for t in range(4) if (lam >> t) & 1)


def mask_post_support(nb, lam):
    """POST-P support: a^r_j balanced <=> post-P bit P128[j] balanced."""
    return sorted(P128[b] for b in mask_pre_support(nb, lam))


def vec_of(support):
    v = 0
    for b in support:
        v |= 1 << b
    return v


def pre_of_post(support):
    return sorted(P128_INV[b] for b in support)


def classify_pre(s):
    """(nibble, lambda) if the pre-P support sits in one S-box nibble, else None."""
    nb = set(b // 4 for b in s)
    if len(nb) != 1:
        return None
    n = nb.pop()
    lam = 0
    for b in s:
        lam |= 1 << (b % 4)
    return n, lam


# ------------------------------------------------------------------ GF(2)
def gf2_basis(vectors):
    piv = {}
    for v in vectors:
        while v:
            h = v.bit_length() - 1
            if h in piv:
                v ^= piv[h]
            else:
                piv[h] = v
                break
    return piv


def gf2_rank(vectors):
    return len(gf2_basis(vectors))


def gf2_in_span(piv, v):
    while v:
        h = v.bit_length() - 1
        if h not in piv:
            return False
        v ^= piv[h]
    return True


def span_relation(A, B):
    """A, B: lists of int bit-vectors.  Returns (relation, rankA, rankB, rankUnion)."""
    pa, pb = gf2_basis(A), gf2_basis(B)
    ra, rb = len(pa), len(pb)
    ru = gf2_rank(list(A) + list(B))
    a_in_b = all(gf2_in_span(pb, v) for v in A)
    b_in_a = all(gf2_in_span(pa, v) for v in B)
    if a_in_b and b_in_a:
        rel = "equal"
    elif a_in_b:
        rel = "subset"
    elif b_in_a:
        rel = "superset"
    else:
        rel = "incomparable"
    return rel, ra, rb, ru


# ------------------------------------------------------------------ property files
def write_property_file(path, masks, header_lines):
    """masks: list of (nb, lam).  Written POST-P, artifact format."""
    ent = []
    for nb, lam in masks:
        s = mask_post_support(nb, lam)
        ent.append((len(s), s, nb, lam))
    with open(path, "w") as f:
        for h in header_lines:
            f.write("# %s\n" % h)
        f.write("\n")
        for i, (w, s, nb, lam) in enumerate(ent):
            f.write("[Prop %d] weight=%d\n" % (i, w))
            f.write("    support=[%s]\n" % ", ".join(str(b) for b in s))
    return len(ent)


def parse_property_file(path):
    import re
    sups = []
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"support\s*=\s*\[([0-9,\s]*)\]", line)
        if m:
            sups.append(sorted(int(t) for t in m.group(1).split(",") if t.strip()))
    return sups
