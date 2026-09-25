"""
Regenerate dp_core.DEFAULT_INEQ, the exact inequality system of the DEFAULT-LAYER S-box's
size-reduced division trail table, and check it against the list in dp_core.py.

Method: the 53 trail points (a3 a2 a1 a0 b3 b2 b1 b0) of dp_core.trail_points(DEFAULT_S);
the facets of their convex hull (H-representation from pycddlib, exact rational
arithmetic, each facet scaled to coprime integers); then greedy selection: repeatedly
keep the facet that removes the most impossible points of {0,1}^8 not yet removed
(the first such facet in cdd's order on a tie), until none is left.  The result is exact
by construction; dp_core.verify_ineqs re-checks it over all 256 points.

Only regenerating the list needs pycddlib (pip install pycddlib, version 3 or 2); using
the list (selftest.py, every mining script) needs nothing beyond the standard library.

usage: python3 milp/mine_default/ineq_default.py      (seconds; exit 0 iff the regenerated
                                                       list equals dp_core.DEFAULT_INEQ)
"""
import itertools
import math
import os
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)
if MILP not in sys.path:
    sys.path.insert(0, MILP)
from dp_core import DEFAULT_S, DEFAULT_INEQ, trail_points, verify_ineqs  # noqa: E402


def hull_facets(pts):
    """Facets b + A.x >= 0 of conv(pts), as integer tuples (A..., b)."""
    import cdd
    rows = [[1] + list(p) for p in pts]
    try:                                            # pycddlib 3
        import cdd.gmp as cg
        H = cg.copy_inequalities(cg.polyhedron_from_matrix(
            cg.matrix_from_array(rows, rep_type=cdd.RepType.GENERATOR)))
        arr, lin = H.array, H.lin_set
    except ImportError:                             # pycddlib 2
        m = cdd.Matrix(rows, number_type="fraction")
        m.rep_type = cdd.RepType.GENERATOR
        H = cdd.Polyhedron(m).get_inequalities()
        arr, lin = [H[i] for i in range(H.row_size)], H.lin_set
    out = []
    for i, row in enumerate(arr):
        row = [Fraction(x) for x in row]
        for r in ([row, [-x for x in row]] if i in lin else [row]):
            den = 1
            for x in r:
                den = den * x.denominator // math.gcd(den, x.denominator)
            ints = [int(x * den) for x in r]
            g = 0
            for x in ints:
                g = math.gcd(g, abs(x))
            ints = [x // g for x in ints]
            out.append(tuple(ints[1:]) + (ints[0],))
    return out


def greedy(pts, cand):
    want = set(pts)
    rem = set(p for p in itertools.product([0, 1], repeat=8) if p not in want)

    def cuts(l):
        return set(p for p in rem if sum(l[i] * p[i] for i in range(8)) + l[8] < 0)
    chosen = []
    while rem:
        best = max(cand, key=lambda l: len(cuts(l)))
        c = cuts(best)
        assert c, "no facet removes the remaining impossible points"
        chosen.append(best)
        rem -= c
    return chosen


if __name__ == "__main__":
    pts = trail_points(DEFAULT_S)
    H = hull_facets(pts)
    G = greedy(pts, H)
    exact, nw, ng = verify_ineqs(G, DEFAULT_S)
    print("DEFAULT-LAYER S-box: %d trail points, %d hull facets, %d greedily kept, exact: %s"
          % (len(pts), len(H), len(G), exact))
    for l in G:
        print("    %s," % (l,))
    same = G == DEFAULT_INEQ
    print("equal to dp_core.DEFAULT_INEQ (same rows, same order): %s" % same)
    sys.exit(0 if (exact and same) else 1)
