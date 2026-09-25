"""
MILP model builder + solver driver for two-subset bit-based division property.

Feasibility formulation (Xiang et al. ASIACRYPT 2016, Sec 4.1, Prop. 6):
    bit j balanced after r rounds  <=>  {a^0 = k_in ; S-box rows ; a^r = e_j} INFEASIBLE.
Sound but NOT complete: "infeasible" proves balancedness for every key;
"feasible" proves nothing.
"""
import os
import subprocess
import tempfile
import time

from dp_core import CIPHERS, P128, P128_INV, lambda_feasible_k, nogood_cuts

#: Solver used when a caller does not name one.  "glpk" (glpsol) unless the
#: environment overrides it, so a reader with only PuLP's bundled CBC can run
#: every script here with  KIFA_SOLVER=cbc  without editing any source.
#: An explicitly passed solver= always wins over this.
DEFAULT_SOLVER = os.environ.get("KIFA_SOLVER", "glpk")


class Model:
    """Sparse system over binary vars; each row is  sum coef*var + const >= 0."""

    def __init__(self):
        self.rows = []
        self.nvar = 0
        self.fixed = {}

    def newvars(self, n):
        ids = list(range(self.nvar, self.nvar + n))
        self.nvar += n
        return ids


def build_chain(r, n=128, perm_inv=P128_INV):
    """
    a^0 -S-> a^1 -P-> b^1 -S-> a^2 -P-> ... -P-> b^{r-1} -S-> a^r
    The last permutation is omitted, so a^r is in PRE-P coordinates.
    The permutation is a pure relabelling: zero variables, zero rows.
    n = state size in bits (n // 4 S-boxes), perm_inv = the inverse bit permutation;
    the defaults are the 128-bit ciphers, for which the variable numbering and hence
    the emitted LP text are those of the 128-bit-only version of this function.
    """
    m = Model()
    a0 = m.newvars(n)
    cur = list(a0)
    layers = []
    for i in range(1, r + 1):
        out = m.newvars(n)
        layers.append([([cur[4 * nb + j] for j in range(4)],
                        [out[4 * nb + j] for j in range(4)]) for nb in range(n // 4)])
        if i < r:
            # b^i_{P(j)} = a^i_j   =>   cur[k] = out[Pinv[k]]
            cur = [out[perm_inv[k]] for k in range(n)]
        else:
            cur = out
    return m, a0, layers, cur


def _perm_inv(perm):
    inv = [0] * len(perm)
    for i, p in enumerate(perm):
        inv[p] = i
    return inv


def sbox_rows(m, ineqs, in4, out4):
    """Inequality coefficient order is (a3,a2,a1,a0,b3,b2,b1,b0,const)."""
    order = [in4[3], in4[2], in4[1], in4[0], out4[3], out4[2], out4[1], out4[0]]
    for l in ineqs:
        m.rows.append(([(order[i], l[i]) for i in range(8) if l[i] != 0], l[8]))


def propagate_zeros(boxes, fixed, forward=True):
    """
    Sound zero propagation to fixpoint over the given (in4,out4) list.
      forward : all 4 inputs fixed 0  => all 4 outputs are 0   (K(0) = {0})
      backward: all 4 outputs fixed 0 => all 4 inputs  are 0   (0 in K(k) only for k=0)
    Both premises are asserted in selftest.py for each S-box actually used.
    Returns False on a contradiction.
    """
    changed = True
    while changed:
        changed = False
        for in4, out4 in boxes:
            zin = all(fixed.get(v) == 0 for v in in4)
            zout = all(fixed.get(v) == 0 for v in out4)
            if zin and zout:
                continue
            if zin and not forward:
                continue
            if zin or zout:
                tgt = out4 if zin else in4
                for v in tgt:
                    if fixed.get(v) == 1:
                        return False
                    if v not in fixed:
                        fixed[v] = 0
                        changed = True
    return True


def emit_lp(rows, fixed, extra=None):
    """CPLEX LP text for the feasibility problem, with fixed variables substituted."""
    out_rows = []
    used = set()
    for terms, const in list(rows) + list(extra or []):
        c = const
        t = []
        for v, coef in terms:
            fv = fixed.get(v)
            if fv is None:
                t.append((v, coef))
            elif fv == 1:
                c += coef
        if not t:
            if c < 0:
                return None
            continue
        used.update(v for v, _ in t)
        out_rows.append((t, c))
    if not out_rows:
        return ""   # trivially feasible
    su0 = min(used)
    lines = ["Minimize", " obj: 0 x%d" % su0, "Subject To"]
    for i, (t, c) in enumerate(out_rows):
        s = " ".join(("+ %d x%d" % (co, v)) if co > 0 else ("- %d x%d" % (-co, v))
                     for v, co in t)
        lines.append(" r%d: %s >= %d" % (i, s, -c))
    lines.append("Binary")
    su = sorted(used)
    for i in range(0, len(su), 20):
        lines.append(" " + " ".join("x%d" % v for v in su[i:i + 20]))
    lines.append("End")
    return "\n".join(lines) + "\n"


_CBC = None


def _cbc_path():
    global _CBC
    if _CBC is None:
        try:
            import pulp
        except ImportError:
            raise RuntimeError(
                "solver 'cbc' needs PuLP, which bundles a CBC binary: pip install pulp\n"
                "  (or use --solver glpk with GLPK's glpsol installed)") from None
        _CBC = pulp.PULP_CBC_CMD(msg=0).path
    return _CBC


def solve_lp(text, solver=None):
    """True = FEASIBLE, False = INFEASIBLE."""
    solver = solver or DEFAULT_SOLVER
    if text is None:
        return False
    if text == "":
        return True
    fd, path = tempfile.mkstemp(suffix=".lp")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    try:
        if solver == "glpk":
            try:
                p = subprocess.run(["glpsol", "--lp", path, "--tmlim", "3600"],
                                   capture_output=True, text=True)
            except FileNotFoundError:
                raise RuntimeError(
                    "solver 'glpk' needs glpsol on PATH (Debian/Ubuntu: "
                    "apt-get install glpk-utils).\n"
                    "  No GLPK?  Re-run with --solver cbc, which uses the CBC binary "
                    "bundled with PuLP (pip install pulp).") from None
            o = p.stdout
            # infeasibility verdicts first: an infeasible LP relaxation proves MIP
            # infeasibility, and glpsol prints that instead of a MIP verdict.
            for pat in ("NO PRIMAL FEASIBLE SOLUTION", "NO INTEGER FEASIBLE SOLUTION",
                        "NO FEASIBLE SOLUTION", "PROBLEM IS INFEASIBLE"):
                if pat in o:
                    return False
            if "INTEGER OPTIMAL" in o or "OPTIMAL SOLUTION FOUND" in o:
                return True
            raise RuntimeError("glpsol output not understood:\n" + o[-3000:])
        else:
            p = subprocess.run([_cbc_path(), path, "solve", "solu", "/dev/null"],
                               capture_output=True, text=True)
            o = p.stdout
            low = o.lower()
            if "infeasible" in low:
                return False
            if "optimal" in low:
                return True
            raise RuntimeError("cbc output not understood:\n" + o[-3000:])
    finally:
        os.unlink(path)


# --------------------------------------------------------------------- top level
def make_model(cipher, r, k_in, skip_round=None, table="reduced"):
    """skip_round = 0-based round index whose S-box rows are omitted entirely.
    table = "reduced" (greedy exact inequalities for the size-reduced trail table)
          | "full"    (no-good cuts for the UNREDUCED trail table; cross-check only)
    """
    spec = CIPHERS[cipher]
    if table == "full":
        spec = dict(spec, ineq=nogood_cuts(spec["sbox"], size_reduce=False))
    n = spec.get("n", 128)
    if len(k_in) != n:
        raise ValueError("k_in has %d bits, %s has %d" % (len(k_in), cipher, n))
    m, a0, layers, ar = build_chain(r, n, _perm_inv(spec["perm"]))
    for i, boxes in enumerate(layers):
        if i == skip_round:
            continue
        for in4, out4 in boxes:
            sbox_rows(m, spec["ineq"], in4, out4)
    for j in range(n):
        m.fixed[a0[j]] = int(k_in[j])
    allboxes = [b for i, boxes in enumerate(layers) if i != skip_round for b in boxes]
    return m, a0, layers, ar, allboxes


def bit_balanced(cipher, r, k_in, j, solver=None, prebuilt=None, forward=True):
    """Decide balancedness of output bit j in the PRE-P frame (S-box output of round r)."""
    t0 = time.time()
    m, a0, layers, ar, boxes = prebuilt if prebuilt else make_model(cipher, r, k_in)
    fixed = dict(m.fixed)
    for t in range(len(ar)):
        fixed[ar[t]] = 1 if t == j else 0
    if not propagate_zeros(boxes, fixed, forward):
        return True, time.time() - t0
    feas = solve_lp(emit_lp(m.rows, fixed), solver=solver)
    return (not feas), time.time() - t0


def product_mask_balanced(cipher, r, k_in, supp, solver=None, prebuilt=None):
    """Weight-w PRODUCT mask pi_u(y), u = indicator(supp). ONE solve."""
    m, a0, layers, ar, boxes = prebuilt if prebuilt else make_model(cipher, r, k_in)
    fixed = dict(m.fixed)
    S = set(supp)
    for t in range(len(ar)):
        if t not in S:
            fixed[ar[t]] = 0
    if not propagate_zeros(boxes, fixed):
        return True
    live = [(ar[t], 1) for t in supp if ar[t] not in fixed]
    if not live:
        return True
    return not solve_lp(emit_lp(m.rows, fixed, [(live, -1)]), solver=solver)


def linear_mask_balanced(cipher, r, k_in, nib, lam, solver=None, prebuilt=None):
    """
    LINEAR mask lambda on the S-box output nibble `nib` of round r, ABSORBED into the
    last S-box layer.  Infeasible => XOR_{i in supp(lam)} y_i of that S-box is balanced.

    Derivation: write g = lambda.S as a polynomial in that S-box's 4 input bits.
    XOR_X g = sum over the monomials of ANF(g) of XOR_X pi_m.  Every such monomial has
    support inside nibble `nib`, so it can only be "unknown" via a division vector whose
    support also lies inside `nib`.  Hence: fix the round-r S-box-layer input to 0 on
    every other nibble, and require the nibble-`nib` input vector k to be dominated by
    some monomial of ANF(g) (the constant term is dropped: |X| is even).
    """
    spec = CIPHERS[cipher]
    m, a0, layers, ar, boxes = prebuilt if prebuilt else \
        make_model(cipher, r, k_in, skip_round=r - 1)
    fixed = dict(m.fixed)
    for nb in range(len(layers[r - 1])):
        if nb != nib:
            for v in layers[r - 1][nb][0]:
                fixed[v] = 0
    if not propagate_zeros(boxes, fixed):
        return True
    in4 = layers[r - 1][nib][0]
    good = set(lambda_feasible_k(spec["sbox"], lam))
    extra = []
    for k in range(16):
        if k in good:
            continue
        # forbid in4 == k :  sum_t (1-2k_t) v_t + wt(k) - 1 >= 0
        terms, const, dead = [], bin(k).count("1") - 1, False
        for t in range(4):
            v, bit = in4[t], (k >> t) & 1
            fv = fixed.get(v)
            if fv is not None:
                if fv != bit:
                    dead = True
                    break
                const += (1 - 2 * bit) * fv
            else:
                terms.append((v, 1 - 2 * bit))
        if dead:
            continue
        if not terms:
            return True          # input pinned to an infeasible k
        extra.append((terms, const))
    return not solve_lp(emit_lp(m.rows, fixed, extra), solver=solver)
