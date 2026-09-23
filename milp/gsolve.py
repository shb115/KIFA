"""Gurobi backend for the LP text produced by dp_milp.emit_lp.

The LP text is EXACTLY the text the validated glpsol path consumes, so the two
solvers see the same model; only the decision engine differs.
Returns True = FEASIBLE, False = INFEASIBLE.
"""
import os, tempfile
import dp_milp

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

def gurobi_solve(text):
    import gurobipy as gp
    from gurobipy import GRB
    if text is None:
        return False
    if text == "":
        return True
    fd, path = tempfile.mkstemp(suffix=".lp")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    try:
        m = gp.read(path, env=_env())
        m.setParam("OutputFlag", 0)
        m.setParam("Threads", 1)
        m.optimize()
        st = m.status
        if st == GRB.INFEASIBLE:
            return False
        if st in (GRB.OPTIMAL, GRB.SUBOPTIMAL, GRB.SOLUTION_LIMIT):
            return True
        if st == GRB.INF_OR_UNBD:
            m.setParam("DualReductions", 0)
            m.optimize()
            if m.status == GRB.INFEASIBLE:
                return False
            if m.status == GRB.OPTIMAL:
                return True
        raise RuntimeError("gurobi status %d not understood" % st)
    finally:
        m = None
        os.unlink(path)

_ORIG = dp_milp.solve_lp

def solve_lp(text, solver="glpk"):
    if solver == "gurobi":
        return gurobi_solve(text)
    return _ORIG(text, solver=solver)

dp_milp.solve_lp = solve_lp
