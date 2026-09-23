"""
Kernel-miner arm, re-implemented here so both arms come from the same conditions.

./kmine emits one 128-bit parity row per (random key, random base plaintext)
byte-fault structure, in the PRE-P frame.  The balanced subspace is the GF(2)
null space of the stacked rows; its dimension is the mined property count.
"""
import os
import subprocess

KMINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kmine")


def rows(fstate, r, pos, trials, seed, post=False):
    cmd = [KMINE, str(fstate), str(r), str(pos), str(trials), str(seed)]
    if post:
        cmd.append("post")
    o = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return [int(t, 16) for t in o.stdout.split()]


def nullspace(rs, n=128):
    """Basis of {m : <row, m> = 0 for every row}, in RREF w.r.t. lowest-set-bit pivots."""
    piv = {}
    for row in rs:
        cur = row
        for c in list(piv):
            if (cur >> c) & 1:
                cur ^= piv[c]
        if cur:
            c = (cur & -cur).bit_length() - 1
            for cc in list(piv):
                if (piv[cc] >> c) & 1:
                    piv[cc] ^= cur
            piv[c] = cur
    pivcols = sorted(piv)
    free = [c for c in range(n) if c not in piv]
    basis = []
    for f in free:
        v = 1 << f
        for c in pivcols:
            if (piv[c] >> f) & 1:
                v |= 1 << c
        basis.append(v)
    return basis


def mine(fstate, r, pos, trials, seed):
    """Returns (basis, rows) with the null-space dimension stabilised."""
    rs = rows(fstate, r, pos, trials, seed)
    return nullspace(rs), rs
