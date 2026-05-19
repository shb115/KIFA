# GIFT-128 surviving-keyspace analysis

C codes that produce paper-cited numerical claims for K-DIFA 6R / 7R attacks on
GIFT-128.  All enumeration is over the equivalent round-key $\bar K = P^{-1}(K)$.

## Files

| File | Purpose |
|------|---------|
| `count_effective_gift128.c` | Effective-mask count via per-$\bar K$-nibble candidate test |
| `surviving_gift128.c`       | Per-$\bar K$-nibble surviving count (= empirical $\hat N_{\mathrm{mk}}^\infty$ lower bound) |

## Build and run

```bash
gcc -O2 -o count_effective_gift128 count_effective_gift128.c
gcc -O2 -o surviving_gift128       surviving_gift128.c

# Effective-mask counts (n_seeds = 2000 matches paper convention)
./count_effective_gift128 6r 2000
./count_effective_gift128 7r 2000

# Per-nibble surviving count (n_seeds = 200 sufficient for asymptotic convergence)
./surviving_gift128 6r 1 200
./surviving_gift128 6r 2 200
./surviving_gift128 7r 1 200
```

## Paper-cited numerical claims (verified at n = 2000)

| Attack / Stage | Effective masks | Surviving lower bound |
|---|---|---|
| 6R Stage 1 (5R-balance at $X_{39}$) | 64 / 80 | $1$ per $\bar K$-nibble |
| 6R Stage 2 (4R-balance at $X_{38}$) | 64 / 128 | $2^{32}$ on $\bar K_{38}$ |
| 7R Stage 1 (6R-balance at $X_{39}$) | 38 / 38 | $2^{12}$ on $\bar K_{39}$ |
| 7R Stage 2 (5R-balance at $X_{38}$) | 80 / 124 | (narrows to $1$) |

## Paper section references

- §3.3: Per-$\bar K$-nibble surviving-count measurement procedure.
- §4.2 P5: Effective-mask counts and surviving lower bounds.
- §4.2 P6: Empirical $\mathrm{N_{str}} \to \hat N_{\mathrm{mk}}$ table.
