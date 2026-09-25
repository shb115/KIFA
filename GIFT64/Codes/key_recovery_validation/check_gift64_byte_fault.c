/*
 * GIFT-64 byte-fault check for the two 7R KIFA attacks (paper Section 4.3).
 *
 * R = 28 rounds, X_r = the state entering round r (after r full rounds; rounds 0..27,
 * X_28 = the ciphertext).  Both 7R byte attacks
 *   ../key_recovery_attack/7round_attack_kifa_byte_fault/                  (byte 0)
 *   ../key_recovery_attack/7round_attack_kifa_random_position_byte_fault/  (a random byte
 *                                                                           per structure)
 * sweep one byte of X_{R-7} = X_21 over its 256 values.  Phase 1 reads the 5-round
 * properties at X_{R-2} = X_26, Phase 2 the 4-round properties at X_{R-3} = X_25
 * (properties_4r_byte_fault.txt, all 64 bits) and the 3-round properties at
 * X_{R-4} = X_24 (properties_3r_byte_fault.txt, all 64 bits).  For each of the 8 byte
 * positions of X_21 this tool validates, on n_keys random master keys with n_per_key
 * fault structures per key (a fresh random base plaintext per structure, the faulted
 * byte swept over all 256 values), counting the structures on which
 *
 *   X_23 bit  : some bit of X_{R-5} = X_23 has a nonzero XOR over the structure (0 expected;
 *               properties_2r_byte_fault.txt, which no attack reads, lists all 64 bits)
 *   X_24 bit  : some bit of X_{R-4} = X_24 has a nonzero XOR                      (0 expected)
 *   X_25 bit  : some bit of X_{R-3} = X_25 has a nonzero XOR                      (0 expected)
 *   X_24 odd  : some nibble of X_24 takes some value an odd number of times       (0 expected)
 *   K24 rej   : some wrong guess of K-bar_{R-4} = K-bar_24 is rejected by some bit of X_24
 *               (0 expected).  The attack peels S(X_24) + K-bar_24 from X_25 and applies
 *               S^-1 after its guess; K-bar_24 has two bits per nibble (bits 0 and 1, where
 *               V-bar and U-bar sit), so a wrong guess XORs delta in {1,2,3} onto a nibble
 *               and the attack computes S^-1(S(x) + delta) for x = that nibble of X_24.
 *               The column XORs S^-1(S(x) + delta) over the structure for every nibble and
 *               every delta and counts the structures where some result is nonzero.
 *   X_25 odd  : some nibble of X_25 takes some value an odd number of times (information)
 *   K25 rej   : the same test one round later: some wrong guess of K-bar_{R-3} = K-bar_25
 *               is rejected by some bit of X_25 (information: this is why Phase 2 pins
 *               K-bar_25)
 *   X_26 odd  : some nibble of X_{R-2} = X_26 takes some value an odd number of times
 *               (CONTROL, must be > 0)
 *   X_27 bit  : some bit of X_{R-1} = X_27 has a nonzero XOR (CONTROL, must be > 0)
 *
 * and it records which bits of X_26 are balanced on every structure of a position.
 * Pass: the first five columns are 0 at every position; both controls are > 0 at every
 * position; the X_26 bits balanced at byte 0 are exactly the 30 supports of
 * ../kifa_property/5r_byte_fault/properties_5r_byte_fault.txt; the X_26 bits balanced at
 * every position are exactly the 24 of properties_5r_posinv.txt; and the 2R, 3R and 4R
 * files list exactly the 64 single bits.
 *
 * Why X_24 odd = 0 matters: if every nibble value of X_24 occurs an even number of times
 * in a structure, then so does every value of S^-1(S(x) + delta) for every delta, and the
 * XOR of any function of a nibble over the structure is 0.  The 3-round properties at
 * X_24 then hold for every guess of K-bar_24, so the 32 bits of K-bar_24 cannot be
 * filtered and both attacks stop at 2^32 master-key candidates (K_25, K_26, K_27 are
 * recovered; the key schedule makes K_24..K_27 the whole 128-bit key state).  The K24 rej
 * column measures that directly.
 *
 * The cipher is the artifact's reference implementation, ../cipher_ref/gift64_ref.c,
 * included by relative path (its main() is renamed and run first: the three official
 * GIFT-64 known-answer vectors).  Every round below is its gift_round(); X_21 is reached
 * with 21 gift_round calls from the byte-reversed plaintext, as in the attacks.
 *
 * The PRNG is the xorshift generator of ../../../DEFAULT/Codes/key_recovery_validation/
 * check_default_positions.c with fixed seeds (not rand()), so the counts are the same on
 * every platform.  Each position has its own stream, which hands out one seed per key
 * (splitmix64-finalized); each key's master key and base plaintexts come from its own
 * stream started at that seed.  Keys are split across OpenMP threads without the counts
 * depending on the number of threads (or on OpenMP being there at all).
 *
 * CLI:  check_gift64_byte_fault [-k n_keys] [-m n_per_key]
 *       defaults 1000 keys x 1000 structures per key at each of the 8 positions (8 x 10^6
 *       structures); the shipped output is
 *       ../../Results/paper/key_recovery_validation/gift64_byte_fault_check.txt.
 *       Run from this directory (the property files are read by relative path).
 *       Threads: OMP_NUM_THREADS.  With a much smaller sample a rarely unbalanced bit
 *       of X_26 can look balanced (bit 42 at byte 0 did with -k 10 -m 100), so the
 *       two X_26 equalities need a sample of the default size; the other checks do not.
 *       Measured on Windows (MinGW gcc 11.2): 140.5 s on 20 threads.
 * Build: make (-O3 and -fopenmp where the compiler has them); without -fopenmp the tool
 *       runs on one thread and prints the same counts.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

#define main gift64_ref_main
#include "../cipher_ref/gift64_ref.c"
#undef main

#define FAULT_STATE 21                      /* X_{R-7} */
#define NPOS 8

static uint8_t INV_GS[16];

static uint64_t xs64s(uint64_t *s) { uint64_t x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static void rnd_bytes_s(uint64_t *s, uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)(xs64s(s) >> 24); }
/* splitmix64 finalizer: a bijection with 0 -> 0 (as in check_default_positions.c) */
static uint64_t mix64(uint64_t z) { z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27; z *= 0x94D049BB133111EBULL; return z ^ (z >> 31); }

static uint64_t load64(const uint8_t s[8]) { uint64_t x = 0; for (int i = 7; i >= 0; i--) x = (x << 8) | s[i]; return x; }
static int popc64(uint64_t x) { int c = 0; while (x) { x &= x - 1; c++; } return c; }

/* bit set of the supports of a property file; returns the number of props, *all_w1 = 1 iff
   every prop is a single bit */
static int load_bits(const char *fn, uint64_t *bits, int *all_w1) {
    FILE *f = fopen(fn, "r"); if (!f) { perror(fn); exit(1); }
    char line[4096]; int n = 0; *bits = 0; *all_w1 = 1;
    while (fgets(line, sizeof line, f)) {
        char *p = strstr(line, "support=["); if (!p) continue; p += 9;
        int w = 0;
        for (;;) { while (*p == ' ' || *p == ',') p++; if (*p == ']' || !*p || *p == '\n') break;
                   int b = (int)strtol(p, &p, 10);
                   if (b < 0 || b > 63) { fprintf(stderr, "%s: bit %d out of range\n", fn, b); exit(1); }
                   *bits |= 1ULL << b; w++; }
        if (w != 1) *all_w1 = 0;
        n++;
    }
    fclose(f); return n;
}

/* per-key tallies: structures on which ... */
enum { T_B23, T_B24, T_B25, T_ODD24, T_REJ24, T_ODD25, T_REJ25, T_ODD26, T_B27, NT };
static const char *tname[NT] = {"X_23 bit", "X_24 bit", "X_25 bit", "X_24 odd", "K24 rej",
                                "X_25 odd", "K25 rej", "X_26 odd", "X_27 bit"};

static inline int nib(const uint8_t s[8], int n) { return (n & 1) ? (s[n >> 1] >> 4) : (s[n >> 1] & 0xf); }

/* one key: n_per_key structures at byte position pos; out[] = tallies, *or26 = OR over the
   structures of the X_26 XOR sums (bit j set iff bit j of X_26 is unbalanced on some structure) */
static void validate_key(int pos, uint64_t seed, int n_per_key, int out[NT], uint64_t *or26) {
    uint64_t s = seed; uint8_t mk[16], rk[GIFT64_ROUNDS][16];
    rnd_bytes_s(&s, mk, 16);
    key_schedule(rk, mk);
    memset(out, 0, NT * sizeof(int)); *or26 = 0;
    for (int t = 0; t < n_per_key; t++) {
        uint8_t p[8], st[8];
        rnd_bytes_s(&s, p, 8);
        for (int i = 0; i < 8; i++) st[i] = p[7 - i];                 /* as the attacks load P */
        for (int r = 0; r < FAULT_STATE; r++) gift_round(st, rk[r], r);  /* X_21 */
        uint8_t sum[5][8];            /* XOR over the structure of X_23 .. X_27 */
        uint16_t par[3][16];          /* bit v of par[k][n]: value v of nibble n of X_{24+k} occurs an odd number of times */
        uint8_t acc[2][16][4];        /* acc[k][n][d] = XOR of S^-1(S(x) ^ d), x = nibble n of X_{24+k} */
        memset(sum, 0, sizeof sum); memset(par, 0, sizeof par); memset(acc, 0, sizeof acc);
        for (int v = 0; v < 256; v++) {
            uint8_t x[8]; memcpy(x, st, 8);
            x[pos] = (uint8_t)v;                                           /* byte fault */
            for (int r = FAULT_STATE; r < GIFT64_ROUNDS - 1; r++) {       /* rounds 21..26 */
                gift_round(x, rk[r], r);                                   /* x = X_{r+1} */
                int xr = r + 1;
                if (xr >= 23) for (int i = 0; i < 8; i++) sum[xr - 23][i] ^= x[i];
                if (xr >= 24 && xr <= 26)
                    for (int n = 0; n < 16; n++) {
                        int a = nib(x, n);
                        par[xr - 24][n] ^= (uint16_t)(1u << a);
                        if (xr <= 25) for (int d = 1; d < 4; d++) acc[xr - 24][n][d] ^= INV_GS[GS[a] ^ d];
                    }
            }
        }
        uint64_t u[5]; for (int k = 0; k < 5; k++) u[k] = load64(sum[k]);
        int odd[3] = {0, 0, 0}, rej[2] = {0, 0};
        for (int k = 0; k < 3; k++) for (int n = 0; n < 16; n++) if (par[k][n]) odd[k] = 1;
        for (int k = 0; k < 2; k++) for (int n = 0; n < 16; n++) for (int d = 1; d < 4; d++) if (acc[k][n][d]) rej[k] = 1;
        out[T_B23] += u[0] != 0; out[T_B24] += u[1] != 0; out[T_B25] += u[2] != 0;
        out[T_ODD24] += odd[0]; out[T_REJ24] += rej[0];
        out[T_ODD25] += odd[1]; out[T_REJ25] += rej[1];
        out[T_ODD26] += odd[2]; out[T_B27] += u[4] != 0;
        *or26 |= u[3];
    }
}

static double wall_seconds(void) {
#ifdef _OPENMP
    return omp_get_wtime();
#else
    return (double)clock() / CLOCKS_PER_SEC;
#endif
}
static void usage(void) {
    fprintf(stderr, "usage: check_gift64_byte_fault [-k n_keys] [-m n_per_key]   (defaults 1000 keys x 1000 structures per key at each of the 8 byte positions)\n");
    exit(2);
}
static void print_bits(uint64_t b) {
    int first = 1; printf("[");
    for (int j = 0; j < 64; j++) if ((b >> j) & 1) { printf(first ? "%d" : ", %d", j); first = 0; }
    printf("]");
}

#define PDIR "../kifa_property/5r_byte_fault/"
#define F2R PDIR "properties_2r_byte_fault.txt"
#define F3R PDIR "properties_3r_byte_fault.txt"
#define F4R PDIR "properties_4r_byte_fault.txt"
#define F5R PDIR "properties_5r_byte_fault.txt"
#define F5P PDIR "properties_5r_posinv.txt"

int main(int argc, char **argv) {
    int n_keys = 1000, n_per_key = 1000;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-k") || !strcmp(argv[i], "-m")) && i + 1 < argc) {
            int v = atoi(argv[i + 1]); if (argv[i][1] == 'k') n_keys = v; else n_per_key = v; i++;
        } else usage();
    }
    if (n_keys < 1 || n_per_key < 1) usage();
    double t0 = wall_seconds();
    gift64_init();
    for (int i = 0; i < 16; i++) INV_GS[GS[i]] = (uint8_t)i;
    printf("GIFT-64 byte-fault check (7R attacks): byte fault at X_21 = X_{R-7}, all %d byte positions, "
           "%d keys x %d structures per key at each, xorshift seed fixed\n", NPOS, n_keys, n_per_key);
    printf("reference cipher (../cipher_ref/gift64_ref.c) known-answer vectors:\n");
    fflush(stdout);
    if (gift64_ref_main() != 0) { printf("reference cipher FAILS its known-answer vectors\n"); return 2; }

    int all_ok = 1;
    const char *fn[5] = {F2R, F3R, F4R, F5R, F5P};
    uint64_t fb[5]; int fnp[5], fw1[5];
    for (int k = 0; k < 5; k++) fnp[k] = load_bits(fn[k], &fb[k], &fw1[k]);
    printf("property files (supports = bit indices of the state the file applies to):\n");
    const char *fst[5] = {"X_23", "X_24", "X_25", "X_26", "X_26"};
    for (int k = 0; k < 5; k++)
        printf("  %s: %d props, %s, at %s\n", fn[k], fnp[k], fw1[k] ? "all single bits" : "NOT all single bits", fst[k]);
    for (int k = 0; k < 3; k++) {
        int full = fnp[k] == 64 && fw1[k] && fb[k] == ~0ULL;
        printf("  %s lists exactly the 64 single bits: %s\n", fn[k], full ? "yes" : "NO");
        if (!full) all_ok = 0;
    }
    printf("columns: structures (of %d per position) on which\n"
           "  X_23 bit / X_24 bit / X_25 bit : some bit of X_{R-5} / X_{R-4} / X_{R-3} has a nonzero XOR over the structure (0 expected)\n"
           "  X_24 odd : some nibble of X_{R-4} = X_24 takes some value an odd number of times (0 expected)\n"
           "  K24 rej  : some wrong guess of K-bar_{R-4} = K-bar_24 (delta 1..3 on a nibble) gives a nonzero bit XOR at X_24 (0 expected)\n"
           "  X_25 odd : some nibble of X_{R-3} = X_25 takes some value an odd number of times (information)\n"
           "  K25 rej  : some wrong guess of K-bar_{R-3} = K-bar_25 gives a nonzero bit XOR at X_25 (information)\n"
           "  X_26 odd : some nibble of X_{R-2} = X_26 takes some value an odd number of times (CONTROL, must be > 0)\n"
           "  X_27 bit : some bit of X_{R-1} = X_27 has a nonzero XOR (CONTROL, must be > 0)\n"
           "  X_26 bal : number of bits of X_{R-2} = X_26 balanced on every structure of the position\n",
           n_keys * n_per_key);

    long total = (long)NPOS * n_keys;
    uint64_t *seed = malloc((size_t)total * sizeof *seed);
    int (*pk)[NT] = malloc((size_t)total * sizeof *pk);
    uint64_t *po = malloc((size_t)total * sizeof *po);
    if (!seed || !pk || !po) { fprintf(stderr, "out of memory\n"); return 1; }
    for (int p = 0; p < NPOS; p++) {                 /* one stream per position hands out the key seeds */
        uint64_t s = mix64(0x9E3779B97F4A7C15ULL ^ 0x6A09E667F3BCC909ULL ^ (uint64_t)(p + 1) * 0xA0761D6478BD642FULL);
        if (!s) s = 1;
        for (int j = 0; j < n_keys; j++) seed[(size_t)p * n_keys + j] = mix64(xs64s(&s));
    }
#ifdef _OPENMP
    #pragma omp parallel for schedule(dynamic, 1)
#endif
    for (long idx = 0; idx < total; idx++)
        validate_key((int)(idx / n_keys), seed[idx], n_per_key, pk[idx], &po[idx]);

    int tot[NPOS][NT]; uint64_t unb26[NPOS];
    memset(tot, 0, sizeof tot); memset(unb26, 0, sizeof unb26);
    for (int p = 0; p < NPOS; p++) for (int j = 0; j < n_keys; j++) {
        size_t i = (size_t)p * n_keys + j;
        for (int c = 0; c < NT; c++) tot[p][c] += pk[i][c];
        unb26[p] |= po[i];
    }
    free(seed); free(pk); free(po);

    printf("\n  pos |");
    for (int c = 0; c < NT; c++) printf(" %8s", tname[c]);
    printf(" | X_26 bal\n");
    uint64_t inter = ~0ULL;
    for (int p = 0; p < NPOS; p++) {
        printf("  %3d |", p);
        for (int c = 0; c < NT; c++) printf(" %8d", tot[p][c]);
        uint64_t bal = ~unb26[p]; inter &= bal;
        printf(" | %8d\n", popc64(bal));
        for (int c = T_B23; c <= T_REJ24; c++) if (tot[p][c]) all_ok = 0;
        if (tot[p][T_ODD26] == 0 || tot[p][T_B27] == 0) all_ok = 0;
    }
    uint64_t bal0 = ~unb26[0];
    int eq0 = bal0 == fb[3] && fw1[3], eqi = inter == fb[4] && fw1[4];
    if (!eq0 || !eqi) all_ok = 0;
    printf("\nX_26 bits balanced at byte 0 (%d): ", popc64(bal0)); print_bits(bal0); printf("\n");
    printf("  = the %d supports of %s: %s\n", fnp[3], F5R, eq0 ? "yes" : "NO");
    printf("X_26 bits balanced at every byte position (%d): ", popc64(inter)); print_bits(inter); printf("\n");
    printf("  = the %d supports of %s: %s\n", fnp[4], F5P, eqi ? "yes" : "NO");
    printf("byte-0 bits of X_26 not balanced at every position: "); print_bits(bal0 & ~inter); printf("\n");

    printf("\n%s\n", all_ok ? "ALL CHECKS PASS" : "SOME CHECK FAILS");
    printf("Time: %.1fs\n", wall_seconds() - t0);
    return all_ok ? 0 : 1;
}
