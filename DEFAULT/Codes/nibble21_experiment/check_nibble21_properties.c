/*
 * DEFAULT nibble-21 property check, for the fixed-position experiment of this directory.
 *
 * Fault: nibble 21 of X_19 = X_{R-9} of the last DEFAULT-LAYER (bits 84..87, the high nibble
 * of byte 10) takes all 16 values; rounds 19..27 follow.  States: X_25, X_26, X_27 (S-box
 * inputs of rounds 25..27) and X_28 = the ciphertext.  For both key schedules (rotating =
 * published, simple = every round key is the master key) this tool
 *
 *   1. measures the balanced spaces at X_25..X_28 for a fault at nibble 0 and at nibble 21
 *      the way check_default_properties does (one row per structure, a fresh random key and
 *      base plaintext each, the row being the XOR over the structure of the state; the
 *      balanced masks are the kernel of the row matrix), and checks that the nibble-0 space
 *      lies inside the nibble-21 space at every state;
 *   2. checks the four nibble-21 files of kifa_property/: each lies in the nibble-21 space
 *      and spans it, and its first props are the nibble-0 file verbatim;
 *   3. checks that the extra dimensions are key-independent: the key-dependent image rank
 *      (nibble components u with u.S^-1 not affine) of each nibble-21 file equals that of the
 *      nibble-0 file, every extra prop has all its nibble components affine, and each extra
 *      prop at X_r lifts through round r (u -> the linear part of u.S^-1, then P) to a mask
 *      in the nibble-21 space at X_{r+1} but not in the nibble-0 space there; at X_27 the
 *      three lifts span the whole 3-dimensional ciphertext space;
 *   4. validates every prop of the four files at nibble 21 on n_keys random master keys x
 *      n_per_key fault structures per key (fresh base plaintexts; default 1000 x 1000 =
 *      10^6 structures per key schedule): structures with some prop unbalanced, 0 expected;
 *      controls that must fail: the X_25 unit bits 4i+1 and 4i+3 and the X_27 unit bits,
 *      which lie outside the nibble-21 spaces;
 *   5. negative control: the same files at nibble 0 (n_keys/10 x n_per_key/10 structures):
 *      the extra props must be unbalanced in some structures, the nibble-0 props in none.
 *
 * The PRNG is a xorshift generator with fixed seeds (splitmix64-finalized per-key seeds, as
 * in check_default_properties.c, with other stream constants), so the counts are the same on
 * every platform and for any number of OpenMP threads.
 *
 * CLI:   check_nibble21_properties [-k n_keys] [-m n_per_key] [n_disc]
 *        defaults 1000, 1000, 1000; the shipped output is
 *        DEFAULT/Results/paper/nibble21_experiment/property_check.txt.
 *        Run it from this directory (the property paths are relative to it).
 * Build: make check_nibble21_properties (-O3, and -fopenmp where the compiler has it; no
 *        -march=native).  Without OpenMP it runs on one thread and prints the same counts.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

// --- DEFAULT Cipher Components (as in the attacks and check_default_properties.c) ---
const uint8_t default_layer_sbox[16] = {0x0, 0x3, 0x7, 0xe, 0xd, 0x4, 0xa, 0x9, 0xc, 0xf, 0x1, 0x8, 0xb, 0x2, 0x6, 0x5};
const uint8_t default_core_sbox[16] = {0x1, 0x9, 0x6, 0xf, 0x7, 0xc, 0x8, 0x2, 0xa, 0xe, 0xd, 0x0, 0x4, 0x3, 0xb, 0x5};
const uint8_t default_bit_perm[128] = {0, 33, 66, 99, 96, 1, 34, 67, 64, 97, 2, 35, 32, 65, 98, 3, 4, 37, 70, 103, 100, 5, 38, 71, 68, 101, 6, 39, 36, 69, 102, 7, 8, 41, 74, 107, 104, 9, 42, 75, 72, 105, 10, 43, 40, 73, 106, 11, 12, 45, 78, 111, 108, 13, 46, 79, 76, 109, 14, 47, 44, 77, 110, 15, 16, 49, 82, 115, 112, 17, 50, 83, 80, 113, 18, 51, 48, 81, 114, 19, 20, 53, 86, 119, 116, 21, 54, 87, 84, 117, 22, 55, 52, 85, 118, 23, 24, 57, 90, 123, 120, 25, 58, 91, 88, 121, 26, 59, 56, 89, 122, 27, 28, 61, 94, 127, 124, 29, 62, 95, 92, 125, 30, 63, 60, 93, 126, 31};
const uint8_t default_rc[28] = {1, 3, 7, 15, 31, 62, 61, 59, 55, 47, 30, 60, 57, 51, 39, 14, 29, 58, 53, 43, 22, 44, 24, 48, 33, 2, 5, 11};

uint8_t inv_sbox[16];
void init_inv() { for(int i=0; i<16; i++) inv_sbox[default_layer_sbox[i]]=i; }
void slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_layer_sbox[s[i]&0xf]|(default_layer_sbox[s[i]>>4]<<4); }
void core_slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_core_sbox[s[i]&0xf]|(default_core_sbox[s[i]>>4]<<4); }
void player(uint8_t s[16]) { uint8_t t[16]={0,}; for(int i=0; i<128; i++) { int src_byte = i / 8; int src_bit = i % 8; int dest_byte = default_bit_perm[i] / 8; int dest_bit = default_bit_perm[i] % 8; uint8_t bit = (s[src_byte] >> src_bit) & 1; t[dest_byte] |= (bit << dest_bit); } memcpy(s, t, 16); }
void rc_add(uint8_t s[16], int r) { uint8_t c = default_rc[r]; s[15]^=0x80; s[2]^=((c>>5)&1)<<7|((c>>4)&1)<<3; s[1]^=((c>>3)&1)<<7|((c>>2)&1)<<3; s[0]^=((c>>1)&1)<<7|(c&1)<<3; }
void key_add(uint8_t s[16], const uint8_t k[16]) { for(int i=0; i<16; i++) s[i]^=k[i]; }

void default_key_schedule(uint8_t rk[4][16], const uint8_t mk[16]) {
    uint8_t mk_t[16]; for(int i=0; i<16; i++) mk_t[i]=mk[15-i];
    memcpy(rk[0], mk_t, 16); memcpy(rk[1], mk_t, 16);
    for(int i=0; i<4; i++) { slayer(rk[1]); player(rk[1]); rk[1][15] ^= 0x80; }
    memcpy(rk[2], rk[1], 16); for(int i=0; i<4; i++) { slayer(rk[2]); player(rk[2]); rk[2][15] ^= 0x80; }
    memcpy(rk[3], rk[2], 16); for(int i=0; i<4; i++) { slayer(rk[3]); player(rk[3]); rk[3][15] ^= 0x80; }
}
void simple_key_schedule(uint8_t rk[4][16], const uint8_t mk[16]) {
    uint8_t mk_t[16]; for(int i=0; i<16; i++) mk_t[i]=mk[15-i];
    for(int k=0; k<4; k++) memcpy(rk[k], mk_t, 16);
}
static void round_keys(int ks, const uint8_t mk[16], uint8_t rk[4][16]) { if (ks) simple_key_schedule(rk, mk); else default_key_schedule(rk, mk); }

static uint64_t xs64s(uint64_t *s) { uint64_t x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static void rnd_bytes_s(uint64_t *s, uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)(xs64s(s) >> 24); }
static uint64_t mix64(uint64_t z) { z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27; z *= 0x94D049BB133111EBULL; return z ^ (z >> 31); }
static inline int nib_get(const uint8_t s[16], int n) { return (n & 1) ? (s[n >> 1] >> 4) : (s[n >> 1] & 0xf); }
static inline int par8(unsigned x) { x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (int)(x & 1); }

typedef struct { uint8_t b[16]; } Mask;
static int AFF[16], LIN[16];   /* AFF[u]: u.S^-1 affine; LIN[u]: its linear part (u.S^-1(y) = LIN[u].y + c) */
static void init_affine(void) {
    for (int u = 0; u < 16; u++) {
        int f[16]; for (int y = 0; y < 16; y++) f[y] = par8((unsigned)(u & inv_sbox[y]));
        for (int i = 0; i < 4; i++) for (int y = 0; y < 16; y++) if (y & (1 << i)) f[y] ^= f[y ^ (1 << i)];
        int deg = 0; for (int y = 0; y < 16; y++) if (f[y]) { int w = __builtin_popcount((unsigned)y); if (w > deg) deg = w; }
        AFF[u] = (deg <= 1);
        LIN[u] = 0; if (AFF[u]) for (int i = 0; i < 4; i++) if (f[1 << i]) LIN[u] |= 1 << i;
    }
}
static int load_masks(const char *fn, Mask *m, int max) {
    FILE *f = fopen(fn, "r"); if (!f) { perror(fn); exit(1); }
    char line[8192]; int n = 0;
    while (fgets(line, sizeof line, f)) {
        char *p = strstr(line, "support=["); if (!p) continue; p += 9;
        if (n >= max) { fprintf(stderr, "%s: too many props\n", fn); exit(1); }
        memset(&m[n], 0, sizeof(Mask));
        for (;;) { while (*p == ' ' || *p == ',') p++; if (*p == ']' || !*p || *p == '\n') break;
                   int b = (int)strtol(p, &p, 10); m[n].b[b >> 3] |= (uint8_t)(1 << (b & 7)); }
        n++;
    }
    fclose(f); return n;
}
static int mdot(const Mask *m, const uint8_t s[16]) { int p = 0; for (int i = 0; i < 16; i++) p ^= par8(m->b[i] & s[i]); return p; }

/* GF(2) row basis over 128 bits, pivot = highest set bit */
typedef struct { uint8_t row[128][16]; int has[128]; int rank; } Basis;
static int hibit(const uint8_t x[16]) { for (int i = 127; i >= 0; i--) if ((x[i >> 3] >> (i & 7)) & 1) return i; return -1; }
static int basis_insert(Basis *B, const uint8_t v[16]) {
    uint8_t x[16]; memcpy(x, v, 16);
    for (;;) { int h = hibit(x); if (h < 0) return 0;
               if (!B->has[h]) { memcpy(B->row[h], x, 16); B->has[h] = 1; B->rank++; return 1; }
               for (int i = 0; i < 16; i++) x[i] ^= B->row[h][i]; }
}
static int in_kernel(const Basis *B, const Mask *m) { for (int h = 0; h < 128; h++) if (B->has[h] && mdot(m, B->row[h])) return 0; return 1; }
static int span_dim(const Mask *m, int cnt) { Basis *B = calloc(1, sizeof(Basis)); for (int k = 0; k < cnt; k++) basis_insert(B, m[k].b); int d = B->rank; free(B); return d; }
static uint32_t nonaff_bits(const Mask *m) { uint32_t r = 0; for (int n = 0; n < 32; n++) { int u = nib_get(m->b, n); if (u && !AFF[u]) r |= 1u << n; } return r; }
static int key_image_rank(const Mask *m, int cnt) {
    uint32_t v[128]; for (int k = 0; k < cnt; k++) v[k] = nonaff_bits(&m[k]);
    int rank = 0;
    for (int bit = 31; bit >= 0; bit--) {
        int piv = -1; for (int i = rank; i < cnt; i++) if ((v[i] >> bit) & 1) { piv = i; break; }
        if (piv < 0) continue;
        uint32_t t = v[piv]; v[piv] = v[rank]; v[rank] = t;
        for (int i = 0; i < cnt; i++) if (i != rank && ((v[i] >> bit) & 1)) v[i] ^= v[rank];
        rank++;
    }
    return rank;
}
/* kernel basis of a row basis (one vector per free column) */
static int kernel_of(const Basis *B, Mask *K) {
    static uint8_t R[128][16]; int nr = 0; for (int h = 127; h >= 0; h--) if (B->has[h]) memcpy(R[nr++], B->row[h], 16);
    int pc[128]; for (int i = 0; i < nr; i++) { pc[i] = hibit(R[i]); for (int j = 0; j < nr; j++) if (j != i && ((R[j][pc[i] >> 3] >> (pc[i] & 7)) & 1)) for (int b = 0; b < 16; b++) R[j][b] ^= R[i][b]; }
    int ispiv[128] = {0}; for (int i = 0; i < nr; i++) ispiv[pc[i]] = 1;
    int nk = 0;
    for (int f = 0; f < 128; f++) if (!ispiv[f]) { memset(&K[nk], 0, sizeof(Mask)); K[nk].b[f >> 3] |= (uint8_t)(1 << (f & 7));
        for (int i = 0; i < nr; i++) if ((R[i][f >> 3] >> (f & 7)) & 1) K[nk].b[pc[i] >> 3] |= (uint8_t)(1 << (pc[i] & 7)); nk++; }
    return nk;
}
/* an affine-only mask at X_r -> the mask on X_{r+1} with the same sum over an even structure */
static Mask lift(const Mask *a) {
    Mask w; memset(&w, 0, sizeof w);
    for (int n = 0; n < 32; n++) { int u = nib_get(a->b, n); int l = u ? LIN[u] : 0; w.b[n >> 1] |= (uint8_t)((n & 1) ? l << 4 : l); }
    player(w.b); return w;
}

#define NST 4   /* X_25, X_26, X_27, X_28 = ciphertext */
/* XOR over one structure (fault at nibble pos of X_19) of X_25..X_28 under rk; base plaintext from *s_prng */
static void struct_sums(int pos, uint8_t rk[4][16], uint64_t *s_prng, uint8_t sum[NST][16]) {
    uint8_t st[16];
    rnd_bytes_s(s_prng, st, 16);
    for (int r = 0; r < 28; r++) { slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    for (int r = 0; r < 24; r++) { core_slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    for (int r = 0; r < 19; r++) { slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    memset(sum, 0, NST * 16);
    for (int v = 0; v < 16; v++) {
        uint8_t s[16]; memcpy(s, st, 16);
        if (pos & 1) s[pos >> 1] = (uint8_t)((s[pos >> 1] & 0x0f) | (v << 4)); else s[pos >> 1] = (uint8_t)((s[pos >> 1] & 0xf0) | v);
        for (int r = 19; r < 28; r++) {
            if (r >= 25) for (int i = 0; i < 16; i++) sum[r - 25][i] ^= s[i];
            slayer(s); player(s); rc_add(s, r); key_add(s, rk[r%4]);
        }
        for (int i = 0; i < 16; i++) sum[3][i] ^= s[i];
    }
}

#define F25 "kifa_property/properties_6r_nibble_fault_nibble21.txt"
#define F26 "kifa_property/properties_7r_nibble_fault_nibble21.txt"
#define F27 "kifa_property/properties_8r_nibble_fault_nibble21.txt"
#define F28 "kifa_property/properties_9r_ciphertext_nibble21.txt"
#define G25 "../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt"
#define G26 "../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt"
#define G27 "../kifa_property/8r_nibble_fault/properties_8r_nibble_fault.txt"

static Mask FM[NST][128], GM[3][128]; static int FN[NST], GN[3];
static Mask CTL25[64], CTL27[128];      /* X_25 unit bits 4i+1, 4i+3; X_27 unit bits */

/* tally of one structure: [0..3] some prop of file k unbalanced, [4..7] some EXTRA prop (index >= nibble-0 count)
   unbalanced, [8..11] some nibble-0 prop unbalanced, [12] some X_25 control bit unbalanced, [13] some X_27 unit bit */
#define NT 14
static void tally(uint8_t sum[NST][16], int out[NT]) {
    for (int k = 0; k < NST; k++) {
        int n0 = k < 3 ? GN[k] : 0, any = 0, ex = 0, base = 0;
        for (int i = 0; i < FN[k]; i++) if (mdot(&FM[k][i], sum[k])) { any = 1; if (i >= n0) ex = 1; else base = 1; }
        out[k] += any; out[4 + k] += ex; out[8 + k] += base;
    }
    int c = 0; for (int i = 0; i < 64; i++) if (mdot(&CTL25[i], sum[0])) { c = 1; break; }
    out[12] += c;
    c = 0; for (int i = 0; i < 128; i++) if (mdot(&CTL27[i], sum[2])) { c = 1; break; }
    out[13] += c;
}
static void validate(int pos, int ks, uint64_t seed0, int n_keys, int n_per_key, int tot[NT]) {
    uint64_t *seed = malloc((size_t)n_keys * sizeof *seed);
    int (*pk)[NT] = malloc((size_t)n_keys * sizeof *pk);
    if (!seed || !pk) { fprintf(stderr, "out of memory\n"); exit(1); }
    uint64_t s = seed0; for (int j = 0; j < n_keys; j++) seed[j] = mix64(xs64s(&s));
#ifdef _OPENMP
    #pragma omp parallel for schedule(dynamic, 1)
#endif
    for (int j = 0; j < n_keys; j++) {
        uint64_t st = seed[j]; uint8_t mk[16], rk[4][16];
        rnd_bytes_s(&st, mk, 16); round_keys(ks, mk, rk);
        memset(pk[j], 0, sizeof pk[j]);
        for (int t = 0; t < n_per_key; t++) { uint8_t sum[NST][16]; struct_sums(pos, rk, &st, sum); tally(sum, pk[j]); }
    }
    memset(tot, 0, NT * sizeof(int));
    for (int j = 0; j < n_keys; j++) for (int c = 0; c < NT; c++) tot[c] += pk[j][c];
    free(seed); free(pk);
}
static double wall_seconds(void) {
#ifdef _OPENMP
    return omp_get_wtime();
#else
    return (double)clock() / CLOCKS_PER_SEC;
#endif
}

int main(int argc, char **argv) {
    int n_disc = 1000, n_keys = 1000, n_per_key = 1000;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-k") || !strcmp(argv[i], "-m")) && i + 1 < argc) { int v = atoi(argv[++i]); if (argv[i - 1][1] == 'k') n_keys = v; else n_per_key = v; }
        else if (argv[i][0] != '-') n_disc = atoi(argv[i]);
        else { fprintf(stderr, "usage: check_nibble21_properties [-k n_keys] [-m n_per_key] [n_disc]\n"); return 2; }
    }
    if (n_disc < 1 || n_keys < 10 || n_per_key < 10) { fprintf(stderr, "need n_disc >= 1, n_keys >= 10, n_per_key >= 10\n"); return 2; }
    init_inv(); init_affine();
    double t0 = wall_seconds();
    const char *fname[NST] = {F25, F26, F27, F28}, *gname[3] = {G25, G26, G27};
    const char *stn[NST] = {"X_25", "X_26", "X_27", "X_28"};
    for (int k = 0; k < NST; k++) FN[k] = load_masks(fname[k], FM[k], 128);
    for (int k = 0; k < 3; k++) GN[k] = load_masks(gname[k], GM[k], 128);
    for (int i = 0; i < 32; i++) for (int t = 0; t < 2; t++) { int b = 4 * i + 1 + 2 * t; memset(&CTL25[2 * i + t], 0, sizeof(Mask)); CTL25[2 * i + t].b[b >> 3] |= (uint8_t)(1 << (b & 7)); }
    for (int b = 0; b < 128; b++) { memset(&CTL27[b], 0, sizeof(Mask)); CTL27[b].b[b >> 3] |= (uint8_t)(1 << (b & 7)); }
    const int want0[NST] = {96, 64, 32, 0}, want21[NST] = {99, 67, 35, 3};
    int all_ok = 1;

    printf("DEFAULT nibble-21 property check: fault at nibble 21 of X_19 = X_{R-9} (bits 84..87) of the last DEFAULT-LAYER; n_disc=%d per (position, key schedule);"
           " validation %d keys x %d structures per key at nibble 21, negative control %d x %d at nibble 0; xorshift seed fixed\n",
           n_disc, n_keys, n_per_key, n_keys / 10, n_per_key / 10);
    printf("nibble-21 files: %s (%d), %s (%d), %s (%d), %s (%d)\n", F25, FN[0], F26, FN[1], F27, FN[2], F28, FN[3]);
    printf("nibble-0 files:  %s (%d), %s (%d), %s (%d)\n", G25, GN[0], G26, GN[1], G27, GN[2]);
    {   /* file-only facts */
        int pre_ok = 1;
        for (int k = 0; k < 3; k++) for (int i = 0; i < GN[k]; i++) if (memcmp(&FM[k][i], &GM[k][i], sizeof(Mask))) pre_ok = 0;
        printf("first props of each nibble-21 file = the nibble-0 file verbatim (64 / 64 / 32 props): %s\n", pre_ok ? "yes" : "NO");
        all_ok &= pre_ok;
        printf("span dim / key-dependent image rank / key-independent (affine-only) part: nibble-21 files");
        for (int k = 0; k < NST; k++) { int sd = span_dim(FM[k], FN[k]), kr = key_image_rank(FM[k], FN[k]); printf(" %s %d/%d/%d%s", stn[k], sd, kr, sd - kr, k < NST - 1 ? "," : ""); }
        printf("; nibble-0 files");
        for (int k = 0; k < 3; k++) { int sd = span_dim(GM[k], GN[k]), kr = key_image_rank(GM[k], GN[k]); printf(" %s %d/%d/%d%s", stn[k], sd, kr, sd - kr, k < 2 ? "," : ""); }
        printf("\n");
        int kr_same = 1; for (int k = 0; k < 3; k++) if (key_image_rank(FM[k], FN[k]) != key_image_rank(GM[k], GN[k]) || key_image_rank(FM[k], FN[k]) != 32) kr_same = 0;
        int ex_aff = 0, ex_tot = 0;
        for (int k = 0; k < NST; k++) for (int i = (k < 3 ? GN[k] : 0); i < FN[k]; i++) { ex_tot++; if (k == 3 || !nonaff_bits(&FM[k][i])) ex_aff++; }
        printf("extra dimensions key-independent: key-dependent image rank 32 in both files at X_25, X_26, X_27: %s; extra props with every nibble"
               " component affine through S^-1: %d of %d (X_25 %d, X_26 %d, X_27 %d; the 3 X_28 masks involve no key)\n",
               kr_same ? "yes" : "NO", ex_aff, ex_tot, FN[0] - GN[0], FN[1] - GN[1], FN[2] - GN[2]);
        all_ok &= kr_same && ex_aff == ex_tot;
    }

    for (int ks = 0; ks < 2; ks++) {
        printf("\n=== %s key schedule ===\n", ks ? "simple" : "rotating");
        Basis *B[2][NST]; static Mask K[2][NST][128]; int nk[2][NST];
        for (int p = 0; p < 2; p++) {
            int pos = p ? 21 : 0;
            uint64_t s = 0x5DEECE66DULL ^ (uint64_t)(ks * 2 + p + 1) * 0xD1B54A32D192ED03ULL;
            for (int k = 0; k < NST; k++) B[p][k] = calloc(1, sizeof(Basis));
            for (int t = 0; t < n_disc; t++) {
                uint8_t mk[16], rk[4][16], sum[NST][16]; rnd_bytes_s(&s, mk, 16); round_keys(ks, mk, rk);
                struct_sums(pos, rk, &s, sum);
                for (int k = 0; k < NST; k++) basis_insert(B[p][k], sum[k]);
            }
            for (int k = 0; k < NST; k++) nk[p][k] = kernel_of(B[p][k], K[p][k]);
        }
        printf("state | kdim nibble 0 | kdim nibble 21 | nibble-0 space inside nibble-21 | nibble-21 file: props, span, in the nibble-21 space, spans it | nibble-0 file in the nibble-21 space\n");
        for (int k = 0; k < NST; k++) {
            int inside = 1; for (int i = 0; i < nk[0][k]; i++) if (!in_kernel(B[1][k], &K[0][k][i])) inside = 0;
            int fin = 0; for (int i = 0; i < FN[k]; i++) fin += in_kernel(B[1][k], &FM[k][i]);
            int sd = span_dim(FM[k], FN[k]), spans = (fin == FN[k] && sd == nk[1][k]);
            int gin = 0; if (k < 3) for (int i = 0; i < GN[k]; i++) gin += in_kernel(B[1][k], &GM[k][i]);
            char fr[16]; snprintf(fr, sizeof fr, "%d/%d", fin, FN[k]);
            printf(" %s |          %4d |           %4d |                             %s |                          %3d, %3d, %6s, %s",
                   stn[k], nk[0][k], nk[1][k], inside ? "yes" : " NO", FN[k], sd, fr, spans ? "yes" : "NO");
            if (k < 3) printf(" | %d/%d\n", gin, GN[k]); else printf(" | -\n");
            all_ok &= inside && spans && nk[0][k] == want0[k] && nk[1][k] == want21[k] && (k == 3 || gin == GN[k]);
        }
        /* lifts of the extra props */
        for (int k = 0; k < 3; k++) {
            int in21 = 0, in0 = 0, ne = FN[k] - GN[k] - (k == 0 ? 32 : 0);   /* X_25: props 64..95 complete the nibble-0 space */
            int first = GN[k] + (k == 0 ? 32 : 0);
            Mask L[8]; int nl = 0;
            for (int i = first; i < FN[k]; i++) { Mask l = lift(&FM[k][i]); if (nl < 8) L[nl++] = l; in21 += in_kernel(B[1][k + 1], &l); in0 += in_kernel(B[0][k + 1], &l); }
            printf("lift of the %d extra %s props through round %d: in the nibble-21 space at %s %d/%d, in the nibble-0 space there %d/%d",
                   ne, stn[k], 25 + k, stn[k + 1], in21, ne, in0, ne);
            if (k == 2) { int sd = span_dim(L, nl); printf("; they span %d of the %d dimensions of the ciphertext space", sd, nk[1][3]); all_ok &= sd == nk[1][3]; }
            printf("\n");
            all_ok &= in21 == ne && in0 == 0;
        }
        for (int p = 0; p < 2; p++) for (int k = 0; k < NST; k++) free(B[p][k]);
        /* validation at nibble 21 and the negative control at nibble 0 */
        int v[NT], c[NT];
        validate(21, ks, 0xA0761D6478BD642FULL ^ (uint64_t)(ks + 1) * 0xE7037ED1A0B428DBULL, n_keys, n_per_key, v);
        printf("validation at nibble 21, %d keys x %d structures per key: structures with an unbalanced prop: %s %d, %s %d, %s %d, %s %d (0 expected)\n",
               n_keys, n_per_key, stn[0], v[0], stn[1], v[1], stn[2], v[2], stn[3], v[3]);
        printf("  controls (must be > 0): some X_25 unit bit 4i+1 or 4i+3 unbalanced in %d structures, some X_27 unit bit in %d\n", v[12], v[13]);
        all_ok &= !v[0] && !v[1] && !v[2] && !v[3] && v[12] > 0 && v[13] > 0;
        validate(0, ks, 0x8EBC6AF09C88C6E3ULL ^ (uint64_t)(ks + 1) * 0x589965CC75374CC3ULL, n_keys / 10, n_per_key / 10, c);
        printf("negative control, the same files at nibble 0, %d keys x %d structures per key: some extra prop unbalanced in %s %d, %s %d, %s %d, %s %d structures"
               " (must be > 0); some nibble-0 prop unbalanced in %d, %d, %d (0 expected)\n",
               n_keys / 10, n_per_key / 10, stn[0], c[4], stn[1], c[5], stn[2], c[6], stn[3], c[7], c[8], c[9], c[10]);
        all_ok &= c[4] > 0 && c[5] > 0 && c[6] > 0 && c[7] > 0 && !c[8] && !c[9] && !c[10];
    }
    printf("\n%s\n", all_ok ? "ALL CHECKS PASS" : "SOME CHECK FAILED");
    printf("Time: %.1fs\n", wall_seconds() - t0);
    return all_ok ? 0 : 1;
}
