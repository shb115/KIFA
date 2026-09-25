/*
 * DEFAULT property check for the FP-9 / FP-10 KIFA attacks.
 *
 * For each fault model of those attacks (nibble fault at X_19, byte fault at
 * X_18 of the last DEFAULT-LAYER) and each key schedule (rotating = published,
 * simple = every round key is the master key), this tool
 *
 *   1. measures the balanced space at X_25, X_26 and X_27 the way the kernel
 *      miner does: one row per structure (fresh random key and base plaintext),
 *      the row being the XOR over the structure of the S-box-input state; the
 *      balanced masks are the kernel of the row matrix (kernel dim = 128 - rank);
 *   2. checks that every prop of the property file each attack stage reads lies
 *      in that kernel, and reports the span dimension of the file and the rank
 *      of its key-dependent part (nibble components u with u.S^-1 not affine),
 *      which must be 32 for the attacks' single-nibble masks to exist;
 *   3. validates every prop on fresh structures, the protocol of the BAKSHEESH and
 *      GIFT-128 kernel-miner validation: n_keys random master keys and, for each
 *      key, n_per_key fault structures with fresh base plaintexts (default
 *      1000 keys x 1000 structures per key = 10^6 structures, for the nibble and
 *      the byte fault alike); it counts the structures on which a prop is not
 *      balanced (0 expected), with controls that must fail: the X_25 unit bits
 *      4i+1 and 4i+3, which are not balanced;
 *   4. reports, at each state, the smallest number of nibbles that carries a
 *      nonzero balanced mask, in the S-box-input frame of the property files and
 *      in the S-box-output frame of the previous round (the frame of the miner's
 *      summary files);
 *   5. checks, once, the Stage-1 algebra of paper Section 4.1 on the S-box and the
 *      32 X_27 props (the 8r nibble file; the 9r byte file has the same masks):
 *      the components u with u.S^-1 of degree <= 1 are exactly {0,1,6,7,8,9,e,f},
 *      a 3-dimensional subspace; the key-dependent part of a nibble mask u is the
 *      one bit u_1 xor u_2, of rank 32 over the 32 props; Gaussian elimination
 *      gives, for every nibble, a combination of the props whose key-dependent
 *      part is that nibble alone; exactly 12 props have weight 4, each on bit 2 of
 *      four nibbles in 2 Q-groups (nibble / 4) and 4 R-groups (nibble mod 8); and
 *      no nonzero mask of their span lies within 3 or fewer nibbles (compared at
 *      the end with the X_27 kernels measured in step 4).  Pure algebra, no
 *      structures, so the same lines on every run.
 *
 * The PRNG is a xorshift generator with fixed seeds (not rand()), so the counts
 * are the same on every platform.  It is reseeded for each fault model and key
 * schedule; discovery draws a key and a base plaintext per structure from it,
 * then validation draws one seed per key from it (splitmix64-finalized), and each
 * key's master key and base plaintexts come from its own xorshift stream started
 * at that seed.  The keys are therefore split across OpenMP threads without the
 * counts depending on the number of threads (or on OpenMP being there at all).
 *
 * CLI:  check_default_properties [-k n_keys] [-m n_per_key] [n_disc]
 *       defaults n_disc 1000, n_keys 1000, n_per_key 1000; the shipped output
 *       default_property_check.txt (about 75 s on 20 threads with -march=native,
 *       about 110 s without, as for the shipped output; the byte fault most of it;
 *       about 12.5 minutes on one thread).  Threads: OMP_NUM_THREADS.
 *       check_default_properties n_disc n_val_nibble [n_val_byte]
 *       the earlier protocol, kept for backward compatibility: a fresh key for
 *       every validation structure, n_val_nibble nibble-fault and n_val_byte
 *       (default 20000) byte-fault structures, run on one thread;
 *       `1000 100000 20000` gives the earlier output (1e5 / 2e4 structures).
 *       -k / -m apply to the default protocol only.
 * Build: make (-O3 -march=native -fopenmp where the compiler has them); without
 *       -fopenmp the tool runs on one thread and prints the same counts.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

// --- DEFAULT Cipher Components ---
const uint8_t default_layer_sbox[16] = {0x0, 0x3, 0x7, 0xe, 0xd, 0x4, 0xa, 0x9, 0xc, 0xf, 0x1, 0x8, 0xb, 0x2, 0x6, 0x5};
const uint8_t default_core_sbox[16] = {0x1, 0x9, 0x6, 0xf, 0x7, 0xc, 0x8, 0x2, 0xa, 0xe, 0xd, 0x0, 0x4, 0x3, 0xb, 0x5};
const uint8_t default_bit_perm[128] = {0, 33, 66, 99, 96, 1, 34, 67, 64, 97, 2, 35, 32, 65, 98, 3, 4, 37, 70, 103, 100, 5, 38, 71, 68, 101, 6, 39, 36, 69, 102, 7, 8, 41, 74, 107, 104, 9, 42, 75, 72, 105, 10, 43, 40, 73, 106, 11, 12, 45, 78, 111, 108, 13, 46, 79, 76, 109, 14, 47, 44, 77, 110, 15, 16, 49, 82, 115, 112, 17, 50, 83, 80, 113, 18, 51, 48, 81, 114, 19, 20, 53, 86, 119, 116, 21, 54, 87, 84, 117, 22, 55, 52, 85, 118, 23, 24, 57, 90, 123, 120, 25, 58, 91, 88, 121, 26, 59, 56, 89, 122, 27, 28, 61, 94, 127, 124, 29, 62, 95, 92, 125, 30, 63, 60, 93, 126, 31};
const uint8_t default_rc[28] = {1, 3, 7, 15, 31, 62, 61, 59, 55, 47, 30, 60, 57, 51, 39, 14, 29, 58, 53, 43, 22, 44, 24, 48, 33, 2, 5, 11};

uint8_t inv_sbox[16];
void init_inv() { for(int i=0; i<16; i++) inv_sbox[default_layer_sbox[i]]=i; }
void slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_layer_sbox[s[i]&0xf]|(default_layer_sbox[s[i]>>4]<<4); }
void core_slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_core_sbox[s[i]&0xf]|(default_core_sbox[s[i]>>4]<<4); }
void player(uint8_t s[16]) { uint8_t t[16]={0,}; for(int i=0; i<128; i++) { int src_byte = i / 8; int src_bit = i % 8; int dest_byte = default_bit_perm[i] / 8; int dest_bit = default_bit_perm[i] % 8; uint8_t bit = (s[src_byte] >> src_bit) & 1; t[dest_byte] |= (bit << dest_bit); } memcpy(s, t, 16); }
void inv_player(uint8_t s[16]) { uint8_t t[16]={0,}; for(int i=0; i<128; i++) { int src_byte = default_bit_perm[i] / 8; int src_bit = default_bit_perm[i] % 8; int dest_byte = i / 8; int dest_bit = i % 8; uint8_t bit = (s[src_byte] >> src_bit) & 1; t[dest_byte] |= (bit << dest_bit); } memcpy(s, t, 16); }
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

static uint64_t xs_state = 0x9E3779B97F4A7C15ULL;   /* discovery / per-key seeds / earlier protocol */
static uint64_t xs64s(uint64_t *s) { uint64_t x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static uint64_t xs64(void) { return xs64s(&xs_state); }
static void rnd_bytes_s(uint64_t *s, uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)(xs64s(s) >> 24); }
static void rnd_bytes(uint8_t *b, int n) { rnd_bytes_s(&xs_state, b, n); }
/* splitmix64 finalizer: a bijection with 0 -> 0, so a nonzero xorshift output gives a
   nonzero seed, and the per-key streams do not start one step apart on the same orbit */
static uint64_t mix64(uint64_t z) { z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27; z *= 0x94D049BB133111EBULL; return z ^ (z >> 31); }
static inline int nib_get(const uint8_t s[16], int n) { return (n & 1) ? (s[n >> 1] >> 4) : (s[n >> 1] & 0xf); }
static inline int par8(unsigned x) { x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (int)(x & 1); }

typedef struct { uint8_t b[16]; } Mask;
static int AFF[16];
static void init_affine(void) {
    for (int u = 0; u < 16; u++) {
        int f[16]; for (int y = 0; y < 16; y++) f[y] = par8((unsigned)(u & inv_sbox[y]));
        for (int i = 0; i < 4; i++) for (int y = 0; y < 16; y++) if (y & (1 << i)) f[y] ^= f[y ^ (1 << i)];
        int deg = 0; for (int y = 0; y < 16; y++) if (f[y]) { int w = __builtin_popcount((unsigned)y); if (w > deg) deg = w; }
        AFF[u] = (deg <= 1);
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
static int in_kernel(const Basis *B, const Mask *m) {   /* orthogonal to every row */
    for (int h = 0; h < 128; h++) if (B->has[h] && mdot(m, B->row[h])) return 0;
    return 1;
}
/* rank of the rows restricted to a set of columns (the columns given as a list) */
static int restricted_rank(const Basis *B, const int *cols, int nc) {
    uint32_t v[128]; int nv = 0;
    for (int h = 0; h < 128; h++) if (B->has[h]) { uint32_t r = 0; for (int c = 0; c < nc; c++) if ((B->row[h][cols[c] >> 3] >> (cols[c] & 7)) & 1) r |= 1u << c; if (r) v[nv++] = r; }
    int rank = 0;
    for (int bit = nc - 1; bit >= 0; bit--) {
        int piv = -1; for (int i = rank; i < nv; i++) if ((v[i] >> bit) & 1) { piv = i; break; }
        if (piv < 0) continue;
        uint32_t t = v[piv]; v[piv] = v[rank]; v[rank] = t;
        for (int i = 0; i < nv; i++) if (i != rank && ((v[i] >> bit) & 1)) v[i] ^= v[rank];
        rank++;
    }
    return rank;
}
static int span_dim(const Mask *m, int cnt) { Basis *B = calloc(1, sizeof(Basis)); for (int k = 0; k < cnt; k++) basis_insert(B, m[k].b); int d = B->rank; free(B); return d; }
static int key_image_rank(const Mask *m, int cnt) {    /* rank of the map mask -> {nibbles with a non-affine component} */
    uint32_t v[128]; int nv = 0;
    for (int k = 0; k < cnt; k++) { uint32_t r = 0; for (int n = 0; n < 32; n++) { int u = nib_get(m[k].b, n); if (u && !AFF[u]) r |= 1u << n; } v[nv++] = r; }
    int rank = 0;
    for (int bit = 31; bit >= 0; bit--) {
        int piv = -1; for (int i = rank; i < nv; i++) if ((v[i] >> bit) & 1) { piv = i; break; }
        if (piv < 0) continue;
        uint32_t t = v[piv]; v[piv] = v[rank]; v[rank] = t;
        for (int i = 0; i < nv; i++) if (i != rank && ((v[i] >> bit) & 1)) v[i] ^= v[rank];
        rank++;
    }
    return rank;
}

/* ---- Stage-1 algebra (step 5) ---- */
static uint32_t kdep_bits(const Mask *m) {    /* bit n = u_1 xor u_2 of nibble n's component u */
    uint32_t r = 0; for (int n = 0; n < 32; n++) { int u = nib_get(m->b, n); if (((u >> 1) ^ (u >> 2)) & 1) r |= 1u << n; }
    return r;
}
static uint32_t nonaff_bits(const Mask *m) {  /* bit n = u.S^-1 not affine, the test key_image_rank uses */
    uint32_t r = 0; for (int n = 0; n < 32; n++) { int u = nib_get(m->b, n); if (u && !AFF[u]) r |= 1u << n; }
    return r;
}
/* orthogonal complement of the span of cnt masks, as a Basis (the kernel construction of main) */
static void perp_basis(const Mask *m, int cnt, Basis *out) {
    Basis *B = calloc(1, sizeof(Basis)); for (int k = 0; k < cnt; k++) basis_insert(B, m[k].b);
    static uint8_t R[128][16]; int nr = 0; for (int h = 127; h >= 0; h--) if (B->has[h]) memcpy(R[nr++], B->row[h], 16);
    int pc[128]; for (int i = 0; i < nr; i++) { pc[i] = hibit(R[i]); for (int j = 0; j < nr; j++) if (j != i && ((R[j][pc[i] >> 3] >> (pc[i] & 7)) & 1)) for (int b = 0; b < 16; b++) R[j][b] ^= R[i][b]; }
    int ispiv[128] = {0}; for (int i = 0; i < nr; i++) ispiv[pc[i]] = 1;
    memset(out, 0, sizeof(Basis));
    for (int f = 0; f < 128; f++) if (!ispiv[f]) { uint8_t v[16] = {0}; v[f >> 3] |= (uint8_t)(1 << (f & 7));
        for (int i = 0; i < nr; i++) if ((R[i][f >> 3] >> (f & 7)) & 1) v[pc[i] >> 3] |= (uint8_t)(1 << (pc[i] & 7));
        basis_insert(out, v); }
    free(B);
}
/* number of w-nibble sets T (S-box-input frame) on which the space with orthogonal complement P has a nonzero mask */
static int nib_sets_with_mask(const Basis *P, int w) {
    int idx[4]; for (int i = 0; i < w; i++) idx[i] = i;
    int cnt = 0;
    for (;;) {
        int cols[16], nc = 0;
        for (int i = 0; i < w; i++) for (int bb = 0; bb < 4; bb++) cols[nc++] = 4 * idx[i] + bb;
        if (restricted_rank(P, cols, nc) < nc) cnt++;
        int i = w - 1; while (i >= 0 && idx[i] == 32 - w + i) i--; if (i < 0) break;
        idx[i]++; for (int j = i + 1; j < w; j++) idx[j] = idx[j - 1] + 1;
    }
    return cnt;
}
/* prints the step-5 lines; returns 1 if every check holds; *minw / *minc = smallest support and its set count */
static int stage1_algebra(const Mask *m, int cnt, const Mask *m9, int cnt9, int *minw, int *minc) {
    int ok = 1;
    int same9 = (cnt9 == cnt); for (int k = 0; same9 && k < cnt; k++) same9 = !memcmp(&m[k], &m9[k], sizeof(Mask));
    printf("\n=== Stage-1 algebra at X_27 = X_{R-1} (paper Section 4.1, Stage 1): the S-box and the %d props of 8r_nibble_fault"
           " (9r_byte_fault has the same masks: %s) ===\n", cnt, same9 ? "yes" : "NO");
    ok &= same9 && cnt == 32;
    /* (1) affine components of S^-1 */
    int naff = 0, closed = 1; char list[64] = ""; char lp[128] = "";
    for (int u = 0; u < 16; u++) if (AFF[u]) { naff++; snprintf(list + strlen(list), sizeof list - strlen(list), "%s%x", naff > 1 ? "," : "", u); }
    for (int u = 0; u < 16; u++) for (int v = 0; v < 16; v++) if (AFF[u] && AFF[v] && !AFF[u ^ v]) closed = 0;
    for (int u = 1; u < 16; u++) if (AFF[u]) {   /* u.S^-1(y) = a.y + c: a from the values at 0 and at the unit vectors */
        int c = par8((unsigned)(u & inv_sbox[0])), a = 0;
        for (int i = 0; i < 4; i++) if (par8((unsigned)(u & inv_sbox[1 << i])) ^ c) a |= 1 << i;
        for (int y = 0; y < 16; y++) if (par8((unsigned)(u & inv_sbox[y])) != (par8((unsigned)(a & y)) ^ c)) ok = 0;
        snprintf(lp + strlen(lp), sizeof lp - strlen(lp), " %x->%x", u, a);
    }
    int want_aff = (naff == 8 && AFF[0x0] && AFF[0x1] && AFF[0x6] && AFF[0x7] && AFF[0x8] && AFF[0x9] && AFF[0xe] && AFF[0xf]);
    printf("components u with u.S^-1 of algebraic degree <= 1: {%s} (%d of 16; closed under XOR: %s, so a subspace of dimension %d);"
           " equal to {0,1,6,7,8,9,e,f}: %s\n", list, naff, closed ? "yes" : "NO", naff == 8 ? 3 : -1, want_aff ? "yes" : "NO");
    printf("  u.S^-1(y ^ k) = u.S^-1(y) ^ a.k with a the linear part, u -> a:%s\n", lp);
    ok &= want_aff && closed;
    /* (2) key-dependent part = u_1 xor u_2 */
    int iff = 1; for (int u = 0; u < 16; u++) if ((u && !AFF[u]) != (((u >> 1) ^ (u >> 2)) & 1)) iff = 0;
    uint32_t kv[128]; int same_tests = 1;
    for (int k = 0; k < cnt; k++) { kv[k] = kdep_bits(&m[k]); if (kv[k] != nonaff_bits(&m[k])) same_tests = 0; }
    uint32_t tv[128]; memcpy(tv, kv, sizeof(uint32_t) * (size_t)cnt);
    int rank = 0; for (int bit = 31; bit >= 0; bit--) { int piv = -1; for (int i = rank; i < cnt; i++) if ((tv[i] >> bit) & 1) { piv = i; break; }
        if (piv < 0) continue; uint32_t t = tv[piv]; tv[piv] = tv[rank]; tv[rank] = t;
        for (int i = 0; i < cnt; i++) if (i != rank && ((tv[i] >> bit) & 1)) tv[i] ^= tv[rank]; rank++; }
    printf("key-dependent part of a nibble mask u: u.S^-1 not affine iff u_1 xor u_2 = 1, for all 16 u: %s (u -> u_1 xor u_2 is linear with"
           " kernel {%s}, so one bit per nibble)\n", iff ? "yes" : "NO", list);
    printf("key-dependent bits (u_1 xor u_2 of every nibble) of the %d props: rank %d; the same vectors as the non-affine test: %s"
           " (so this is the key-dependent image rank %d of the 8r nibble file on the line above)\n",
           cnt, rank, same_tests ? "yes" : "NO", key_image_rank(m, cnt));
    ok &= iff && same_tests && rank == 32 && key_image_rank(m, cnt) == 32;
    /* (3) Gauss-Jordan on (key-dependent bits | prop indicator): the row with key-dependent part e_n */
    uint32_t gv[128]; uint64_t gc[128]; int npiv = 0, pivrow[32];
    for (int k = 0; k < cnt; k++) { gv[k] = kv[k]; gc[k] = 1ULL << k; }
    for (int bit = 0; bit < 32; bit++) { int piv = -1; for (int i = npiv; i < cnt; i++) if ((gv[i] >> bit) & 1) { piv = i; break; }
        pivrow[bit] = -1; if (piv < 0) continue;
        uint32_t t = gv[piv]; gv[piv] = gv[npiv]; gv[npiv] = t; uint64_t tc = gc[piv]; gc[piv] = gc[npiv]; gc[npiv] = tc;
        for (int i = 0; i < cnt; i++) if (i != npiv && ((gv[i] >> bit) & 1)) { gv[i] ^= gv[npiv]; gc[i] ^= gc[npiv]; }
        pivrow[bit] = npiv++; }
    int good = 0, nmin = 99, nmax = 0, wmin = 999, wmax = 0;
    for (int n = 0; n < 32; n++) {
        if (pivrow[n] < 0) continue;
        Mask c; memset(&c, 0, sizeof c); int np = 0;
        for (int k = 0; k < cnt; k++) if ((gc[pivrow[n]] >> k) & 1) { for (int i = 0; i < 16; i++) c.b[i] ^= m[k].b[i]; np++; }
        int w = 0; for (int i = 0; i < 16; i++) w += __builtin_popcount(c.b[i]);
        if (nonaff_bits(&c) == (1u << n) && kdep_bits(&c) == (1u << n)) good++;
        if (np < nmin) nmin = np;
        if (np > nmax) nmax = np;
        if (w < wmin) wmin = w;
        if (w > wmax) wmax = w;
    }
    printf("Gaussian elimination: for %d of the 32 nibbles n a combination of the props whose key-dependent part is nibble n alone"
           " (recomputed on the combined mask: only nibble n has u.S^-1 not affine); %d to %d props per combination, mask weight %d to %d\n",
           good, nmin, nmax, wmin, wmax);
    ok &= good == 32;
    /* (4) the weight-4 props */
    int n4 = 0, bit2 = 0, qr = 0, has0347 = 0; char sets[512] = "";
    for (int k = 0; k < cnt; k++) {
        int w = 0, nb[4] = {0}, b2 = 1, t = 0; for (int i = 0; i < 16; i++) w += __builtin_popcount(m[k].b[i]);
        if (w != 4) continue;
        n4++;
        for (int b = 0; b < 128; b++) if ((m[k].b[b >> 3] >> (b & 7)) & 1) { if (b % 4 != 2) b2 = 0; nb[t++] = b / 4; }
        int q = 0, r = 0; for (int i = 0; i < 4; i++) { q |= 1 << (nb[i] / 4); r |= 1 << (nb[i] % 8); }
        bit2 += b2;
        qr += (__builtin_popcount((unsigned)q) == 2 && __builtin_popcount((unsigned)r) == 4);
        if (nb[0] == 0 && nb[1] == 3 && nb[2] == 4 && nb[3] == 7) has0347 = 1;
        snprintf(sets + strlen(sets), sizeof sets - strlen(sets), " {%d,%d,%d,%d}", nb[0], nb[1], nb[2], nb[3]);
    }
    printf("weight-4 props: %d of %d; on bit 2 of four nibbles: %d of %d; in 2 Q-groups (nibble / 4) and 4 R-groups (nibble mod 8): %d of %d\n",
           n4, cnt, bit2, n4, qr, n4);
    printf("  their nibbles:%s ({0,3,4,7} among them: %s)\n", sets, has0347 ? "yes" : "NO");
    ok &= n4 == 12 && bit2 == 12 && qr == 12 && has0347;
    /* (5) smallest nibble support of a nonzero mask of the span */
    Basis *Pp = malloc(sizeof(Basis)); perp_basis(m, cnt, Pp);
    int c1 = nib_sets_with_mask(Pp, 1), c2 = nib_sets_with_mask(Pp, 2), c3 = nib_sets_with_mask(Pp, 3), c4 = nib_sets_with_mask(Pp, 4);
    *minw = c1 ? 1 : c2 ? 2 : c3 ? 3 : c4 ? 4 : 5; *minc = c1 ? c1 : c2 ? c2 : c3 ? c3 : c4;
    printf("span of the %d props (dim %d): nibble sets carrying a nonzero mask, by size 1/2/3/4: %d/%d/%d/%d; no nonzero mask within 3 or fewer"
           " nibbles: %s (smallest support %d, on %d four-nibble sets; compared with the measured X_27 kernels at the end)\n",
           cnt, span_dim(m, cnt), c1, c2, c3, c4, (!c1 && !c2 && !c3 && c4) ? "yes" : "NO", *minw, c4);
    ok &= !c1 && !c2 && !c3 && c4 > 0;
    free(Pp);
    printf("Stage-1 algebra: %s\n", ok ? "ALL HOLD" : "SOME CHECK FAILED");
    return ok;
}

/* XOR over one structure of the S-box inputs X_25, X_26, X_27 (index 0, 1, 2), under
   the round keys rk; the base plaintext is drawn from the xorshift stream *s_prng */
static void struct_sums_rk(int fb, uint8_t rk[4][16], uint64_t *s_prng, uint8_t sum[3][16]) {
    int fr = fb ? 18 : 19, cs = fb ? 256 : 16;
    uint8_t st[16];
    rnd_bytes_s(s_prng, st, 16);
    for (int r = 0; r < 28; r++) { slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    for (int r = 0; r < 24; r++) { core_slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    for (int r = 0; r < fr; r++) { slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    memset(sum, 0, 48);
    for (int v = 0; v < cs; v++) {
        uint8_t s[16]; memcpy(s, st, 16);
        if (fb) s[0] = (uint8_t)v; else s[0] = (uint8_t)((s[0] & 0xf0) | v);
        for (int r = fr; r < 28; r++) {
            if (r >= 25) for (int i = 0; i < 16; i++) sum[r - 25][i] ^= s[i];
            slayer(s); player(s); rc_add(s, r); key_add(s, rk[r%4]);
        }
    }
}
static void round_keys(int ks, const uint8_t mk[16], uint8_t rk[4][16]) {
    if (ks) simple_key_schedule(rk, mk); else default_key_schedule(rk, mk);
}
/* one structure with a fresh key and base plaintext, both from the global stream
   (discovery, and validation under the earlier protocol) */
static void struct_sums(int fb, int ks, uint8_t sum[3][16]) {
    uint8_t mk[16], rk[4][16]; rnd_bytes(mk, 16);
    round_keys(ks, mk, rk);
    struct_sums_rk(fb, rk, &xs_state, sum);
}

/* validation tally of one structure: bad[k] += (some prop of file k unbalanced),
   ctl[n] += (X_25 bit 4n+1 unbalanced), ctl[32 + n] += (X_25 bit 4n+3 unbalanced) */
#define NTALLY (3 + 64)
static void tally(uint8_t sum[3][16], const Mask *const mf[3], const int nf[3], const Mask *ctl1, const Mask *ctl3, int out[NTALLY]) {
    for (int k = 0; k < 3; k++) { int b = 0; for (int i = 0; i < nf[k]; i++) if (mdot(&mf[k][i], sum[k])) b = 1; out[k] += b; }
    for (int n = 0; n < 32; n++) { out[3 + n] += mdot(&ctl1[n], sum[0]); out[3 + 32 + n] += mdot(&ctl3[n], sum[0]); }
}
/* validation on one key: master key and n_per_key base plaintexts from the stream started at seed */
static void validate_key(int fb, int ks, uint64_t seed, int n_per_key, const Mask *const mf[3], const int nf[3], const Mask *ctl1, const Mask *ctl3, int out[NTALLY]) {
    uint64_t s = seed; uint8_t mk[16], rk[4][16];
    rnd_bytes_s(&s, mk, 16);
    round_keys(ks, mk, rk);
    memset(out, 0, NTALLY * sizeof(int));
    for (int t = 0; t < n_per_key; t++) { uint8_t sum[3][16]; struct_sums_rk(fb, rk, &s, sum); tally(sum, mf, nf, ctl1, ctl3, out); }
}
static double wall_seconds(void) {
#ifdef _OPENMP
    return omp_get_wtime();
#else
    return (double)clock() / CLOCKS_PER_SEC;
#endif
}
static void usage(void) {
    fprintf(stderr, "usage: check_default_properties [-k n_keys] [-m n_per_key] [n_disc]   (defaults 1000 keys x 1000 structures per key, n_disc 1000)\n"
                    "       check_default_properties n_disc n_val_nibble [n_val_byte]       (earlier protocol: a fresh key per structure)\n");
    exit(2);
}

#define F8N "../kifa_property/8r_nibble_fault/properties_8r_nibble_fault.txt"
#define F9B "../kifa_property/9r_byte_fault/properties_9r_byte_fault.txt"
#define F7N "../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt"
#define F6N "../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt"

int main(int argc, char **argv) {
    int n_disc = 1000, n_keys = 1000, n_per_key = 1000, n_val_nib = 0, n_val_byte = 20000;
    int pos[3], npos = 0, km_given = 0;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-k") || !strcmp(argv[i], "-m")) && i + 1 < argc) {
            int v = atoi(argv[i + 1]); if (argv[i][1] == 'k') n_keys = v; else n_per_key = v; km_given = 1; i++;
        } else if (argv[i][0] == '-' || npos == 3) usage();
        else pos[npos++] = atoi(argv[i]);
    }
    int legacy = npos >= 2;   /* check_default_properties n_disc n_val_nibble [n_val_byte] */
    if (npos >= 1) n_disc = pos[0];
    if (legacy) { n_val_nib = pos[1]; if (npos >= 3) n_val_byte = pos[2]; }
    if ((legacy && km_given) || n_disc < 1 || n_keys < 1 || n_per_key < 1 || (legacy && (n_val_nib < 1 || n_val_byte < 1))) usage();
    init_inv(); init_affine();
    double t0 = wall_seconds();
    static Mask m8n[128], m9b[128], m7n[128], m6n[128], ctl1[32], ctl3[32];
    int n8n = load_masks(F8N, m8n, 128), n9b = load_masks(F9B, m9b, 128), n7n = load_masks(F7N, m7n, 128), n6n = load_masks(F6N, m6n, 128);
    for (int n = 0; n < 32; n++) { memset(&ctl1[n], 0, sizeof(Mask)); memset(&ctl3[n], 0, sizeof(Mask));
        int b = 4 * n + 1; ctl1[n].b[b >> 3] |= (uint8_t)(1 << (b & 7)); b = 4 * n + 3; ctl3[n].b[b >> 3] |= (uint8_t)(1 << (b & 7)); }
    if (legacy) printf("DEFAULT property check: n_disc=%d, n_val=%d (nibble) / %d (byte), xorshift seed fixed\n", n_disc, n_val_nib, n_val_byte);
    else printf("DEFAULT property check: n_disc=%d, validation %d keys x %d structures per key (nibble and byte fault), xorshift seed fixed\n", n_disc, n_keys, n_per_key);
    printf("files: %s (%d), %s (%d), %s (%d), %s (%d)\n", F8N, n8n, F9B, n9b, F7N, n7n, F6N, n6n);
    printf("span dim / key-dependent image rank: 8r nibble %d/%d, 9r byte %d/%d, 7r nibble %d/%d, 6r nibble %d/%d\n",
           span_dim(m8n, n8n), key_image_rank(m8n, n8n), span_dim(m9b, n9b), key_image_rank(m9b, n9b),
           span_dim(m7n, n7n), key_image_rank(m7n, n7n), span_dim(m6n, n6n), key_image_rank(m6n, n6n));
    const char *stn[3] = {"X_25", "X_26", "X_27"};
    int all_ok = 1;
    int alg_w = 0, alg_c = 0, kern_w[4] = {0}, kern_c[4] = {0};
    if (!stage1_algebra(m8n, n8n, m9b, n9b, &alg_w, &alg_c)) all_ok = 0;
    for (int fb = 0; fb < 2; fb++) for (int ks = 0; ks < 2; ks++) {
        xs_state = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(fb * 2 + ks + 1) * 0xD1B54A32D192ED03ULL;
        const Mask *mf[3] = {m6n, m7n, fb ? m9b : m8n}; int nf[3] = {n6n, n7n, fb ? n9b : n8n};
        const char *fn[3] = {"6r_nibble_fault", "7r_nibble_fault", fb ? "9r_byte_fault" : "8r_nibble_fault"};
        printf("\n=== %s fault at X_%d, %s key schedule (attack: DEFAULT %dround_attack_kifa_%s_fault%s) ===\n",
               fb ? "byte" : "nibble", fb ? 18 : 19, ks ? "simple" : "rotating", fb ? 10 : 9, fb ? "byte" : "nibble", ks ? "_simple_ks" : "");
        Basis *B[3]; for (int k = 0; k < 3; k++) B[k] = calloc(1, sizeof(Basis));
        for (int t = 0; t < n_disc; t++) { uint8_t sum[3][16]; struct_sums(fb, ks, sum); for (int k = 0; k < 3; k++) basis_insert(B[k], sum[k]); }
        for (int k = 0; k < 3; k++) {
            int in = 0; for (int i = 0; i < nf[k]; i++) in += in_kernel(B[k], &mf[k][i]);
            printf("%s (%d rounds after the fault): discovery rank %d, kernel dim %d; %s props in the kernel %d/%d\n",
                   stn[k], (fb ? 7 : 6) + k, B[k]->rank, 128 - B[k]->rank, fn[k], in, nf[k]);
            if (in != nf[k]) all_ok = 0;
        }
        /* key-dependent image rank of the measured kernel at X_25: must equal the file's (32) */
        {   /* kernel basis at X_25 from the complement of the row space */
            /* reduce rows to RREF on pivot columns */
            static uint8_t R[128][16]; int nr = 0; for (int h = 127; h >= 0; h--) if (B[0]->has[h]) memcpy(R[nr++], B[0]->row[h], 16);
            int pc[128]; for (int i = 0; i < nr; i++) { pc[i] = hibit(R[i]); for (int j = 0; j < nr; j++) if (j != i && ((R[j][pc[i] >> 3] >> (pc[i] & 7)) & 1)) for (int b = 0; b < 16; b++) R[j][b] ^= R[i][b]; }
            int ispiv[128] = {0}; for (int i = 0; i < nr; i++) ispiv[pc[i]] = 1;
            static Mask K[128]; int nk = 0;
            for (int f = 0; f < 128; f++) if (!ispiv[f]) { memset(&K[nk], 0, sizeof(Mask)); K[nk].b[f >> 3] |= (uint8_t)(1 << (f & 7));
                for (int i = 0; i < nr; i++) if ((R[i][f >> 3] >> (f & 7)) & 1) K[nk].b[pc[i] >> 3] |= (uint8_t)(1 << (pc[i] & 7)); nk++; }
            printf("X_25 kernel: %d basis masks, key-dependent image rank %d (the 6r file's bit-2 masks give %d)\n", nk, key_image_rank(K, nk), key_image_rank(m6n, n6n));
        }
        /* validation on fresh structures */
        int tot[NTALLY] = {0}; int c1min = 1 << 30, c3min = 1 << 30;
        if (legacy) {   /* earlier protocol: a fresh key for every structure, one thread */
            int nval = fb ? n_val_byte : n_val_nib;
            for (int t = 0; t < nval; t++) { uint8_t sum[3][16]; struct_sums(fb, ks, sum); tally(sum, mf, nf, ctl1, ctl3, tot); }
        } else {        /* n_keys random keys x n_per_key structures per key */
            uint64_t *seed = malloc((size_t)n_keys * sizeof *seed);
            int (*pk)[NTALLY] = malloc((size_t)n_keys * sizeof *pk);
            if (!seed || !pk) { fprintf(stderr, "out of memory\n"); return 1; }
            for (int j = 0; j < n_keys; j++) seed[j] = mix64(xs64());
#ifdef _OPENMP
            #pragma omp parallel for schedule(dynamic, 1)
#endif
            for (int j = 0; j < n_keys; j++) validate_key(fb, ks, seed[j], n_per_key, mf, nf, ctl1, ctl3, pk[j]);
            for (int j = 0; j < n_keys; j++) for (int c = 0; c < NTALLY; c++) tot[c] += pk[j][c];
            free(seed); free(pk);
        }
        const int *bad = tot, *c1 = tot + 3, *c3 = tot + 3 + 32;
        for (int n = 0; n < 32; n++) { if (c1[n] < c1min) c1min = c1[n]; if (c3[n] < c3min) c3min = c3[n]; }
        if (legacy) printf("validation, %d fresh structures: structures with an unbalanced prop: %s %d, %s %d, %s %d\n",
                           fb ? n_val_byte : n_val_nib, fn[0], bad[0], fn[1], bad[1], fn[2], bad[2]);
        else printf("validation, %d keys x %d structures per key: structures with an unbalanced prop: %s %d, %s %d, %s %d\n",
                    n_keys, n_per_key, fn[0], bad[0], fn[1], bad[1], fn[2], bad[2]);
        printf("control (must be > 0): X_25 unit bit 4i+1 unbalanced in >= %d structures for every i, bit 4i+3 in >= %d\n", c1min, c3min);
        if (bad[0] || bad[1] || bad[2] || c1min == 0 || c3min == 0) all_ok = 0;
        /* smallest number of nibbles carrying a nonzero balanced mask */
        for (int k = 0; k < 3; k++) for (int frame = 0; frame < 2; frame++) {
            int found = 0, cnt = 0;
            for (int w = 1; w <= 4 && !found; w++) {
                int idx[4]; for (int i = 0; i < w; i++) idx[i] = i;
                cnt = 0;
                for (;;) {
                    int cols[16], nc = 0;
                    for (int i = 0; i < w; i++) for (int bb = 0; bb < 4; bb++) { int bit = 4 * idx[i] + bb; cols[nc++] = frame ? default_bit_perm[bit] : bit; }
                    if (restricted_rank(B[k], cols, nc) < nc) cnt++;
                    int i = w - 1; while (i >= 0 && idx[i] == 32 - w + i) i--; if (i < 0) break;
                    idx[i]++; for (int j = i + 1; j < w; j++) idx[j] = idx[j - 1] + 1;
                }
                if (cnt) { found = w; }
            }
            if (k == 2 && frame == 0) { kern_w[fb * 2 + ks] = found; kern_c[fb * 2 + ks] = cnt; }
            if (found) printf("%s, %s frame: smallest nibble support of a balanced mask = %d (%d such %d-nibble sets)\n", stn[k], frame ? "S-box-output (previous round)" : "S-box-input", found, cnt, found);
            else printf("%s, %s frame: no balanced mask on 4 or fewer nibbles\n", stn[k], frame ? "S-box-output (previous round)" : "S-box-input");
        }
        for (int k = 0; k < 3; k++) free(B[k]);
    }
    {   int same = 1; for (int b = 0; b < 4; b++) if (kern_w[b] != alg_w || kern_c[b] != alg_c) same = 0;
        printf("\nStage-1 algebra vs the measured X_27 kernels (S-box-input frame): smallest nibble support %d on %d four-nibble sets for the span"
               " of the 32 props, the same in all four blocks above: %s\n", alg_w, alg_c, same ? "yes" : "NO");
        if (!same) all_ok = 0; }
    printf("\n%s\n", all_ok ? "ALL CHECKS PASS" : "SOME CHECK FAILED");
    printf("Time: %.1fs\n", wall_seconds() - t0);
    return all_ok ? 0 : 1;
}
