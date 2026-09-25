/* === NIBBLE-21 VARIANT: fixed fault at nibble FAULT_NIBBLE (default 21) of X_19 ===
 * Made by DEFAULT/Codes/nibble21_experiment/make_variants.py from the artifact source of the
 * same name without "_nibble21" (../key_recovery_attack/<name>/); `make_variants.py --check`
 * confirms this file is exactly that transformation.  Changes, and nothing else:
 *   - the fault nibble: FAULT_NIBBLE (default 21, the high nibble of byte 10, bits 84..87)
 *     instead of 0.  No rand() call is added, so a seed gives the same master key and the
 *     same base plaintexts as the nibble-0 attack of the same name;
 *   - the property files: by default the nibble-21 files of kifa_property/ here (the full
 *     balanced spaces measured at nibble 21: 35 dimensions at X_27, 67 at X_26, 99 at X_25,
 *     the nibble-0 props first); built with -DNIBBLE0_FILES, the nibble-0 files the paper
 *     attacks read (../kifa_property/{8r,7r,6r}_nibble_fault/);
 *   - three extra checks, printed after the Single-nibble masks line:
 *       the key-independent combinations of each file (key-dependent part 0 after the
 *       reduction; derive_sn drops them) are counted, and at X_27 they are evaluated on the
 *       data under key guesses 0, 5, a, f in every nibble (they must not depend on it);
 *       every prop of every loaded file is evaluated on the real round keys (all must be
 *       balanced); and, for the simple key schedule, the Stage-3 single-nibble masks must
 *       be exactly the bit-2 unit masks 4p+2.  A failed check sets exit code 2 (or 3).
 * Everything else, including the full-state check of the final candidates against every
 * prop of the three files, is the artifact code.  Run it from this directory (the
 * property paths are relative to it).
 */
/*
 * DEFAULT 9-round key-recovery attack (KIFA) -- nibble fault, simple key schedule.
 *
 * Fault (nibble fault: the low nibble of byte 0 (state bits 0..3) takes all 16 values) at the input X_19 of round 19 of the last DEFAULT-LAYER
 * (rounds are counted 0..27 inside that layer, as in the 8-round attacks); rounds
 * 19..27 follow, so FP = 9.  DEFAULT-CORE is not touched.
 *
 * Key schedule: simple -- every round key equals the master key (the schedule of
 * DEFAULT's first preprint version; the published cipher uses the rotating one).
 * The same Kbar = P^-1(K) therefore enters rounds 27, 26 and 25, and the master key
 * is the byte reversal of P(Kbar).
 *
 * Property files (under ../../kifa_property/):
 *   Stage 1, X_27: 8r_nibble_fault/properties_8r_nibble_fault.txt (8 rounds after the nibble fault)
 *   Stage 2, X_26: 7r_nibble_fault/properties_7r_nibble_fault.txt (7 rounds after the nibble fault)
 *   Stage 3, X_25: 6r_nibble_fault/properties_6r_nibble_fault.txt (6 rounds after the nibble fault)
 *
 * Stage 1 (X_27).  Peel exactly as the 8-round attacks do: rc_add(C, 27), inv_player,
 * then X_27 = S^-1(. ^ Kbar).  The 32 props of the Stage-1 file span a 32-dimensional
 * space whose key-dependent part (the nibble components u for which u.S^-1 is not
 * affine) has rank 32, so Gaussian elimination gives, for every nibble n, a mask of
 * the span whose only key-dependent component is nibble n; its affine components do
 * not depend on the key and are evaluated once.  Filtering with these 32 masks is the
 * same as filtering with all 32 props and costs 16 guesses per nibble.  A linear-
 * structure shift of a Kbar nibble (by 5, a or f) shifts that X_27 nibble by a
 * constant, which cancels over the structure, so every nibble keeps at least its
 * coset k ^ {0,5,a,f}: the lower bound is 4 per nibble, 4^32 = 2^64 in total.  The
 * 12 weight-4 props (bit 2 of four nibbles) are also evaluated on their own, 2^16
 * four-nibble guesses each, and their survivor counts printed.
 *
 * Stage 2 (X_26).  The 64 props of the Stage-2 file, reduced the same way to 32
 * single-nibble masks.  X_26 nibble m reads one bit of each of the four X_27
 * nibbles of R-group j = m>>2, i.e. Kbar nibbles {j, j+8, j+16, j+24}, and its key
 * nibble Kbar_m enters only through S^-1, hence only through its LS coset.  Each
 * R-group is therefore filtered on its own: 4^4 = 256 candidates, four masks.  The
 * linear-structure shifts that pass X_26 by construction form a 32-dimensional
 * space (4 per R-group), so Stage 2 leaves at least 16 per R-group, 2^32 in total.
 *
 * Stage 3 (X_25).  The bit-2 unit masks of the Stage-3 file (its bit-0 masks are
 * affine through S^-1, i.e. X_26 tests Stage 2 already made).  Mask p reads X_26
 * nibbles from 4 or 5 R-groups; every joint Stage-2 candidate of those groups is
 * tested (bit-sliced), and the final count is an exact backtracking search over
 * the 8 R-groups with all 32 masks.  No nonzero linear-structure shift survives
 * X_25, so a single candidate is reachable.
 *
 * Every final candidate is checked once more on the full state against every prop
 * of the three files, and against one known plaintext-ciphertext pair.
 *
 * Off the lower bound.  With few structures a Stage-1 list can hold two or more
 * LS cosets.  Every list is a union of cosets, so the attack enumerates every
 * choice of one coset per nibble (a coset pattern), runs Stage 2 and Stage 3 on
 * each (inside one pattern the shortcuts above are exact) and adds the counts; the
 * real key lies in exactly one pattern.  Budgets: more than PATTERN_BUDGET
 * patterns, or more than S3_COMBO_BUDGET joint Stage-3 candidates, and the run
 * prints an OVER_BUDGET: line and reports the smallest exact upper bound it has
 * (the Stage-1 count, or the Stage-2 count of the skipped patterns).
 *
 * CLI:  DEFAULT_9round_attack_kifa_nibble_fault_simple_ks [num_str [seed]]     (num_str <= 64; default 28)
 * Output: stdout and result.txt get the same lines; the mk_keyspace length line is
 * the final master-key candidate count (exact decimal, with its log2 above 2^20).
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>
#include <stdarg.h>

/* =========================================================================
 * Attack configuration.  The eight DEFAULT FP-9 / FP-10 KIFA sources differ
 * only in this block (and in the header comment above).
 * =======================================================================*/
#define ATTACK_ROUNDS   9                     /* FP */
#define FAULT_BITS      4                     /* nibble fault */
#define SIMPLE_KS       1                     /* 1: every round key = master key */
#define RANDOM_POSITION 0                     /* 0: the fault hits nibble 0 of every structure */
#define DEFAULT_NUM_STR 28
#ifndef FAULT_NIBBLE
#define FAULT_NIBBLE    21                    /* nibble of X_19 faulted in every structure (21 = high nibble of byte 10, bits 84..87) */
#endif
#ifdef NIBBLE0_FILES                         /* nibble-21 data, the nibble-0 property files of the paper attacks */
#define PROP_S1 "../kifa_property/8r_nibble_fault/properties_8r_nibble_fault.txt"
#define PROP_S2 "../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt"
#define PROP_S3 "../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt"
#else                                        /* the full balanced spaces measured at nibble 21 */
#define PROP_S1 "kifa_property/properties_8r_nibble_fault_nibble21.txt"
#define PROP_S2 "kifa_property/properties_7r_nibble_fault_nibble21.txt"
#define PROP_S3 "kifa_property/properties_6r_nibble_fault_nibble21.txt"
#endif

#define FAULT_ROUND   (28 - ATTACK_ROUNDS)   /* local round index inside the last DEFAULT-LAYER */
#define STRUCT_SIZE   (1 << FAULT_BITS)      /* ciphertexts per structure: 16 (nibble) or 256 (byte) */
#define NUM_FAULT_POS (128 / FAULT_BITS)     /* fault positions: 32 nibbles or 16 bytes */
#define MAX_NUM_STR   64                     /* one bit per structure in 64-bit test vectors */

/* Budgets (simple key schedule only).  A run that would exceed one prints an
 * OVER_BUDGET: line and reports the smallest exact upper bound it has. */
#define PATTERN_BUDGET   1024ULL             /* coset patterns (see "Off the lower bound" above) */
#define S3_COMBO_BUDGET  (1ULL << 28)        /* joint Stage-3 candidates over all patterns */
#define FINAL_STORE      65536               /* final candidates kept for the full-state check */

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

/* Simple key schedule (DEFAULT's first preprint version): every round key is
 * the master key, in the byte order rk[0] of default_key_schedule() uses. */
void simple_key_schedule(uint8_t rk[4][16], const uint8_t mk[16]) {
    uint8_t mk_t[16]; for(int i=0; i<16; i++) mk_t[i]=mk[15-i];
    for(int k=0; k<4; k++) memcpy(rk[k], mk_t, 16);
}
static void key_schedule(uint8_t rk[4][16], const uint8_t mk[16]) {
    if (SIMPLE_KS) simple_key_schedule(rk, mk); else default_key_schedule(rk, mk);
}
static void inv_slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i] = inv_sbox[s[i]&0xf] | (inv_sbox[s[i]>>4]<<4); }
static void layer_rounds(uint8_t s[16], uint8_t rk[4][16], int from, int to) {
    for(int r=from; r<to; r++) { slayer(s); player(s); rc_add(s, r); key_add(s, rk[r%4]); }
}
static void encrypt_full(uint8_t s[16], uint8_t rk[4][16]) {
    layer_rounds(s, rk, 0, 28);
    for(int r=0; r<24; r++) { core_slayer(s); player(s); rc_add(s, r); key_add(s, rk[r%4]); }
    layer_rounds(s, rk, 0, 28);
}

/* =========================================================================
 * Small helpers
 * =======================================================================*/
static inline int nib_get(const uint8_t s[16], int n) { return (n & 1) ? (s[n >> 1] >> 4) : (s[n >> 1] & 0xf); }
static inline void nib_set(uint8_t s[16], int n, int v) {
    if (n & 1) s[n >> 1] = (uint8_t)((s[n >> 1] & 0x0f) | (v << 4)); else s[n >> 1] = (uint8_t)((s[n >> 1] & 0xf0) | v);
}
static inline int bit_get(const uint8_t s[16], int b) { return (s[b >> 3] >> (b & 7)) & 1; }
static inline int par8(unsigned x) { x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (int)(x & 1); }
static int popc16(unsigned x) { int c = 0; while (x) { c += (int)(x & 1); x >>= 1; } return c; }
#if SIMPLE_KS
static int popc64(uint64_t x) { int c = 0; while (x) { x &= x - 1; c++; } return c; }
#endif
static const int VLS[4] = {0x0, 0x5, 0xa, 0xf};   /* output linear structures of the layer S-box */

/* 256-bit unsigned counter, exact for every key-space size up to 2^128. */
typedef struct { uint32_t w[8]; } Big;
static void big_set(Big *a, uint32_t v) { memset(a, 0, sizeof *a); a->w[0] = v; }
static void big_mul(Big *a, uint32_t m) { uint64_t c = 0; for (int i = 0; i < 8; i++) { uint64_t t = (uint64_t)a->w[i] * m + c; a->w[i] = (uint32_t)t; c = t >> 32; } }
#if SIMPLE_KS
static void big_add(Big *a, const Big *b) { uint64_t c = 0; for (int i = 0; i < 8; i++) { uint64_t t = (uint64_t)a->w[i] + b->w[i] + c; a->w[i] = (uint32_t)t; c = t >> 32; } }
static void big_add_u64(Big *a, unsigned long long v) { Big b; big_set(&b, (uint32_t)v); b.w[1] = (uint32_t)(v >> 32); big_add(a, &b); }
#endif
static int big_is_zero(const Big *a) { for (int i = 0; i < 8; i++) if (a->w[i]) return 0; return 1; }
static double big_log2(const Big *a) { double v = 0; for (int i = 7; i >= 0; i--) v = v * 4294967296.0 + a->w[i]; return v > 0 ? log2(v) : 0.0; }
static void big_str(const Big *a, char *out) {
    Big t = *a; char tmp[96]; int n = 0;
    if (big_is_zero(&t)) { strcpy(out, "0"); return; }
    while (!big_is_zero(&t)) { uint64_t r = 0; for (int i = 7; i >= 0; i--) { uint64_t cur = (r << 32) | t.w[i]; t.w[i] = (uint32_t)(cur / 10); r = cur % 10; } tmp[n++] = (char)('0' + r); }
    for (int i = 0; i < n; i++) out[i] = tmp[n - 1 - i]; out[n] = 0;
}
/* keyspace line value: exact decimal count, and (= 2^x.xx) when the count exceeds 2^20 */
static void big_fmt(const Big *a, char *out) {
    char d[96]; big_str(a, d);
    if (big_log2(a) > 20.0) sprintf(out, "%s (= 2^%.2f)", d, big_log2(a)); else strcpy(out, d);
}

/* Both result streams: stdout and result.txt get identical lines. */
static FILE *g_res_f;
static void out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void out(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vprintf(fmt, ap); va_end(ap);
    va_start(ap, fmt); vfprintf(g_res_f, fmt, ap); va_end(ap);
}

/* =========================================================================
 * Masks: property files and single-nibble masks
 * =======================================================================*/
typedef struct { uint8_t b[16]; } Mask;       /* 128-bit mask on an S-box-input state X_r */
static int AFF[16];                          /* AFF[u] = 1 iff y -> u.S^-1(y) is affine */

static int load_masks(const char *fn, Mask *m, int max) {
    FILE *f = fopen(fn, "r"); if (!f) { perror(fn); exit(1); }
    char line[8192]; int n = 0;
    while (fgets(line, sizeof line, f)) {
        char *p = strstr(line, "support=["); if (!p) continue; p += 9;
        if (n >= max) { fprintf(stderr, "%s: more than %d props\n", fn, max); exit(1); }
        memset(&m[n], 0, sizeof(Mask));
        for (;;) { while (*p == ' ' || *p == ',') p++; if (*p == ']' || !*p || *p == '\n') break;
                   int b = (int)strtol(p, &p, 10); if (b < 0 || b > 127) { fprintf(stderr, "%s: bad bit %d\n", fn, b); exit(1); }
                   m[n].b[b >> 3] |= (uint8_t)(1 << (b & 7)); }
        n++;
    }
    fclose(f); return n;
}
static int mdot(const Mask *m, const uint8_t s[16]) { int p = 0; for (int i = 0; i < 16; i++) p ^= par8(m->b[i] & s[i]); return p; }
static void mxor(Mask *a, const Mask *b) { for (int i = 0; i < 16; i++) a->b[i] ^= b->b[i]; }
static int mweight(const Mask *m) { int w = 0; for (int i = 0; i < 16; i++) w += popc16(m->b[i]); return w; }
/* key-dependent image: the nibbles whose component u has u.S^-1 not affine */
static uint32_t mimg(const Mask *m) { uint32_t r = 0; for (int n = 0; n < 32; n++) { int u = nib_get(m->b, n); if (u && !AFF[u]) r |= 1u << n; } return r; }

static void init_affine(void) {
    for (int u = 0; u < 16; u++) {
        int f[16]; for (int y = 0; y < 16; y++) f[y] = par8((unsigned)(u & inv_sbox[y]));
        int anf[16]; memcpy(anf, f, sizeof f);
        for (int i = 0; i < 4; i++) for (int y = 0; y < 16; y++) if (y & (1 << i)) anf[y] ^= anf[y ^ (1 << i)];
        int deg = 0; for (int y = 0; y < 16; y++) if (anf[y] && popc16((unsigned)y) > deg) deg = popc16((unsigned)y);
        AFF[u] = (deg <= 1);
    }
}

/* GF(2) span dimension of a mask list */
static int span_dim(const Mask *m, int cnt) {
    Mask b[128]; int has[128] = {0}, d = 0;
    for (int k = 0; k < cnt; k++) {
        Mask x = m[k];
        for (;;) { int h = -1; for (int i = 127; i >= 0; i--) if ((x.b[i >> 3] >> (i & 7)) & 1) { h = i; break; }
                   if (h < 0) break; if (!has[h]) { b[h] = x; has[h] = 1; d++; break; } mxor(&x, &b[h]); }
    }
    return d;
}

/* For every nibble n: a combination of the props whose key-dependent image is exactly {n}.
 * Returns the rank of the image map (32 = a single-nibble mask exists for every nibble). */
static Mask g_ki[3][128]; static int g_nki[3];   /* key-independent combinations of each file */
static int g_derive_slot = 0;
static int derive_sn(const Mask *ms, int cnt, Mask sn[32]) {
    uint32_t pimg[32]; Mask pm[32]; int has[32] = {0};
    int slot = g_derive_slot++; g_nki[slot] = 0;
    for (int k = 0; k < cnt; k++) {
        uint32_t im = mimg(&ms[k]); Mask m = ms[k];
        while (im) { int h = 31 - __builtin_clz(im); if (!has[h]) { pimg[h] = im; pm[h] = m; has[h] = 1; break; }
                     im ^= pimg[h]; mxor(&m, &pm[h]); }
        if (!im) g_ki[slot][g_nki[slot]++] = m;   /* reduced to key-dependent image 0: all components affine */
    }
    int r = 0; for (int h = 0; h < 32; h++) r += has[h];
    for (int h = 0; h < 32; h++) if (has[h]) for (int h2 = 0; h2 < 32; h2++)
        if (h2 != h && has[h2] && ((pimg[h2] >> h) & 1)) { pimg[h2] ^= pimg[h]; mxor(&pm[h2], &pm[h]); }
    for (int h = 0; h < 32; h++) if (has[h]) sn[h] = pm[h];
    return r;
}

/* =========================================================================
 * Simulation data
 * =======================================================================*/
static int g_num_str;
static uint8_t *g_ct;                 /* [g_num_str][STRUCT_SIZE][16] faulty ciphertexts */
static uint8_t *g_z;                  /* [32][g_num_str*STRUCT_SIZE]: nibbles of inv_player(C ^ RC_27) */
static uint8_t g_rk[4][16], g_mk[16], g_pt0[16], g_ct0[16];
static uint8_t g_kb3[16], g_kb2[16];  /* real P^-1(rk[3]) and P^-1(rk[2]) */
static uint8_t RCZ[28][16];           /* rc_add(0-state, r) */
#define NSC (g_num_str * STRUCT_SIZE)

static Mask g_m1[128], g_m2[128], g_m3[128];     /* the three property files (g_m3: simple schedule only) */
static int  g_n1, g_n2, g_n3;
static Mask SN1[32], SN2[32], SN3[32];           /* single-nibble masks at X_27, X_26, X_25 */

#if SIMPLE_KS
/* full-state check of a candidate against every prop of the files at X_27, X_26, X_25
 * (kb[0] used at round 27, kb[1] at 26, kb[2] at 25); depth = number of rounds checked */
static int full_check(const uint8_t kb[3][16], int depth) {
    for (int s = 0; s < g_num_str; s++) {
        uint8_t sum[3][16]; memset(sum, 0, sizeof sum);
        for (int c = 0; c < STRUCT_SIZE; c++) {
            uint8_t x[16]; memcpy(x, g_ct + ((size_t)s * STRUCT_SIZE + c) * 16, 16);
            for (int d = 0; d < depth; d++) {
                rc_add(x, 27 - d); inv_player(x); key_add(x, kb[d]); inv_slayer(x);
                for (int i = 0; i < 16; i++) sum[d][i] ^= x[i];
            }
        }
        for (int i = 0; i < g_n1; i++) if (mdot(&g_m1[i], sum[0])) return 0;
        if (depth >= 2) for (int i = 0; i < g_n2; i++) if (mdot(&g_m2[i], sum[1])) return 0;
        if (depth >= 3) for (int i = 0; i < g_n3; i++) if (mdot(&g_m3[i], sum[2])) return 0;
    }
    return 1;
}

#endif

/* =========================================================================
 * Stage 1 (X_27)
 * =======================================================================*/
static uint64_t PV1[32][16][16];   /* bit s: par(u & XOR_c S^-1(z ^ g)) on X_27 nibble n */
static uint16_t P1[32];            /* Stage-1 pass set of Kbar nibble n (bit g) */
static uint8_t *X27v[32][16];      /* X_27 nibble n under Kbar_n = g, for g in P1[n] */

/* =========================================================================
 * Stage 2 / 3 for one coset pattern (every nibble restricted to one LS coset)
 * =======================================================================*/
static int L1[32][4];              /* the pattern's coset of Kbar nibble n, L1[n][0] = representative */
typedef struct { uint8_t ci[4]; } Cand;   /* member t of R-group j is Kbar nibble j+8t = L1[j+8t][ci[t]] */
#if SIMPLE_KS
static Cand L2[8][256]; static int L2n[8], L2real[8];
#endif
static int RG(int j, int t) { return j + 8 * t; }

/* X_26 nibble m, per ciphertext: y = inv_player(X_27 ^ RC_26) nibble m; its four bits
 * come from the four members of R-group m>>2 (checked in init_deps()). */
static int D26_ns[32][4], D26_bit[32][4], D26_rc[32][4];
static void init_deps(void) {
    for (int m = 0; m < 32; m++) for (int jj = 0; jj < 4; jj++) {
        int pb = default_bit_perm[4 * m + jj];
        D26_ns[m][jj] = pb >> 2; D26_bit[m][jj] = pb & 3; D26_rc[m][jj] = bit_get(RCZ[26], pb);
        if ((D26_ns[m][jj] & 7) != (m >> 2)) { fprintf(stderr, "internal check failed: X_26 nibble %d does not depend on R-group %d only\n", m, m >> 2); exit(3); }
        for (int k = 0; k < jj; k++) if ((D26_ns[m][k] >> 3) == (D26_ns[m][jj] >> 3)) { fprintf(stderr, "internal check failed: X_26 nibble %d reads one member twice\n", m); exit(3); }
    }
}
/* parity histogram of the y values of X_26 nibble m over each structure, for R-group candidate cd:
 * ph[s] bit v = number of ciphertexts of structure s with y = v, mod 2 */
static void y_hist(int m, const Cand *cd, uint16_t ph[MAX_NUM_STR]) {
    const uint8_t *src[4]; int sh[4], rc = 0;
    for (int jj = 0; jj < 4; jj++) { int ns = D26_ns[m][jj]; src[jj] = X27v[ns][L1[ns][cd->ci[ns >> 3]]]; sh[jj] = D26_bit[m][jj]; rc |= D26_rc[m][jj] << jj; }
    for (int s = 0; s < g_num_str; s++) {
        uint16_t h = 0; int base = s * STRUCT_SIZE;
        for (int c = 0; c < STRUCT_SIZE; c++) {
            int y = rc;
            for (int jj = 0; jj < 4; jj++) y ^= ((src[jj][base + c] >> sh[jj]) & 1) << jj;
            h ^= (uint16_t)(1u << y);
        }
        ph[s] = h;
    }
}
/* bit s: par(u & XOR_{y in ph[s]} S^-1(y ^ k)) */
static uint64_t test_bits(const uint16_t ph[MAX_NUM_STR], int u, int k) {
    uint64_t v = 0;
    for (int s = 0; s < g_num_str; s++) { int acc = 0; unsigned h = ph[s];
        while (h) { int y = __builtin_ctz(h); h &= h - 1; acc ^= inv_sbox[y ^ k]; }
        if (par8((unsigned)(u & acc))) v |= 1ULL << s; }
    return v;
}
/* key-independent part of the single-nibble masks at X_26: the affine components, evaluated
 * with the pattern's representative key (exact: inside one coset pattern the X_27 sums are fixed) */
static uint64_t g_cst2[32];
static void affine_consts_x26(void) {
    uint8_t kbrep[16] = {0}; for (int n = 0; n < 32; n++) nib_set(kbrep, n, L1[n][0]);
    for (int m = 0; m < 32; m++) g_cst2[m] = 0;
    for (int s = 0; s < g_num_str; s++) {
        uint8_t sum[16] = {0};
        for (int c = 0; c < STRUCT_SIZE; c++) {
            uint8_t x[16] = {0}; for (int n = 0; n < 32; n++) nib_set(x, n, X27v[n][L1[n][0]][s * STRUCT_SIZE + c]);
            rc_add(x, 26); inv_player(x); key_add(x, kbrep); inv_slayer(x);
            for (int i = 0; i < 16; i++) sum[i] ^= x[i];
        }
        for (int m = 0; m < 32; m++) { Mask mm = SN2[m]; nib_set(mm.b, m, 0); if (mdot(&mm, sum)) g_cst2[m] |= 1ULL << s; }
    }
}

#if SIMPLE_KS
/* ---- Stage 2 (simple schedule): per R-group, 256 candidates, 4 single-nibble masks */
static long long g_s2_inv_viol = 0;
static void stage2_pattern(int real_pattern) {
    affine_consts_x26();
    uint16_t ph[MAX_NUM_STR];
    for (int j = 0; j < 8; j++) {
        L2n[j] = 0; L2real[j] = -1;
        Cand real = {{0, 0, 0, 0}};
        if (real_pattern) for (int t = 0; t < 4; t++) { int n = RG(j, t); for (int ci = 0; ci < 4; ci++) if (L1[n][ci] == nib_get(g_kb3, n)) real.ci[t] = (uint8_t)ci; }
        for (int a = 0; a < 256; a++) {
            Cand cd; for (int t = 0; t < 4; t++) cd.ci[t] = (uint8_t)((a >> (2 * t)) & 3);
            int pass = 1;
            for (int m = 4 * j; m < 4 * j + 4 && pass; m++) {
                int u = nib_get(SN2[m].b, m);
                y_hist(m, &cd, ph);
                uint64_t v0 = test_bits(ph, u, L1[m][0]) ^ g_cst2[m];
                /* Kbar_m enters only through S^-1: every member of its coset gives the same bits */
                for (int ki = 1; ki < 4; ki++) if ((test_bits(ph, u, L1[m][ki]) ^ g_cst2[m]) != v0) g_s2_inv_viol++;
                if (v0) pass = 0;
            }
            if (pass) { if (real_pattern && !memcmp(&cd, &real, sizeof cd)) L2real[j] = L2n[j]; L2[j][L2n[j]++] = cd; }
        }
    }
}

/* ---- Stage 3 (simple schedule): X_25 single-nibble masks, exact count over the 8 R-groups */
typedef struct { int ng; int g[5]; int rad[5]; uint8_t *pass; long long ncomb; } Cons;
static Cons C3[32];
static const int csp_order[8] = {0, 2, 4, 6, 1, 3, 5, 7};
static int csp_pos[8], csp_att[8][32], csp_natt[8], csp_as[8], csp_realas[8], csp_real_pattern;
static unsigned long long csp_count; static int csp_real;
static uint8_t (*g_final)[16]; static long long g_nfinal_stored = 0; static int g_final_overflow = 0;
static long long g_s3_inv_viol = 0;

static void cand_to_kb(const int as[8], uint8_t kb[16]) {
    memset(kb, 0, 16);
    for (int j = 0; j < 8; j++) for (int t = 0; t < 4; t++) { int n = RG(j, t); nib_set(kb, n, L1[n][L2[j][as[j]].ci[t]]); }
}
static long long cons_index(const Cons *C) { long long idx = 0, mul = 1; for (int t = 0; t < C->ng; t++) { idx += mul * csp_as[C->g[t]]; mul *= C->rad[t]; } return idx; }
static void csp_search(int d) {
    if (d == 8) {
        csp_count++;
        if (g_nfinal_stored < FINAL_STORE) cand_to_kb(csp_as, g_final[g_nfinal_stored++]); else g_final_overflow = 1;
        if (csp_real_pattern) { int allr = 1; for (int j = 0; j < 8; j++) if (csp_as[j] != csp_realas[j]) allr = 0; if (allr) csp_real = 1; }
        return;
    }
    int j = csp_order[d];
    for (int a = 0; a < L2n[j]; a++) {
        csp_as[j] = a; int ok = 1;
        for (int t = 0; t < csp_natt[j] && ok; t++) { const Cons *C = &C3[csp_att[j][t]]; long long ix = cons_index(C); if (!((C->pass[ix >> 3] >> (ix & 7)) & 1)) ok = 0; }
        if (ok) csp_search(d + 1);
    }
}
static long long stage3_combos(void) {
    long long tot = 0;
    for (int p = 0; p < 32; p++) {
        int i = p >> 2, gl[5], ng = 0; gl[ng++] = i;
        for (int jj = 0; jj < 4; jj++) { int q = default_bit_perm[4 * p + jj] >> 2, g = q >> 2, f = 0; for (int t = 0; t < ng; t++) if (gl[t] == g) f = 1; if (!f) gl[ng++] = g; }
        long long c = 1; for (int t = 0; t < ng; t++) c *= L2n[gl[t]]; tot += c;
    }
    return tot;
}
/* returns the pattern's final count; *real_found set when the real key is among them */
static unsigned long long stage3_pattern(int real_pattern, int *real_found, long long *pass_tot, long long *comb_tot) {
    int W = (STRUCT_SIZE + 63) / 64;
    /* X_26 nibble q under (Kbar_q = L1[q][ki], candidate b of R-group q>>2) */
    uint8_t *X26t[32][4];
    for (int q = 0; q < 32; q++) { int g = q >> 2;
        for (int ki = 0; ki < 4; ki++) {
            X26t[q][ki] = malloc((size_t)L2n[g] * NSC);
            if (!X26t[q][ki]) { fprintf(stderr, "out of memory (Stage 3)\n"); exit(1); }
        }
        for (int b = 0; b < L2n[g]; b++) {
            const uint8_t *src[4]; int sh[4], rc = 0;
            for (int jj = 0; jj < 4; jj++) { int ns = D26_ns[q][jj]; src[jj] = X27v[ns][L1[ns][L2[g][b].ci[ns >> 3]]]; sh[jj] = D26_bit[q][jj]; rc |= D26_rc[q][jj] << jj; }
            for (int k = 0; k < NSC; k++) {
                int y = rc; for (int jj = 0; jj < 4; jj++) y ^= ((src[jj][k] >> sh[jj]) & 1) << jj;
                for (int ki = 0; ki < 4; ki++) X26t[q][ki][(size_t)b * NSC + k] = inv_sbox[y ^ L1[q][ki]];
            }
        }
    }
    long long ptot = 0, ctot = 0; int real_each = 1;
    for (int p = 0; p < 32; p++) {
        int i = p >> 2; int qj[4], tb[4], rcb[4], gj[4];
        for (int jj = 0; jj < 4; jj++) { int pb = default_bit_perm[4 * p + jj]; qj[jj] = pb >> 2; tb[jj] = pb & 3; rcb[jj] = bit_get(RCZ[25], pb); gj[jj] = qj[jj] >> 2;
            if ((qj[jj] & 7) != i) { fprintf(stderr, "internal check failed: X_25 nibble %d\n", p); exit(3); } }
        Cons *C = &C3[p]; C->ng = 0; C->g[C->ng] = i; C->rad[C->ng++] = L2n[i];
        for (int jj = 0; jj < 4; jj++) { int f = 0; for (int t = 0; t < C->ng; t++) if (C->g[t] == gj[jj]) f = 1; if (!f) { C->g[C->ng] = gj[jj]; C->rad[C->ng++] = L2n[gj[jj]]; } }
        C->ncomb = 1; for (int t = 0; t < C->ng; t++) C->ncomb *= C->rad[t];
        C->pass = calloc((size_t)(C->ncomb + 7) / 8, 1);
        if (!C->pass) { fprintf(stderr, "out of memory (Stage 3)\n"); exit(1); }
        int maxb = 0; for (int jj = 0; jj < 4; jj++) if (L2n[gj[jj]] > maxb) maxb = L2n[gj[jj]];
        uint64_t *BV = calloc((size_t)4 * 4 * maxb * g_num_str * W, sizeof(uint64_t));
        if (!BV) { fprintf(stderr, "out of memory (Stage 3)\n"); exit(1); }
#define BVI(jj, ki, b, s) (BV + ((((size_t)(jj) * 4 + (ki)) * maxb + (b)) * g_num_str + (s)) * W)
        for (int jj = 0; jj < 4; jj++) for (int ki = 0; ki < 4; ki++) for (int b = 0; b < L2n[gj[jj]]; b++) for (int s = 0; s < g_num_str; s++) {
            uint64_t *v = BVI(jj, ki, b, s);
            for (int c = 0; c < STRUCT_SIZE; c++) { int bit = ((X26t[qj[jj]][ki][(size_t)b * NSC + s * STRUCT_SIZE + c] >> tb[jj]) & 1) ^ rcb[jj]; if (bit) v[c >> 6] |= 1ULL << (c & 63); } }
        /* ANF of y -> par(u & S^-1(y ^ kp)), kp over the coset of Kbar_p (all four must agree) */
        int u = nib_get(SN3[p].b, p);
        int anf[4][16];
        for (int kk = 0; kk < 4; kk++) { for (int y = 0; y < 16; y++) anf[kk][y] = par8((unsigned)(u & inv_sbox[y ^ L1[p][kk]]));
            for (int b = 0; b < 4; b++) for (int y = 0; y < 16; y++) if (y & (1 << b)) anf[kk][y] ^= anf[kk][y ^ (1 << b)]; }
        int as_idx[5]; long long pc = 0;
        for (long long ix = 0; ix < C->ncomb; ix++) {
            long long r = ix; for (int t = 0; t < C->ng; t++) { as_idx[t] = (int)(r % C->rad[t]); r /= C->rad[t]; }
            int a = as_idx[0]; int kij[4], bj[4];
            for (int jj = 0; jj < 4; jj++) { kij[jj] = L2[i][a].ci[qj[jj] >> 3];
                bj[jj] = a; if (gj[jj] != i) { for (int t = 1; t < C->ng; t++) if (C->g[t] == gj[jj]) bj[jj] = as_idx[t]; } }
            int passes[4] = {1, 1, 1, 1};
            int kmax = (ix < 4096) ? 4 : 1;      /* coset invariance of Kbar_p checked on the first 4096 combinations */
            for (int kk = 0; kk < kmax; kk++) {
                for (int s = 0; s < g_num_str; s++) {
                    const uint64_t *y0 = BVI(0, kij[0], bj[0], s), *y1 = BVI(1, kij[1], bj[1], s), *y2 = BVI(2, kij[2], bj[2], s), *y3 = BVI(3, kij[3], bj[3], s);
                    uint64_t par = 0;
                    for (int w = 0; w < W; w++) {
                        uint64_t mm[16]; mm[0] = (STRUCT_SIZE >= 64) ? ~0ULL : ((1ULL << STRUCT_SIZE) - 1); mm[1] = y0[w]; mm[2] = y1[w]; mm[3] = y0[w] & y1[w];
                        for (int y = 4; y < 8; y++) mm[y] = mm[y - 4] & y2[w];
                        for (int y = 8; y < 16; y++) mm[y] = mm[y - 8] & y3[w];
                        uint64_t acc = 0; for (int y = 0; y < 16; y++) if (anf[kk][y]) acc ^= mm[y];
                        par ^= acc;
                    }
                    if (popc64(par) & 1) { passes[kk] = 0; break; }
                }
            }
            for (int kk = 1; kk < kmax; kk++) if (passes[kk] != passes[0]) g_s3_inv_viol++;
            if (passes[0]) { C->pass[ix >> 3] |= (uint8_t)(1 << (ix & 7)); pc++; }
        }
        if (real_pattern) { long long idx = 0, mul = 1; for (int t = 0; t < C->ng; t++) { idx += mul * L2real[C->g[t]]; mul *= C->rad[t]; }
            if (!((C->pass[idx >> 3] >> (idx & 7)) & 1)) real_each = 0; }
        ptot += pc; ctot += C->ncomb;
        free(BV);
#undef BVI
    }
    for (int q = 0; q < 32; q++) for (int ki = 0; ki < 4; ki++) free(X26t[q][ki]);
    for (int d = 0; d < 8; d++) csp_pos[csp_order[d]] = d;
    for (int j = 0; j < 8; j++) csp_natt[j] = 0;
    for (int p = 0; p < 32; p++) { int last = C3[p].g[0]; for (int t = 1; t < C3[p].ng; t++) if (csp_pos[C3[p].g[t]] > csp_pos[last]) last = C3[p].g[t]; csp_att[last][csp_natt[last]++] = p; }
    csp_count = 0; csp_real = 0; csp_real_pattern = real_pattern && real_each;
    if (real_pattern) for (int j = 0; j < 8; j++) csp_realas[j] = L2real[j];
    csp_search(0);
    for (int p = 0; p < 32; p++) free(C3[p].pass);
    *real_found = csp_real; *pass_tot += ptot; *comb_tot += ctot;
    return csp_count;
}

#endif

/* =========================================================================
 * Entry point
 * =======================================================================*/
int main(int argc, char **argv) {
    /* Unified CLI:  [num_str [seed]] */
    g_num_str     = (argc >= 2) ? atoi(argv[1]) : DEFAULT_NUM_STR;
    unsigned seed = (argc >= 3) ? (unsigned)strtoul(argv[2], NULL, 10) : (unsigned)time(NULL);
    if (g_num_str < 1 || g_num_str > MAX_NUM_STR) { fprintf(stderr, "num_str must be 1..%d\n", MAX_NUM_STR); return 1; }
    clock_t t0 = clock();
    init_inv(); init_affine(); srand(seed);
    for (int r = 0; r < 28; r++) { memset(RCZ[r], 0, 16); rc_add(RCZ[r], r); }
    init_deps();
    g_n1 = load_masks(PROP_S1, g_m1, 128);
    g_n2 = load_masks(PROP_S2, g_m2, 128);
    if (SIMPLE_KS) g_n3 = load_masks(PROP_S3, g_m3, 128);
    g_res_f = fopen("result.txt", "w"); if (!g_res_f) { perror("result.txt"); return 1; }

    out("[seed]      %u\n", seed);
    out("NUM_STR:    %d\n", g_num_str);
    out("Props (Stage 1, X_27): %s (%d props)\n", PROP_S1, g_n1);
    out("Props (Stage 2, X_26): %s (%d props)%s\n", PROP_S2, g_n2, SIMPLE_KS ? "" : "  [r2 check only]");
    if (SIMPLE_KS) out("Props (Stage 3, X_25): %s (%d props)\n", PROP_S3, g_n3);
    if (RANDOM_POSITION) out("Fault:      random-position %s (one of the %d %ss per structure, drawn uniformly, not used by the attack) at X_%d of the last DEFAULT-LAYER (%d ciphertexts per structure)\n",
                             FAULT_BITS == 4 ? "nibble" : "byte", NUM_FAULT_POS, FAULT_BITS == 4 ? "nibble" : "byte", FAULT_ROUND, STRUCT_SIZE);
    else out("Fault:      nibble %d at X_%d of the last DEFAULT-LAYER (%d ciphertexts per structure)\n", FAULT_NIBBLE, FAULT_ROUND, STRUCT_SIZE);
    out("Key schedule: %s\n", SIMPLE_KS ? "simple (every round key = master key)" : "rotating (published DEFAULT, rk[i+1] = R'^4(rk[i]))");
    out("### %d-round key-recovery (KIFA, %s key schedule) ###\n", ATTACK_ROUNDS, SIMPLE_KS ? "simple" : "rotating");

    /* ---------------- Simulation (the loops of the 8-round attacks) ---------------- */
    for (int i = 0; i < 16; i++) g_mk[i] = (uint8_t)rand();
    key_schedule(g_rk, g_mk);
    g_ct = malloc((size_t)NSC * 16); g_z = malloc((size_t)32 * NSC);
    int *fault_pos = malloc((size_t)g_num_str * sizeof(int));   /* printed by the random-position variants; the attack never reads it */
    if (!g_ct || !g_z || !fault_pos) { fprintf(stderr, "out of memory\n"); return 1; }
    for (int s = 0; s < g_num_str; s++) {
        uint8_t state[16]; for (int i = 0; i < 16; i++) state[i] = (uint8_t)rand();
        /* fault position of THIS structure: uniformly random when RANDOM_POSITION is 1 (drawn after the
         * base plaintext, as in BAKSHEESH's random-position attack), else 0 with no rand() call */
        int fp = RANDOM_POSITION ? rand() % NUM_FAULT_POS : FAULT_NIBBLE;
        fault_pos[s] = fp;
        for (int r = 0; r < 28; r++) { slayer(state); player(state); rc_add(state, r); key_add(state, g_rk[r%4]); }
        for (int r = 0; r < 24; r++) { core_slayer(state); player(state); rc_add(state, r); key_add(state, g_rk[r%4]); }
        for (int r = 0; r < FAULT_ROUND; r++) { slayer(state); player(state); rc_add(state, r); key_add(state, g_rk[r%4]); }
        for (int i = 0; i < STRUCT_SIZE; i++) {
            uint8_t s_f[16]; memcpy(s_f, state, 16);
            if (FAULT_BITS == 4) nib_set(s_f, fp, i); else s_f[fp] = (uint8_t)i;
            for (int r = FAULT_ROUND; r < 28; r++) { slayer(s_f); player(s_f); rc_add(s_f, r); key_add(s_f, g_rk[r%4]); }
            memcpy(g_ct + ((size_t)s * STRUCT_SIZE + i) * 16, s_f, 16);
            rc_add(s_f, 27); inv_player(s_f);
            for (int n = 0; n < 32; n++) g_z[(size_t)n * NSC + s * STRUCT_SIZE + i] = (uint8_t)nib_get(s_f, n);
        }
    }
    for (int i = 0; i < 16; i++) g_pt0[i] = (uint8_t)rand();       /* one known plaintext-ciphertext pair */
    memcpy(g_ct0, g_pt0, 16); encrypt_full(g_ct0, g_rk);
    memcpy(g_kb3, g_rk[3], 16); inv_player(g_kb3);
    memcpy(g_kb2, g_rk[2], 16); inv_player(g_kb2);
    if (RANDOM_POSITION) {
        out("Fault %s (random per structure):", FAULT_BITS == 4 ? "nibbles" : "bytes");
        for (int s = 0; s < g_num_str; s++) out(" %d", fault_pos[s]);
        out("\n");
    }

    /* ================= Stage 1 (X_27) ================= */
    int exit_code_pre = 0;
    int sd1 = span_dim(g_m1, g_n1), r1 = derive_sn(g_m1, g_n1, SN1);
    int sd2 = span_dim(g_m2, g_n2), r2 = derive_sn(g_m2, g_n2, SN2);
    int sd3 = 0, r3 = 32;
    if (SIMPLE_KS) { sd3 = span_dim(g_m3, g_n3); r3 = derive_sn(g_m3, g_n3, SN3); }
    if (r1 != 32 || r2 != 32 || r3 != 32) { fprintf(stderr, "a property file does not give a single-nibble mask for every nibble (ranks %d %d %d)\n", r1, r2, r3); return 3; }
    if (SIMPLE_KS) for (int p = 0; p < 32; p++) { Mask mm = SN3[p]; nib_set(mm.b, p, 0); for (int i = 0; i < 16; i++) if (mm.b[i]) { fprintf(stderr, "Stage-3 mask %d has components off its nibble (unsupported)\n", p); return 3; } }
    if (SIMPLE_KS) for (int p = 0; p < 32; p++) { Mask u2; memset(&u2, 0, sizeof u2); u2.b[(4 * p + 2) >> 3] |= (uint8_t)(1 << ((4 * p + 2) & 7));
        if (memcmp(&u2, &SN3[p], sizeof u2)) { fprintf(stderr, "Stage-3 mask %d is not the bit-2 unit mask\n", p); return 3; } }
    for (int n = 0; n < 32; n++) {
        const uint8_t *z = g_z + (size_t)n * NSC;
        for (int g = 0; g < 16; g++) for (int u = 0; u < 16; u++) PV1[n][g][u] = 0;
        for (int s = 0; s < g_num_str; s++) {
            uint8_t acc[16] = {0};
            for (int c = 0; c < STRUCT_SIZE; c++) { int zz = z[s * STRUCT_SIZE + c]; for (int g = 0; g < 16; g++) acc[g] ^= inv_sbox[zz ^ g]; }
            for (int g = 0; g < 16; g++) for (int u = 0; u < 16; u++) if (par8((unsigned)(u & acc[g]))) PV1[n][g][u] |= 1ULL << s;
        }
    }
    /* key-independent X_27 combinations: all components affine, so their sums do not depend on the key guess */
    long long ki1_viol = 0;
    for (int t = 0; t < g_nki[0]; t++) {
        for (int g = 0; g < 16; g += 5) {          /* guesses 0, 5, a, f in every nibble: same value expected */
            uint64_t v = 0;
            for (int n = 0; n < 32; n++) { int u = nib_get(g_ki[0][t].b, n); if (u) v ^= PV1[n][g][u]; }
            ki1_viol += __builtin_popcountll(v);
        }
    }
    /* every prop of every loaded file on the real round keys (X_27: rk[3], X_26: rk[2], X_25: rk[1]) */
    long long realkey_viol = 0;
    {
        uint8_t kbr[3][16]; for (int d = 0; d < 3; d++) { memcpy(kbr[d], g_rk[3 - d], 16); inv_player(kbr[d]); }
        for (int s = 0; s < g_num_str; s++) {
            uint8_t sum[3][16]; memset(sum, 0, sizeof sum);
            for (int c = 0; c < STRUCT_SIZE; c++) {
                uint8_t x[16]; memcpy(x, g_ct + ((size_t)s * STRUCT_SIZE + c) * 16, 16);
                for (int d = 0; d < 3; d++) { rc_add(x, 27 - d); inv_player(x); key_add(x, kbr[d]); inv_slayer(x); for (int i = 0; i < 16; i++) sum[d][i] ^= x[i]; }
            }
            for (int i = 0; i < g_n1; i++) realkey_viol += mdot(&g_m1[i], sum[0]);
            for (int i = 0; i < g_n2; i++) realkey_viol += mdot(&g_m2[i], sum[1]);
            if (SIMPLE_KS) for (int i = 0; i < g_n3; i++) realkey_viol += mdot(&g_m3[i], sum[2]);
        }
    }
    /* single-nibble masks: key-dependent part on nibble n, affine parts (key-independent) evaluated with guess 0 */
    int affconst_ok = 1;
    for (int n = 0; n < 32; n++) {
        uint64_t cst = 0;
        for (int n2 = 0; n2 < 32; n2++) { int u = nib_get(SN1[n].b, n2); if (!u || n2 == n) continue; cst ^= PV1[n2][0][u];
            for (int g = 1; g < 16; g++) if (PV1[n2][g][u] != PV1[n2][0][u]) affconst_ok = 0; }
        int u = nib_get(SN1[n].b, n); P1[n] = 0;
        for (int g = 0; g < 16; g++) if ((PV1[n][g][u] ^ cst) == 0) P1[n] |= (uint16_t)(1 << g);
    }
    if (!affconst_ok) { fprintf(stderr, "internal check failed: affine components not key-independent\n"); return 3; }
    /* the 12 weight-4 props on their own (2^16 four-nibble guesses each) */
    int nw4 = 0, w4_real = 1; long long w4min = -1, w4max = 0;
    for (int i = 0; i < g_n1; i++) {
        if (mweight(&g_m1[i]) != 4) continue;
        int wn[4], wu[4], k = 0; for (int n = 0; n < 32; n++) { int u = nib_get(g_m1[i].b, n); if (u) { if (k < 4) { wn[k] = n; wu[k] = u; } k++; } }
        if (k != 4) continue;
        long long cnt = 0; int rp = 0;
        for (int g0 = 0; g0 < 16; g0++) for (int g1 = 0; g1 < 16; g1++) for (int g2 = 0; g2 < 16; g2++) for (int g3 = 0; g3 < 16; g3++)
            if (!(PV1[wn[0]][g0][wu[0]] ^ PV1[wn[1]][g1][wu[1]] ^ PV1[wn[2]][g2][wu[2]] ^ PV1[wn[3]][g3][wu[3]])) {
                cnt++; if (g0 == nib_get(g_kb3, wn[0]) && g1 == nib_get(g_kb3, wn[1]) && g2 == nib_get(g_kb3, wn[2]) && g3 == nib_get(g_kb3, wn[3])) rp = 1; }
        nw4++; if (!rp) w4_real = 0; if (w4min < 0 || cnt < w4min) w4min = cnt; if (cnt > w4max) w4max = cnt;
    }
    /* lists, cosets, real key */
    int ncos[32], s1_real = 1, s1_bound = 0; Big s1_count; big_set(&s1_count, 1);
    for (int n = 0; n < 32; n++) {
        for (int g = 0; g < 16; g++) if ((P1[n] >> g) & 1) for (int v = 1; v < 4; v++)
            if (!((P1[n] >> (g ^ VLS[v])) & 1)) { fprintf(stderr, "internal check failed: Stage-1 list of nibble %d is not a union of LS cosets\n", n); return 3; }
        ncos[n] = popc16(P1[n]) / 4; if (ncos[n] == 1) s1_bound++;
        if (!((P1[n] >> nib_get(g_kb3, n)) & 1)) s1_real = 0;
        big_mul(&s1_count, (uint32_t)popc16(P1[n]));
    }
    out("\nSingle-nibble masks (span dim / key-dependent rank of each file): Stage 1 %d/%d, Stage 2 %d/%d", sd1, r1, sd2, r2);
    if (SIMPLE_KS) out(", Stage 3 %d/%d", sd3, r3);
    out("\nKey-independent (affine-only) combinations dropped by derive_sn: Stage 1 %d, Stage 2 %d", g_nki[0], g_nki[1]);
    if (SIMPLE_KS) out(", Stage 3 %d", g_nki[2]);
    out("\nStage-1 key-independent combinations on the data (guesses 0,5,a,f): %lld violations (0 expected)", ki1_viol);
    out("\nReal round keys: %lld (prop, structure) pairs unbalanced over all loaded files (0 expected)", realkey_viol);
    if (ki1_viol || realkey_viol) exit_code_pre = 2;
    out("\nStage 1 (X_27): one single-nibble mask per Kbar nibble from the %d props, 16 guesses per nibble\n", g_n1);
    out("  %d weight-4 props on their own: %lld..%lld of 65536 four-nibble guesses pass each (real key passes all: %s)\n", nw4, w4min, w4max, w4_real ? "yes" : "no");
    out("  Kbar nibbles at the linear-structure lower bound (4 values, one LS coset): %d/32\n", s1_bound);

    out("\n### r1_keyspace ###\n");
    out("%s\n", s1_real ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    out("r1_keyspace length:");
    for (int j = 0; j < 8; j++) { long long c = 1; for (int t = 0; t < 4; t++) c *= popc16(P1[RG(j, t)]); out(" %lld", c); }
    out("\n");
    char buf[160]; big_fmt(&s1_count, buf);
    out("r1 total: %s\n", buf);

    int exit_code = exit_code_pre;
    if (!s1_real) { out("internal check failed: real key lost in Stage 1\n"); exit_code = 2; }

    /* X_27 nibble tables for every Stage-1 value */
    for (int n = 0; n < 32; n++) for (int g = 0; g < 16; g++) {
        X27v[n][g] = NULL; if (!((P1[n] >> g) & 1)) continue;
        X27v[n][g] = malloc((size_t)NSC); if (!X27v[n][g]) { fprintf(stderr, "out of memory\n"); return 1; }
        const uint8_t *z = g_z + (size_t)n * NSC; for (int k = 0; k < NSC; k++) X27v[n][g][k] = inv_sbox[z[k] ^ g];
    }

#if !SIMPLE_KS
    /* ================= rotating schedule ================= */
    out("\n### r2 check (rotating key schedule: Kbar_{R-2} is an independent unknown) ###\n");
    if (s1_bound != 32) {
        out("(skipped: Stage 1 is not at the linear-structure lower bound in every nibble)\n");
    } else {
        for (int n = 0; n < 32; n++) { int g0 = __builtin_ctz(P1[n]); for (int v = 0; v < 4; v++) L1[n][v] = g0 ^ VLS[v]; }
        affine_consts_x26();
        uint16_t ph[MAX_NUM_STR]; int hist[17] = {0}, surv[8], real_ok = 1;
        for (int j = 0; j < 8; j++) {
            surv[j] = 0;
            for (int a = 0; a < 256; a++) {
                Cand cd; for (int t = 0; t < 4; t++) cd.ci[t] = (uint8_t)((a >> (2 * t)) & 3);
                int isreal = 1; for (int t = 0; t < 4; t++) if (L1[RG(j, t)][cd.ci[t]] != nib_get(g_kb3, RG(j, t))) isreal = 0;
                int all = 1;
                for (int m = 4 * j; m < 4 * j + 4; m++) {
                    int u = nib_get(SN2[m].b, m), np = 0, rp = 0;
                    y_hist(m, &cd, ph);
                    for (int k = 0; k < 16; k++) if ((test_bits(ph, u, k) ^ g_cst2[m]) == 0) { np++; if (k == nib_get(g_kb2, m)) rp = 1; }
                    hist[np]++; if (!np) all = 0; if (isreal && !rp) real_ok = 0;
                }
                if (all) surv[j]++;
            }
        }
        out("Kbar_{R-1} survivors per R-group:"); for (int j = 0; j < 8; j++) out(" %d", surv[j]); out("  (of 256)\n");
        out("passing Kbar_{R-2} nibble values per (candidate, X_26 nibble):");
        for (int k = 0; k <= 16; k++) if (hist[k]) out(" %d:%d", k, hist[k]);
        out("\nreal (Kbar_{R-1}, Kbar_{R-2}) passes: %s\n", real_ok ? "yes" : "no");
        if (!real_ok) exit_code = 2;
    }
    out("\n### mk_keyspace ###\n");
    out("%s\n", s1_real ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    out("mk_keyspace length: %s\n", buf);
#else
    /* ================= simple schedule: Stage 2 and Stage 3 per coset pattern ================= */
    unsigned long long npat = 1; int over_pat = 0; double pat_log2 = 0;
    for (int n = 0; n < 32; n++) pat_log2 += log2((double)ncos[n]);
    for (int n = 0; n < 32; n++) { npat *= (unsigned long long)ncos[n]; if (npat > PATTERN_BUDGET) { over_pat = 1; break; } }
    Big r2_total, mk_total, ub_extra; big_set(&r2_total, 0); big_set(&mk_total, 0); big_set(&ub_extra, 0);
    int real_in_r2 = 0, real_in_final = 0, s2_bound_all = 1, npat_alive = 0, over_s3 = 0;
    long long s3_pass = 0, s3_comb = 0, s3_budget_used = 0;
    char r2line[512] = "";
    g_final = malloc(sizeof(*g_final) * FINAL_STORE);
    if (!g_final) { fprintf(stderr, "out of memory\n"); return 1; }
    if (!over_pat) {
        int cidx[32] = {0};                      /* coset choice per nibble (mixed radix) */
        for (unsigned long long pi = 0; pi < npat; pi++) {
            int real_pattern = 1;
            for (int n = 0; n < 32; n++) {
                int k = 0, g0 = -1;
                for (int g = 0; g < 16 && g0 < 0; g++) if ((P1[n] >> g) & 1) { int rep = 1; for (int v = 1; v < 4; v++) if ((g ^ VLS[v]) < g) rep = 0; if (rep) { if (k == cidx[n]) g0 = g; k++; } }
                for (int v = 0; v < 4; v++) L1[n][v] = g0 ^ VLS[v];
                int in = 0; for (int v = 0; v < 4; v++) if (L1[n][v] == nib_get(g_kb3, n)) in = 1; if (!in) real_pattern = 0;
            }
            stage2_pattern(real_pattern);
            int dead = 0; Big prod; big_set(&prod, 1);
            for (int j = 0; j < 8; j++) { if (!L2n[j]) dead = 1; big_mul(&prod, (uint32_t)L2n[j]); }
            if (!dead) for (int j = 0; j < 8; j++) if (L2n[j] != 16) s2_bound_all = 0;
            if (real_pattern) { int ok = 1; for (int j = 0; j < 8; j++) if (L2real[j] < 0) ok = 0; real_in_r2 = ok; if (!ok) { out("internal check failed: real key lost in Stage 2\n"); exit_code = 2; } }
            if (!dead) {
                npat_alive++; big_add(&r2_total, &prod);
                if (npat_alive == 1) { char *p = r2line; for (int j = 0; j < 8; j++) p += sprintf(p, " %d", L2n[j]); }
                long long need = stage3_combos();
                if (s3_budget_used + need > (long long)S3_COMBO_BUDGET) { over_s3 = 1; big_add(&ub_extra, &prod); if (real_pattern) real_in_final = 1; }
                else {
                    s3_budget_used += need; int rf = 0;
                    unsigned long long c = stage3_pattern(real_pattern, &rf, &s3_pass, &s3_comb);
                    big_add_u64(&mk_total, c); if (real_pattern) { if (rf) real_in_final = 1; else { out("internal check failed: real key lost in Stage 3\n"); exit_code = 2; } }
                }
            }
            for (int n = 0; n < 32; n++) { if (++cidx[n] < ncos[n]) break; cidx[n] = 0; }
        }
    }

    out("\n### r2_keyspace ###\n");
    if (over_pat) {
        out("r2_keyspace not converged (2^%.2f Stage-1 coset patterns exceed the budget of %llu)\n", pat_log2, PATTERN_BUDGET);
    } else {
        out("%s\n", real_in_r2 ? "mk in r2_keyspace" : "mk not in r2_keyspace");
        if (npat_alive == 1 && npat == 1) out("r2_keyspace length:%s\n", r2line);
        else if (npat_alive == 1) out("r2_keyspace length:%s  (1 of %llu Stage-1 coset patterns survives Stage 2)\n", r2line, npat);
        else { big_fmt(&r2_total, buf); out("r2_keyspace length: %s  (%d of %llu Stage-1 coset patterns survive Stage 2)\n", buf, npat_alive, npat); }
    }

    /* full-state check of every stored final candidate (all props of the three files), and the known pair */
    long long nfinal_checked = 0, nfinal_pass = 0, nreenc = 0; int real_among = 0;
    if (!over_pat && !g_final_overflow) {
        for (long long k = 0; k < g_nfinal_stored; k++) {
            uint8_t kb[3][16]; for (int d = 0; d < 3; d++) memcpy(kb[d], g_final[k], 16);
            nfinal_checked++;
            if (!full_check(kb, 3)) continue;
            nfinal_pass++;
            uint8_t rk0[16], mk[16], rk[4][16], x[16]; memcpy(rk0, g_final[k], 16); player(rk0);
            for (int i = 0; i < 16; i++) mk[i] = rk0[15 - i];
            if (!memcmp(mk, g_mk, 16)) real_among = 1;
            key_schedule(rk, mk); memcpy(x, g_pt0, 16); encrypt_full(x, rk); if (!memcmp(x, g_ct0, 16)) nreenc++;
        }
    }
    out("\n### r3_keyspace ###\n");
    if (over_pat) out("r3_keyspace not converged (Stage 2 and Stage 3 skipped)\n");
    else {
        out("%s\n", real_in_final ? "mk in r3_keyspace" : "mk not in r3_keyspace");
        big_fmt(&mk_total, buf); out("r3_keyspace length: %s%s\n", buf, over_s3 ? "  (patterns within the Stage-3 budget only)" : "");
    }

    out("\n### mk_keyspace ###\n");
    Big mk_report;
    if (over_pat) {
        mk_report = s1_count;
        out("(2^%.2f Stage-1 coset patterns > %llu: skipping Stage 2 and Stage 3; mk_keyspace is the Stage-1 count)\n", pat_log2, PATTERN_BUDGET);
        out("%s\n", s1_real ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    } else if (over_s3) {
        mk_report = mk_total; big_add(&mk_report, &ub_extra);
        out("(Stage-3 candidates beyond %llu: skipping Stage 3 for some patterns; mk_keyspace counts their Stage-2 candidates)\n", S3_COMBO_BUDGET);
        out("%s\n", (real_in_final || real_in_r2) ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    } else {
        mk_report = mk_total;
        if (!g_final_overflow) { big_set(&mk_report, 0); big_add_u64(&mk_report, (unsigned long long)nfinal_pass); }
        out("%s\n", (!g_final_overflow ? real_among : real_in_final) ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    }
    big_fmt(&mk_report, buf);
    out("mk_keyspace length: %s\n", buf);
    if (!over_pat && !over_s3) {
        if (!g_final_overflow) {
            out("full-state check (all props at X_27, X_26, X_25): %lld of %lld Stage-3 candidates pass\n", nfinal_pass, nfinal_checked);
            out("master-key candidates re-encrypting a known plaintext-ciphertext pair: %lld\n", nreenc);
            if (nfinal_pass == 1 && real_among) out("UNIQUE MASTER KEY RECOVERED.\n");
        } else out("(more than %d final candidates: full-state check skipped)\n", FINAL_STORE);
    }
    out("checks: Stage-1 real %s, Stage-2 LS-invariance violations %lld, Stage-3 LS-invariance violations %lld, Stage-3 combinations passing %lld of %lld\n",
        s1_real ? "kept" : "LOST", g_s2_inv_viol, g_s3_inv_viol, s3_pass, s3_comb);
    if (s2_bound_all && !over_pat && npat_alive == 1) out("Stage 2 at its lower bound (16 per R-group, 2^32 in total)\n");
    if (over_pat) out("OVER_BUDGET: 2^%.2f Stage-1 coset patterns > %llu\n", pat_log2, PATTERN_BUDGET);
    else if (over_s3) out("OVER_BUDGET: Stage-3 candidates > %llu\n", S3_COMBO_BUDGET);
    if (g_s2_inv_viol || g_s3_inv_viol) exit_code = 2;
    free(g_final);
#endif

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    out("\nTime: %.4fs\n", elapsed);
    fclose(g_res_f);
    for (int n = 0; n < 32; n++) for (int g = 0; g < 16; g++) free(X27v[n][g]);
    free(g_ct); free(g_z); free(fault_pos);
    return exit_code;
}
