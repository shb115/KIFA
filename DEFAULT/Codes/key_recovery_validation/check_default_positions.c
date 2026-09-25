/*
 * DEFAULT fault-position check for the random-position FP-9 / FP-10 KIFA attacks.
 *
 * The four random-position attacks (the ..._random_position_... directories under
 * ../key_recovery_attack/) fault a uniformly random nibble of X_19 or byte of X_18
 * in each structure and read the property files of the chosen-position attacks,
 * which fault nibble 0 or byte 0.
 * For each fault model (nibble fault at X_19, byte fault at X_18 of the last
 * DEFAULT-LAYER), each key schedule (rotating = published, simple = every round key
 * is the master key) and each fault position (every one of the 32 nibbles or of the
 * 16 bytes), this tool
 *
 *   1. measures the balanced space at X_25, X_26 and X_27 the way
 *      check_default_properties does: one row per structure (fresh random key and
 *      base plaintext), the row being the XOR over the structure of the S-box-input
 *      state; the balanced masks are the kernel of the row matrix (kernel dim =
 *      128 - rank);
 *   2. checks that this space contains the position-0 space (kernel_p contains
 *      kernel_0 iff the row space of position p lies in that of position 0);
 *   3. checks that every prop of the file each attack stage reads lies in it;
 *   4. validates every prop at that position on n_keys random master keys with
 *      n_per_key fault structures per key (fresh base plaintexts), counting the
 *      structures on which some prop of a file is not balanced (0 expected), with a
 *      control that must be nonzero: the structures on which some X_25 unit bit
 *      4i+1 or 4i+3 (bits no file holds) is not balanced;
 *
 * and then checks that the intersection of the balanced spaces over all positions
 * (the kernel of the union of their row spaces) is exactly the position-0 space.
 * Together: every prop of the four files holds whichever position is faulted, and
 * the position-0 space is all that holds at every position.
 *
 * The PRNG is the xorshift generator of check_default_properties with fixed seeds
 * (not rand()), so the counts are the same on every platform.  Each (fault model,
 * key schedule, position) has its own stream: discovery draws a key and a base
 * plaintext per structure from it, then one seed per validation key
 * (splitmix64-finalized), and each key's master key and base plaintexts come from
 * its own stream started at that seed.  Positions and keys are split across OpenMP
 * threads without the counts depending on the number of threads (or on OpenMP
 * being there at all).
 *
 * CLI:  check_default_positions [-k n_keys] [-m n_per_key] [n_disc]
 *       defaults n_disc 1000, n_keys 1000, n_per_key 1000 at every position, the
 *       protocol of check_default_properties; the shipped output is
 *       ../../Results/paper/key_recovery_validation/default_position_check.txt.
 *       Threads: OMP_NUM_THREADS.
 * Build: make (-O3, -march=native and -fopenmp where the compiler has them);
 *       without -fopenmp the tool runs on one thread and prints the same counts.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

// --- DEFAULT Cipher Components (as in check_default_properties.c) ---
const uint8_t default_layer_sbox[16] = {0x0, 0x3, 0x7, 0xe, 0xd, 0x4, 0xa, 0x9, 0xc, 0xf, 0x1, 0x8, 0xb, 0x2, 0x6, 0x5};
const uint8_t default_core_sbox[16] = {0x1, 0x9, 0x6, 0xf, 0x7, 0xc, 0x8, 0x2, 0xa, 0xe, 0xd, 0x0, 0x4, 0x3, 0xb, 0x5};
const uint8_t default_bit_perm[128] = {0, 33, 66, 99, 96, 1, 34, 67, 64, 97, 2, 35, 32, 65, 98, 3, 4, 37, 70, 103, 100, 5, 38, 71, 68, 101, 6, 39, 36, 69, 102, 7, 8, 41, 74, 107, 104, 9, 42, 75, 72, 105, 10, 43, 40, 73, 106, 11, 12, 45, 78, 111, 108, 13, 46, 79, 76, 109, 14, 47, 44, 77, 110, 15, 16, 49, 82, 115, 112, 17, 50, 83, 80, 113, 18, 51, 48, 81, 114, 19, 20, 53, 86, 119, 116, 21, 54, 87, 84, 117, 22, 55, 52, 85, 118, 23, 24, 57, 90, 123, 120, 25, 58, 91, 88, 121, 26, 59, 56, 89, 122, 27, 28, 61, 94, 127, 124, 29, 62, 95, 92, 125, 30, 63, 60, 93, 126, 31};
const uint8_t default_rc[28] = {1, 3, 7, 15, 31, 62, 61, 59, 55, 47, 30, 60, 57, 51, 39, 14, 29, 58, 53, 43, 22, 44, 24, 48, 33, 2, 5, 11};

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
static void round_keys(int ks, const uint8_t mk[16], uint8_t rk[4][16]) {
    if (ks) simple_key_schedule(rk, mk); else default_key_schedule(rk, mk);
}

static uint64_t xs64s(uint64_t *s) { uint64_t x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static void rnd_bytes_s(uint64_t *s, uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)(xs64s(s) >> 24); }
/* splitmix64 finalizer: a bijection with 0 -> 0 (see check_default_properties.c) */
static uint64_t mix64(uint64_t z) { z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27; z *= 0x94D049BB133111EBULL; return z ^ (z >> 31); }
static inline int par8(unsigned x) { x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (int)(x & 1); }

typedef struct { uint8_t b[16]; } Mask;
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
/* 1 iff every row of B lies in the row space of A, i.e. kernel(B) contains kernel(A) */
static int rows_within(const Basis *A, const Basis *B) {
    Basis *T = malloc(sizeof(Basis)); if (!T) { fprintf(stderr, "out of memory\n"); exit(1); }
    memcpy(T, A, sizeof(Basis));
    int add = 0; for (int h = 0; h < 128; h++) if (B->has[h]) add += basis_insert(T, B->row[h]);
    free(T); return add == 0;
}

/* XOR over one structure of the S-box inputs X_25, X_26, X_27 (index 0, 1, 2) with the
   fault at position pos (nibble pos of X_19 if !fb, byte pos of X_18 if fb), under the
   round keys rk; the base plaintext is drawn from the xorshift stream *s_prng */
static void struct_sums_rk(int fb, int pos, uint8_t rk[4][16], uint64_t *s_prng, uint8_t sum[3][16]) {
    int fr = fb ? 18 : 19, cs = fb ? 256 : 16;
    uint8_t st[16];
    rnd_bytes_s(s_prng, st, 16);
    for (int r = 0; r < 28; r++) { slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    for (int r = 0; r < 24; r++) { core_slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    for (int r = 0; r < fr; r++) { slayer(st); player(st); rc_add(st, r); key_add(st, rk[r%4]); }
    memset(sum, 0, 48);
    for (int v = 0; v < cs; v++) {
        uint8_t s[16]; memcpy(s, st, 16);
        if (fb) s[pos] = (uint8_t)v;
        else if (pos & 1) s[pos >> 1] = (uint8_t)((s[pos >> 1] & 0x0f) | (v << 4));   /* high nibble */
        else s[pos >> 1] = (uint8_t)((s[pos >> 1] & 0xf0) | v);                       /* low nibble */
        for (int r = fr; r < 28; r++) {
            if (r >= 25) for (int i = 0; i < 16; i++) sum[r - 25][i] ^= s[i];
            slayer(s); player(s); rc_add(s, r); key_add(s, rk[r%4]);
        }
    }
}

/* validation tally of one key: out[k] = structures with some prop of file k unbalanced,
   out[3] = structures with some control bit (X_25 bit 4i+1 or 4i+3) unbalanced */
#define NTALLY 4
static void validate_key(int fb, int ks, int pos, uint64_t seed, int n_per_key, const Mask *const mf[3], const int nf[3], const Mask *ctl, int nctl, int out[NTALLY]) {
    uint64_t s = seed; uint8_t mk[16], rk[4][16];
    rnd_bytes_s(&s, mk, 16);
    round_keys(ks, mk, rk);
    memset(out, 0, NTALLY * sizeof(int));
    for (int t = 0; t < n_per_key; t++) {
        uint8_t sum[3][16]; struct_sums_rk(fb, pos, rk, &s, sum);
        for (int k = 0; k < 3; k++) { int b = 0; for (int i = 0; i < nf[k] && !b; i++) b = mdot(&mf[k][i], sum[k]); out[k] += b; }
        int c = 0; for (int i = 0; i < nctl && !c; i++) c = mdot(&ctl[i], sum[0]); out[3] += c;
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
    fprintf(stderr, "usage: check_default_positions [-k n_keys] [-m n_per_key] [n_disc]   (defaults 1000 keys x 1000 structures per key at every position, n_disc 1000)\n");
    exit(2);
}

#define F8N "../kifa_property/8r_nibble_fault/properties_8r_nibble_fault.txt"
#define F9B "../kifa_property/9r_byte_fault/properties_9r_byte_fault.txt"
#define F7N "../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt"
#define F6N "../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt"
#define MAXPOS 32

int main(int argc, char **argv) {
    int n_disc = 1000, n_keys = 1000, n_per_key = 1000, npos_arg = 0;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-k") || !strcmp(argv[i], "-m")) && i + 1 < argc) {
            int v = atoi(argv[i + 1]); if (argv[i][1] == 'k') n_keys = v; else n_per_key = v; i++;
        } else if (argv[i][0] == '-' || npos_arg == 1) usage();
        else { n_disc = atoi(argv[i]); npos_arg++; }
    }
    if (n_disc < 1 || n_keys < 1 || n_per_key < 1) usage();
    double t0 = wall_seconds();
    static Mask m8n[128], m9b[128], m7n[128], m6n[128], ctl[64];
    int n8n = load_masks(F8N, m8n, 128), n9b = load_masks(F9B, m9b, 128), n7n = load_masks(F7N, m7n, 128), n6n = load_masks(F6N, m6n, 128);
    for (int n = 0; n < 32; n++) {
        memset(&ctl[2 * n], 0, sizeof(Mask)); memset(&ctl[2 * n + 1], 0, sizeof(Mask));
        int b = 4 * n + 1; ctl[2 * n].b[b >> 3] |= (uint8_t)(1 << (b & 7));
        b = 4 * n + 3;     ctl[2 * n + 1].b[b >> 3] |= (uint8_t)(1 << (b & 7));
    }
    printf("DEFAULT fault-position check: n_disc=%d per position, validation %d keys x %d structures per key at every position, xorshift seed fixed\n",
           n_disc, n_keys, n_per_key);
    printf("files: %s (%d), %s (%d), %s (%d), %s (%d)\n", F8N, n8n, F9B, n9b, F7N, n7n, F6N, n6n);
    printf("columns per state: kdim = dimension of the balanced space measured at that position; props = props of the file in it;\n"
           "  pos-0 = it contains the position-0 space; unbal = validation structures with some prop of the file unbalanced (0 expected);\n"
           "  control = validation structures with some X_25 unit bit 4i+1 or 4i+3 unbalanced (must be > 0)\n");
    const char *stn[3] = {"X_25", "X_26", "X_27"};
    int all_ok = 1;
    static Basis B[MAXPOS][3];
    static int in[MAXPOS][3], cont[MAXPOS][3], tot[MAXPOS][NTALLY];
    for (int fb = 0; fb < 2; fb++) for (int ks = 0; ks < 2; ks++) {
        const int npos = fb ? 16 : 32;
        const Mask *mf[3] = {m6n, m7n, fb ? m9b : m8n}; int nf[3] = {n6n, n7n, fb ? n9b : n8n};
        const char *fn[3] = {"6r_nibble_fault", "7r_nibble_fault", fb ? "9r_byte_fault" : "8r_nibble_fault"};
        memset(B, 0, sizeof B); memset(tot, 0, sizeof tot);
        uint64_t *seed = malloc((size_t)npos * n_keys * sizeof *seed);
        int (*pk)[NTALLY] = malloc((size_t)npos * n_keys * sizeof *pk);
        if (!seed || !pk) { fprintf(stderr, "out of memory\n"); return 1; }
        /* discovery, one stream per position; the stream then hands out the validation seeds */
#ifdef _OPENMP
        #pragma omp parallel for schedule(dynamic, 1)
#endif
        for (int p = 0; p < npos; p++) {
            uint64_t s = mix64(0x9E3779B97F4A7C15ULL ^ (uint64_t)(fb * 2 + ks + 1) * 0xD1B54A32D192ED03ULL ^ (uint64_t)(p + 1) * 0xA0761D6478BD642FULL);
            if (!s) s = 1;
            for (int t = 0; t < n_disc; t++) {
                uint8_t mk[16], rk[4][16], sum[3][16];
                rnd_bytes_s(&s, mk, 16); round_keys(ks, mk, rk);
                struct_sums_rk(fb, p, rk, &s, sum);
                for (int k = 0; k < 3; k++) basis_insert(&B[p][k], sum[k]);
            }
            for (int k = 0; k < 3; k++) { in[p][k] = 0; for (int i = 0; i < nf[k]; i++) in[p][k] += in_kernel(&B[p][k], &mf[k][i]); }
            for (int j = 0; j < n_keys; j++) seed[(size_t)p * n_keys + j] = mix64(xs64s(&s));
        }
        /* validation: n_keys keys x n_per_key structures at every position */
#ifdef _OPENMP
        #pragma omp parallel for schedule(dynamic, 1)
#endif
        for (long idx = 0; idx < (long)npos * n_keys; idx++)
            validate_key(fb, ks, (int)(idx / n_keys), seed[idx], n_per_key, mf, nf, ctl, 64, pk[idx]);
        for (int p = 0; p < npos; p++) for (int j = 0; j < n_keys; j++) for (int c = 0; c < NTALLY; c++) tot[p][c] += pk[(size_t)p * n_keys + j][c];
        free(seed); free(pk);
        /* containment of the position-0 space, and the intersection over all positions */
        Basis *U = calloc(3, sizeof(Basis)); if (!U) { fprintf(stderr, "out of memory\n"); return 1; }
        for (int p = 0; p < npos; p++) for (int k = 0; k < 3; k++) {
            cont[p][k] = rows_within(&B[0][k], &B[p][k]);
            for (int h = 0; h < 128; h++) if (B[p][k].has[h]) basis_insert(&U[k], B[p][k].row[h]);
        }
        printf("\n=== %s fault at X_%d, %s key schedule, all %d %s positions (attack: DEFAULT %dround_attack_kifa_random_position_%s_fault%s) ===\n",
               fb ? "byte" : "nibble", fb ? 18 : 19, ks ? "simple" : "rotating", npos, fb ? "byte" : "nibble",
               fb ? 10 : 9, fb ? "byte" : "nibble", ks ? "_simple_ks" : "");
        printf("%s: %d rounds after the fault, %s (%d props); %s: %d rounds, %s (%d); %s: %d rounds, %s (%d)\n",
               stn[0], fb ? 7 : 6, fn[0], nf[0], stn[1], fb ? 8 : 7, fn[1], nf[1], stn[2], fb ? 9 : 8, fn[2], nf[2]);
        printf("  pos |  X_25: kdim props pos-0  unbal |  X_26: kdim props pos-0  unbal |  X_27: kdim props pos-0  unbal |  control\n");
        for (int p = 0; p < npos; p++) {
            printf("  %3d |", p);
            for (int k = 0; k < 3; k++) {
                printf("        %3d %2d/%-2d %5s %6d |", 128 - B[p][k].rank, in[p][k], nf[k], cont[p][k] ? "yes" : "NO", tot[p][k]);
                if (in[p][k] != nf[k] || tot[p][k] || !cont[p][k]) all_ok = 0;
            }
            printf(" %8d\n", tot[p][3]);
            if (tot[p][3] == 0) all_ok = 0;
        }
        int eq = 1; for (int k = 0; k < 3; k++) if (U[k].rank != B[0][k].rank) eq = 0;
        if (!eq) all_ok = 0;
        printf("intersection over the %d positions: kernel dim %s %d, %s %d, %s %d; position 0: %d, %d, %d; intersection = position-0 space: %s\n",
               npos, stn[0], 128 - U[0].rank, stn[1], 128 - U[1].rank, stn[2], 128 - U[2].rank,
               128 - B[0][0].rank, 128 - B[0][1].rank, 128 - B[0][2].rank, eq ? "yes" : "NO");
        free(U);
    }
    printf("\n%s\n", all_ok ? "ALL POSITIONS PASS" : "SOME POSITION FAILS");
    printf("Time: %.1fs\n", wall_seconds() - t0);
    return all_ok ? 0 : 1;
}
