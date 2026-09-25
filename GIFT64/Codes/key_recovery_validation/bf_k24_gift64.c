/*
 * GIFT-64: finish the 7R byte attacks' 2^32 master-key candidates by exhaustive
 * search over K_24 with one known plaintext-ciphertext pair (optional tool).
 *
 * At the 2^32 floor both 7R byte attacks
 *   ../key_recovery_attack/7round_attack_kifa_byte_fault/
 *   ../key_recovery_attack/7round_attack_kifa_random_position_byte_fault/
 * pin the round keys K_27, K_26 (Phase 1: one candidate per group) and K_25
 * (Phase 2, 4-round properties at X_25: one candidate per group), and leave all
 * 2^32 values of K_24 = (V_24, U_24): the 3-round properties at X_24 hold for every
 * guess of K_24, because every nibble value of X_24 occurs an even number of times
 * in a structure.  The GIFT-64 key schedule turns K_24..K_27 into the whole 128-bit
 * key state, RK_{r} = (rotl16(V_{r+4}, 12), rotl16(U_{r+4}, 2)), so each K_24 guess
 * fixes all 28 round keys and the master key.  This tool tries all 2^32 guesses on
 * one known pair (P, C) and prints every master key that encrypts P to C (one is
 * expected: a wrong guess passes with probability 2^-64).
 *
 * Usage:
 *   bf_k24_gift64 K25 K26 K27 P C
 *       round keys as 8 hex digits U||V (U = k_1, V = k_0 of the key state, as in the
 *       GIFT specification), P and C as 16 hex digits, most significant first (the
 *       GIFT test-vector format).
 *   bf_k24_gift64 --seed S
 *       the instance both 7R attacks draw for seed S on this platform: srand(S), the
 *       16 master-key bytes, then the 8 base-plaintext bytes of structure 0, all from
 *       rand() in the attacks' order.  P is that base plaintext and C its fault-free
 *       ciphertext.  K_25, K_26 and K_27 are taken from the key schedule; they are the
 *       round keys the attacks recover when they report 2^32 (Phase 1 unique, one
 *       K_25 value per group).  The search does not use the master key; it is compared
 *       with the result afterwards.
 *
 * Output: the inputs, the number of K_24 guesses that pass, each passing master key
 * (MSB-first hex, the format of the GIFT test vectors), the search time, and in
 * --seed mode whether the result is exactly the master key drawn for the seed.
 * Exit status 0 iff exactly one guess passes (and, with --seed, it is that key).
 *
 * The cipher is the artifact's reference implementation, ../cipher_ref/gift64_ref.c,
 * included by relative path (its main() is renamed and run first: the three official
 * GIFT-64 known-answer vectors).  The search runs a table-based copy of the same
 * rounds (S-box and bit permutation per state byte), checked against the reference on
 * a fixed key and plaintext before the search.
 *
 * OpenMP: built with -fopenmp the loop over V_24 runs on OMP_NUM_THREADS threads;
 * without it the tool builds and runs on one thread (about 20 times longer than on
 * 20 threads), with the same output apart from the time.
 *
 * Build: make   (the Makefile adds -O3 and -fopenmp where the compiler accepts it)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

#define main gift64_ref_main
#include "../cipher_ref/gift64_ref.c"
#undef main

static double wall_time(void) {
#ifdef _OPENMP
    return omp_get_wtime();
#else
    return (double)clock() / CLOCKS_PER_SEC;
#endif
}

static uint16_t rotl16(uint16_t w, int n) { n &= 15; return (uint16_t)((w << n) | (w >> (16 - n))); }

/* ---- table-based rounds: bit i of a uint64_t = state bit i (bit i & 7 of s[i >> 3]) ---- */
static uint64_t T_SP[8][256];            /* PermBits(SubCells(byte j = b)) */
static uint64_t T_V[2][256], T_U[2][256]; /* key bits V_i -> bit 4i, U_i -> bit 4i+1 */
static uint64_t T_RC[GIFT64_ROUNDS];

static uint64_t load64(const uint8_t s[8]) { uint64_t x = 0; for (int i = 7; i >= 0; i--) x = (x << 8) | s[i]; return x; }

static void tables_init(void) {
    for (int j = 0; j < 8; j++)
        for (int b = 0; b < 256; b++) {
            uint8_t s[8] = {0};
            s[j] = (uint8_t)(GS[b & 15] | (GS[b >> 4] << 4));   /* SubCells of byte j only */
            player(s);                                          /* PermBits is linear: XOR over bytes */
            T_SP[j][b] = load64(s);
        }
    for (int h = 0; h < 2; h++)
        for (int b = 0; b < 256; b++) {
            uint64_t v = 0, u = 0;
            for (int t = 0; t < 8; t++) if ((b >> t) & 1) {
                int i = 8 * h + t;
                v |= 1ULL << (4 * i);
                u |= 1ULL << (4 * i + 1);
            }
            T_V[h][b] = v; T_U[h][b] = u;
        }
    for (int r = 0; r < GIFT64_ROUNDS; r++) { uint8_t s[8] = {0}; rc_add(s, r); T_RC[r] = load64(s); }
}
static inline uint64_t spread_v(uint16_t x) { return T_V[0][x & 255] | T_V[1][x >> 8]; }
static inline uint64_t spread_u(uint16_t x) { return T_U[0][x & 255] | T_U[1][x >> 8]; }
static inline uint64_t sp64(uint64_t s) {
    return T_SP[0][s & 255] ^ T_SP[1][(s >> 8) & 255] ^ T_SP[2][(s >> 16) & 255] ^ T_SP[3][(s >> 24) & 255]
         ^ T_SP[4][(s >> 32) & 255] ^ T_SP[5][(s >> 40) & 255] ^ T_SP[6][(s >> 48) & 255] ^ T_SP[7][s >> 56];
}

/* All 28 expanded round keys from (V, U) of rounds 24..27 (index b = r mod 4). */
static void expand_keys(const uint16_t V[4], const uint16_t U[4], uint64_t K64[GIFT64_ROUNDS]) {
    for (int r = 0; r < GIFT64_ROUNDS; r++) {
        int b = r % 4, t = (24 + b - r) / 4;
        K64[r] = spread_v(rotl16(V[b], 12 * t)) | spread_u(rotl16(U[b], 2 * t));
    }
}
/* Master key (MSB-first bytes) from (V, U) of rounds 24..27: RK_b = (k_{2b}, k_{2b+1})
 * of the round-0 key state, and RK_b is RK_{24+b} rotated back six steps. */
static void master_key_from(const uint16_t V[4], const uint16_t U[4], uint8_t mk[16]) {
    uint16_t k[8];
    for (int b = 0; b < 4; b++) { k[2 * b] = rotl16(V[b], 12 * 6); k[2 * b + 1] = rotl16(U[b], 2 * 6); }
    for (int i = 0; i < 8; i++) { mk[15 - 2 * i] = (uint8_t)(k[i] & 0xff); mk[14 - 2 * i] = (uint8_t)(k[i] >> 8); }
}
static uint64_t enc_tables(uint64_t s, const uint64_t K64[GIFT64_ROUNDS]) {
    for (int r = 0; r < GIFT64_ROUNDS; r++) s = sp64(s) ^ K64[r] ^ T_RC[r];
    return s;
}
static void rk_vu(const uint8_t rk[16], uint16_t* v, uint16_t* u) {
    *v = (uint16_t)(rk[0] | (rk[1] << 8));
    *u = (uint16_t)(rk[2] | (rk[3] << 8));
}
/* Check the table rounds, the key expansion and master_key_from against the reference
 * cipher on one fixed instance (the third official known-answer vector). */
static int tables_selftest(void) {
    static const uint8_t mk[16] = {0xbd,0x91,0x73,0x1e,0xb6,0xbc,0x27,0x13,0xa1,0xf9,0xf6,0xff,0xc7,0x50,0x44,0xe7};
    static const uint8_t p[8]   = {0xc4,0x50,0xc7,0x72,0x7a,0x9b,0x8a,0x7d};
    uint8_t rk[GIFT64_ROUNDS][16], c[8], st[8], mk2[16];
    key_schedule(rk, mk);
    gift64_enc(c, p, mk);
    for (int i = 0; i < 8; i++) st[i] = p[7 - i];
    uint16_t V[4], U[4];
    for (int b = 0; b < 4; b++) rk_vu(rk[24 + b], &V[b], &U[b]);
    uint64_t K64[GIFT64_ROUNDS];
    expand_keys(V, U, K64);
    master_key_from(V, U, mk2);
    return enc_tables(load64(st), K64) == load64(c) && memcmp(mk2, mk, 16) == 0;
}

static int parse_hex(const char* s, int ndig, uint8_t* out /* ndig/2 bytes, MSB first */) {
    if ((int)strlen(s) != ndig) return 0;
    for (int i = 0; i < ndig / 2; i++) {
        unsigned x;
        char two[3] = {s[2 * i], s[2 * i + 1], 0};
        if (!strchr("0123456789abcdefABCDEF", two[0]) || !strchr("0123456789abcdefABCDEF", two[1])) return 0;
        sscanf(two, "%2x", &x);
        out[i] = (uint8_t)x;
    }
    return 1;
}
static void print_hex(const char* label, const uint8_t* b, int n) {
    printf("%s", label);
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
}

#define MAX_FOUND 16

int main(int argc, char** argv) {
    gift64_init();
    printf("### GIFT-64 exhaustive search of K_24 (2^32 guesses, one known pair) ###\n");
    printf("reference cipher (../cipher_ref/gift64_ref.c) known-answer vectors:\n");
    if (gift64_ref_main() != 0) { printf("reference cipher FAILS its known-answer vectors\n"); return 2; }
    tables_init();
    if (!tables_selftest()) { printf("table-based rounds DISAGREE with the reference cipher\n"); return 2; }
    printf("table-based rounds agree with the reference cipher\n");

    uint16_t V[4], U[4];          /* index b: round 24 + b; V[0], U[0] are searched */
    uint8_t p[8], c[8];           /* MSB-first */
    uint8_t mk_seed[16];
    int seed_mode = 0;
    unsigned seed = 0;

    if (argc == 3 && strcmp(argv[1], "--seed") == 0) {
        seed_mode = 1;
        seed = (unsigned)strtoul(argv[2], NULL, 10);
        srand(seed);
        for (int i = 0; i < 16; i++) mk_seed[i] = (uint8_t)rand();     /* as the attacks draw mk */
        for (int i = 0; i < 8; i++) p[i] = (uint8_t)rand();            /* base plaintext of structure 0 */
        gift64_enc(c, p, mk_seed);
        uint8_t nat[8];
        for (int i = 0; i < 8; i++) nat[i] = c[7 - i];                 /* state order -> MSB-first */
        memcpy(c, nat, 8);
        uint8_t rk[GIFT64_ROUNDS][16];
        key_schedule(rk, mk_seed);
        for (int b = 1; b < 4; b++) rk_vu(rk[24 + b], &V[b], &U[b]);
    } else if (argc == 6) {
        uint8_t kb[4];
        for (int b = 1; b < 4; b++) {
            if (!parse_hex(argv[b], 8, kb)) { fprintf(stderr, "bad round key %s (8 hex digits U||V)\n", argv[b]); return 2; }
            U[b] = (uint16_t)((kb[0] << 8) | kb[1]);
            V[b] = (uint16_t)((kb[2] << 8) | kb[3]);
        }
        if (!parse_hex(argv[4], 16, p) || !parse_hex(argv[5], 16, c)) {
            fprintf(stderr, "bad P or C (16 hex digits, most significant first)\n"); return 2;
        }
    } else {
        fprintf(stderr, "usage: %s K25 K26 K27 P C     (hex: round keys U||V, 8 digits; P, C 16 digits)\n"
                        "       %s --seed S             (the instance the 7R attacks draw for seed S)\n",
                argv[0], argv[0]);
        return 2;
    }

    if (seed_mode) printf("[seed]      %u (the master key and structure-0 plaintext the 7R attacks draw)\n", seed);
    for (int b = 1; b < 4; b++) printf("K_%d = %04x%04x (U||V)\n", 24 + b, U[b], V[b]);
    print_hex("P   = ", p, 8); printf("\n");
    print_hex("C   = ", c, 8); printf("\n");
    if (seed_mode) {
        printf("equivalent call: bf_k24_gift64 %04x%04x %04x%04x %04x%04x ", U[1], V[1], U[2], V[2], U[3], V[3]);
        print_hex("", p, 8); print_hex(" ", c, 8); printf("\n");
    }

    uint8_t pst[8], cst[8];
    for (int i = 0; i < 8; i++) { pst[i] = p[7 - i]; cst[i] = c[7 - i]; }
    const uint64_t P = load64(pst), C = load64(cst);
    uint64_t Kfix[GIFT64_ROUNDS];
    { uint16_t V2[4] = {0, V[1], V[2], V[3]}, U2[4] = {0, U[1], U[2], U[3]}; expand_keys(V2, U2, Kfix); }

    long long count = 0;
    uint16_t found_v[MAX_FOUND], found_u[MAX_FOUND];
    int n_found = 0;
    int threads = 1;
#ifdef _OPENMP
    threads = omp_get_max_threads();
#endif
    printf("searching V_24, U_24 (2^32 guesses) on %d thread%s ...\n", threads, threads == 1 ? "" : "s");
    fflush(stdout);
    double t0 = wall_time();
#ifdef _OPENMP
    #pragma omp parallel for schedule(dynamic, 16) reduction(+:count)
#endif
    for (int x = 0; x < 65536; x++) {
        uint64_t kv[7];
        for (int t = 0; t < 7; t++) kv[t] = spread_v(rotl16((uint16_t)x, 12 * t));
        for (int y = 0; y < 65536; y++) {
            uint64_t ku[7];
            for (int t = 0; t < 7; t++) ku[t] = spread_u(rotl16((uint16_t)y, 2 * t));
            uint64_t s = P;
            for (int r = 0; r < GIFT64_ROUNDS; r++) {
                uint64_t k = (r & 3) ? Kfix[r] : (kv[(24 - r) >> 2] | ku[(24 - r) >> 2]);
                s = sp64(s) ^ k ^ T_RC[r];
            }
            if (s == C) {
                count++;
#ifdef _OPENMP
                #pragma omp critical
#endif
                {
                    if (n_found < MAX_FOUND) { found_v[n_found] = (uint16_t)x; found_u[n_found] = (uint16_t)y; n_found++; }
                }
            }
        }
    }
    double secs = wall_time() - t0;

    printf("K_24 guesses that encrypt P to C: %lld\n", count);
    int seed_ok = 0;
    for (int i = 0; i < n_found; i++) {
        uint16_t V2[4] = {found_v[i], V[1], V[2], V[3]}, U2[4] = {found_u[i], U[1], U[2], U[3]};
        uint8_t mk[16];
        master_key_from(V2, U2, mk);
        uint8_t chk[8];
        gift64_enc(chk, p, mk);                                        /* re-check with the reference cipher */
        int ref_ok = 1;
        for (int j = 0; j < 8; j++) if (chk[7 - j] != c[j]) ref_ok = 0;
        printf("  K_24 = %04x%04x (U||V)  master key = ", found_u[i], found_v[i]);
        print_hex("", mk, 16);
        printf("  (reference cipher: %s)", ref_ok ? "E(P) = C" : "E(P) != C");
        if (seed_mode) {
            int eq = (memcmp(mk, mk_seed, 16) == 0);
            printf("  %s", eq ? "= the master key drawn for the seed" : "!= the master key drawn for the seed");
            if (eq && count == 1) seed_ok = 1;
        }
        printf("\n");
    }
    printf("Time: %.1fs (%d thread%s)\n", secs, threads, threads == 1 ? "" : "s");
    if (seed_mode)
        printf("%s\n", seed_ok ? "RECOVERED EXACTLY THE MASTER KEY DRAWN FOR THE SEED."
                               : "did NOT recover exactly the master key drawn for the seed");
    return (count == 1 && (!seed_mode || seed_ok)) ? 0 : 1;
}
