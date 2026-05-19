/*
 * BAKSHEESH Stage 1 effective-mask count via per-Kbar-nibble enumeration.
 * Paper §4.1 convention: single-Kbar-nibble LS-residual shift (XOR by alpha=0x8 at
 * Kbar-bit 4j+3).  Kbar = P^{-1}(K); the LS direction at the inv-S input layer at
 * post-inv_player nibble j corresponds to XORing alpha at Kbar-bit 4j+3,
 * equivalent to XORing at K-bit P(4j+3) (precomputed in bks_init).
 *
 * Cipher primitives mirror BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault/baksheesh.c
 *
 * CLI:  count_effective_bak_stage1 [n_seeds]
 * Output: stdout -- effective indices + count for Stage 1 (and the simple Stage 2 baseline).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * BAKSHEESH cipher primitives (verified against baksheesh.c reference)
 * =======================================================================*/
#define BAK_ROUNDS 35
#define LS_ALPHA 0x8

static const uint8_t bks_sbox[16] = {0x3,0x0,0x6,0xd,0xb,0x5,0x8,0xe,0xc,0xf,0x9,0x2,0x4,0xa,0x7,0x1};
static const uint8_t bks_bit_perm[128] = {
    0, 33, 66, 99, 96,  1, 34, 67, 64, 97,  2, 35, 32, 65, 98,  3,
    4, 37, 70,103,100,  5, 38, 71, 68,101,  6, 39, 36, 69,102,  7,
    8, 41, 74,107,104,  9, 42, 75, 72,105, 10, 43, 40, 73,106, 11,
   12, 45, 78,111,108, 13, 46, 79, 76,109, 14, 47, 44, 77,110, 15,
   16, 49, 82,115,112, 17, 50, 83, 80,113, 18, 51, 48, 81,114, 19,
   20, 53, 86,119,116, 21, 54, 87, 84,117, 22, 55, 52, 85,118, 23,
   24, 57, 90,123,120, 25, 58, 91, 88,121, 26, 59, 56, 89,122, 27,
   28, 61, 94,127,124, 29, 62, 95, 92,125, 30, 63, 60, 93,126, 31
};
static const uint8_t bks_rc[BAK_ROUNDS] = {
    2,33,16,9,36,19,40,53,26,13,38,51,56,61,62,31,14,7,34,49,
    24,45,54,59,28,47,22,43,20,11,4,3,32,17,8
};

static uint8_t bks_inv_sbox[16];

/* Kbar-LS map: for each Kbar-nibble j, the K-array byte/bit position whose XOR
 * implements an LS shift (XOR by alpha=0x8 at Kbar-bit 4j+3, i.e., K-bit P(4j+3)). */
static int KBAR_LS_BYTE[32], KBAR_LS_BIT[32];

static void bks_init(void) {
    for (int i = 0; i < 16; i++) bks_inv_sbox[bks_sbox[i]] = (uint8_t)i;
    for (int j = 0; j < 32; j++) {
        int b_K = bks_bit_perm[4*j + 3];
        KBAR_LS_BYTE[j] = b_K / 8;
        KBAR_LS_BIT[j]  = b_K & 7;
    }
}

static void slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++)
        s[i] = bks_sbox[s[i] & 0xf] | (uint8_t)(bks_sbox[(s[i] >> 4) & 0xf] << 4);
}
static void inv_slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++)
        s[i] = bks_inv_sbox[s[i] & 0xf] | (uint8_t)(bks_inv_sbox[(s[i] >> 4) & 0xf] << 4);
}
static void player(uint8_t s[16]) {
    uint8_t t[16] = {0};
    for (int i = 0; i < 128; i++) {
        uint8_t bit = (uint8_t)((s[i / 8] >> (i % 8)) & 1);
        t[bks_bit_perm[i] / 8] |= (uint8_t)(bit << (bks_bit_perm[i] % 8));
    }
    memcpy(s, t, 16);
}
static void inv_player(uint8_t s[16]) {
    uint8_t t[16] = {0};
    for (int i = 0; i < 128; i++) {
        int src = bks_bit_perm[i];
        uint8_t bit = (uint8_t)((s[src / 8] >> (src % 8)) & 1);
        t[i / 8] |= (uint8_t)(bit << (i % 8));
    }
    memcpy(s, t, 16);
}
static void rc_add(uint8_t s[16], int r) {
    uint8_t c = bks_rc[r];
    s[1]  ^= (uint8_t)((c     ) & 1);
    s[1]  ^= (uint8_t)((c >> 1) & 1) << 5;
    s[2]  ^= (uint8_t)((c >> 2) & 1) << 3;
    s[4]  ^= (uint8_t)((c >> 3) & 1) << 3;
    s[8]  ^= (uint8_t)((c >> 4) & 1) << 3;
    s[13] ^= (uint8_t)((c >> 5) & 1) << 2;
}
static void key_add(uint8_t s[16], const uint8_t k[16]) {
    for (int i = 0; i < 16; i++) s[i] ^= k[i];
}
static void key_schedule(uint8_t rk[BAK_ROUNDS][16], const uint8_t mk[16]) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int i = 1; i < BAK_ROUNDS; i++) {
        for (int j = 0; j < 16; j++) {
            uint8_t curr = rk[i - 1][j];
            uint8_t nb   = rk[i - 1][(j + 1) % 16];
            rk[i][j] = (uint8_t)((curr >> 1) | ((nb & 0x01) << 7));
        }
    }
}
static void bks_round(uint8_t s[16], const uint8_t k[16], int r) {
    slayer(s); player(s); rc_add(s, r); key_add(s, k);
}

/* =========================================================================
 * Fault structure generation
 * =======================================================================*/
#define STRUCT_SIZE_BYTE 256
#define FAULT_ROUND      27
#define FAULT_BYTE       0

/* Simple xorshift RNG (deterministic, seedable) */
static uint64_t rng_state;
static void rng_seed(uint64_t s) { rng_state = s ? s : 1; }
static uint64_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}
static uint8_t rng_byte(void) { return (uint8_t)(rng_next() & 0xff); }

static void gen_fault_struct(uint8_t mk[16], uint8_t cts[STRUCT_SIZE_BYTE][16],
                             uint8_t rk[BAK_ROUNDS][16], int seed) {
    rng_seed((uint64_t)seed * 1000ULL);
    for (int i = 0; i < 16; i++) mk[i] = rng_byte();
    key_schedule(rk, mk);
    uint8_t pt[16];
    for (int i = 0; i < 16; i++) pt[i] = rng_byte();

    uint8_t base[16];
    memcpy(base, pt, 16);
    for (int r = 0; r < FAULT_ROUND; r++) bks_round(base, rk[r], r);
    for (int f = 0; f < STRUCT_SIZE_BYTE; f++) {
        uint8_t s[16];
        memcpy(s, base, 16);
        s[FAULT_BYTE] = (uint8_t)f;
        for (int r = FAULT_ROUND; r < BAK_ROUNDS; r++) bks_round(s, rk[r], r);
        memcpy(cts[f], s, 16);
    }
}

/* =========================================================================
 * Partial decrypt + parity sum
 * =======================================================================*/
static void partial_decrypt(const uint8_t ct[16], uint8_t out[16],
                            uint8_t rk[BAK_ROUNDS][16], int stage) {
    memcpy(out, ct, 16);
    for (int r = BAK_ROUNDS - 1; r >= BAK_ROUNDS - stage; r--) {
        key_add(out, rk[r]);
        rc_add(out, r);
        inv_player(out);
        inv_slayer(out);
    }
}

/* Compute mask parity sum over fault structure */
static uint8_t parity_sum(const int *supp, int supp_size,
                          uint8_t cts[STRUCT_SIZE_BYTE][16],
                          uint8_t rk[BAK_ROUNDS][16], int stage) {
    uint8_t parity = 0;
    uint8_t state[16];
    for (int f = 0; f < STRUCT_SIZE_BYTE; f++) {
        partial_decrypt(cts[f], state, rk, stage);
        uint8_t bit = 0;
        for (int i = 0; i < supp_size; i++) {
            int b = supp[i];
            bit ^= (uint8_t)((state[b / 8] >> (b % 8)) & 1);
        }
        parity ^= bit;
    }
    return parity;
}

/* =========================================================================
 * Per-nibble enumeration with LS-residual shift
 * =======================================================================*/
#define MAX_PROPS 200
#define MAX_SUPP_SIZE 16
typedef struct { int support[MAX_SUPP_SIZE]; int size; } Prop;

static int load_props(const char *fn, Prop *arr, int max_n) {
    FILE *f = fopen(fn, "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", fn); return 0; }
    char line[2048];
    int n = 0;
    while (n < max_n && fgets(line, sizeof line, f)) {
        char *tag = strstr(line, "support=[");
        if (!tag) continue;
        char *p = strchr(tag, '['); if (!p) continue; p++;
        char *t = strtok(p, ", ]\n");
        arr[n].size = 0;
        while (t && arr[n].size < MAX_SUPP_SIZE) {
            arr[n].support[arr[n].size++] = atoi(t);
            t = strtok(NULL, ", ]\n");
        }
        n++;
    }
    fclose(f);
    return n;
}

/* Try the LS-shifted candidate at Kbar-nibble j: XOR alpha = 0x8 at Kbar-bit 4j+3
 * (= K-bit P(4j+3)) via the precomputed Kbar-LS map.  Returns the resulting K with
 * its Kbar-nibble j shifted along the S-box's linear-structure direction. */
static void try_kbar_ls_shift(uint8_t k[16], int kbar_nib) {
    k[KBAR_LS_BYTE[kbar_nib]] ^= 1 << KBAR_LS_BIT[kbar_nib];
}

static int count_effective(Prop *masks, int n_masks, int stage, int n_seeds, int *eff_indices) {
    int target_round = BAK_ROUNDS - stage;
    int n_eff = 0;
    uint8_t cts[STRUCT_SIZE_BYTE][16];
    uint8_t mk[16];
    uint8_t rk[BAK_ROUNDS][16];
    uint8_t rk_per[BAK_ROUNDS][16];
    for (int mi = 0; mi < n_masks; mi++) {
        int is_eff = 0;
        for (int seed = 1; seed <= n_seeds && !is_eff; seed++) {
            gen_fault_struct(mk, cts, rk, seed);
            uint8_t base_par = parity_sum(masks[mi].support, masks[mi].size, cts, rk, stage);
            for (int j = 0; j < 32; j++) {
                memcpy(rk_per, rk, sizeof rk);
                try_kbar_ls_shift(rk_per[target_round], j);
                uint8_t per_par = parity_sum(masks[mi].support, masks[mi].size, cts, rk_per, stage);
                if (per_par != base_par) { is_eff = 1; break; }
            }
        }
        if (is_eff) eff_indices[n_eff++] = mi;
    }
    return n_eff;
}

/* Sanity: correct K must give parity 0 for balanced mask */
static int sanity_check(Prop *masks, int n_masks, int stage, int n_test) {
    uint8_t cts[STRUCT_SIZE_BYTE][16];
    uint8_t mk[16];
    uint8_t rk[BAK_ROUNDS][16];
    for (int seed = 1; seed <= n_test; seed++) {
        gen_fault_struct(mk, cts, rk, seed);
        for (int mi = 0; mi < n_masks; mi++) {
            uint8_t par = parity_sum(masks[mi].support, masks[mi].size, cts, rk, stage);
            if (par != 0) {
                fprintf(stderr, "SANITY FAIL stage %d prop %d seed %d: parity=%d\n",
                        stage, mi, seed, par);
                return 0;
            }
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    int n_seeds = (argc > 1) ? atoi(argv[1]) : 50;
    bks_init();
    printf("# BAK 8R attack effective mask count (C, LS-residual shift)\n");
    printf("# Convention: paper section 4.1 'single-nibble LS-residual shift'\n");
    printf("# LS_ALPHA = 0x%x\n", LS_ALPHA);
    printf("# n_seeds = %d\n", n_seeds);
    printf("\n");

    Prop masks[MAX_PROPS];
    int eff_indices[MAX_PROPS];

    /* Stage 1: 7R LS at X_34 (32 props) */
    int n1 = load_props("../k_difa_property/7r_byte_fault/properties_7r_byte_fault.txt", masks, MAX_PROPS);
    printf("Stage 1 (7R LS, %d props at X_34):\n", n1);
    fflush(stdout);
    if (sanity_check(masks, n1, 1, 3)) {
        clock_t t0 = clock();
        int n_eff = count_effective(masks, n1, 1, n_seeds, eff_indices);
        double secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
        printf("  effective: %d / %d  (%.0fs)\n", n_eff, n1, secs);
        printf("  effective indices: [");
        for (int i = 0; i < n_eff; i++) printf("%d%s", eff_indices[i], i < n_eff - 1 ? ", " : "");
        printf("]\n");
    } else printf("  SANITY FAIL\n");
    fflush(stdout);

    /* Stage 2: 6R at X_33 (126 props) */
    int n2 = load_props("../k_difa_property/7r_byte_fault/properties_6r_byte_fault.txt", masks, MAX_PROPS);
    printf("\nStage 2 (6R, %d props at X_33):\n", n2);
    fflush(stdout);
    if (sanity_check(masks, n2, 2, 3)) {
        clock_t t0 = clock();
        int n_eff = count_effective(masks, n2, 2, n_seeds, eff_indices);
        double secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
        printf("  effective: %d / %d  (%.0fs)\n", n_eff, n2, secs);
        printf("  effective indices: [");
        for (int i = 0; i < n_eff; i++) printf("%d%s", eff_indices[i], i < n_eff - 1 ? ", " : "");
        printf("]\n");
    } else printf("  SANITY FAIL\n");

    return 0;
}
