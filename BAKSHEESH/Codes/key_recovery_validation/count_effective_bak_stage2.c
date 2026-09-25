/*
 * BAKSHEESH Stage 2 effective-mask count via per-Kbar-nibble joint enumeration.
 *
 * Definition of "effective":
 *   For each mask, identify "weighted nibbles" = { b/4 : b in support } in
 *   Kbar = inv_P(K) coordinates (= post-inv_player nibble indices).
 *   Joint enumerate Kbar candidates over these weighted nibbles (16^|wn| candidates).
 *   Mask is effective iff at least one wrong candidate gives parity != base_par.
 *
 * Reference Stage 2 substage counts (not quoted in the paper):
 *   fixed-position attack  (properties_6r_byte_fault.txt, 126 masks): N_A = 21/28, N_B = 22/30, N_merge = 94/126
 *   random-position attack (properties_6r_posinv.txt,     112 masks): N_A = 21/28, N_B =  8/16, N_merge = 80/112
 * Structurally usable in the recovery procedure: kifa_byte_fault.c build_stage2_ctx.
 *
 * Usage:  count_effective_bak_stage2 [n_seeds [property_file]]
 *   n_seeds        simulated (key, structure) pairs tried per mask (default 50; the shipped outputs use 2000)
 *   property_file  Stage-2 property file, relative to this directory
 *                  (default ../kifa_property/7r_byte_fault/properties_6r_byte_fault.txt;
 *                   the random-position attack uses ../kifa_property/7r_byte_fault/properties_6r_posinv.txt)
 * Every simulated structure faults byte FAULT_BYTE = 0, for either property file.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BAK_ROUNDS 35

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
static void bks_init(void) { for (int i = 0; i < 16; i++) bks_inv_sbox[bks_sbox[i]] = (uint8_t)i; }

static void slayer(uint8_t s[16]) { for (int i = 0; i < 16; i++) s[i] = bks_sbox[s[i] & 0xf] | (uint8_t)(bks_sbox[(s[i] >> 4) & 0xf] << 4); }
static void inv_slayer(uint8_t s[16]) { for (int i = 0; i < 16; i++) s[i] = bks_inv_sbox[s[i] & 0xf] | (uint8_t)(bks_inv_sbox[(s[i] >> 4) & 0xf] << 4); }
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
static void key_add(uint8_t s[16], const uint8_t k[16]) { for (int i = 0; i < 16; i++) s[i] ^= k[i]; }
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

#define STRUCT_SIZE_BYTE 256
#define FAULT_ROUND      27
#define FAULT_BYTE       0
static uint64_t rng_state;
static void rng_seed(uint64_t s) { rng_state = s ? s : 1; }
static uint64_t rng_next(void) { rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17; return rng_state; }
static uint8_t rng_byte(void) { return (uint8_t)(rng_next() & 0xff); }

static void gen_fault_struct(uint8_t mk[16], uint8_t cts[STRUCT_SIZE_BYTE][16],
                             uint8_t rk[BAK_ROUNDS][16], int seed) {
    rng_seed((uint64_t)seed * 1000ULL);
    for (int i = 0; i < 16; i++) mk[i] = rng_byte();
    key_schedule(rk, mk);
    uint8_t pt[16];
    for (int i = 0; i < 16; i++) pt[i] = rng_byte();
    uint8_t base[16]; memcpy(base, pt, 16);
    for (int r = 0; r < FAULT_ROUND; r++) bks_round(base, rk[r], r);
    for (int f = 0; f < STRUCT_SIZE_BYTE; f++) {
        uint8_t s[16]; memcpy(s, base, 16);
        s[FAULT_BYTE] = (uint8_t)f;
        for (int r = FAULT_ROUND; r < BAK_ROUNDS; r++) bks_round(s, rk[r], r);
        memcpy(cts[f], s, 16);
    }
}
static void partial_decrypt(const uint8_t ct[16], uint8_t out[16],
                            uint8_t rk[BAK_ROUNDS][16], int stage) {
    memcpy(out, ct, 16);
    for (int r = BAK_ROUNDS - 1; r >= BAK_ROUNDS - stage; r--) {
        key_add(out, rk[r]); rc_add(out, r); inv_player(out); inv_slayer(out);
    }
}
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

#define MAX_PROPS 200
#define MAX_SUPP_SIZE 16
typedef struct { int support[MAX_SUPP_SIZE]; int size; } Prop;

static int load_props(const char *fn, Prop *arr, int max_n) {
    FILE *f = fopen(fn, "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", fn); return 0; }
    char line[2048]; int n = 0;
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

static void set_K_nibble(uint8_t k[16], int nibble, uint8_t v) {
    int byte = nibble >> 1;
    if (nibble & 1) k[byte] = (uint8_t)((k[byte] & 0x0f) | (v << 4));
    else            k[byte] = (uint8_t)((k[byte] & 0xf0) | (v & 0xf));
}
static uint8_t get_K_nibble(const uint8_t k[16], int nibble) {
    int byte = nibble >> 1;
    return (nibble & 1) ? (uint8_t)((k[byte] >> 4) & 0xf) : (uint8_t)(k[byte] & 0xf);
}

/* Structural classifier (matches kifa_byte_fault.c build_stage2_ctx) */
static void shift_left_1(uint8_t out[16], const uint8_t in[16]) {
    uint8_t carry = (uint8_t)((in[15] >> 7) & 1);
    for (int i = 0; i < 16; i++) {
        uint8_t next = (uint8_t)(in[i] >> 7);
        out[i] = (uint8_t)((in[i] << 1) | carry);
        carry = next;
    }
}
static int extract_invertible_nibbles(const uint8_t mask[16], int out[32]) {
    int n_out = 0;
    for (int n = 0; n < 32; n++) {
        int all_set = 1;
        for (int b = 0; b < 4; b++) {
            int bit = 4 * n + b;
            if (!((mask[bit >> 3] >> (bit & 7)) & 1)) { all_set = 0; break; }
        }
        if (all_set) out[n_out++] = n;
    }
    return n_out;
}
static void build_u35_known_mask(const int groups[4], uint8_t mask[16]) {
    memset(mask, 0, 16);
    for (int g = 0; g < 4; g++) {
        int gid = groups[g];
        int nibs[4] = { gid, gid + 8, gid + 16, gid + 24 };
        for (int k = 0; k < 4; k++) {
            int n = nibs[k];
            for (int b = 0; b < 4; b++) {
                int bit = 4 * n + b;
                mask[bit >> 3] |= (uint8_t)(1u << (bit & 7));
            }
        }
    }
}
static int build_structural_usable(Prop *masks, int n_masks,
                                   const int groups[4],
                                   int *usable, int *inv_nibbles, int *n_inv) {
    uint8_t u35_mask[16]; build_u35_known_mask(groups, u35_mask);
    uint8_t k35_mask[16]; memcpy(k35_mask, u35_mask, 16); player(k35_mask);
    uint8_t k34_mask[16]; shift_left_1(k34_mask, k35_mask);
    uint8_t tmp[16]; for (int i = 0; i < 16; i++) tmp[i] = (uint8_t)(u35_mask[i] & k34_mask[i]);
    uint8_t slayer_mask[16]; memcpy(slayer_mask, tmp, 16); inv_player(slayer_mask);
    *n_inv = extract_invertible_nibbles(slayer_mask, inv_nibbles);
    int n_use = 0;
    for (int p = 0; p < n_masks; p++) {
        int all_in = 1;
        for (int b = 0; b < masks[p].size; b++) {
            int nib = masks[p].support[b] / 4;
            int found = 0;
            for (int k = 0; k < *n_inv; k++) if (inv_nibbles[k] == nib) { found = 1; break; }
            if (!found) { all_in = 0; break; }
        }
        if (all_in) usable[n_use++] = p;
    }
    return n_use;
}

/* Get unique weighted nibbles of mask (= unique b/4 for b in support) */
static int get_weighted_nibbles(const Prop *m, int *out) {
    int n_out = 0;
    for (int i = 0; i < m->size; i++) {
        int nib = m->support[i] / 4;
        int found = 0;
        for (int j = 0; j < n_out; j++) if (out[j] == nib) { found = 1; break; }
        if (!found) out[n_out++] = nib;
    }
    return n_out;
}

/* v8 effective check: enumerate K̄_33 = inv_P(K_33) at mask's weighted nibbles.
 * K̄_33 nibble m maps via P to K_33 bits which inv_P-route into pre-inv_S X_33 nibble m.
 * So K̄_33 nibble m directly affects X_33 nibble m via inv_S.
 * Effective iff at least one WRONG K̄ candidate gives parity != base_par. */
static int count_effective_stage2(Prop *masks, int n_masks, int n_seeds, int *eff_indices) {
    int n_eff = 0;
    static uint8_t cts[STRUCT_SIZE_BYTE][16];
    uint8_t mk[16];
    static uint8_t rk[BAK_ROUNDS][16];
    static uint8_t rk_per[BAK_ROUNDS][16];
    uint8_t kbar_orig[16], kbar_per[16];
    int stage = 2;
    for (int mi = 0; mi < n_masks; mi++) {
        int wn[8]; int nw = get_weighted_nibbles(&masks[mi], wn);
        if (nw > 4) { fprintf(stderr, "mask %d has weight %d > 4, skip\n", mi, nw); continue; }
        long long n_cands = 1; for (int i = 0; i < nw; i++) n_cands *= 16;
        int is_eff = 0;
        for (int seed = 1; seed <= n_seeds && !is_eff; seed++) {
            gen_fault_struct(mk, cts, rk, seed);
            uint8_t base_par = parity_sum(masks[mi].support, masks[mi].size, cts, rk, stage);
            /* Compute K̄_33 = inv_P(K_33) */
            memcpy(kbar_orig, rk[BAK_ROUNDS - 2], 16);
            inv_player(kbar_orig);
            /* Get correct K̄_33 nibble values at weighted nibbles */
            uint8_t correct[8];
            for (int i = 0; i < nw; i++) correct[i] = get_K_nibble(kbar_orig, wn[i]);
            /* Enumerate all 16^nw candidates */
            for (long long c = 0; c < n_cands && !is_eff; c++) {
                uint8_t v[8];
                long long cc = c;
                int is_correct = 1;
                for (int i = 0; i < nw; i++) {
                    v[i] = (uint8_t)(cc & 0xf); cc >>= 4;
                    if (v[i] != correct[i]) is_correct = 0;
                }
                if (is_correct) continue;
                /* Apply candidate: modify K̄ at weighted nibbles, convert back to K_33 = P(K̄) */
                memcpy(kbar_per, kbar_orig, 16);
                for (int i = 0; i < nw; i++) set_K_nibble(kbar_per, wn[i], v[i]);
                memcpy(rk_per, rk, sizeof rk);
                memcpy(rk_per[BAK_ROUNDS - 2], kbar_per, 16);
                player(rk_per[BAK_ROUNDS - 2]);  /* K_33 = P(K̄) */
                uint8_t per_par = parity_sum(masks[mi].support, masks[mi].size, cts, rk_per, stage);
                if (per_par != base_par) is_eff = 1;
            }
        }
        if (is_eff) eff_indices[n_eff++] = mi;
    }
    return n_eff;
}

static int sanity_check(Prop *masks, int n_masks, int stage, int n_test) {
    static uint8_t cts[STRUCT_SIZE_BYTE][16];
    uint8_t mk[16];
    static uint8_t rk[BAK_ROUNDS][16];
    for (int seed = 1; seed <= n_test; seed++) {
        gen_fault_struct(mk, cts, rk, seed);
        for (int mi = 0; mi < n_masks; mi++) {
            uint8_t par = parity_sum(masks[mi].support, masks[mi].size, cts, rk, stage);
            if (par != 0) {
                fprintf(stderr, "SANITY FAIL stage %d prop %d seed %d: parity=%d\n", stage, mi, seed, par);
                return 0;
            }
        }
    }
    return 1;
}

#define PROP_DIR    "../kifa_property/7r_byte_fault/"
#define PROP_FIXED  PROP_DIR "properties_6r_byte_fault.txt"   /* fixed-position attack, 126 masks */
#define PROP_POSINV PROP_DIR "properties_6r_posinv.txt"       /* random-position attack, 112 masks */

int main(int argc, char **argv) {
    int n_seeds = (argc > 1) ? atoi(argv[1]) : 50;
    const char *prop_file = (argc > 2) ? argv[2] : PROP_FIXED;
    bks_init();
    int A_GROUPS[4] = {0, 3, 4, 7};
    int B_GROUPS[4] = {1, 2, 5, 6};

    printf("# BAK 8R Stage 2 effective mask count v8 (C, K-bar weighted-nibble enum)\n");
    printf("# Convention: enumerate K-bar_33 = inv_P(K_33) at mask's weighted X_33 nibbles\n");
    printf("# K-bar nibble m directly affects X_33 nibble m via inv_S\n");
    printf("# Effective iff at least one WRONG candidate gives parity != base_par\n");
    printf("# Structurally usable: kifa_byte_fault.c build_stage2_ctx\n");
    printf("# property file = %s\n", prop_file);
    printf("# n_seeds = %d\n\n", n_seeds);

    Prop masks[MAX_PROPS];
    int eff_indices[MAX_PROPS];
    int n2 = load_props(prop_file, masks, MAX_PROPS);
    if (n2 <= 0) { fprintf(stderr, "no properties loaded from %s\n", prop_file); return 1; }
    printf("Total Stage 2 masks: %d\n\n", n2);
    if (!sanity_check(masks, n2, 2, 3)) { printf("SANITY FAIL\n"); return 1; }

    int A_usable[MAX_PROPS], B_usable[MAX_PROPS];
    int A_inv[32], B_inv[32]; int nA_inv, nB_inv;
    int nA = build_structural_usable(masks, n2, A_GROUPS, A_usable, A_inv, &nA_inv);
    int nB = build_structural_usable(masks, n2, B_GROUPS, B_usable, B_inv, &nB_inv);

    printf("Combine A: %d structurally usable (invertible: ", nA);
    for (int i = 0; i < nA_inv; i++) printf("%d%s", A_inv[i], i < nA_inv-1 ? "," : "");
    printf(")\n");
    printf("Combine B: %d structurally usable (invertible: ", nB);
    for (int i = 0; i < nB_inv; i++) printf("%d%s", B_inv[i], i < nB_inv-1 ? "," : "");
    printf(")\n\n");

    Prop A_masks[MAX_PROPS], B_masks[MAX_PROPS];
    for (int i = 0; i < nA; i++) A_masks[i] = masks[A_usable[i]];
    for (int i = 0; i < nB; i++) B_masks[i] = masks[B_usable[i]];

    printf("=== N_A^eff (Combine A: %d masks, weighted-nibble joint enum) ===\n", nA); fflush(stdout);
    clock_t t0 = clock();
    int neff_A = count_effective_stage2(A_masks, nA, n_seeds, eff_indices);
    printf("  effective: %d / %d  (%.0fs)\n", neff_A, nA, (double)(clock() - t0) / CLOCKS_PER_SEC);
    printf("  effective (mapped): [");
    for (int i = 0; i < neff_A; i++) printf("%d%s", A_usable[eff_indices[i]], i < neff_A-1 ? "," : ""); printf("]\n\n");

    printf("=== N_B^eff (Combine B: %d masks, weighted-nibble joint enum) ===\n", nB); fflush(stdout);
    t0 = clock();
    int neff_B = count_effective_stage2(B_masks, nB, n_seeds, eff_indices);
    printf("  effective: %d / %d  (%.0fs)\n", neff_B, nB, (double)(clock() - t0) / CLOCKS_PER_SEC);
    printf("  effective (mapped): [");
    for (int i = 0; i < neff_B; i++) printf("%d%s", B_usable[eff_indices[i]], i < neff_B-1 ? "," : ""); printf("]\n\n");

    printf("=== N_merge^eff (full merge: all %d masks, weighted-nibble joint enum) ===\n", n2); fflush(stdout);
    t0 = clock();
    int neff_M = count_effective_stage2(masks, n2, n_seeds, eff_indices);
    printf("  effective: %d / %d  (%.0fs)\n\n", neff_M, n2, (double)(clock() - t0) / CLOCKS_PER_SEC);

    if (strcmp(prop_file, PROP_FIXED) == 0)
        printf("Reference counts: N_A=21/28, N_B=22/30, N_merge=94/126\n");
    else if (strcmp(prop_file, PROP_POSINV) == 0)
        printf("Reference counts (random-position attack): N_A=21/28, N_B=8/16, N_merge=80/112\n");
    else
        printf("No reference counts recorded for this property file.\n");
    return 0;
}
