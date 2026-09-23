/*
 * GIFT-64 surviving-keyspace lower bound -- per-Kbar-nibble enumeration.
 *
 * For each Kbar-nibble j (16 total in GIFT-64), tries each (V, U) candidate value
 * of (bar_V_j, bar_U_j) and counts how many pass parity = 0 against every effective
 * mask across all n_seeds fault structures.  Asymptotic surviving count per nibble
 * = candidates that passed in ALL n_seeds.  Product across all 16 nibbles gives the
 * lower bound on the surviving Kbar keyspace at this stage; combine across stages
 * (a stage per peeled round, 4 stages in the GIFT-64 4-stage cascade) for the full
 * lower bound on the attack's surviving key space.
 *
 * Kbar = P^{-1}(K).  Each Kbar-nibble j holds the 2 unknowns (bar_V_j, bar_U_j)
 * at Kbar-bit positions 4j+0 and 4j+1; these are the K-unknowns that the inv-S
 * box at post-inv_player nibble j depends on.
 *
 * Implementation mirrors surviving_gift128.c but adapted for GIFT-64:
 *   - 64-bit state (8 bytes), 16 nibbles
 *   - P_64 bit permutation
 *   - key_add at bits {4i+0, 4i+1} (vs {4i+1, 4i+2} in GIFT-128)
 *   - round order: slayer -> player -> key_add -> rc_add (rc_add LAST)
 *   - 28 rounds; recovery cascade peels 4 rounds, as in the GIFT-64 attack
 *     sources under ../key_recovery_attack/ (the paper does not describe it).
 *
 * Effective masks are computed dynamically (single-Kbar-nibble candidate detection
 * across n_seeds); the surviving-count analysis then uses only the effective subset.
 *
 * CLI:  surviving_gift64 <attack> <stage> [n_seeds]
 *   attack = 4r (6R nibble attack) or 5r (7R byte attack)
 *   stage  = 1, 2, 3, or 4 (the attack's Phase 1: stage 1 + stage 2; Phase 2: stage 3 + stage 4)
 *
 * Output: per-Kbar-nibble surviving counts, effective-mask count, total log2.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define GIFT64_ROUNDS 28

static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};
static uint8_t INV_GS[16];
static int P64[64];

static const uint8_t RC_[48] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A,0x34,0x29,0x12,0x24,0x08,0x11,0x22,0x04
};

static int perm64(int i) { return 4*(i/16) + 16*((3*((i%16)/4) + (i%4)) % 4) + (i%4); }

/* Kbar-nibble j to K-array byte/bit map (precomputed in g64_init). */
static int KBAR_V_BYTE[16], KBAR_V_BIT[16];
static int KBAR_U_BYTE[16], KBAR_U_BIT[16];

static void g64_init(void) {
    for (int i = 0; i < 16; i++) INV_GS[GS[i]] = (uint8_t)i;
    for (int i = 0; i < 64; i++) P64[i] = perm64(i);
    /* For each Kbar-nibble j: bar_V_j sits at K-bit P(4j+0), bar_U_j at K-bit P(4j+1).
     * V_i comes from K[0..1], U_i from K[2..3]. */
    for (int j = 0; j < 16; j++) {
        int b_v = perm64(4*j + 0);
        int b_u = perm64(4*j + 1);
        int i_v = b_v / 4;
        int i_u = (b_u - 1) / 4;
        KBAR_V_BYTE[j] = i_v / 8;
        KBAR_V_BIT[j]  = i_v & 7;
        KBAR_U_BYTE[j] = 2 + (i_u / 8);
        KBAR_U_BIT[j]  = i_u & 7;
    }
}

static void slayer(uint8_t s[8]) {
    for (int i = 0; i < 8; i++) s[i] = GS[s[i] & 0xf] | (uint8_t)(GS[(s[i] >> 4) & 0xf] << 4);
}
static void inv_slayer(uint8_t s[8]) {
    for (int i = 0; i < 8; i++) s[i] = INV_GS[s[i] & 0xf] | (uint8_t)(INV_GS[(s[i] >> 4) & 0xf] << 4);
}
static void player(uint8_t s[8]) {
    uint8_t t[8] = {0};
    for (int i = 0; i < 64; i++) {
        uint8_t bit = (uint8_t)((s[i / 8] >> (i % 8)) & 1);
        int p = P64[i];
        t[p / 8] |= (uint8_t)(bit << (p % 8));
    }
    memcpy(s, t, 8);
}
static void inv_player(uint8_t s[8]) {
    uint8_t t[8] = {0};
    for (int i = 0; i < 64; i++) {
        int src = P64[i];
        uint8_t bit = (uint8_t)((s[src / 8] >> (src % 8)) & 1);
        t[i / 8] |= (uint8_t)(bit << (i % 8));
    }
    memcpy(s, t, 8);
}
static void rc_add(uint8_t s[8], int r) {
    uint8_t c = RC_[r];
    s[7] ^= 0x80;
    s[2] ^= ((c >> 5) & 1) << 7;
    s[2] ^= ((c >> 4) & 1) << 3;
    s[1] ^= ((c >> 3) & 1) << 7;
    s[1] ^= ((c >> 2) & 1) << 3;
    s[0] ^= ((c >> 1) & 1) << 7;
    s[0] ^= ((c     ) & 1) << 3;
}
static void key_add(uint8_t s[8], const uint8_t K[16]) {
    for (int i = 0; i < 16; i++) {
        uint8_t v = (uint8_t)((K[i / 8] >> (i & 7)) & 1);
        uint8_t u = (uint8_t)((K[2 + (i / 8)] >> (i & 7)) & 1);
        int pv = 4 * i + 0, pu = 4 * i + 1;
        s[pv / 8] ^= (uint8_t)(v << (pv & 7));
        s[pu / 8] ^= (uint8_t)(u << (pu & 7));
    }
}
static uint16_t rotr16(uint16_t w, int n) { n &= 15; return (uint16_t)((w >> n) | (w << (16 - n))); }
static void update_key(uint8_t K[16]) {
    uint16_t k[8];
    for (int i = 0; i < 8; i++) k[i] = (uint16_t)(K[2*i] | ((uint16_t)K[2*i+1] << 8));
    uint16_t nk[8];
    for (int i = 0; i < 6; i++) nk[i] = k[i + 2];
    nk[6] = rotr16(k[0], 12);
    nk[7] = rotr16(k[1], 2);
    for (int i = 0; i < 8; i++) { K[2*i] = (uint8_t)(nk[i] & 0xff); K[2*i+1] = (uint8_t)(nk[i] >> 8); }
}
static void key_schedule(uint8_t rk[GIFT64_ROUNDS][16], const uint8_t mk[16]) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int r = 1; r < GIFT64_ROUNDS; r++) { memcpy(rk[r], rk[r-1], 16); update_key(rk[r]); }
}
static void g64_round(uint8_t s[8], const uint8_t k[16], int r) {
    slayer(s); player(s); key_add(s, k); rc_add(s, r);
}

/* Fault structure */
static uint64_t rng_state;
static void rng_seed(uint64_t s) { rng_state = s ? s : 1; }
static uint64_t rng_next(void) {
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17; return rng_state;
}
static uint8_t rng_byte(void) { return (uint8_t)(rng_next() & 0xff); }

#define MAX_STRUCT 256
static void gen_fault_struct(uint8_t mk[16], uint8_t cts[MAX_STRUCT][8],
                             uint8_t rk[GIFT64_ROUNDS][16],
                             int fault_round, int struct_size, int seed) {
    rng_seed((uint64_t)seed * 1000ULL);
    for (int i = 0; i < 16; i++) mk[i] = rng_byte();
    key_schedule(rk, mk);
    uint8_t pt[8];
    for (int i = 0; i < 8; i++) pt[i] = rng_byte();
    uint8_t base[8]; memcpy(base, pt, 8);
    for (int r = 0; r < fault_round; r++) g64_round(base, rk[r], r);
    for (int f = 0; f < struct_size; f++) {
        uint8_t s[8]; memcpy(s, base, 8);
        if (struct_size <= 16) s[0] = (s[0] & 0xf0) | (f & 0xf);
        else                   s[0] = (uint8_t)f;
        for (int r = fault_round; r < GIFT64_ROUNDS; r++) g64_round(s, rk[r], r);
        memcpy(cts[f], s, 8);
    }
}
static void partial_decrypt(const uint8_t ct[8], uint8_t out[8],
                            uint8_t rk[GIFT64_ROUNDS][16], int stage) {
    memcpy(out, ct, 8);
    for (int r = GIFT64_ROUNDS - 1; r >= GIFT64_ROUNDS - stage; r--) {
        rc_add(out, r); key_add(out, rk[r]); inv_player(out); inv_slayer(out);
    }
}
static uint8_t parity_sum(const int *supp, int supp_size,
                          uint8_t cts[MAX_STRUCT][8], int n_cts,
                          uint8_t rk[GIFT64_ROUNDS][16], int stage) {
    uint8_t parity = 0;
    uint8_t state[8];
    for (int f = 0; f < n_cts; f++) {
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
#define MAX_SUPP 16
typedef struct { int support[MAX_SUPP]; int size; } Prop;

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
        while (t && arr[n].size < MAX_SUPP) {
            arr[n].support[arr[n].size++] = atoi(t);
            t = strtok(NULL, ", ]\n");
        }
        n++;
    }
    fclose(f);
    return n;
}

/* Write a candidate (V, U) at Kbar-nibble j into the K-array via precomputed
 * Kbar-to-K byte/bit map. */
static void try_kbar_candidate(uint8_t k[16], int kbar_nib, int V, int U) {
    int v_byte = KBAR_V_BYTE[kbar_nib], v_bit = KBAR_V_BIT[kbar_nib];
    int u_byte = KBAR_U_BYTE[kbar_nib], u_bit = KBAR_U_BIT[kbar_nib];
    k[v_byte] = (uint8_t)((k[v_byte] & ~(1 << v_bit)) | (V << v_bit));
    k[u_byte] = (uint8_t)((k[u_byte] & ~(1 << u_bit)) | (U << u_bit));
}

/* Effective masks: mask is effective iff for some Kbar-nibble j, fewer than 4
 * candidates (V, U) give parity == base_par.  Across n_seeds fault structures. */
static int compute_effective_masks(const Prop *masks, int n_masks,
                                    int stage, int fault_round, int struct_size,
                                    int n_seeds, int *eff_idx) {
    int target_round = GIFT64_ROUNDS - stage;
    int n_eff = 0;
    static uint8_t cts[MAX_STRUCT][8];
    uint8_t mk[16];
    static uint8_t rk[GIFT64_ROUNDS][16];
    static uint8_t rk_per[GIFT64_ROUNDS][16];
    for (int mi = 0; mi < n_masks; mi++) {
        int is_eff = 0;
        for (int seed = 1; seed <= n_seeds && !is_eff; seed++) {
            gen_fault_struct(mk, cts, rk, fault_round, struct_size, seed);
            uint8_t base_par = parity_sum(masks[mi].support, masks[mi].size, cts, struct_size, rk, stage);
            for (int j = 0; j < 16 && !is_eff; j++) {
                int n_passing = 0;
                for (int V = 0; V <= 1; V++) {
                    for (int U = 0; U <= 1; U++) {
                        memcpy(rk_per, rk, sizeof rk);
                        try_kbar_candidate(rk_per[target_round], j, V, U);
                        uint8_t par = parity_sum(masks[mi].support, masks[mi].size, cts, struct_size, rk_per, stage);
                        if (par == base_par) n_passing++;
                    }
                }
                if (n_passing < 4) is_eff = 1;
            }
        }
        if (is_eff) eff_idx[n_eff++] = mi;
    }
    return n_eff;
}

/* Per-Kbar-nibble surviving-count analysis.
 * pass_count[j][dV*2+dU] = number of seeds where the candidate at XOR difference
 * (dV, dU) from the seed's correct (V*, U*) passes parity = 0 for ALL effective masks.
 * Indexing by difference is invariant under per-seed correct-value variation.
 * Asymptotic surviving count per nibble = candidates that passed in ALL n_seeds. */
static void compute_per_nibble_surviving(const Prop *masks, const int *eff_idx, int n_eff,
                                          int stage, int fault_round, int struct_size,
                                          int n_seeds, int *surviving_per_nib) {
    int target_round = GIFT64_ROUNDS - stage;
    static uint8_t cts[MAX_STRUCT][8];
    uint8_t mk[16];
    static uint8_t rk[GIFT64_ROUNDS][16];
    static uint8_t rk_per[GIFT64_ROUNDS][16];

    static int pass_count[16][4];
    memset(pass_count, 0, sizeof pass_count);

    for (int seed = 1; seed <= n_seeds; seed++) {
        gen_fault_struct(mk, cts, rk, fault_round, struct_size, seed);
        for (int j = 0; j < 16; j++) {
            int v_byte = KBAR_V_BYTE[j], v_bit = KBAR_V_BIT[j];
            int u_byte = KBAR_U_BYTE[j], u_bit = KBAR_U_BIT[j];
            int Vstar = (rk[target_round][v_byte] >> v_bit) & 1;
            int Ustar = (rk[target_round][u_byte] >> u_bit) & 1;
            for (int V = 0; V <= 1; V++) {
                for (int U = 0; U <= 1; U++) {
                    memcpy(rk_per, rk, sizeof rk);
                    try_kbar_candidate(rk_per[target_round], j, V, U);
                    int ok = 1;
                    for (int e = 0; e < n_eff; e++) {
                        const Prop *m = &masks[eff_idx[e]];
                        uint8_t par = parity_sum(m->support, m->size, cts, struct_size, rk_per, stage);
                        if (par != 0) { ok = 0; break; }
                    }
                    int dV = V ^ Vstar, dU = U ^ Ustar;
                    if (ok) pass_count[j][dV * 2 + dU]++;
                }
            }
        }
        if (seed % 100 == 0) { printf("    seed %d/%d done\n", seed, n_seeds); fflush(stdout); }
    }

    for (int j = 0; j < 16; j++) {
        int cnt = 0;
        for (int vu = 0; vu < 4; vu++) if (pass_count[j][vu] == n_seeds) cnt++;
        surviving_per_nib[j] = cnt;
    }
}

int main(int argc, char **argv) {
    g64_init();
    if (argc < 3) { fprintf(stderr, "usage: %s <4r|5r> <stage 1..4> [n_seeds]\n", argv[0]); return 1; }
    const char *attack = argv[1];
    int stage = atoi(argv[2]);
    int n_seeds = (argc > 3) ? atoi(argv[3]) : 200;

    int fault_round, struct_size;
    const char *path;
    if (strcmp(attack, "4r") == 0) {
        fault_round = 23; struct_size = 16;
        if      (stage == 1) path = "../kifa_property/4r_nibble_fault/properties_4r_nibble_fault.txt";
        else if (stage == 2) path = "../kifa_property/4r_nibble_fault/properties_3r_nibble_fault.txt";
        else if (stage == 3) path = "../kifa_property/4r_nibble_fault/properties_2r_nibble_fault.txt";
        else if (stage == 4) path = "../kifa_property/4r_nibble_fault/properties_1r_nibble_fault.txt";
        else { fprintf(stderr, "stage must be 1..4 for 4r\n"); return 1; }
    } else if (strcmp(attack, "5r") == 0) {
        fault_round = 22; struct_size = 256;
        if      (stage == 1) path = "../kifa_property/5r_byte_fault/properties_5r_byte_fault.txt";
        else if (stage == 2) path = "../kifa_property/5r_byte_fault/properties_4r_byte_fault.txt";
        else if (stage == 3) path = "../kifa_property/5r_byte_fault/properties_3r_byte_fault.txt";
        else if (stage == 4) path = "../kifa_property/5r_byte_fault/properties_2r_byte_fault.txt";
        else { fprintf(stderr, "stage must be 1..4 for 5r\n"); return 1; }
    } else { fprintf(stderr, "attack must be 4r or 5r\n"); return 1; }

    printf("# GIFT-64 %s Stage %d surviving-keyspace analysis (Kbar-nibble enumeration)\n", attack, stage);
    printf("# fault_round=%d, struct_size=%d, n_seeds=%d\n\n", fault_round, struct_size, n_seeds);

    Prop masks[MAX_PROPS];
    int n_total = load_props(path, masks, MAX_PROPS);

    int eff_idx[MAX_PROPS];
    clock_t t0 = clock();
    printf("Computing effective masks...\n"); fflush(stdout);
    int n_eff = compute_effective_masks(masks, n_total, stage, fault_round, struct_size, n_seeds, eff_idx);
    double secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("  Loaded %d total masks, %d effective.  (%.0fs)\n\n", n_total, n_eff, secs);

    static int surviving_per_nib[16];
    t0 = clock();
    printf("Per-Kbar-nibble surviving-count analysis...\n"); fflush(stdout);
    compute_per_nibble_surviving(masks, eff_idx, n_eff, stage, fault_round, struct_size, n_seeds, surviving_per_nib);
    secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("  Per-Kbar-nibble surviving: [");
    for (int j = 0; j < 16; j++) printf("%d%s", surviving_per_nib[j], j < 15 ? "," : "");
    printf("]\n");
    int n_unique = 0, n_two = 0, n_four = 0;
    for (int j = 0; j < 16; j++) {
        if      (surviving_per_nib[j] == 1) n_unique++;
        else if (surviving_per_nib[j] == 2) n_two++;
        else if (surviving_per_nib[j] == 4) n_four++;
    }
    printf("  Breakdown: %d nibbles narrowed to 1, %d to 2, %d retain all 4\n",
           n_unique, n_two, n_four);
    double log2_total = 0.0;
    for (int j = 0; j < 16; j++) {
        int c = surviving_per_nib[j] > 0 ? surviving_per_nib[j] : 1;
        int bit = 0; int v = c;
        while (v > 1) { v >>= 1; bit++; }
        log2_total += bit;
    }
    printf("  Total surviving keyspace log2: 2^%.2f  (%.0fs)\n", log2_total, secs);
    return 0;
}
