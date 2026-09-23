/*
 * GIFT-128 surviving-keyspace lower bound -- per-Kbar-nibble enumeration.
 *
 * For each Kbar-nibble j, tries each (V, U) candidate value of (bar_V_j, bar_U_j)
 * and counts how many candidates pass parity = 0 against every effective mask
 * across all n_seeds fault structures.  The surviving count per nibble is the
 * number of candidate values of that nibble that no effective mask filters on
 * any of the n_seeds structures; the product across 32 nibbles gives the lower
 * bound on the surviving Kbar keyspace.
 *
 * Kbar = P^{-1}(K).  Each Kbar-nibble j holds the 2 unknowns (bar_V_j, bar_U_j)
 * at Kbar-bit positions 4j+1 and 4j+2; these are the K-unknowns that the inv-S
 * box at post-inv_player nibble j depends on.  A weight-w mask at X_{R-stage}
 * with support S touches exactly w Kbar-nibbles, given by {b/4 : b in S}.
 *
 * Implementation: standard partial_decrypt (key_add -> rc_add -> inv_player ->
 * inv_slayer) is reused.  try_kbar_candidate(K, j, V, U) writes the candidate
 * (V, U) into the K-array at the precomputed bit positions corresponding to
 * (bar_V_j, bar_U_j).
 *
 * For 6r (8R-byte) Stage 1: also reports the joint W surviving count on Kbar-nibbles
 * {6, 14, 30} (= union of the two weight-2 mask supports' Kbar-nibbles),
 * 4^3 = 64 candidates.
 *
 * Effective masks are computed dynamically (single-Kbar-nibble candidate
 * detection across n_seeds); the surviving-count analysis then uses only the
 * effective subset.
 *
 * CLI:  surviving_gift128 <attack> <stage> [n_seeds]
 *   attack = 5r or 6r
 *   stage  = 1 or 2
 *
 * Output: per-Kbar-nibble surviving counts, effective-mask count, total log2.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define GIFT128_ROUNDS 40

static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};
static uint8_t INV_GS[16];
static int P128[128];

static const uint8_t RC_[48] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A,0x34,0x29,0x12,0x24,0x08,0x11,0x22,0x04
};

static int perm128(int i) { return 4*(i/16) + 32*((3*((i%16)/4) + (i%4)) % 4) + (i%4); }

/* Kbar-nibble j to K-array byte/bit map (precomputed in g128_init). */
static int KBAR_V_BYTE[32], KBAR_V_BIT[32];
static int KBAR_U_BYTE[32], KBAR_U_BIT[32];

static void g128_init(void) {
    for (int i = 0; i < 16; i++) INV_GS[GS[i]] = (uint8_t)i;
    for (int i = 0; i < 128; i++) P128[i] = perm128(i);
    /* For each Kbar-nibble j: bar_V_j = Kbar-bit at 4j+1 = K-bit at P(4j+1) = V_{(P(4j+1)-1)/4}.
     * Analogously bar_U_j = U_{(P(4j+2)-2)/4}.  Store K-array byte/bit indices. */
    for (int j = 0; j < 32; j++) {
        int b_v = perm128(4*j + 1);
        int b_u = perm128(4*j + 2);
        int i_v = (b_v - 1) / 4;
        int i_u = (b_u - 2) / 4;
        KBAR_V_BYTE[j] = i_v / 8;
        KBAR_V_BIT[j]  = i_v & 7;
        KBAR_U_BYTE[j] = 8 + (i_u / 8);
        KBAR_U_BIT[j]  = i_u & 7;
    }
}
static void slayer(uint8_t s[16]) { for (int i = 0; i < 16; i++) s[i] = GS[s[i] & 0xf] | (uint8_t)(GS[(s[i] >> 4) & 0xf] << 4); }
static void inv_slayer(uint8_t s[16]) { for (int i = 0; i < 16; i++) s[i] = INV_GS[s[i] & 0xf] | (uint8_t)(INV_GS[(s[i] >> 4) & 0xf] << 4); }
static void player(uint8_t s[16]) {
    uint8_t t[16] = {0};
    for (int i = 0; i < 128; i++) {
        uint8_t bit = (uint8_t)((s[i / 8] >> (i % 8)) & 1);
        int p = P128[i];
        t[p / 8] |= (uint8_t)(bit << (p % 8));
    }
    memcpy(s, t, 16);
}
static void inv_player(uint8_t s[16]) {
    uint8_t t[16] = {0};
    for (int i = 0; i < 128; i++) {
        int src = P128[i];
        uint8_t bit = (uint8_t)((s[src / 8] >> (src % 8)) & 1);
        t[i / 8] |= (uint8_t)(bit << (i % 8));
    }
    memcpy(s, t, 16);
}
static void rc_add(uint8_t s[16], int r) {
    uint8_t c = RC_[r];
    s[15] ^= 0x80;
    s[2] ^= ((c >> 5) & 1) << 7;
    s[2] ^= ((c >> 4) & 1) << 3;
    s[1] ^= ((c >> 3) & 1) << 7;
    s[1] ^= ((c >> 2) & 1) << 3;
    s[0] ^= ((c >> 1) & 1) << 7;
    s[0] ^= ((c     ) & 1) << 3;
}
static void key_add(uint8_t s[16], const uint8_t K[16]) {
    for (int i = 0; i < 32; i++) {
        uint8_t v = (uint8_t)((K[i / 8] >> (i & 7)) & 1);
        uint8_t u = (uint8_t)((K[8 + (i / 8)] >> (i & 7)) & 1);
        int pv = 4 * i + 1, pu = 4 * i + 2;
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
static void key_schedule(uint8_t rk[GIFT128_ROUNDS][16], const uint8_t mk[16]) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int r = 1; r < GIFT128_ROUNDS; r++) { memcpy(rk[r], rk[r-1], 16); update_key(rk[r]); }
}
static void g128_round(uint8_t s[16], const uint8_t k[16], int r) {
    slayer(s); player(s); rc_add(s, r); key_add(s, k);
}

/* Fault structure */
static uint64_t rng_state;
static void rng_seed(uint64_t s) { rng_state = s ? s : 1; }
static uint64_t rng_next(void) {
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17; return rng_state;
}
static uint8_t rng_byte(void) { return (uint8_t)(rng_next() & 0xff); }

#define MAX_STRUCT 256
static void gen_fault_struct(uint8_t mk[16], uint8_t cts[MAX_STRUCT][16],
                             uint8_t rk[GIFT128_ROUNDS][16],
                             int fault_round, int struct_size, int seed) {
    rng_seed((uint64_t)seed * 1000ULL);
    for (int i = 0; i < 16; i++) mk[i] = rng_byte();
    key_schedule(rk, mk);
    uint8_t pt[16];
    for (int i = 0; i < 16; i++) pt[i] = rng_byte();
    uint8_t base[16]; memcpy(base, pt, 16);
    for (int r = 0; r < fault_round; r++) g128_round(base, rk[r], r);
    for (int f = 0; f < struct_size; f++) {
        uint8_t s[16]; memcpy(s, base, 16);
        if (struct_size <= 16) s[0] = (s[0] & 0xf0) | (f & 0xf);
        else                   s[0] = (uint8_t)f;
        for (int r = fault_round; r < GIFT128_ROUNDS; r++) g128_round(s, rk[r], r);
        memcpy(cts[f], s, 16);
    }
}
static void partial_decrypt(const uint8_t ct[16], uint8_t out[16],
                            uint8_t rk[GIFT128_ROUNDS][16], int stage) {
    memcpy(out, ct, 16);
    for (int r = GIFT128_ROUNDS - 1; r >= GIFT128_ROUNDS - stage; r--) {
        key_add(out, rk[r]); rc_add(out, r); inv_player(out); inv_slayer(out);
    }
}
static uint8_t parity_sum(const int *supp, int supp_size,
                          uint8_t cts[MAX_STRUCT][16], int n_cts,
                          uint8_t rk[GIFT128_ROUNDS][16], int stage) {
    uint8_t parity = 0;
    uint8_t state[16];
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

/* Try a candidate (V, U) at Kbar-nibble j: write V into bar_V_j and U into bar_U_j
 * via the precomputed Kbar-to-K-array byte/bit map (clear the bit then set to V/U).
 * The standard partial_decrypt then yields the output for this candidate Kbar. */
static void try_kbar_candidate(uint8_t k[16], int kbar_nib, int V, int U) {
    int v_byte = KBAR_V_BYTE[kbar_nib], v_bit = KBAR_V_BIT[kbar_nib];
    int u_byte = KBAR_U_BYTE[kbar_nib], u_bit = KBAR_U_BIT[kbar_nib];
    k[v_byte] = (uint8_t)((k[v_byte] & ~(1 << v_bit)) | (V << v_bit));
    k[u_byte] = (uint8_t)((k[u_byte] & ~(1 << u_bit)) | (U << u_bit));
}

/* Identify effective masks: a mask is effective iff for some Kbar-nibble j, at least
 * one candidate (V, U) (out of 4) gives parity != base_par; equivalently, fewer than
 * 4 candidates pass parity == base_par.  Across n_seeds fault structures.
 * Fills eff_idx with effective mask indices and returns the count. */
static int compute_effective_masks(const Prop *masks, int n_masks,
                                    int stage, int fault_round, int struct_size,
                                    int n_seeds, int *eff_idx) {
    int target_round = GIFT128_ROUNDS - stage;
    int n_eff = 0;
    static uint8_t cts[MAX_STRUCT][16];
    uint8_t mk[16];
    static uint8_t rk[GIFT128_ROUNDS][16];
    static uint8_t rk_per[GIFT128_ROUNDS][16];
    for (int mi = 0; mi < n_masks; mi++) {
        int is_eff = 0;
        for (int seed = 1; seed <= n_seeds && !is_eff; seed++) {
            gen_fault_struct(mk, cts, rk, fault_round, struct_size, seed);
            uint8_t base_par = parity_sum(masks[mi].support, masks[mi].size, cts, struct_size, rk, stage);
            for (int j = 0; j < 32 && !is_eff; j++) {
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

/* Per-Kbar-nibble surviving-count analysis using effective mask indices.
 * For each Kbar-nibble j, for each candidate (V, U) (4 total): the surviving-pass
 * count is the number of seeds where parity_sum == 0 for ALL effective masks.  The
 * asymptotic surviving count per nibble = candidates that passed in ALL n_seeds. */
static void compute_per_nibble_surviving(const Prop *masks, const int *eff_idx, int n_eff,
                                          int stage, int fault_round, int struct_size,
                                          int n_seeds, int *surviving_per_nib) {
    int target_round = GIFT128_ROUNDS - stage;
    static uint8_t cts[MAX_STRUCT][16];
    uint8_t mk[16];
    static uint8_t rk[GIFT128_ROUNDS][16];
    static uint8_t rk_per[GIFT128_ROUNDS][16];

    /* pass_count[j][dV*2+dU] = number of seeds where the candidate at XOR difference
     * (dV, dU) from the seed's correct (V*, U*) passes all effective masks (parity = 0).
     * Indexing by difference is invariant under per-seed correct-value variation, so
     * the asymptotic surviving count is well-defined. */
    static int pass_count[32][4];
    memset(pass_count, 0, sizeof pass_count);

    for (int seed = 1; seed <= n_seeds; seed++) {
        gen_fault_struct(mk, cts, rk, fault_round, struct_size, seed);
        for (int j = 0; j < 32; j++) {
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
    }

    /* Per-nibble surviving count = XOR differences that passed in ALL n_seeds */
    for (int j = 0; j < 32; j++) {
        int cnt = 0;
        for (int vu = 0; vu < 4; vu++) if (pass_count[j][vu] == n_seeds) cnt++;
        surviving_per_nib[j] = cnt;
    }
}

/* Joint W surviving-count analysis for 6r (8R-byte) Stage 1.
 * KBAR_W_NIBBLES = {6, 14, 30}: union of Kbar-nibble supports for the two weight-2
 * masks Prop 36 = {24, 57} -> {6, 14} and Prop 37 = {25, 120} -> {6, 30}.
 * For each joint candidate of 4^3 = 64: try (V, U) at each W-nibble, run all
 * effective masks, check all parities = 0.  Asymptotic survivors = candidates
 * that passed in ALL n_seeds. */
#define KBAR_W_COUNT 3
static const int KBAR_W_NIBBLES[KBAR_W_COUNT] = {6, 14, 30};
#define KBAR_W_JOINT (1 << (2 * KBAR_W_COUNT))   /* 4^3 = 64 */

static int compute_joint_w_surviving(const Prop *masks, const int *eff_idx, int n_eff,
                                      int fault_round, int struct_size, int n_seeds) {
    int target_round = GIFT128_ROUNDS - 1;   /* Stage 1: round 39 */
    static uint8_t cts[MAX_STRUCT][16];
    uint8_t mk[16];
    static uint8_t rk[GIFT128_ROUNDS][16];
    static uint8_t rk_per[GIFT128_ROUNDS][16];

    /* pass_count[diff_idx] = number of seeds where the joint W candidate at XOR
     * difference diff_idx (encoded as 2 bits per W-nibble) from correct passes
     * all effective masks. */
    static int pass_count[KBAR_W_JOINT];
    memset(pass_count, 0, sizeof pass_count);

    for (int seed = 1; seed <= n_seeds; seed++) {
        gen_fault_struct(mk, cts, rk, fault_round, struct_size, seed);
        /* Read correct (V*, U*) at each W-nibble. */
        int Vstar[KBAR_W_COUNT], Ustar[KBAR_W_COUNT];
        for (int k = 0; k < KBAR_W_COUNT; k++) {
            int j = KBAR_W_NIBBLES[k];
            Vstar[k] = (rk[target_round][KBAR_V_BYTE[j]] >> KBAR_V_BIT[j]) & 1;
            Ustar[k] = (rk[target_round][KBAR_U_BYTE[j]] >> KBAR_U_BIT[j]) & 1;
        }
        for (int jc = 0; jc < KBAR_W_JOINT; jc++) {
            memcpy(rk_per, rk, sizeof rk);
            int diff_idx = 0;
            for (int k = 0; k < KBAR_W_COUNT; k++) {
                int V = (jc >> (2*k + 1)) & 1;
                int U = (jc >> (2*k))     & 1;
                try_kbar_candidate(rk_per[target_round], KBAR_W_NIBBLES[k], V, U);
                int dV = V ^ Vstar[k], dU = U ^ Ustar[k];
                diff_idx |= (dV << (2*k + 1)) | (dU << (2*k));
            }
            int ok = 1;
            for (int e = 0; e < n_eff; e++) {
                const Prop *m = &masks[eff_idx[e]];
                uint8_t par = parity_sum(m->support, m->size, cts, struct_size, rk_per, 1);
                if (par != 0) { ok = 0; break; }
            }
            if (ok) pass_count[diff_idx]++;
        }
        if (seed % 100 == 0) { printf("    seed %d/%d done\n", seed, n_seeds); fflush(stdout); }
    }

    int cnt = 0;
    for (int jc = 0; jc < KBAR_W_JOINT; jc++) if (pass_count[jc] == n_seeds) cnt++;
    return cnt;
}

int main(int argc, char **argv) {
    g128_init();
    if (argc < 3) { fprintf(stderr, "usage: %s <5r|6r> <stage 1|2> [n_seeds]\n", argv[0]); return 1; }
    const char *attack = argv[1];
    int stage = atoi(argv[2]);
    int n_seeds = (argc > 3) ? atoi(argv[3]) : 200;

    int fault_round, struct_size;
    const char *path;
    if (strcmp(attack, "5r") == 0) {
        fault_round = 34; struct_size = 16;
        if (stage == 1) path = "../kifa_property/5r_nibble_fault/properties_5r_nibble_fault.txt";
        else if (stage == 2) path = "../kifa_property/5r_nibble_fault/properties_4r_nibble_fault.txt";
        else { fprintf(stderr, "stage must be 1 or 2 for 5r\n"); return 1; }
    } else if (strcmp(attack, "6r") == 0) {
        fault_round = 33; struct_size = 256;
        if (stage == 1) path = "../kifa_property/6r_byte_fault/properties_6r_byte_fault.txt";
        else if (stage == 2) path = "../kifa_property/6r_byte_fault/properties_5r_byte_fault.txt";
        else { fprintf(stderr, "stage must be 1 or 2 for 6r\n"); return 1; }
    } else { fprintf(stderr, "attack must be 5r or 6r\n"); return 1; }

    printf("# GIFT-128 %s Stage %d surviving-keyspace analysis (Kbar-nibble enumeration)\n", attack, stage);
    printf("# fault_round=%d, struct_size=%d, n_seeds=%d\n\n", fault_round, struct_size, n_seeds);

    Prop masks[MAX_PROPS];
    int n_total = load_props(path, masks, MAX_PROPS);

    /* Compute effective masks dynamically */
    int eff_idx[MAX_PROPS];
    clock_t t0 = clock();
    printf("Computing effective masks...\n"); fflush(stdout);
    int n_eff = compute_effective_masks(masks, n_total, stage, fault_round, struct_size, n_seeds, eff_idx);
    double secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("  Loaded %d total masks, %d effective.  (%.0fs)\n\n", n_total, n_eff, secs);

    /* Per-Kbar-nibble surviving count */
    static int surviving_per_nib[32];
    t0 = clock();
    printf("Per-Kbar-nibble surviving-count analysis...\n"); fflush(stdout);
    compute_per_nibble_surviving(masks, eff_idx, n_eff, stage, fault_round, struct_size, n_seeds, surviving_per_nib);
    secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("  Per-Kbar-nibble surviving: [");
    for (int j = 0; j < 32; j++) {
        printf("%d%s", surviving_per_nib[j], j < 31 ? "," : "");
    }
    printf("]\n");
    int n_unique = 0, n_two = 0, n_four = 0;
    for (int j = 0; j < 32; j++) {
        if (surviving_per_nib[j] == 1) n_unique++;
        else if (surviving_per_nib[j] == 2) n_two++;
        else if (surviving_per_nib[j] == 4) n_four++;
    }
    printf("  Breakdown: %d nibbles narrowed to 1, %d to 2, %d retain all 4\n",
           n_unique, n_two, n_four);
    double log2_total = 0.0;
    for (int j = 0; j < 32; j++) {
        int c = surviving_per_nib[j] > 0 ? surviving_per_nib[j] : 1;
        int bit = 0; int v = c;
        while (v > 1) { v >>= 1; bit++; }
        log2_total += bit;
    }
    printf("  Total surviving keyspace log2: 2^%.2f  (%.0fs)\n\n", log2_total, secs);

    /* For 6r (8R-byte) Stage 1, also report joint W surviving count (Kbar-nibbles {6, 14, 30}) */
    if (strcmp(attack, "6r") == 0 && stage == 1) {
        printf("Joint W surviving-count analysis (Kbar-nibbles {6,14,30}, 4^3 = 64 candidates)...\n"); fflush(stdout);
        t0 = clock();
        int joint_cnt = compute_joint_w_surviving(masks, eff_idx, n_eff, fault_round, struct_size, n_seeds);
        secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
        double joint_log2 = 0.0;
        if (joint_cnt > 0) {
            int v = joint_cnt;
            while (v > 1) { v >>= 1; joint_log2++; }
        }
        printf("  Joint W surviving: %d / 64 = 2^%.2f  (%.0fs)\n", joint_cnt, joint_log2, secs);
    }
    return 0;
}
