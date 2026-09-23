/*
 * GIFT-128 effective-mask count via per-Kbar-nibble (V, U) enumeration.
 *
 * For each Kbar-nibble j, try all 4 candidate values (V, U) of (bar_V_j, bar_U_j).
 * Effectiveness: a mask is effective iff at some Kbar-nibble fewer than 4 candidates
 * give parity = base_par (= some wrong candidate is filtered) across n_seeds fault structures.
 *
 * Kbar = P^{-1}(K) is the equivalent round-key.  Each Kbar-nibble j holds the 2 unknowns
 * (bar_V_j, bar_U_j) at Kbar-bit positions 4j+1 and 4j+2; these are exactly the K-unknowns
 * the inv-S box at post-inv_player nibble j depends on.  Implementation: precompute, for
 * each Kbar-nibble j, the K-array byte/bit positions whose XOR toggles bar_V_j and
 * bar_U_j respectively, so the standard partial_decrypt produces the XORed-Kbar output.
 *
 * CLI:  count_effective_gift128 <attack> [n_seeds]
 *   attack: 5r (7R nibble attack) or 6r (8R byte attack)
 *
 * Fault round: this tool injects the fault one round later than the attacks
 * (X_34 for 5r, X_33 for 6r; the attacks use X_33 / X_32), so a Stage-1 mask is
 * checked after a one-round peel and a Stage-2 mask after a two-round peel, and
 * only the innermost peeled round key is perturbed (one Kbar nibble at a time,
 * all other round keys correct).  The attacks apply the same masks at X_38 /
 * X_37 under a joint (Kbar_{R-1}, Kbar_{R-2}) guess.  See README.md, GIFT-128.
 *
 * Output: stdout — Stage 1 (5R or 6R balance) + Stage 2 (4R or 5R balance).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define GIFT128_ROUNDS 40

/* GIFT-128 cipher primitives */
static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};
static uint8_t INV_GS[16];
static int P128[128];
static int INV_P128[128];

static const uint8_t RC_[48] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A,0x34,0x29,0x12,0x24,0x08,0x11,0x22,0x04
};

static int perm128(int i) { return 4*(i/16) + 32*((3*((i%16)/4) + (i%4)) % 4) + (i%4); }

/* Kbar-nibble to K-array byte/bit map (precomputed in g128_init). */
static int KBAR_V_BYTE[32], KBAR_V_BIT[32];
static int KBAR_U_BYTE[32], KBAR_U_BIT[32];

static void g128_init(void) {
    for (int i = 0; i < 16; i++) INV_GS[GS[i]] = (uint8_t)i;
    for (int i = 0; i < 128; i++) { P128[i] = perm128(i); INV_P128[P128[i]] = i; }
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

static void slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++)
        s[i] = GS[s[i] & 0xf] | (uint8_t)(GS[(s[i] >> 4) & 0xf] << 4);
}
static void inv_slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++)
        s[i] = INV_GS[s[i] & 0xf] | (uint8_t)(INV_GS[(s[i] >> 4) & 0xf] << 4);
}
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
    s[2]  ^= ((c >> 5) & 1) << 7;
    s[2]  ^= ((c >> 4) & 1) << 3;
    s[1]  ^= ((c >> 3) & 1) << 7;
    s[1]  ^= ((c >> 2) & 1) << 3;
    s[0]  ^= ((c >> 1) & 1) << 7;
    s[0]  ^= ((c     ) & 1) << 3;
}
static void key_add(uint8_t s[16], const uint8_t K[16]) {
    /* V at K[0:8], U at K[8:16]. V_i -> bit 4i+1; U_i -> bit 4i+2. */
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
    for (int r = 1; r < GIFT128_ROUNDS; r++) {
        memcpy(rk[r], rk[r-1], 16);
        update_key(rk[r]);
    }
}
static void g128_round(uint8_t s[16], const uint8_t k[16], int r) {
    slayer(s); player(s); rc_add(s, r); key_add(s, k);
}

/* Fault structure */
static uint64_t rng_state;
static void rng_seed(uint64_t s) { rng_state = s ? s : 1; }
static uint64_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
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
        key_add(out, rk[r]);
        rc_add(out, r);
        inv_player(out);
        inv_slayer(out);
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
 * via the precomputed Kbar-to-K-array byte/bit map. */
static void try_kbar_candidate(uint8_t k[16], int kbar_nib, int V, int U) {
    int v_byte = KBAR_V_BYTE[kbar_nib], v_bit = KBAR_V_BIT[kbar_nib];
    int u_byte = KBAR_U_BYTE[kbar_nib], u_bit = KBAR_U_BIT[kbar_nib];
    k[v_byte] = (uint8_t)((k[v_byte] & ~(1 << v_bit)) | (V << v_bit));
    k[u_byte] = (uint8_t)((k[u_byte] & ~(1 << u_bit)) | (U << u_bit));
}

static int count_effective(Prop *masks, int n_masks, int stage,
                           int fault_round, int struct_size, int n_seeds, int *eff_indices) {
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
                        uint8_t per_par = parity_sum(masks[mi].support, masks[mi].size, cts, struct_size, rk_per, stage);
                        if (per_par == base_par) n_passing++;
                    }
                }
                if (n_passing < 4) is_eff = 1;
            }
        }
        if (is_eff) eff_indices[n_eff++] = mi;
    }
    return n_eff;
}

static int sanity_check(Prop *masks, int n_masks, int stage,
                        int fault_round, int struct_size, int n_test) {
    static uint8_t cts[MAX_STRUCT][16];
    uint8_t mk[16];
    static uint8_t rk[GIFT128_ROUNDS][16];
    for (int seed = 1; seed <= n_test; seed++) {
        gen_fault_struct(mk, cts, rk, fault_round, struct_size, seed);
        for (int mi = 0; mi < n_masks; mi++) {
            uint8_t par = parity_sum(masks[mi].support, masks[mi].size, cts, struct_size, rk, stage);
            if (par != 0) {
                fprintf(stderr, "SANITY FAIL stage %d prop %d seed %d: parity=%d\n", stage, mi, seed, par);
                return 0;
            }
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    g128_init();
    if (argc < 2) { fprintf(stderr, "usage: %s <5r|6r> [n_seeds]\n", argv[0]); return 1; }
    int n_seeds = (argc > 2) ? atoi(argv[2]) : 100;

    int fault_round, struct_size;
    const char *s1_path, *s2_path;
    const char *attack = argv[1];
    if (strcmp(attack, "5r") == 0) {
        fault_round = 34; struct_size = 16;
        s1_path = "../kifa_property/5r_nibble_fault/properties_5r_nibble_fault.txt";
        s2_path = "../kifa_property/5r_nibble_fault/properties_4r_nibble_fault.txt";
    } else if (strcmp(attack, "6r") == 0) {
        fault_round = 33; struct_size = 256;
        s1_path = "../kifa_property/6r_byte_fault/properties_6r_byte_fault.txt";
        s2_path = "../kifa_property/6r_byte_fault/properties_5r_byte_fault.txt";
    } else { fprintf(stderr, "attack must be 5r or 6r\n"); return 1; }

    printf("# GIFT-128 %s attack effective mask count (C, per-nibble V/U enum)\n", attack);
    printf("# fault_round=%d, struct_size=%d, n_seeds=%d\n", fault_round, struct_size, n_seeds);
    printf("\n");

    Prop masks[MAX_PROPS]; int eff_indices[MAX_PROPS];

    int n1 = load_props(s1_path, masks, MAX_PROPS);
    printf("Stage 1 (%s, %d props):\n", s1_path, n1); fflush(stdout);
    if (sanity_check(masks, n1, 1, fault_round, struct_size, 3)) {
        clock_t t0 = clock();
        int n_eff = count_effective(masks, n1, 1, fault_round, struct_size, n_seeds, eff_indices);
        printf("  effective: %d / %d  (%.0fs)\n", n_eff, n1, (double)(clock() - t0) / CLOCKS_PER_SEC);
        printf("  effective indices: [");
        for (int i = 0; i < n_eff; i++) printf("%d%s", eff_indices[i], i < n_eff - 1 ? ", " : "");
        printf("]\n");
    } else printf("  SANITY FAIL\n");
    fflush(stdout);

    int n2 = load_props(s2_path, masks, MAX_PROPS);
    printf("\nStage 2 (%s, %d props):\n", s2_path, n2); fflush(stdout);
    if (sanity_check(masks, n2, 2, fault_round, struct_size, 3)) {
        clock_t t0 = clock();
        int n_eff = count_effective(masks, n2, 2, fault_round, struct_size, n_seeds, eff_indices);
        printf("  effective: %d / %d  (%.0fs)\n", n_eff, n2, (double)(clock() - t0) / CLOCKS_PER_SEC);
        printf("  effective indices: [");
        for (int i = 0; i < n_eff; i++) printf("%d%s", eff_indices[i], i < n_eff - 1 ? ", " : "");
        printf("]\n");
    } else printf("  SANITY FAIL\n");
    return 0;
}
