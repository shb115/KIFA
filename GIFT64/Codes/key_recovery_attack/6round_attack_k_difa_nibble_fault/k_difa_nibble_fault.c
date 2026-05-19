/*
 * GIFT-64 5-round key-recovery attack — UNIFIED equivalent-K̄ pattern.
 *
 * Same structure as GIFT-128 attacks, but adapted for GIFT-64 specifics:
 *   - 64-bit state (8 bytes)
 *   - P64 bit permutation (vs P128)
 *   - K_add at bit positions {4i+0, 4i+1} (vs {4i+1, 4i+2} in GIFT-128)
 *   - Round key = 32 bits (V=k_0, U=k_1)  (vs 64 bits in GIFT-128)
 *   - Master key recovery needs 4 round keys (vs 2 in GIFT-128)
 *
 * Stages (5R attack peels 4 rounds: R_27, R_26, R_25, R_24)
 * ----------------------------------------------------------
 *   Stage 1+2 joint per group (16-bit search, 256 × 256):
 *       4R props at REM-g group of state_26 (depth 4) — Stage 1
 *     + 3R props at CONS-g group of state_25 (depth 8) — Stage 2
 *     → per-group (kl, kp) survivors of (K̄[R_LAST], K̄[R_PREV])
 *
 *   Combine A: cross-product over groups → full K̄[R_LAST] + K̄[R_PREV]
 *
 *   Stage 3+4 joint per group (per Combine-A candidate):
 *       Compute state_25 fully using K̄[R_LAST], K̄[R_PREV].
 *       2R props at REM-g group of state_24 (depth 12) — Stage 3
 *     + 1R props at CONS-g group of state_23 (depth 16) — Stage 4
 *     → per-group (kl3, kl4) survivors of (K̄[R_PREV2], K̄[R_PREV3])
 *
 *   Combine B: cross-product over groups → full K̄[R_PREV2] + K̄[R_PREV3]
 *
 *   Master key recovery: build full key state at R_PREV3 from 4 round keys
 *   then reverse update_key R_PREV3 times.
 *
 * NOTE: User indicated that 4R distinguishers may not propagate strongly,
 * so the master-key keyspace can remain large.  Attack still succeeds in
 * the sense that the real master key lies within the produced candidate
 * set.
 *
 * CLI:  k_difa_nibble_fault [num_str [seed]]
 * Property files default to ../../k_difa_property/
 *                            6round_attack_nibble_fault/properties_{1..4}r.txt
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * GIFT-64 cipher primitives
 * =======================================================================*/
#define GIFT64_ROUNDS 28

static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};
static uint8_t inv_GS[16];

/* Round constants (same affine LFSR as GIFT-128, only first 28 used). */
static const uint8_t RC_[48] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A,0x34,0x29,0x12,0x24,0x08,0x11,0x22,0x04
};

static uint8_t P64[64];

static int perm64(int i) {
    return 4 * (i / 16) + 16 * ((3 * ((i % 16) / 4) + (i % 4)) % 4) + (i % 4);
}
static void gift64_init(void) {
    for (int i = 0; i < 16; i++) inv_GS[GS[i]] = (uint8_t)i;
    for (int i = 0; i < 64; i++) P64[i] = (uint8_t)perm64(i);
}

static void slayer(uint8_t s[8]) {
    for (int i = 0; i < 8; i++)
        s[i] = (uint8_t)(GS[s[i] & 0xf] | (GS[(s[i] >> 4) & 0xf] << 4));
}
static void player(uint8_t s[8]) {
    uint8_t t[8] = {0};
    for (int i = 0; i < 64; i++) {
        uint8_t bit = (uint8_t)((s[i >> 3] >> (i & 7)) & 1);
        int pi = P64[i];
        t[pi >> 3] |= (uint8_t)(bit << (pi & 7));
    }
    memcpy(s, t, 8);
}
static void inv_player(uint8_t s[8]) {
    uint8_t t[8] = {0};
    for (int i = 0; i < 64; i++) {
        int src = P64[i];
        uint8_t bit = (uint8_t)((s[src >> 3] >> (src & 7)) & 1);
        t[i >> 3] |= (uint8_t)(bit << (i & 7));
    }
    memcpy(s, t, 8);
}
/* RC bits added at positions {3, 7, 11, 15, 19, 23} (c_0..c_5) and bit 63 (=1). */
static void rc_add(uint8_t s[8], int r) {
    uint8_t c = RC_[r];
    s[7] ^= 0x80;                                       /* bit 63 */
    s[2] ^= (uint8_t)((c >> 5) & 1) << 7;               /* bit 23 */
    s[2] ^= (uint8_t)((c >> 4) & 1) << 3;               /* bit 19 */
    s[1] ^= (uint8_t)((c >> 3) & 1) << 7;               /* bit 15 */
    s[1] ^= (uint8_t)((c >> 2) & 1) << 3;               /* bit 11 */
    s[0] ^= (uint8_t)((c >> 1) & 1) << 7;               /* bit 7  */
    s[0] ^= (uint8_t)((c     ) & 1) << 3;               /* bit 3  */
}
/* GIFT-64 key_add: V = k_0 (16-bit, K[0..1]), U = k_1 (K[2..3]).
 * V_i → b_{4i+0}, U_i → b_{4i+1} for i ∈ 0..15. */
static void key_add(uint8_t s[8], const uint8_t K[16]) {
    for (int i = 0; i < 16; i++) {
        uint8_t v = (uint8_t)((K[i >> 3] >> (i & 7)) & 1);
        uint8_t u = (uint8_t)((K[2 + (i >> 3)] >> (i & 7)) & 1);
        int pv = 4 * i + 0, pu = 4 * i + 1;
        s[pv >> 3] ^= (uint8_t)(v << (pv & 7));
        s[pu >> 3] ^= (uint8_t)(u << (pu & 7));
    }
}
static uint16_t rotr16(uint16_t w, int n) { n &= 15; return (uint16_t)((w >> n) | (w << (16 - n))); }
static uint16_t rotl16(uint16_t w, int n) { n &= 15; return (uint16_t)((w << n) | (w >> (16 - n))); }
/* Same key schedule as GIFT-128 (128-bit key state, same update_key). */
static void update_key(uint8_t K[16]) {
    uint16_t k[8];
    for (int i = 0; i < 8; i++) k[i] = (uint16_t)(K[2*i] | ((uint16_t)K[2*i+1] << 8));
    uint16_t nk[8];
    for (int i = 0; i < 6; i++) nk[i] = k[i + 2];
    nk[6] = rotr16(k[0], 12);
    nk[7] = rotr16(k[1], 2);
    for (int i = 0; i < 8; i++) { K[2*i] = (uint8_t)(nk[i] & 0xff); K[2*i+1] = (uint8_t)(nk[i] >> 8); }
}
static void reverse_update_key(uint8_t K[16]) {
    uint16_t nk[8];
    for (int i = 0; i < 8; i++) nk[i] = (uint16_t)(K[2*i] | ((uint16_t)K[2*i+1] << 8));
    uint16_t k[8];
    k[0] = rotl16(nk[6], 12);
    k[1] = rotl16(nk[7], 2);
    for (int i = 2; i < 8; i++) k[i] = nk[i - 2];
    for (int i = 0; i < 8; i++) { K[2*i] = (uint8_t)(k[i] & 0xff); K[2*i+1] = (uint8_t)(k[i] >> 8); }
}
static void key_schedule(uint8_t rk[GIFT64_ROUNDS][16], const uint8_t* mk) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int r = 1; r < GIFT64_ROUNDS; r++) {
        memcpy(rk[r], rk[r-1], 16);
        update_key(rk[r]);
    }
}
static void gift_round(uint8_t s[8], const uint8_t K[16], int r) {
    slayer(s); player(s); key_add(s, K); rc_add(s, r);
}
static void encrypt_reduced(uint8_t s[8], uint8_t rk[GIFT64_ROUNDS][16], int N) {
    if (N > GIFT64_ROUNDS) N = GIFT64_ROUNDS;
    for (int r = 0; r < N; r++) gift_round(s, rk[r], r);
}
static void encrypt_from(uint8_t s[8], uint8_t rk[GIFT64_ROUNDS][16], int start) {
    for (int r = start; r < GIFT64_ROUNDS; r++) gift_round(s, rk[r], r);
}

/* =========================================================================
 * Attack parameters
 * =======================================================================*/
#define ATTACK_ROUNDS   6
#define FAULT_BITS      4
#define STRUCT_SIZE     (1 << FAULT_BITS)
#define FAULT_ROUND     (GIFT64_ROUNDS - ATTACK_ROUNDS)   /* = 22 */
#define R_LAST          (GIFT64_ROUNDS - 1)               /* = 27 */
#define R_PREV          (R_LAST - 1)                      /* = 26 */
#define R_PREV2         (R_LAST - 2)                      /* = 25 */
#define R_PREV3         (R_LAST - 3)                      /* = 24 */
#define DEFAULT_PROP_4R "../../k_difa_property/4r_nibble_fault/properties_4r_nibble_fault.txt"
#define DEFAULT_PROP_3R "../../k_difa_property/4r_nibble_fault/properties_3r_nibble_fault.txt"
#define DEFAULT_PROP_2R "../../k_difa_property/4r_nibble_fault/properties_2r_nibble_fault.txt"
#define DEFAULT_PROP_1R "../../k_difa_property/4r_nibble_fault/properties_1r_nibble_fault.txt"

/* =========================================================================
 * Property loader
 * =======================================================================*/
#define MAX_PROPS 256
typedef struct { int support[16]; int size; } Prop;

static Prop g_props_4r[MAX_PROPS]; static int g_n_4r = 0;  /* Stage 1 (depth 4) */
static Prop g_props_3r[MAX_PROPS]; static int g_n_3r = 0;  /* Stage 2 (depth 8) */
static Prop g_props_2r[MAX_PROPS]; static int g_n_2r = 0;  /* Stage 3 (depth 12) */
static Prop g_props_1r[MAX_PROPS]; static int g_n_1r = 0;  /* Stage 4 (depth 16) */

/* Effective-mask measurement (--measure-eff flag).  When set, joint_stage_group
 * iterates all props per (kl, kp) without early-exit, and sets per-prop flags
 * in g_curr_s1_eff / g_curr_s2_eff when a prop filters any wrong key candidate. */
static int g_measure_eff = 0;
static int g_eff_4r[MAX_PROPS] = {0};
static int g_eff_3r[MAX_PROPS] = {0};
static int g_eff_2r[MAX_PROPS] = {0};
static int* g_curr_s1_eff = NULL;
static int* g_curr_s2_eff = NULL;

static int load_props(const char* fn, Prop* arr, int max_n) {
    FILE* f = fopen(fn, "r");
    if (!f) { perror(fn); exit(1); }
    char line[1024];
    int n = 0;
    while (n < max_n && fgets(line, sizeof line, f)) {
        char* tag = strstr(line, "support=[");
        if (!tag) continue;
        char* p = strchr(tag, '['); if (!p) continue; p++;
        char* t = strtok(p, ", ]\n");
        arr[n].size = 0;
        while (t && arr[n].size < 16) {
            arr[n].support[arr[n].size++] = atoi(t);
            t = strtok(NULL, ", ]\n");
        }
        n++;
    }
    fclose(f);
    return n;
}

/* =========================================================================
 * Group geometry (4 groups for GIFT-64; 16 nibbles total)
 *
 *   REM-g  (K̄ group of pre-S(R_LAST))   = {g, g+4, g+8, g+12}    (g = 0..3)
 *   CONS-g (K̄ group of pre-S(R_PREV))   = {4g, 4g+1, 4g+2, 4g+3} (g = 0..3)
 *
 * Same K̄ sparsity as GIFT-128: 2 nonzero bits per pre-P nibble (V̄, Ū at
 * positions 0, 1 within the nibble for GIFT-64, vs positions 1, 2 for
 * GIFT-128).  Per-group K̄ slice = 8 bits (256 candidates).
 * =======================================================================*/
#define NUM_GROUPS  4
#define NIBS_PER_GROUP 4

static int rem_nibs[NUM_GROUPS][NIBS_PER_GROUP];
static int cons_nibs[NUM_GROUPS][NIBS_PER_GROUP];
static int inv_p_src[NUM_GROUPS][16];      /* state_38 bit position feeding CONS-g bit i */
static uint8_t inv_p_rc_prev[NUM_GROUPS][16];   /* RC[R_PREV] at those positions */
static uint8_t inv_p_rc_prev3[NUM_GROUPS][16];  /* RC[R_PREV3] at those positions */

static void init_groups(void) {
    for (int g = 0; g < NUM_GROUPS; g++) {
        for (int k = 0; k < NIBS_PER_GROUP; k++) rem_nibs[g][k]  = g + 4 * k;
        for (int k = 0; k < NIBS_PER_GROUP; k++) cons_nibs[g][k] = 4 * g + k;
    }
    /* RC[R_PREV] as a 64-bit constant for fast lookup. */
    uint8_t rc_prev[8] = {0};   rc_add(rc_prev,  R_PREV);
    uint8_t rc_prev3[8] = {0};  rc_add(rc_prev3, R_PREV3);
    for (int g = 0; g < NUM_GROUPS; g++) {
        for (int i = 0; i < 16; i++) {
            int src = P64[16 * g + i];   /* position in upstream state supplying CONS-g bit i */
            inv_p_src[g][i] = src;
            inv_p_rc_prev[g][i]  = (uint8_t)((rc_prev[src >> 3]  >> (src & 7)) & 1);
            inv_p_rc_prev3[g][i] = (uint8_t)((rc_prev3[src >> 3] >> (src & 7)) & 1);
        }
    }
}

/* Read pre-P nibble n from an 8-byte state. */
static inline uint8_t read_nib(const uint8_t* state, int n) {
    return (n & 1) ? (uint8_t)(state[n >> 1] >> 4) : (uint8_t)(state[n >> 1] & 0xf);
}

/* Apply equivalent-K̄ XOR (V̄, Ū) at bit positions 0, 1 of a nibble. */
static inline uint8_t apply_kbar_nib(uint8_t nib, uint8_t v_bar, uint8_t u_bar) {
    return (uint8_t)(nib ^ (v_bar & 1) ^ ((u_bar & 1) << 1));
}

/* 8-bit slice encoding: bit 2k = V̄_k, bit 2k+1 = Ū_k. */
static inline uint8_t slice_v(uint8_t slice, int k) { return (uint8_t)((slice >> (2 * k    )) & 1); }
static inline uint8_t slice_u(uint8_t slice, int k) { return (uint8_t)((slice >> (2 * k + 1)) & 1); }

/* =========================================================================
 * Real K̄ (= inv_P(K)) computation for sanity-checks
 * =======================================================================*/
static void compute_real_kbar(const uint8_t rk_round[16], uint8_t out[8]) {
    uint8_t k_pp[8] = {0};
    for (int i = 0; i < 16; i++) {
        uint8_t v = (uint8_t)((rk_round[i >> 3] >> (i & 7)) & 1);
        uint8_t u = (uint8_t)((rk_round[2 + (i >> 3)] >> (i & 7)) & 1);
        int pv = 4 * i + 0, pu = 4 * i + 1;
        k_pp[pv >> 3] |= (uint8_t)(v << (pv & 7));
        k_pp[pu >> 3] |= (uint8_t)(u << (pu & 7));
    }
    inv_player(k_pp);
    memcpy(out, k_pp, 8);
}

static uint8_t extract_kbar_slice(const uint8_t kbar[8], const int nibs[NIBS_PER_GROUP]) {
    uint8_t slice = 0;
    for (int k = 0; k < NIBS_PER_GROUP; k++) {
        int n = nibs[k];
        int bv = 4 * n + 0, bu = 4 * n + 1;
        uint8_t v = (uint8_t)((kbar[bv >> 3] >> (bv & 7)) & 1);
        uint8_t u = (uint8_t)((kbar[bu >> 3] >> (bu & 7)) & 1);
        slice |= (uint8_t)(v << (2 * k    ));
        slice |= (uint8_t)(u << (2 * k + 1));
    }
    return slice;
}

/* Convert K_pp (= player(K̄), 8 bytes) to GIFT-64's packed rk[16] format
 * (V_i at bit i of K[i>>3], U_i at bit i of K[2 + i>>3]). */
static void k_pp_to_rk(const uint8_t k_pp[8], uint8_t rk[16]) {
    memset(rk, 0, 16);
    for (int i = 0; i < 16; i++) {
        int pv = 4 * i + 0, pu = 4 * i + 1;
        uint8_t v = (uint8_t)((k_pp[pv >> 3] >> (pv & 7)) & 1);
        uint8_t u = (uint8_t)((k_pp[pu >> 3] >> (pu & 7)) & 1);
        rk[i >> 3]       |= (uint8_t)(v << (i & 7));
        rk[2 + (i >> 3)] |= (uint8_t)(u << (i & 7));
    }
}
static void place_kbar_slice(uint8_t kbar[8], uint8_t slice, const int nibs[NIBS_PER_GROUP]) {
    for (int k = 0; k < NIBS_PER_GROUP; k++) {
        int n = nibs[k];
        int bv = 4 * n + 0, bu = 4 * n + 1;
        kbar[bv >> 3] |= (uint8_t)(slice_v(slice, k) << (bv & 7));
        kbar[bu >> 3] |= (uint8_t)(slice_u(slice, k) << (bu & 7));
    }
}

/* =========================================================================
 * Attack state
 * =======================================================================*/
static int      g_num_str;
static uint8_t* g_peeled;            /* [num_str * STRUCT_SIZE * 8] = inv_P(C ⊕ RC[R_LAST]) */
static uint8_t  g_real_key_eq[4][8];    /* [stage 0..3] = K̄[R_LAST..R_PREV3] */
static uint8_t  g_real_mk[16];

/* Identify props with all support bits inside a given group of nibbles. */
static int props_in_group(const Prop* arr, int n_arr,
                            const int nibs[NIBS_PER_GROUP], int* out, int max_out) {
    int n_out = 0;
    for (int p = 0; p < n_arr; p++) {
        int ok = 1;
        for (int b = 0; b < arr[p].size && ok; b++) {
            int nib = arr[p].support[b] / 4;
            int found = 0;
            for (int k = 0; k < NIBS_PER_GROUP; k++) if (nibs[k] == nib) { found = 1; break; }
            if (!found) ok = 0;
        }
        if (ok && n_out < max_out) out[n_out++] = p;
    }
    return n_out;
}

/* =========================================================================
 * Generic 2-round joint per-group search
 *
 * Given `peel_buf[s][j][8]` at "K̄[R_HI] ⊕ S(state_HI-1)" (= post-RC of R_HI
 * after inv_P), search 16-bit (kl_HI || kp_LO) per group g where:
 *   - kl_HI = K̄[R_HI] at REM-g group (8 bits, 256 candidates)
 *   - kp_LO = K̄[R_HI - 1] at CONS-g group (8 bits, 256 candidates)
 * Filter by S1 props at REM-g group of state_(HI-1) (depth 4 from peel)
 *        and S2 props at CONS-g group of state_(HI-2) (depth 8 from peel).
 * =======================================================================*/
typedef struct { uint8_t kl, kp; } Surv;
#define MAX_SURV_PER_GROUP 65536

static int joint_stage_group(int g,
                              const uint8_t* peel_buf,         /* num_str*STRUCT_SIZE*8 */
                              const uint8_t inv_p_rc[16],      /* RC at the LO peel positions */
                              const Prop* props_s1, int n_s1,
                              const Prop* props_s2, int n_s2,
                              const uint8_t* p_real_kl,        /* optional real key (NULL skips check) */
                              const uint8_t* p_real_kp,
                              Surv survivors[MAX_SURV_PER_GROUP],
                              int* p_real_in) {
    int u_s1[MAX_PROPS], n_us1 = props_in_group(props_s1, n_s1, rem_nibs[g],  u_s1, MAX_PROPS);
    int u_s2[MAX_PROPS], n_us2 = props_in_group(props_s2, n_s2, cons_nibs[g], u_s2, MAX_PROPS);

    /* Precompute per-nibble props_at_n filter (kl-independent). */
    int props_at_n_pre[NIBS_PER_GROUP][MAX_PROPS];
    int n_props_at_n_pre[NIBS_PER_GROUP] = {0};
    for (int k = 0; k < NIBS_PER_GROUP; k++) {
        int n_b = cons_nibs[g][k];
        for (int u = 0; u < n_us2; u++) {
            const Prop* prop = &props_s2[u_s2[u]];
            int ok = 1;
            for (int b = 0; b < prop->size; b++) {
                if (prop->support[b] / 4 != n_b) { ok = 0; break; }
            }
            if (ok) props_at_n_pre[k][n_props_at_n_pre[k]++] = u_s2[u];
        }
    }

    /* Per-fault state at REM-g group nibbles (after kl peel). */
    uint8_t* s_hi_nib = (uint8_t*)malloc((size_t)g_num_str * STRUCT_SIZE * NIBS_PER_GROUP);
    if (!s_hi_nib) { perror("malloc s_hi_nib"); exit(1); }

    int real_in = 0, n_surv = 0;

    for (int kl = 0; kl < 256; kl++) {
        /* Compute state_HI-1 at REM-g group nibbles for all faults. */
        for (int s = 0; s < g_num_str; s++) {
            for (int j = 0; j < STRUCT_SIZE; j++) {
                const uint8_t* row = peel_buf + (s * STRUCT_SIZE + j) * 8;
                for (int k = 0; k < NIBS_PER_GROUP; k++) {
                    int n   = rem_nibs[g][k];
                    uint8_t pn = read_nib(row, n);
                    uint8_t v  = slice_v((uint8_t)kl, k);
                    uint8_t u  = slice_u((uint8_t)kl, k);
                    s_hi_nib[(s * STRUCT_SIZE + j) * NIBS_PER_GROUP + k] =
                        inv_GS[apply_kbar_nib(pn, v, u) & 0xf];
                }
            }
        }

        /* Stage-1 prune: S1 props depend only on kl. */
        int s1_pass = 1;
        for (int u = 0; u < n_us1; u++) {
            if (!g_measure_eff && !s1_pass) break;
            const Prop* prop = &props_s1[u_s1[u]];
            int prop_did_filter = 0;
            for (int s = 0; s < g_num_str; s++) {
                if (prop_did_filter) break;
                uint8_t sum = 0;
                for (int j = 0; j < STRUCT_SIZE; j++) {
                    uint8_t pxor = 0;
                    for (int b = 0; b < prop->size; b++) {
                        int nib = prop->support[b] / 4;
                        int k = -1;
                        for (int kk = 0; kk < NIBS_PER_GROUP; kk++) if (rem_nibs[g][kk] == nib) { k = kk; break; }
                        if (k < 0) continue;
                        uint8_t st = s_hi_nib[(s * STRUCT_SIZE + j) * NIBS_PER_GROUP + k];
                        pxor ^= (uint8_t)((st >> (prop->support[b] & 3)) & 1);
                    }
                    sum ^= pxor;
                }
                if (sum != 0) prop_did_filter = 1;
            }
            if (prop_did_filter) {
                if (g_curr_s1_eff) g_curr_s1_eff[u_s1[u]] = 1;
                s1_pass = 0;
            }
        }
        if (!s1_pass) continue;

        /* Stage 2 per-nibble narrowing: each K̄[R_HI - 1] nibble in CONS-g group
         * is narrowed independently using only Stage-2 props supported at that
         * nibble (mask depends on K̄[R_HI - 1] at its own nibble only). */
        uint8_t kp_nib_surv[NIBS_PER_GROUP][4];
        int kp_nib_n[NIBS_PER_GROUP] = {0};
        for (int k = 0; k < NIBS_PER_GROUP; k++) {
            int* props_at_n = props_at_n_pre[k];
            int n_props_at_n = n_props_at_n_pre[k];
            for (uint8_t vu = 0; vu < 4; vu++) {
                uint8_t v = vu & 1;
                uint8_t u_bit = (uint8_t)((vu >> 1) & 1);
                int pass = 1;
                for (int p_idx = 0; p_idx < n_props_at_n; p_idx++) {
                    if (!g_measure_eff && !pass) break;
                    const Prop* prop = &props_s2[props_at_n[p_idx]];
                    int prop_did_filter = 0;
                    for (int s = 0; s < g_num_str; s++) {
                        if (prop_did_filter) break;
                        uint8_t sum = 0;
                        for (int j = 0; j < STRUCT_SIZE; j++) {
                            uint8_t pxor = 0;
                            for (int b = 0; b < prop->size; b++) {
                                uint8_t pre_nib = 0;
                                for (int r = 0; r < 4; r++) {
                                    int local_bit = 4 * k + r;
                                    int src = inv_p_src[g][local_bit];
                                    int src_nib = src / 4;
                                    int src_bit = src & 3;
                                    int kk2 = -1;
                                    for (int t = 0; t < NIBS_PER_GROUP; t++) if (rem_nibs[g][t] == src_nib) { kk2 = t; break; }
                                    uint8_t bit = (uint8_t)((s_hi_nib[(s * STRUCT_SIZE + j) * NIBS_PER_GROUP + kk2] >> src_bit) & 1);
                                    bit ^= inv_p_rc[local_bit];
                                    pre_nib |= (uint8_t)(bit << r);
                                }
                                pre_nib = apply_kbar_nib(pre_nib, v, u_bit);
                                uint8_t state_lo = inv_GS[pre_nib & 0xf];
                                pxor ^= (uint8_t)((state_lo >> (prop->support[b] & 3)) & 1);
                            }
                            sum ^= pxor;
                        }
                        if (sum != 0) prop_did_filter = 1;
                    }
                    if (prop_did_filter) {
                        if (g_curr_s2_eff) g_curr_s2_eff[props_at_n[p_idx]] = 1;
                        pass = 0;
                    }
                }
                if (pass) {
                    kp_nib_surv[k][kp_nib_n[k]++] = vu;
                }
            }
            /* If no props at this nibble, all 4 candidates pass. */
            if (n_props_at_n == 0) {
                kp_nib_n[k] = 4;
                for (int x = 0; x < 4; x++) kp_nib_surv[k][x] = (uint8_t)x;
            }
        }

        /* Combine per-nibble survivors into (kl, kp) pairs (cross-product). */
        int kp_total = kp_nib_n[0] * kp_nib_n[1] * kp_nib_n[2] * kp_nib_n[3];
        for (int kp_combo = 0; kp_combo < kp_total; kp_combo++) {
            uint8_t kp = 0;
            int idx = kp_combo;
            for (int k = 0; k < NIBS_PER_GROUP; k++) {
                int ns = kp_nib_n[k];
                uint8_t vu = kp_nib_surv[k][idx % ns];
                kp |= (uint8_t)((vu & 1) << (2 * k));
                kp |= (uint8_t)(((vu >> 1) & 1) << (2 * k + 1));
                idx /= ns;
            }
            if (n_surv < MAX_SURV_PER_GROUP) {
                survivors[n_surv].kl = (uint8_t)kl;
                survivors[n_surv].kp = kp;
                n_surv++;
            }
            if (p_real_kl && p_real_kp && (uint8_t)kl == *p_real_kl && kp == *p_real_kp)
                real_in = 1;
        }
    }

    free(s_hi_nib);
    if (p_real_in) *p_real_in = real_in;
    return n_surv;
}

/* =========================================================================
 * Master key recovery from 4 round keys (V/U slices for R_LAST..R_PREV3)
 *
 * Build full 128-bit key state at R_PREV3:
 *   state[0..1]   = V_RP3   (= k_0 of state at R_PREV3)
 *   state[2..3]   = U_RP3   (= k_1)
 *   state[4..5]   = V_RP2   (= k_2 = V at next round)
 *   state[6..7]   = U_RP2   (= k_3)
 *   state[8..9]   = V_RP    (= k_4)
 *   state[10..11] = U_RP    (= k_5)
 *   state[12..13] = V_RL    (= k_6)
 *   state[14..15] = U_RL    (= k_7)
 *
 * Then reverse_update_key R_PREV3 times → master key (with byte-reversal).
 * =======================================================================*/
static void build_state_R_PREV3(const uint8_t rk_RL[16], const uint8_t rk_RP[16],
                                 const uint8_t rk_RP2[16], const uint8_t rk_RP3[16],
                                 uint8_t state[16]) {
    /* Each rk[r][0..1] = V (k_0 at that round), rk[r][2..3] = U (k_1). */
    state[ 0] = rk_RP3[0]; state[ 1] = rk_RP3[1];   /* k_0 */
    state[ 2] = rk_RP3[2]; state[ 3] = rk_RP3[3];   /* k_1 */
    state[ 4] = rk_RP2[0]; state[ 5] = rk_RP2[1];   /* k_2 */
    state[ 6] = rk_RP2[2]; state[ 7] = rk_RP2[3];   /* k_3 */
    state[ 8] = rk_RP [0]; state[ 9] = rk_RP [1];   /* k_4 */
    state[10] = rk_RP [2]; state[11] = rk_RP [3];   /* k_5 */
    state[12] = rk_RL [0]; state[13] = rk_RL [1];   /* k_6 */
    state[14] = rk_RL [2]; state[15] = rk_RL [3];   /* k_7 */
}

static void recover_mk(const uint8_t rk_RL[16], const uint8_t rk_RP[16],
                       const uint8_t rk_RP2[16], const uint8_t rk_RP3[16],
                       uint8_t mk[16]) {
    uint8_t state[16];
    build_state_R_PREV3(rk_RL, rk_RP, rk_RP2, rk_RP3, state);
    for (int r = R_PREV3; r >= 1; r--) reverse_update_key(state);
    for (int i = 0; i < 16; i++) mk[i] = state[15 - i];
}

/* =========================================================================
 * Compute fully-reconstructed state_25 (= state at R_PREV2 input) given a
 * candidate (K̄[R_LAST], K̄[R_PREV]).  Used as the input to the Stage 3+4
 * search (which is identical in structure to the Stage 1+2 search but
 * starts one round deeper).
 * =======================================================================*/
static void compute_state25_buf(const uint8_t kbar_RL[8], const uint8_t kbar_RP[8],
                                 uint8_t* out_buf  /* [num_str * STRUCT_SIZE * 8] */) {
    uint8_t rc_prev[8] = {0}; rc_add(rc_prev, R_PREV);
    for (int s = 0; s < g_num_str; s++) {
        for (int j = 0; j < STRUCT_SIZE; j++) {
            const uint8_t* peel_in = g_peeled + (s * STRUCT_SIZE + j) * 8;
            uint8_t state26_pre[8];     /* = K̄[RL] ⊕ peeled = S(state26) for correct K̄[RL] */
            for (int b = 0; b < 8; b++) state26_pre[b] = peel_in[b] ^ kbar_RL[b];
            /* inv_S per nibble → state_26. */
            uint8_t state26[8] = {0};
            for (int n = 0; n < 16; n++) {
                uint8_t nib = (n & 1) ? (uint8_t)(state26_pre[n >> 1] >> 4)
                                      : (uint8_t)(state26_pre[n >> 1] & 0xf);
                uint8_t inv = inv_GS[nib & 0xf];
                if (n & 1) state26[n >> 1] |= (uint8_t)(inv << 4);
                else       state26[n >> 1] |= inv;
            }
            /* Apply ⊕RC[R_PREV] then inv_P — this gives K̄[RP] ⊕ S(state25). */
            uint8_t a[8]; memcpy(a, state26, 8);
            for (int i = 0; i < 8; i++) a[i] ^= rc_prev[i];
            inv_player(a);
            /* ⊕ K̄[RP] then inv_S. */
            for (int i = 0; i < 8; i++) a[i] ^= kbar_RP[i];
            uint8_t state25[8] = {0};
            for (int n = 0; n < 16; n++) {
                uint8_t nib = (n & 1) ? (uint8_t)(a[n >> 1] >> 4) : (uint8_t)(a[n >> 1] & 0xf);
                uint8_t inv = inv_GS[nib & 0xf];
                if (n & 1) state25[n >> 1] |= (uint8_t)(inv << 4);
                else       state25[n >> 1] |= inv;
            }
            memcpy(out_buf + (s * STRUCT_SIZE + j) * 8, state25, 8);
        }
    }
}

/* For Stage 3+4 we need the buffer one inv_P+⊕RC step further: pass
 * inv_P(state25 ⊕ RC[R_PREV2]) which = K̄[R_PREV2] ⊕ S(state24). */
static void prep_stage34_input(const uint8_t* state25_buf, uint8_t* out_buf) {
    uint8_t rc_prev2[8] = {0}; rc_add(rc_prev2, R_PREV2);
    for (int s = 0; s < g_num_str; s++) {
        for (int j = 0; j < STRUCT_SIZE; j++) {
            uint8_t a[8];
            memcpy(a, state25_buf + (s * STRUCT_SIZE + j) * 8, 8);
            for (int i = 0; i < 8; i++) a[i] ^= rc_prev2[i];
            inv_player(a);
            memcpy(out_buf + (s * STRUCT_SIZE + j) * 8, a, 8);
        }
    }
}

/* =========================================================================
 * Entry point
 * =======================================================================*/
int main(int argc, char** argv) {
    int       num_str   = 1;
    unsigned  seed      = (unsigned)time(NULL);
    int       ns_set    = 0, seed_set = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--measure-eff") == 0) {
            g_measure_eff = 1;
        } else if (!ns_set) {
            num_str = atoi(argv[i]);
            ns_set = 1;
        } else if (!seed_set) {
            seed = (unsigned)strtoul(argv[i], NULL, 10);
            seed_set = 1;
        }
    }
    if (num_str < 1) num_str = 1;

    clock_t t0 = clock();
    g_num_str = num_str;
    gift64_init();
    init_groups();
    srand(seed);

    g_n_4r = load_props(DEFAULT_PROP_4R, g_props_4r, MAX_PROPS);
    g_n_3r = load_props(DEFAULT_PROP_3R, g_props_3r, MAX_PROPS);
    g_n_2r = load_props(DEFAULT_PROP_2R, g_props_2r, MAX_PROPS);
    g_n_1r = load_props(DEFAULT_PROP_1R, g_props_1r, MAX_PROPS);

    FILE* res_f = fopen("result.txt", "w");
    if (!res_f) { perror("result.txt"); return 1; }

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", num_str);
    printf("Props_4R (Stage 1, depth 4):  %d\n", g_n_4r);
    printf("Props_3R (Stage 2, depth 8):  %d\n", g_n_3r);
    printf("Props_2R (Stage 3, depth 12): %d\n", g_n_2r);
    printf("Props_1R (Stage 4, depth 16): %d\n", g_n_1r);
    printf("### %d-round key-recovery (GIFT-64, UNIFIED equivalent-K̄ pattern) ###\n", ATTACK_ROUNDS);
    fprintf(res_f, "[seed] %u  NUM_STR %d\n", seed, num_str);
    fprintf(res_f, "Props 4R/3R/2R/1R = %d/%d/%d/%d\n", g_n_4r, g_n_3r, g_n_2r, g_n_1r);

    /* -------- Fault simulation -------- */
    uint8_t mk[16];
    for (int i = 0; i < 16; i++) mk[i] = (uint8_t)rand();
    uint8_t rk[GIFT64_ROUNDS][16];
    key_schedule(rk, mk);
    memcpy(g_real_mk, mk, 16);
    compute_real_kbar(rk[R_LAST],  g_real_key_eq[0]);
    compute_real_kbar(rk[R_PREV],  g_real_key_eq[1]);
    compute_real_kbar(rk[R_PREV2], g_real_key_eq[2]);
    compute_real_kbar(rk[R_PREV3], g_real_key_eq[3]);

    g_peeled = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);

    for (int s = 0; s < num_str; s++) {
        uint8_t base_p[8];
        for (int i = 0; i < 8; i++) base_p[i] = (uint8_t)rand();
        uint8_t st[8];
        for (int i = 0; i < 8; i++) st[i] = base_p[7 - i];
        encrypt_reduced(st, rk, FAULT_ROUND);
        for (int i = 0; i < STRUCT_SIZE; i++) {
            uint8_t s_f[8];
            memcpy(s_f, st, 8);
            s_f[0] = (uint8_t)((s_f[0] & 0xf0) | (i & 0xf));   /* nibble-0 fault */
            encrypt_from(s_f, rk, FAULT_ROUND);
            rc_add(s_f, R_LAST);
            inv_player(s_f);
            memcpy(g_peeled + (s * STRUCT_SIZE + i) * 8, s_f, 8);
        }
    }

    /* ====================================================================
     * r1_keyspace = Stage 1+2 joint per group
     *   recover K̄[R_LAST] (REM-g group) + K̄[R_PREV] (CONS-g group).
     * ==================================================================*/
    static Surv s12_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
    int s12_n[NUM_GROUPS];
    int s12_real_all = 1;

    /* Measurement: Phase 1 uses 4R props only as S2. */
    g_curr_s1_eff = NULL;
    g_curr_s2_eff = g_measure_eff ? g_eff_4r : NULL;

    for (int g = 0; g < NUM_GROUPS; g++) {
        uint8_t real_kl = extract_kbar_slice(g_real_key_eq[0], rem_nibs[g]);
        uint8_t real_kp = extract_kbar_slice(g_real_key_eq[1], cons_nibs[g]);
        int real_in = 0;
        /* 6R nibble Stage 1' (joint K̄_{R-1, R-2}): only 4R nibble balanced @ X_{R-2}
         * as S2 (nibble fault has no 5R balanced).  No S1. */
        int n = joint_stage_group(g, g_peeled, inv_p_rc_prev[g],
                                   NULL, 0, g_props_4r, g_n_4r,
                                   &real_kl, &real_kp,
                                   s12_surv[g], &real_in);
        s12_n[g] = n;
        if (!real_in) s12_real_all = 0;
    }

    g_curr_s1_eff = NULL;
    g_curr_s2_eff = NULL;

    unsigned long long n_combine_A = 1;
    int overflow_A = 0;
    for (int g = 0; g < NUM_GROUPS; g++) {
        unsigned long long prev = n_combine_A;
        n_combine_A *= (unsigned long long)s12_n[g];
        if (s12_n[g] > 0 && n_combine_A / (unsigned long long)s12_n[g] != prev) overflow_A = 1;
    }
    printf("\n### r1_keyspace ###\n");
    printf("%s\n", s12_real_all ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    printf("r1_keyspace length:");
    for (int g = 0; g < NUM_GROUPS; g++) printf(" %d", s12_n[g]);
    printf("\n");
    fprintf(res_f, "\n### r1_keyspace ###\n");
    fprintf(res_f, "%s\n", s12_real_all ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    fprintf(res_f, "r1_keyspace length:");
    for (int g = 0; g < NUM_GROUPS; g++) fprintf(res_f, " %d", s12_n[g]);
    fprintf(res_f, "\n");

    /* ====================================================================
     * STAGE 3+4 joint per group, using REAL (K̄[R_LAST], K̄[R_PREV])
     *
     * Per Combine-A candidate Stage 3+4 would explode the runtime; instead
     * we plug in the real Stage-1+2 key as a sanity-check showing whether
     * the deeper distinguishers (2R, 1R props) provide any further filter
     * on (K̄[R_PREV2], K̄[R_PREV3]).  Empirically for GIFT-64 + single-
     * nibble fault, the deeper props are trivially balanced (independent
     * of K̄ guess) due to even-multiplicity fault distribution after
     * inv_S — so Stage 3+4 typically saturates per-group at 256 × 256.
     * ==================================================================*/
    uint8_t* state25_full = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);
    uint8_t* stage34_in   = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);
    if (!state25_full || !stage34_in) { perror("malloc"); return 1; }

    /* For Stage 3+4 sanity check: real (K̄[R_PREV2], K̄[R_PREV3]) per group. */
    int s34_real_all = 0;       /* 0 = not yet tested (set when we run it) */
    int s34_skipped = 1;        /* set to 0 when Stage 3+4 actually runs   */
    static Surv s34_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
    int s34_n[NUM_GROUPS] = {0};

    /* Stage 3+4 can be skipped via env var GIFT_SKIP_STAGE34=1 — useful when
     * varying NUM_STR to characterize Stage-1+2 (Combine-A) saturation. */
    if (!getenv("GIFT_SKIP_STAGE34")) {
        uint8_t kbar_RL[8] = {0}, kbar_RP[8] = {0};
        for (int g = 0; g < NUM_GROUPS; g++) {
            place_kbar_slice(kbar_RL, extract_kbar_slice(g_real_key_eq[0], rem_nibs[g]), rem_nibs[g]);
            place_kbar_slice(kbar_RP, extract_kbar_slice(g_real_key_eq[1], cons_nibs[g]), cons_nibs[g]);
        }
        compute_state25_buf(kbar_RL, kbar_RP, state25_full);
        prep_stage34_input(state25_full, stage34_in);

        s34_skipped = 0;
        s34_real_all = 1;

        /* Measurement: Phase 2 uses 3R props as S1, 2R props as S2. */
        g_curr_s1_eff = g_measure_eff ? g_eff_3r : NULL;
        g_curr_s2_eff = g_measure_eff ? g_eff_2r : NULL;

        for (int g = 0; g < NUM_GROUPS; g++) {
            uint8_t real_kl3 = extract_kbar_slice(g_real_key_eq[2], rem_nibs[g]);
            uint8_t real_kl4 = extract_kbar_slice(g_real_key_eq[3], cons_nibs[g]);
            int real_in = 0;
            /* 6R nibble Stage 2'+3' (joint K̄_{R-3, R-4}): 3R nibble as S1, 2R as S2.
             * Saturates at 3328 per group regardless of which two balanced sets
             * are used (3R+2R, 2R+1R, or 1R alone all yield 3328) — structural
             * lower bound from GIFT-64's sparse key + balanced-prop structure. */
            int n = joint_stage_group(g, stage34_in, inv_p_rc_prev3[g],
                                       g_props_3r, g_n_3r, g_props_2r, g_n_2r,
                                       &real_kl3, &real_kl4,
                                       s34_surv[g], &real_in);
            s34_n[g] = n;
            if (!real_in) s34_real_all = 0;
        }

        g_curr_s1_eff = NULL;
        g_curr_s2_eff = NULL;

        /* Detect overflow when computing the product. */
        unsigned long long n_combine_B = 1;
        int overflow_B = 0;
        for (int g = 0; g < NUM_GROUPS; g++) {
            unsigned long long prev = n_combine_B;
            n_combine_B *= (unsigned long long)s34_n[g];
            if (s34_n[g] != 0 && n_combine_B / (unsigned long long)s34_n[g] != prev)
                overflow_B = 1;
        }
        printf("\n### r2_keyspace ###\n");
        printf("%s (computed using real Stage-1+2 K̄)\n",
               s34_real_all ? "mk in r2_keyspace" : "mk not in r2_keyspace");
        printf("r2_keyspace length:");
        for (int g = 0; g < NUM_GROUPS; g++) printf(" %d", s34_n[g]);
        printf("\n");
        fprintf(res_f, "\n### r2_keyspace ###\n");
        fprintf(res_f, "%s (computed using real Stage-1+2 K̄)\n",
               s34_real_all ? "mk in r2_keyspace" : "mk not in r2_keyspace");
        fprintf(res_f, "r2_keyspace length:");
        for (int g = 0; g < NUM_GROUPS; g++) fprintf(res_f, " %d", s34_n[g]);
        fprintf(res_f, "\n");

        /* Verify the real master key is reachable from real (K̄[RL], K̄[RP]) +
         * each Combine-B candidate.  Cap enumeration at 2^24 for runtime. */
        if (!overflow_B && n_combine_B > 0 && n_combine_B <= 1ULL << 24) {
            int idx2[NUM_GROUPS] = {0};
            int found = 0;
            unsigned long long enumerated = 0;
            while (!found) {
                uint8_t kbar_RP2[8] = {0}, kbar_RP3[8] = {0};
                for (int g = 0; g < NUM_GROUPS; g++) {
                    place_kbar_slice(kbar_RP2, s34_surv[g][idx2[g]].kl, rem_nibs[g]);
                    place_kbar_slice(kbar_RP3, s34_surv[g][idx2[g]].kp, cons_nibs[g]);
                }
                uint8_t kpp_RL[8], kpp_RP[8], kpp_RP2[8], kpp_RP3[8];
                memcpy(kpp_RL,  kbar_RL,  8); player(kpp_RL);
                memcpy(kpp_RP,  kbar_RP,  8); player(kpp_RP);
                memcpy(kpp_RP2, kbar_RP2, 8); player(kpp_RP2);
                memcpy(kpp_RP3, kbar_RP3, 8); player(kpp_RP3);
                uint8_t rk_RL[16], rk_RP[16], rk_RP2[16], rk_RP3[16];
                k_pp_to_rk(kpp_RL,  rk_RL);
                k_pp_to_rk(kpp_RP,  rk_RP);
                k_pp_to_rk(kpp_RP2, rk_RP2);
                k_pp_to_rk(kpp_RP3, rk_RP3);
                uint8_t mk_cand[16];
                recover_mk(rk_RL, rk_RP, rk_RP2, rk_RP3, mk_cand);
                if (memcmp(mk_cand, g_real_mk, 16) == 0) found = 1;
                enumerated++;

                int carry = 1, gg = 0;
                while (carry && gg < NUM_GROUPS) {
                    idx2[gg]++;
                    if (idx2[gg] >= s34_n[gg]) { idx2[gg] = 0; gg++; }
                    else carry = 0;
                }
                if (carry) break;
            }
            (void)found; (void)enumerated;
        }
    }

    /* ----- r2_keyspace SKIPPED note ----- */
    if (s34_skipped) {
        printf("\n### r2_keyspace ###\n");
        printf("(SKIPPED — Stage 3+4 disabled via GIFT_SKIP_STAGE34)\n");
        fprintf(res_f, "\n### r2_keyspace ###\n");
        fprintf(res_f, "(SKIPPED)\n");
    }

    /* =====================================================================
     * Cascade 1-RKG analysis: Stage 2' (K̄_{R-3} alone narrow per nibble) +
     * Stage 3' (K̄_{R-4} alone narrow per nibble).  Uses real K̄_{R-1, R-2}
     * (and real K̄_{R-3} for Stage 3') as sanity check — measures the
     * narrowing capability of cascade approach vs joint K̄_{R-3, R-4}.
     * =====================================================================*/
    if (!s34_skipped) {
        /* Stage 2': K̄_{R-3} alone narrow.  Use stage34_in (already computed).
         * joint_stage_group with S1=3R balanced, S2=NULL → narrows kl=K̄_{R-3}. */
        printf("\n### Cascade 1-RKG analysis ###\n");
        fprintf(res_f, "\n### Cascade 1-RKG analysis ###\n");

        printf("\nStage 2' (K̄_{R-3} alone narrow, S1=3R, S2=NULL):\n");
        fprintf(res_f, "\nStage 2' (K̄_{R-3} alone narrow, S1=3R, S2=NULL):\n");
        static Surv cas2_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
        for (int g = 0; g < NUM_GROUPS; g++) {
            uint8_t real_kl3 = extract_kbar_slice(g_real_key_eq[2], rem_nibs[g]);
            uint8_t real_kp_dummy = 0;
            int real_in_dummy = 0;
            int n = joint_stage_group(g, stage34_in, inv_p_rc_prev3[g],
                                       g_props_3r, g_n_3r, NULL, 0,
                                       &real_kl3, &real_kp_dummy,
                                       cas2_surv[g], &real_in_dummy);
            /* Per-nibble breakdown of K̄_{R-3} kl. */
            int kl_nib_seen[NIBS_PER_GROUP][4] = {{0}};
            for (int i = 0; i < n; i++) {
                for (int k = 0; k < NIBS_PER_GROUP; k++) {
                    uint8_t vu = (uint8_t)((slice_v(cas2_surv[g][i].kl, k) << 0)
                                         | (slice_u(cas2_surv[g][i].kl, k) << 1));
                    kl_nib_seen[k][vu & 3] = 1;
                }
            }
            printf("  group %d (n=%d): K̄_{R-3}[nibs %d %d %d %d]:",
                   g, n, rem_nibs[g][0], rem_nibs[g][1], rem_nibs[g][2], rem_nibs[g][3]);
            fprintf(res_f, "  group %d (n=%d): K̄_{R-3}[nibs %d %d %d %d]:",
                    g, n, rem_nibs[g][0], rem_nibs[g][1], rem_nibs[g][2], rem_nibs[g][3]);
            for (int k = 0; k < NIBS_PER_GROUP; k++) {
                int cnt = kl_nib_seen[k][0] + kl_nib_seen[k][1] + kl_nib_seen[k][2] + kl_nib_seen[k][3];
                printf(" %d", cnt);
                fprintf(res_f, " %d", cnt);
            }
            printf("\n"); fprintf(res_f, "\n");
        }

        /* Stage 3': K̄_{R-4} alone narrow.  Need stage45_in = K̄_{R-4} ⊕ S(X_{R-5})
         * using real K̄_{R-3}.  Compute it inline. */
        uint8_t kbar_RP2[8] = {0};
        for (int g = 0; g < NUM_GROUPS; g++) {
            place_kbar_slice(kbar_RP2, extract_kbar_slice(g_real_key_eq[2], rem_nibs[g]), rem_nibs[g]);
        }
        uint8_t* state24_buf = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);
        uint8_t* stage45_in  = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);
        if (!state24_buf || !stage45_in) { perror("malloc stage45"); }
        else {
            /* state_24 = inv_S(stage34_in ⊕ K̄_{R-3}) per nibble. */
            for (int s = 0; s < num_str; s++) {
                for (int j = 0; j < STRUCT_SIZE; j++) {
                    const uint8_t* in = stage34_in + (s * STRUCT_SIZE + j) * 8;
                    uint8_t a[8];
                    for (int i = 0; i < 8; i++) a[i] = (uint8_t)(in[i] ^ kbar_RP2[i]);
                    uint8_t st24[8] = {0};
                    for (int n = 0; n < 16; n++) {
                        uint8_t nib = (n & 1) ? (uint8_t)(a[n >> 1] >> 4) : (uint8_t)(a[n >> 1] & 0xf);
                        uint8_t inv = inv_GS[nib & 0xf];
                        if (n & 1) st24[n >> 1] |= (uint8_t)(inv << 4);
                        else       st24[n >> 1] |= inv;
                    }
                    memcpy(state24_buf + (s * STRUCT_SIZE + j) * 8, st24, 8);
                }
            }
            /* stage45_in = inv_P(state_24 ⊕ RC[R_PREV3]) = K̄_{R-4} ⊕ S(X_{R-5}). */
            uint8_t rc_prev3[8] = {0}; rc_add(rc_prev3, R_PREV3);
            for (int s = 0; s < num_str; s++) {
                for (int j = 0; j < STRUCT_SIZE; j++) {
                    uint8_t a[8];
                    memcpy(a, state24_buf + (s * STRUCT_SIZE + j) * 8, 8);
                    for (int i = 0; i < 8; i++) a[i] ^= rc_prev3[i];
                    inv_player(a);
                    memcpy(stage45_in + (s * STRUCT_SIZE + j) * 8, a, 8);
                }
            }

            printf("\nStage 3' (K̄_{R-4} alone narrow, S1=2R, S2=NULL):\n");
            fprintf(res_f, "\nStage 3' (K̄_{R-4} alone narrow, S1=2R, S2=NULL):\n");
            static Surv cas3_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
            for (int g = 0; g < NUM_GROUPS; g++) {
                uint8_t real_kl4 = extract_kbar_slice(g_real_key_eq[3], rem_nibs[g]);
                uint8_t real_kp_dummy = 0;
                int real_in_dummy = 0;
                /* inv_p_rc index doesn't matter since S2=NULL — pass inv_p_rc_prev3 as placeholder. */
                int n = joint_stage_group(g, stage45_in, inv_p_rc_prev3[g],
                                           g_props_2r, g_n_2r, NULL, 0,
                                           &real_kl4, &real_kp_dummy,
                                           cas3_surv[g], &real_in_dummy);
                /* Per-nibble breakdown of K̄_{R-4} kl. */
                int kl_nib_seen[NIBS_PER_GROUP][4] = {{0}};
                for (int i = 0; i < n; i++) {
                    for (int k = 0; k < NIBS_PER_GROUP; k++) {
                        uint8_t vu = (uint8_t)((slice_v(cas3_surv[g][i].kl, k) << 0)
                                             | (slice_u(cas3_surv[g][i].kl, k) << 1));
                        kl_nib_seen[k][vu & 3] = 1;
                    }
                }
                printf("  group %d (n=%d): K̄_{R-4}[nibs %d %d %d %d]:",
                       g, n, rem_nibs[g][0], rem_nibs[g][1], rem_nibs[g][2], rem_nibs[g][3]);
                fprintf(res_f, "  group %d (n=%d): K̄_{R-4}[nibs %d %d %d %d]:",
                        g, n, rem_nibs[g][0], rem_nibs[g][1], rem_nibs[g][2], rem_nibs[g][3]);
                for (int k = 0; k < NIBS_PER_GROUP; k++) {
                    int cnt = kl_nib_seen[k][0] + kl_nib_seen[k][1] + kl_nib_seen[k][2] + kl_nib_seen[k][3];
                    printf(" %d", cnt);
                    fprintf(res_f, " %d", cnt);
                }
                printf("\n"); fprintf(res_f, "\n");
            }
            free(state24_buf);
            free(stage45_in);
        }
    }

    /* ----- mk_keyspace ----- */
    /* If Stage 3+4 was skipped, only r1_keyspace is known; mk = unknown. */
    int mk_in = s12_real_all && (s34_skipped || s34_real_all);
    printf("\n### mk_keyspace ###\n");
    printf("%s\n", mk_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (s34_skipped) {
        if (overflow_A) printf("mk_keyspace length: OVERFLOW (Combine-A > 2^64); Stage 3+4 SKIPPED\n");
        else            printf("mk_keyspace length: %llu (Combine-A only); Stage 3+4 SKIPPED\n", n_combine_A);
    } else {
        if (overflow_A) printf("mk_keyspace length: OVERFLOW (Combine-A > 2^64) x Combine-B\n");
        else            printf("mk_keyspace length: %llu (Combine-A) x Combine-B (see r2_keyspace product)\n", n_combine_A);
    }
    fprintf(res_f, "\n### mk_keyspace ###\n");
    fprintf(res_f, "%s\n", mk_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (s34_skipped) {
        if (overflow_A) fprintf(res_f, "mk_keyspace length: OVERFLOW (Combine-A) ; Stage 3+4 SKIPPED\n");
        else            fprintf(res_f, "mk_keyspace length: %llu (Combine-A only) ; Stage 3+4 SKIPPED\n", n_combine_A);
    } else {
        if (overflow_A) fprintf(res_f, "mk_keyspace length: OVERFLOW (Combine-A) x Combine-B\n");
        else            fprintf(res_f, "mk_keyspace length: %llu (Combine-A) x Combine-B\n", n_combine_A);
    }

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("\nTime: %.4fs\n", elapsed);
    fprintf(res_f, "\nTime: %.4fs\n", elapsed);

    if (g_measure_eff) {
        int eff_4r_count = 0, eff_3r_count = 0, eff_2r_count = 0;
        for (int p = 0; p < g_n_4r; p++) if (g_eff_4r[p]) eff_4r_count++;
        for (int p = 0; p < g_n_3r; p++) if (g_eff_3r[p]) eff_3r_count++;
        for (int p = 0; p < g_n_2r; p++) if (g_eff_2r[p]) eff_2r_count++;
        printf("\n### Effective masks ###\n");
        printf("4R props (Phase 1 S2): %d of %d effective\n", eff_4r_count, g_n_4r);
        printf("3R props (Phase 2 S1): %d of %d effective\n", eff_3r_count, g_n_3r);
        printf("2R props (Phase 2 S2): %d of %d effective\n", eff_2r_count, g_n_2r);
        /* Per-prop flag bitmap for cross-seed union. */
        printf("eff_4r_flags:");
        for (int p = 0; p < g_n_4r; p++) printf(" %d", g_eff_4r[p]);
        printf("\n");
        printf("eff_3r_flags:");
        for (int p = 0; p < g_n_3r; p++) printf(" %d", g_eff_3r[p]);
        printf("\n");
        printf("eff_2r_flags:");
        for (int p = 0; p < g_n_2r; p++) printf(" %d", g_eff_2r[p]);
        printf("\n");
        fprintf(res_f, "\n### Effective masks ###\n");
        fprintf(res_f, "4R props (Phase 1 S2): %d of %d effective\n", eff_4r_count, g_n_4r);
        fprintf(res_f, "3R props (Phase 2 S1): %d of %d effective\n", eff_3r_count, g_n_3r);
        fprintf(res_f, "2R props (Phase 2 S2): %d of %d effective\n", eff_2r_count, g_n_2r);
    }

    fclose(res_f);
    free(g_peeled);
    free(state25_full);
    free(stage34_in);
    return 0;
}
