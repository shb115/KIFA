/*
 * GIFT-128 7-round key-recovery attack — 2-ROUND JOINT KEY GUESS, NIBBLE FAULT.
 *
 * Nibble-fault counterpart of the byte-fault FP=8 attack in
 * 8round_attack_kifa_byte_fault.  Under the nibble fault model the kernel miner's
 * longest balanced mask is 5R; at FP=6 the 5R mask lives at X_{R-1}
 * (1-round peel; 1-round key guess of K̄_{R-1}).  Here we extend to FP=7
 * by applying the SAME 5R mask at X_{R-2} = state_38 (2-round peel;
 * 2-round joint key guess of (K̄_{R-1}, K̄_{R-2})).  Stage 2 then verifies
 * each surviving master-key candidate via 4R balanced masks at
 * X_{R-3} = state_37, peeling 3 rounds with K̄_{R-3} derived from the key
 * schedule.
 *
 * All 5R nibble masks are weight-1 (no cross-group weight-≥2 props), so
 * the cross-group filter below (carried over from the byte-fault
 * attack, whose 6R set has 2 weight-2 cross-group props) is inert here: it
 * builds the full g1*g3*g7 product, capped at MAX_JOINT_TRIPLES (binds only
 * at ns=1, where Nmk is astronomically large anyway); per-group
 * filtering plus Stage 2 already drives the master-key candidate space
 * to a small set.
 *
 * Setup:
 *   ATTACK_ROUNDS = 7
 *   Fault model   = nibble at N^33 (4-bit fault, 16 ciphertexts/structure)
 *   Stage 1 props = 5R balance applied at X_{R-2} = state_38
 *   Stage 2 props = 4R balance verified at X_{R-3} = state_37
 *
 * CLI:  kifa_nibble_fault [num_str [seed]]
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * GIFT-128 cipher primitives
 * =======================================================================*/
#define GIFT128_ROUNDS 40

static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};
static uint8_t inv_GS[16];

static const uint8_t RC_[48] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A,0x34,0x29,0x12,0x24,0x08,0x11,0x22,0x04
};

static uint8_t P128[128];

static int perm128(int i) {
    return 4 * (i / 16) + 32 * ((3 * ((i % 16) / 4) + (i % 4)) % 4) + (i % 4);
}
static void gift128_init(void) {
    for (int i = 0; i < 16; i++) inv_GS[GS[i]] = (uint8_t)i;
    for (int i = 0; i < 128; i++) P128[i] = (uint8_t)perm128(i);
}

static void slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++)
        s[i] = (uint8_t)(GS[s[i] & 0xf] | (GS[(s[i] >> 4) & 0xf] << 4));
}
static void player(uint8_t s[16]) {
    uint8_t t[16] = {0};
    for (int i = 0; i < 128; i++) {
        uint8_t bit = (uint8_t)((s[i >> 3] >> (i & 7)) & 1);
        int pi = P128[i];
        t[pi >> 3] |= (uint8_t)(bit << (pi & 7));
    }
    memcpy(s, t, 16);
}
static void inv_player(uint8_t s[16]) {
    uint8_t t[16] = {0};
    for (int i = 0; i < 128; i++) {
        int src = P128[i];
        uint8_t bit = (uint8_t)((s[src >> 3] >> (src & 7)) & 1);
        t[i >> 3] |= (uint8_t)(bit << (i & 7));
    }
    memcpy(s, t, 16);
}
static void rc_add(uint8_t s[16], int r) {
    uint8_t c = RC_[r];
    s[15] ^= 0x80;
    s[2]  ^= (uint8_t)((c >> 5) & 1) << 7;
    s[2]  ^= (uint8_t)((c >> 4) & 1) << 3;
    s[1]  ^= (uint8_t)((c >> 3) & 1) << 7;
    s[1]  ^= (uint8_t)((c >> 2) & 1) << 3;
    s[0]  ^= (uint8_t)((c >> 1) & 1) << 7;
    s[0]  ^= (uint8_t)((c     ) & 1) << 3;
}
static uint16_t rotr16(uint16_t w, int n) { n &= 15; return (uint16_t)((w >> n) | (w << (16 - n))); }
static uint16_t rotl16(uint16_t w, int n) { n &= 15; return (uint16_t)((w << n) | (w >> (16 - n))); }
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
static void key_schedule(uint8_t rk[40][16], const uint8_t* mk) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int r = 1; r < GIFT128_ROUNDS; r++) {
        memcpy(rk[r], rk[r-1], 16);
        update_key(rk[r]);
    }
}
static void key_add(uint8_t s[16], const uint8_t K[16]) {
    for (int i = 0; i < 32; i++) {
        uint8_t v = (uint8_t)((K[i >> 3] >> (i & 7)) & 1);
        uint8_t u = (uint8_t)((K[8 + (i >> 3)] >> (i & 7)) & 1);
        int pv = 4 * i + 1, pu = 4 * i + 2;
        s[pv >> 3] ^= (uint8_t)(v << (pv & 7));
        s[pu >> 3] ^= (uint8_t)(u << (pu & 7));
    }
}
static void gift_round(uint8_t s[16], const uint8_t K[16], int r) {
    slayer(s); player(s); key_add(s, K); rc_add(s, r);
}
static void encrypt_reduced(uint8_t s[16], uint8_t rk[40][16], int N) {
    if (N > GIFT128_ROUNDS) N = GIFT128_ROUNDS;
    for (int r = 0; r < N; r++) gift_round(s, rk[r], r);
}
static void encrypt_from(uint8_t s[16], uint8_t rk[40][16], int start) {
    for (int r = start; r < GIFT128_ROUNDS; r++) gift_round(s, rk[r], r);
}

/* =========================================================================
 * Attack parameters
 * =======================================================================*/
#define ATTACK_ROUNDS   7
#define FAULT_BITS      4
#define STRUCT_SIZE     (1 << FAULT_BITS)
#define FAULT_ROUND     (GIFT128_ROUNDS - ATTACK_ROUNDS)  /* = 33 */
#define R_LAST          (GIFT128_ROUNDS - 1)              /* = 39 */
#define R_PREV          (R_LAST - 1)                      /* = 38 */
/* 5R nibble balanced masks are reused — round-position-invariant. */
#define DEFAULT_PROP_S1 "../../kifa_property/5r_nibble_fault/properties_5r_nibble_fault.txt"
/* 4R nibble balanced masks at X_{R-3}; used for Stage 2 verification via
 * mk-driven key schedule (mk_cand → K̄_{R-3} → 3-round peel). */
#define DEFAULT_PROP_S2 "../../kifa_property/5r_nibble_fault/properties_4r_nibble_fault.txt"

/* =========================================================================
 * Property loader
 * =======================================================================*/
#define MAX_PROPS 256
typedef struct { int support[32]; int size; } Prop;

/* g_props_6r and g_props_5r names are kept for code consistency with the
 * byte-fault version; here they hold 5R and 4R nibble balanced masks
 * respectively. */
static Prop g_props_6r[MAX_PROPS]; static int g_n_6r = 0;   /* 5R nibble (Stage 1) */
static Prop g_props_5r[MAX_PROPS]; static int g_n_5r = 0;   /* 4R nibble (Stage 2) */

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
        while (t && arr[n].size < 32) {
            arr[n].support[arr[n].size++] = atoi(t);
            t = strtok(NULL, ", ]\n");
        }
        n++;
    }
    fclose(f);
    return n;
}

/* =========================================================================
 * Group geometry helpers (same as 7R attack)
 *
 * Per group g ∈ 0..7:
 *   rem_nibs[g][0..3]  = K̄[R_LAST] group nibbles  (pre-P REM-g of state_39)
 *   cons_nibs[g][0..3] = K̄[R_PREV] group nibbles  (pre-P CONS-g of state_38)
 * =======================================================================*/
static int rem_nibs[8][4];
static int cons_nibs[8][4];
static int inv_p_src[8][16];
static uint8_t inv_p_rc[8][16];

static void init_groups(void) {
    for (int g = 0; g < 8; g++) {
        for (int k = 0; k < 4; k++) rem_nibs[g][k]  = g + 8 * k;
        for (int k = 0; k < 4; k++) cons_nibs[g][k] = 4 * g + k;
    }
    /* Build RC[R_PREV] as a 128-bit constant for fast lookup. */
    uint8_t rc_prev[16] = {0};
    rc_add(rc_prev, R_PREV);
    for (int g = 0; g < 8; g++) {
        for (int i = 0; i < 16; i++) {
            int src = P128[16 * g + i];
            inv_p_src[g][i] = src;
            inv_p_rc[g][i]  = (uint8_t)((rc_prev[src >> 3] >> (src & 7)) & 1);
        }
    }
}

/* Read pre-P nibble n from a 16-byte state. */
static inline uint8_t read_nib(const uint8_t* state, int n) {
    return (n & 1) ? (uint8_t)(state[n >> 1] >> 4) : (uint8_t)(state[n >> 1] & 0xf);
}

/* Apply equivalent-K̄ XOR (V̄, Ū) at bit positions 1, 2 of a nibble. */
static inline uint8_t apply_kbar_nib(uint8_t nib, uint8_t v_bar, uint8_t u_bar) {
    return (uint8_t)(nib ^ ((v_bar & 1) << 1) ^ ((u_bar & 1) << 2));
}

/* Extract (V̄, Ū) for group slot k (k ∈ 0..3) from an 8-bit slice. */
static inline uint8_t slice_v(uint8_t slice, int k) { return (uint8_t)((slice >> (2 * k    )) & 1); }
static inline uint8_t slice_u(uint8_t slice, int k) { return (uint8_t)((slice >> (2 * k + 1)) & 1); }

/* =========================================================================
 * Attack state
 * =======================================================================*/
static int      g_num_str;
static uint8_t* g_peeled;            /* [num_str * STRUCT_SIZE * 16] */
static uint8_t  g_real_key_eq_last[16];
static uint8_t  g_real_key_eq_prev[16];
static uint8_t  g_real_mk[16];

/* Compute K̄ = inv_P(K) for sanity-checks and master-key reconstruction. */
static void compute_real_kbar(const uint8_t rk_round[16], uint8_t out[16]) {
    uint8_t k_pp[16] = {0};
    for (int n = 0; n < 32; n++) {
        uint8_t v = (uint8_t)((rk_round[n >> 3] >> (n & 7)) & 1);
        uint8_t u = (uint8_t)((rk_round[8 + (n >> 3)] >> (n & 7)) & 1);
        int pv = 4 * n + 1, pu = 4 * n + 2;
        k_pp[pv >> 3] |= (uint8_t)(v << (pv & 7));
        k_pp[pu >> 3] |= (uint8_t)(u << (pu & 7));
    }
    inv_player(k_pp);
    memcpy(out, k_pp, 16);
}

/* Extract real K̄ slice for a given group (4 nibbles). */
static uint8_t extract_kbar_slice(const uint8_t kbar[16], const int nibs[4]) {
    uint8_t slice = 0;
    for (int k = 0; k < 4; k++) {
        int n = nibs[k];
        int bv = 4 * n + 1, bu = 4 * n + 2;
        uint8_t v = (uint8_t)((kbar[bv >> 3] >> (bv & 7)) & 1);
        uint8_t u = (uint8_t)((kbar[bu >> 3] >> (bu & 7)) & 1);
        slice |= (uint8_t)(v << (2 * k    ));
        slice |= (uint8_t)(u << (2 * k + 1));
    }
    return slice;
}

/* =========================================================================
 * Per-group 2-round joint key search
 *
 * For each group g, enumerate all 256 kl candidates (K̄_{R_LAST} group slice).
 * For each kl, compute X_{R_LAST} group slice (4 nibbles) for all faults,
 * then peel one more round to X_{R_PREV} per cons_nibs[g][k] nibble while
 * narrowing kp (K̄_{R_PREV} group slice) per-nibble using weight-1 5R props
 * at that nibble.  Combine surviving per-nibble kp into joint kp candidates.
 *
 * Weight-≥2 props {24,57},{25,120} (byte-fault 6R set only; absent from the 5R nibble set) span multiple QR
 * groups and are not exploitable by per-group filtering alone — they would
 * require a 4-round-key cross-group joint guess (32 K̄ bits).  We omit them
 * here.
 * =======================================================================*/
/* (helper props_in_group removed — not used in this 7R variant) */

typedef struct { uint8_t kl, kp; } Surv;
#define MAX_SURV_PER_GROUP 65536
static Surv g_surv[8][MAX_SURV_PER_GROUP];
static int  g_n_surv[8];

static int stage_2rkg_group(int g, int* p_real_in) {
    /* Identify weight-1 5R props per cons_nibs[g][k] nibble. */
    int props_at_nib[4][MAX_PROPS];
    int n_props_at_nib[4] = {0, 0, 0, 0};
    for (int k = 0; k < 4; k++) {
        int n_b = cons_nibs[g][k];
        for (int p = 0; p < g_n_6r; p++) {
            if (g_props_6r[p].size != 1) continue;
            if (g_props_6r[p].support[0] / 4 != n_b) continue;
            props_at_nib[k][n_props_at_nib[k]++] = p;
        }
    }

    uint8_t real_kl = extract_kbar_slice(g_real_key_eq_last, rem_nibs[g]);
    uint8_t real_kp = extract_kbar_slice(g_real_key_eq_prev, cons_nibs[g]);

    int real_in = 0, n_surv = 0;

    /* Working buffer for X_{R_LAST} = state_39 group slice (4 nibbles). */
    uint8_t* s39_nib = (uint8_t*)malloc((size_t)g_num_str * STRUCT_SIZE * 4);
    if (!s39_nib) { perror("malloc s39_nib"); exit(1); }

    for (int kl = 0; kl < 256; kl++) {
        /* Compute X_{R_LAST} = state_39 at REM-g group nibbles for all faults. */
        for (int s = 0; s < g_num_str; s++) {
            for (int j = 0; j < STRUCT_SIZE; j++) {
                const uint8_t* row = g_peeled + (s * STRUCT_SIZE + j) * 16;
                for (int k = 0; k < 4; k++) {
                    int n   = rem_nibs[g][k];
                    uint8_t pn = read_nib(row, n);
                    uint8_t v  = slice_v((uint8_t)kl, k);
                    uint8_t u  = slice_u((uint8_t)kl, k);
                    s39_nib[(s * STRUCT_SIZE + j) * 4 + k] =
                        inv_GS[apply_kbar_nib(pn, v, u) & 0xf];
                }
            }
        }

        /* Per-nibble narrowing of kp (K̄_{R_PREV} slice) using weight-1 5R props.
         * Each cons_nibs[g][k] nibble of X_{R_PREV} = state_38 depends on
         * 4 bits of state_39 drawn from rem_nibs[g] (already computed in
         * s39_nib) plus the 2 K̄ bits at cons_nibs[g][k] (V̄, Ū). */
        uint8_t kp_nib_surv[4][4];
        int kp_nib_n[4] = {0, 0, 0, 0};

        for (int k = 0; k < 4; k++) {
            for (uint8_t vu = 0; vu < 4; vu++) {
                uint8_t v = vu & 1;
                uint8_t u = (vu >> 1) & 1;
                int pass = 1;
                for (int p_idx = 0; p_idx < n_props_at_nib[k] && pass; p_idx++) {
                    const Prop* prop = &g_props_6r[props_at_nib[k][p_idx]];
                    int bit_in_nib = prop->support[0] & 3;
                    for (int s = 0; s < g_num_str && pass; s++) {
                        uint8_t sum = 0;
                        for (int j = 0; j < STRUCT_SIZE; j++) {
                            /* Reconstruct X_{R_PREV} pre-S nibble at cons_nibs[g][k]:
                             * gather 4 bits from s39_nib via inv_P, XOR RC, XOR (V̄,Ū). */
                            uint8_t pre_nib = 0;
                            for (int r = 0; r < 4; r++) {
                                int local_bit = 4 * k + r;
                                int src = inv_p_src[g][local_bit];
                                int src_nib = src / 4;
                                int src_bit = src & 3;
                                int kk = -1;
                                for (int t = 0; t < 4; t++)
                                    if (rem_nibs[g][t] == src_nib) { kk = t; break; }
                                uint8_t bit = (uint8_t)((s39_nib[(s * STRUCT_SIZE + j) * 4 + kk] >> src_bit) & 1);
                                bit ^= inv_p_rc[g][local_bit];
                                pre_nib |= (uint8_t)(bit << r);
                            }
                            pre_nib = apply_kbar_nib(pre_nib, v, u);
                            uint8_t state38 = inv_GS[pre_nib & 0xf];
                            sum ^= (uint8_t)((state38 >> bit_in_nib) & 1);
                        }
                        if (sum != 0) pass = 0;
                    }
                }
                if (pass) {
                    kp_nib_surv[k][kp_nib_n[k]++] = vu;
                }
            }
            /* If no weight-1 prop at this nibble, all 4 candidates pass. */
            if (n_props_at_nib[k] == 0) {
                kp_nib_n[k] = 4;
                for (int x = 0; x < 4; x++) kp_nib_surv[k][x] = (uint8_t)x;
            }
        }

        /* Combine per-nibble kp survivors into joint kp candidates. */
        int kp_total = kp_nib_n[0] * kp_nib_n[1] * kp_nib_n[2] * kp_nib_n[3];
        for (int kp_combo = 0; kp_combo < kp_total; kp_combo++) {
            uint8_t kp = 0;
            int idx = kp_combo;
            for (int k = 0; k < 4; k++) {
                int ns = kp_nib_n[k];
                uint8_t vu = kp_nib_surv[k][idx % ns];
                kp |= (uint8_t)((vu & 1) << (2 * k));
                kp |= (uint8_t)(((vu >> 1) & 1) << (2 * k + 1));
                idx /= ns;
            }
            if (n_surv < MAX_SURV_PER_GROUP) {
                g_surv[g][n_surv].kl = (uint8_t)kl;
                g_surv[g][n_surv].kp = kp;
                n_surv++;
            }
            if ((uint8_t)kl == real_kl && kp == real_kp) real_in = 1;
        }
    }
    *p_real_in = real_in;
    free(s39_nib);
    return n_surv;
}

/* =========================================================================
 * Cross-group filter using weight-≥2 props (byte-fault carryover)
 *
 * Some weight-2 props (byte-fault 6R set) span two QR groups (their support bits live at
 * cons_nibs[g_a] and cons_nibs[g_b] with g_a ≠ g_b).  Per-group filtering
 * cannot exploit them.  Here we compute, for each surv (kl, kp) at the
 * relevant group, the per-fault-structure XOR sum of the support bit, and
 * use the cross-group equation
 *     (∑_j X_{R-2}[sup_a]@j) ⊕ (∑_j X_{R-2}[sup_b]@j) = 0  for all s
 * to filter joint pairs.
 *
 * For GIFT-128 the 2 weight-2 cross-group props below live only in the byte-fault 6R
 * file, and both share group 1:
 *     Prop A: support=[24, 57]  → groups (1, 3)
 *     Prop B: support=[25, 120] → groups (1, 7)
 * We therefore build joint (g1, g3, g7) triples — group 1's surv index
 * must be consistent under both props — and the master-key enumerator
 * iterates over these triples × the independent groups (0, 2, 4, 5, 6).
 * =======================================================================*/

/* Compute per-fault-structure XOR sum of X_{R-2}[support_bit] for one
 * (kl, kp) candidate at group g.  Output: sums[NS_MAX]. */
#define NS_MAX 256
static void compute_surv_bit_sums(int g, uint8_t kl, uint8_t kp, int support_bit,
                                  uint8_t* sums) {
    int target_nib = support_bit / 4;
    int target_bit = support_bit & 3;
    int k_slot = -1;
    for (int k = 0; k < 4; k++) if (cons_nibs[g][k] == target_nib) { k_slot = k; break; }
    if (k_slot < 0) {
        for (int s = 0; s < g_num_str; s++) sums[s] = 0;
        return;
    }
    uint8_t kp_nib_v = slice_v(kp, k_slot);
    uint8_t kp_nib_u = slice_u(kp, k_slot);

    for (int s = 0; s < g_num_str; s++) {
        uint8_t sum = 0;
        for (int j = 0; j < STRUCT_SIZE; j++) {
            const uint8_t* row = g_peeled + (s * STRUCT_SIZE + j) * 16;
            uint8_t s39_nib[4];
            for (int k = 0; k < 4; k++) {
                int n = rem_nibs[g][k];
                uint8_t pn = read_nib(row, n);
                uint8_t v = slice_v(kl, k);
                uint8_t u = slice_u(kl, k);
                s39_nib[k] = inv_GS[apply_kbar_nib(pn, v, u) & 0xf];
            }
            uint8_t pre_nib = 0;
            for (int r = 0; r < 4; r++) {
                int local_bit = 4 * k_slot + r;
                int src = inv_p_src[g][local_bit];
                int src_nib = src / 4;
                int src_bit = src & 3;
                int kk = -1;
                for (int t = 0; t < 4; t++) if (rem_nibs[g][t] == src_nib) { kk = t; break; }
                uint8_t bit = (uint8_t)((s39_nib[kk] >> src_bit) & 1);
                bit ^= inv_p_rc[g][local_bit];
                pre_nib |= (uint8_t)(bit << r);
            }
            pre_nib = apply_kbar_nib(pre_nib, kp_nib_v, kp_nib_u);
            uint8_t state38 = inv_GS[pre_nib & 0xf];
            sum ^= (uint8_t)((state38 >> target_bit) & 1);
        }
        sums[s] = sum;
    }
}

/* Joint (g1, g3, g7) triples surviving the cross-group filter. */
typedef struct { int idx_g1, idx_g3, idx_g7; } JointTriple;
#define MAX_JOINT_TRIPLES 65536
static JointTriple g_joint_triples[MAX_JOINT_TRIPLES];
static int         g_n_joint_triples = 0;
static int         g_joint_real_in   = 0;

/* Returns number of surviving (g1, g3, g7) triples; populates g_joint_triples.
 * Updates g_joint_real_in to whether the real-key triple is in the result. */
static int cross_group_filter_gift128(void) {
    /* Identify weight-2 props spanning (g1,g3) and (g1,g7). */
    int prop_13 = -1, prop_17 = -1;
    int sup13_g1 = 0, sup13_g3 = 0, sup17_g1 = 0, sup17_g7 = 0;
    for (int p = 0; p < g_n_6r; p++) {
        if (g_props_6r[p].size != 2) continue;
        int sup0 = g_props_6r[p].support[0];
        int sup1 = g_props_6r[p].support[1];
        int n0 = sup0 / 4, n1 = sup1 / 4;
        int gA = n0 / 4, gB = n1 / 4;
        if ((gA == 1 && gB == 3) || (gA == 3 && gB == 1)) {
            prop_13 = p;
            if (gA == 1) { sup13_g1 = sup0; sup13_g3 = sup1; }
            else         { sup13_g1 = sup1; sup13_g3 = sup0; }
        } else if ((gA == 1 && gB == 7) || (gA == 7 && gB == 1)) {
            prop_17 = p;
            if (gA == 1) { sup17_g1 = sup0; sup17_g7 = sup1; }
            else         { sup17_g1 = sup1; sup17_g7 = sup0; }
        }
    }

    int n1 = g_n_surv[1], n3 = g_n_surv[3], n7 = g_n_surv[7];
    uint8_t real_kl_g1 = extract_kbar_slice(g_real_key_eq_last, rem_nibs[1]);
    uint8_t real_kp_g1 = extract_kbar_slice(g_real_key_eq_prev, cons_nibs[1]);
    uint8_t real_kl_g3 = extract_kbar_slice(g_real_key_eq_last, rem_nibs[3]);
    uint8_t real_kp_g3 = extract_kbar_slice(g_real_key_eq_prev, cons_nibs[3]);
    uint8_t real_kl_g7 = extract_kbar_slice(g_real_key_eq_last, rem_nibs[7]);
    uint8_t real_kp_g7 = extract_kbar_slice(g_real_key_eq_prev, cons_nibs[7]);
    int real_i1 = -1, real_i3 = -1, real_i7 = -1;
    for (int i = 0; i < n1; i++) if (g_surv[1][i].kl == real_kl_g1 && g_surv[1][i].kp == real_kp_g1) { real_i1 = i; break; }
    for (int i = 0; i < n3; i++) if (g_surv[3][i].kl == real_kl_g3 && g_surv[3][i].kp == real_kp_g3) { real_i3 = i; break; }
    for (int i = 0; i < n7; i++) if (g_surv[7][i].kl == real_kl_g7 && g_surv[7][i].kp == real_kp_g7) { real_i7 = i; break; }

    /* Allocate per-surv per-NS bit-sum tables. */
    uint8_t* sums_g1_a = NULL;
    uint8_t* sums_g1_b = NULL;
    uint8_t* sums_g3   = NULL;
    uint8_t* sums_g7   = NULL;
    if (prop_13 >= 0) {
        sums_g1_a = (uint8_t*)malloc((size_t)n1 * NS_MAX);
        sums_g3   = (uint8_t*)malloc((size_t)n3 * NS_MAX);
        for (int i = 0; i < n1; i++) compute_surv_bit_sums(1, g_surv[1][i].kl, g_surv[1][i].kp, sup13_g1, sums_g1_a + i * NS_MAX);
        for (int i = 0; i < n3; i++) compute_surv_bit_sums(3, g_surv[3][i].kl, g_surv[3][i].kp, sup13_g3, sums_g3   + i * NS_MAX);
    }
    if (prop_17 >= 0) {
        sums_g1_b = (uint8_t*)malloc((size_t)n1 * NS_MAX);
        sums_g7   = (uint8_t*)malloc((size_t)n7 * NS_MAX);
        for (int i = 0; i < n1; i++) compute_surv_bit_sums(1, g_surv[1][i].kl, g_surv[1][i].kp, sup17_g1, sums_g1_b + i * NS_MAX);
        for (int i = 0; i < n7; i++) compute_surv_bit_sums(7, g_surv[7][i].kl, g_surv[7][i].kp, sup17_g7, sums_g7   + i * NS_MAX);
    }

    /* Build pair masks: pair13[i*n3+j] = 1 iff (g1=i, g3=j) survives prop A. */
    uint8_t* pair13 = NULL;
    uint8_t* pair17 = NULL;
    if (prop_13 >= 0) {
        pair13 = (uint8_t*)calloc((size_t)n1 * n3, 1);
        for (int i = 0; i < n1; i++) for (int j = 0; j < n3; j++) {
            int ok = 1;
            for (int s = 0; s < g_num_str && ok; s++)
                if ((sums_g1_a[i * NS_MAX + s] ^ sums_g3[j * NS_MAX + s]) & 1) ok = 0;
            if (ok) pair13[i * n3 + j] = 1;
        }
    }
    if (prop_17 >= 0) {
        pair17 = (uint8_t*)calloc((size_t)n1 * n7, 1);
        for (int i = 0; i < n1; i++) for (int k = 0; k < n7; k++) {
            int ok = 1;
            for (int s = 0; s < g_num_str && ok; s++)
                if ((sums_g1_b[i * NS_MAX + s] ^ sums_g7[k * NS_MAX + s]) & 1) ok = 0;
            if (ok) pair17[i * n7 + k] = 1;
        }
    }

    /* Build joint triples. */
    g_n_joint_triples = 0;
    g_joint_real_in   = 0;
    for (int i = 0; i < n1; i++) {
        for (int j = 0; j < n3; j++) {
            if (prop_13 >= 0 && !pair13[i * n3 + j]) continue;
            for (int k = 0; k < n7; k++) {
                if (prop_17 >= 0 && !pair17[i * n7 + k]) continue;
                if (g_n_joint_triples < MAX_JOINT_TRIPLES) {
                    g_joint_triples[g_n_joint_triples].idx_g1 = i;
                    g_joint_triples[g_n_joint_triples].idx_g3 = j;
                    g_joint_triples[g_n_joint_triples].idx_g7 = k;
                    g_n_joint_triples++;
                }
                if (i == real_i1 && j == real_i3 && k == real_i7) g_joint_real_in = 1;
            }
        }
    }

    free(sums_g1_a); free(sums_g1_b); free(sums_g3); free(sums_g7);
    free(pair13); free(pair17);
    return g_n_joint_triples;
}

/* =========================================================================
 * Stage 2: 4R balanced verification at X_{R-3}
 *
 * After per-group + cross-group filter narrows the master-key candidate
 * space to ~2^12, we verify each candidate via 4R balanced props at
 * X_{R-3}.  The candidate's mk drives the key schedule, so K̄_{R-3} is
 * fully determined; we peel 3 rounds (apply K̄_{R-1}, then inv_P + RC +
 * K̄_{R-2} + inv_S, then inv_P + RC + K̄_{R-3} + inv_S) to get X_{R-3} per
 * fault, sum the prop bits over the structure, and reject the candidate
 * if any sum is non-zero.
 *
 * This avoids a 3-round joint key guess (which would explode to 2^32
 * candidates per QR group): instead, the key schedule mediates the third
 * round key from the mk candidate.
 * =======================================================================*/

/* Apply XOR by K̄ (V at bit 4n+1, U at bit 4n+2 of state) followed by
 * inv_S nibble-wise.  This implements one layer of round-inverse after
 * the inv_P step has already been done (or, for the topmost layer, on
 * the peeled state directly). */
static void peel_kbar_inv_s(uint8_t state[16], const uint8_t kbar[16]) {
    for (int n = 0; n < 32; n++) {
        int bv = 4 * n + 1, bu = 4 * n + 2;
        uint8_t v = (uint8_t)((kbar[bv >> 3] >> (bv & 7)) & 1);
        uint8_t u = (uint8_t)((kbar[bu >> 3] >> (bu & 7)) & 1);
        uint8_t nib = (n & 1) ? (uint8_t)(state[n >> 1] >> 4) : (uint8_t)(state[n >> 1] & 0xf);
        nib = apply_kbar_nib(nib, v, u);
        nib = inv_GS[nib & 0xf];
        if (n & 1) state[n >> 1] = (uint8_t)((state[n >> 1] & 0x0f) | ((nib & 0xf) << 4));
        else       state[n >> 1] = (uint8_t)((state[n >> 1] & 0xf0) | (nib & 0xf));
    }
}

/* Peel the (saved) ciphertext state to X_{R-3} for a single (s, j) pair
 * given K̄_{R-1}, K̄_{R-2}, K̄_{R-3}.  Modifies `state` in place. */
static void peel_to_xrm3(uint8_t state[16],
                         const uint8_t kbar_l[16], const uint8_t kbar_p[16],
                         const uint8_t kbar_pp[16]) {
    /* g_peeled holds inv_P(C ⊕ RC[R-1]) = GS(X_{R-1}) ⊕ K̄_{R-1}.
     * Layer 1: apply K̄_{R-1}, inv_S → X_{R-1}. */
    peel_kbar_inv_s(state, kbar_l);
    /* Layer 2: state ⊕= RC[R-2]; inv_P; apply K̄_{R-2}; inv_S → X_{R-2}. */
    rc_add(state, R_PREV);
    inv_player(state);
    peel_kbar_inv_s(state, kbar_p);
    /* Layer 3: state ⊕= RC[R-3]; inv_P; apply K̄_{R-3}; inv_S → X_{R-3}. */
    rc_add(state, R_PREV - 1);
    inv_player(state);
    peel_kbar_inv_s(state, kbar_pp);
}

/* Stage 2 verification.  Returns 1 if candidate mk passes all 4R balanced
 * props, 0 otherwise. */
static int stage2_verify_mk(const uint8_t mk_cand[16]) {
    uint8_t rk_local[GIFT128_ROUNDS][16];
    key_schedule(rk_local, mk_cand);
    uint8_t kbar_l[16], kbar_p[16], kbar_pp[16];
    compute_real_kbar(rk_local[R_LAST],     kbar_l);
    compute_real_kbar(rk_local[R_PREV],     kbar_p);
    compute_real_kbar(rk_local[R_PREV - 1], kbar_pp);

    /* Precompute X_{R-3} for all (s, j) pairs once. */
    static uint8_t x_rm3[256 * 256 * 16];   /* upper bound: NS_MAX × STRUCT_SIZE × 16 bytes */
    if ((size_t)g_num_str * STRUCT_SIZE * 16 > sizeof(x_rm3)) return 0;  /* safety */

    for (int s = 0; s < g_num_str; s++) {
        for (int j = 0; j < STRUCT_SIZE; j++) {
            uint8_t state[16];
            memcpy(state, g_peeled + (s * STRUCT_SIZE + j) * 16, 16);
            peel_to_xrm3(state, kbar_l, kbar_p, kbar_pp);
            memcpy(x_rm3 + (s * STRUCT_SIZE + j) * 16, state, 16);
        }
    }

    /* Check each 4R prop. */
    for (int p = 0; p < g_n_5r; p++) {
        const Prop* prop = &g_props_5r[p];
        for (int s = 0; s < g_num_str; s++) {
            uint8_t sum = 0;
            for (int j = 0; j < STRUCT_SIZE; j++) {
                const uint8_t* state = x_rm3 + (s * STRUCT_SIZE + j) * 16;
                uint8_t pxor = 0;
                for (int b = 0; b < prop->size; b++) {
                    int sb = prop->support[b];
                    pxor ^= (uint8_t)((state[sb >> 3] >> (sb & 7)) & 1);
                }
                sum ^= pxor;
            }
            if (sum != 0) return 0;
        }
    }
    return 1;
}

/* =========================================================================
 * Master key recovery: combine per-group survivors → reverse update_key
 * =======================================================================*/
static void k_pp_to_rk(const uint8_t k_pp[16], uint8_t rk[16]) {
    memset(rk, 0, 16);
    for (int n = 0; n < 32; n++) {
        int pv = 4 * n + 1, pu = 4 * n + 2;
        uint8_t v = (uint8_t)((k_pp[pv >> 3] >> (pv & 7)) & 1);
        uint8_t u = (uint8_t)((k_pp[pu >> 3] >> (pu & 7)) & 1);
        rk[n >> 3]       |= (uint8_t)(v << (n & 7));
        rk[8 + (n >> 3)] |= (uint8_t)(u << (n & 7));
    }
}

static void place_kbar_slice(uint8_t kbar[16], uint8_t slice, const int nibs[4]) {
    for (int k = 0; k < 4; k++) {
        int n = nibs[k];
        int bv = 4 * n + 1, bu = 4 * n + 2;
        kbar[bv >> 3] |= (uint8_t)(slice_v(slice, k) << (bv & 7));
        kbar[bu >> 3] |= (uint8_t)(slice_u(slice, k) << (bu & 7));
    }
}

static void build_rk_prev_full(const uint8_t k_last[16], const uint8_t k_prev[16],
                               uint8_t rk_prev_full[16]) {
    for (int i = 0; i < 4; i++) rk_prev_full[i]    = k_prev[i];
    for (int i = 0; i < 4; i++) rk_prev_full[4+i]  = k_last[i];
    for (int i = 0; i < 4; i++) rk_prev_full[8+i]  = k_prev[8+i];
    for (int i = 0; i < 4; i++) rk_prev_full[12+i] = k_last[8+i];
}

static void recover_mk_from_rk_prev(const uint8_t rk_prev[16], uint8_t mk[16]) {
    uint8_t rk0[16];
    memcpy(rk0, rk_prev, 16);
    for (int r = R_PREV; r >= 1; r--) reverse_update_key(rk0);
    for (int i = 0; i < 16; i++) mk[i] = rk0[15 - i];
}

/* =========================================================================
 * Entry point
 * =======================================================================*/
int main(int argc, char** argv) {
    int         num_str    = (argc >= 2) ? atoi(argv[1]) : 1;
    unsigned    seed       = (argc >= 3) ? (unsigned)strtoul(argv[2], NULL, 10) : (unsigned)time(NULL);
    const char* prop_s1_fn = DEFAULT_PROP_S1;
    const char* prop_s2_fn = DEFAULT_PROP_S2;

    clock_t t0 = clock();
    g_num_str = num_str;
    gift128_init();
    init_groups();
    srand(seed);

    g_n_6r = load_props(prop_s1_fn, g_props_6r, MAX_PROPS);
    g_n_5r = load_props(prop_s2_fn, g_props_5r, MAX_PROPS);

    FILE* res_f = fopen("result.txt", "w");
    if (!res_f) { perror("result.txt"); return 1; }

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", num_str);
    printf("Props (5R nibble, Stage 1): %s (%d props)\n", prop_s1_fn, g_n_6r);
    printf("Props (4R nibble, Stage 2): %s (%d props)\n", prop_s2_fn, g_n_5r);
    printf("### %d-round key-recovery (GIFT-128, NIBBLE fault, 2-round joint key guess + 3-round Stage 2) ###\n", ATTACK_ROUNDS);
    fprintf(res_f, "[seed]      %u\n", seed);
    fprintf(res_f, "NUM_STR:    %d\n", num_str);
    fprintf(res_f, "Props (5R nibble, Stage 1): %s (%d props)\n", prop_s1_fn, g_n_6r);
    fprintf(res_f, "Props (4R nibble, Stage 2): %s (%d props)\n", prop_s2_fn, g_n_5r);
    fprintf(res_f, "### %d-round key-recovery (GIFT-128, NIBBLE fault, 2-round joint key guess + 3-round Stage 2) ###\n", ATTACK_ROUNDS);

    /* -------- Fault simulation -------- */
    uint8_t mk[16];
    for (int i = 0; i < 16; i++) mk[i] = (uint8_t)rand();
    uint8_t rk[GIFT128_ROUNDS][16];
    key_schedule(rk, mk);
    memcpy(g_real_mk, mk, 16);
    compute_real_kbar(rk[R_LAST], g_real_key_eq_last);
    compute_real_kbar(rk[R_PREV], g_real_key_eq_prev);

    g_peeled = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 16);

    for (int s = 0; s < num_str; s++) {
        uint8_t base_p[16];
        for (int i = 0; i < 16; i++) base_p[i] = (uint8_t)rand();
        uint8_t st[16];
        for (int i = 0; i < 16; i++) st[i] = base_p[15 - i];
        encrypt_reduced(st, rk, FAULT_ROUND);
        for (int i = 0; i < STRUCT_SIZE; i++) {
            uint8_t s_f[16];
            memcpy(s_f, st, 16);
            if (FAULT_BITS <= 4) s_f[0] = (uint8_t)((s_f[0] & 0xf0) | (i & 0xf));
            else                  s_f[0] = (uint8_t)i;
            encrypt_from(s_f, rk, FAULT_ROUND);
            rc_add(s_f, R_LAST);
            inv_player(s_f);
            memcpy(g_peeled + (s * STRUCT_SIZE + i) * 16, s_f, 16);
        }
    }

    /* -------- Per-group 2-round joint key search -------- */
    int real_in_all = 1;
    unsigned long long mk_total_pre = 1ULL;
    int mk_overflow_pre = 0;
    for (int g = 0; g < 8; g++) {
        int real_in = 0;
        int n = stage_2rkg_group(g, &real_in);
        g_n_surv[g] = n;
        if (!real_in) real_in_all = 0;
        unsigned long long prev = mk_total_pre;
        mk_total_pre *= (unsigned long long)n;
        if (n > 0 && mk_total_pre / (unsigned long long)n != prev) mk_overflow_pre = 1;
        printf("  group %d: %d survivors  (real %s)\n", g, n, real_in ? "IN" : "OUT");
        fprintf(res_f, "  group %d: %d survivors  (real %s)\n", g, n, real_in ? "IN" : "OUT");
    }

    printf("\n### r1_keyspace (per-group, weight-1 5R only) ###\n");
    printf("%s\n", real_in_all ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    printf("r1_keyspace length:");
    for (int g = 0; g < 8; g++) printf(" %d", g_n_surv[g]);
    printf("\n");
    fprintf(res_f, "\n### r1_keyspace (per-group, weight-1 5R only) ###\n");
    fprintf(res_f, "%s\n", real_in_all ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    fprintf(res_f, "r1_keyspace length:");
    for (int g = 0; g < 8; g++) fprintf(res_f, " %d", g_n_surv[g]);
    fprintf(res_f, "\n");
    if (mk_overflow_pre) {
        printf("pre-cross mk_keyspace: > 2^64\n");
        fprintf(res_f, "pre-cross mk_keyspace: > 2^64\n");
    } else {
        printf("pre-cross mk_keyspace: %llu\n", mk_total_pre);
        fprintf(res_f, "pre-cross mk_keyspace: %llu\n", mk_total_pre);
    }

    /* -------- Cross-group filter (inert for nibble: 5R set all weight-1; builds full g1*g3*g7 capped at MAX_JOINT_TRIPLES) -------- */
    int n_triples = cross_group_filter_gift128();
    printf("\n### r2_keyspace (cross-group joint over groups 1, 3, 7) ###\n");
    fprintf(res_f, "\n### r2_keyspace (cross-group joint over groups 1, 3, 7) ###\n");
    printf("joint (g1, g3, g7) triples: %d  (real %s)\n",
           n_triples, g_joint_real_in ? "IN" : "OUT");
    fprintf(res_f, "joint (g1, g3, g7) triples: %d  (real %s)\n",
            n_triples, g_joint_real_in ? "IN" : "OUT");

    /* mk_keyspace = product over independent groups (0, 2, 4, 5, 6) × #triples. */
    unsigned long long mk_total = 1ULL;
    int mk_overflow = 0;
    {
        int indep[5] = {0, 2, 4, 5, 6};
        for (int t = 0; t < 5; t++) {
            int g = indep[t];
            unsigned long long prev = mk_total;
            mk_total *= (unsigned long long)g_n_surv[g];
            if (g_n_surv[g] > 0 && mk_total / (unsigned long long)g_n_surv[g] != prev) mk_overflow = 1;
        }
        unsigned long long prev = mk_total;
        mk_total *= (unsigned long long)n_triples;
        if (n_triples > 0 && mk_total / (unsigned long long)n_triples != prev) mk_overflow = 1;
    }

    int real_in_full = real_in_all && g_joint_real_in;
    printf("\n### mk_keyspace ###\n");
    fprintf(res_f, "\n### mk_keyspace ###\n");
    printf("%s\n", real_in_full ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (mk_overflow) printf("mk_keyspace length: > 2^64\n");
    else             printf("mk_keyspace length: %llu\n", mk_total);
    fprintf(res_f, "%s\n", real_in_full ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (mk_overflow) fprintf(res_f, "mk_keyspace length: > 2^64\n");
    else             fprintf(res_f, "mk_keyspace length: %llu\n", mk_total);

    if (!mk_overflow && mk_total <= 1ULL << 22 && n_triples > 0) {
        int      stage1_real_in   = 0;   /* real mk found in Stage 1 enumeration */
        unsigned long long stage1_enum = 0;
        int      stage2_pass_count = 0;
        int      stage2_real_pass  = 0;
        int      idx0 = 0, idx2 = 0, idx4 = 0, idx5 = 0, idx6 = 0, idxT = 0;
        while (1) {
            uint8_t kbar_last[16] = {0}, kbar_prev[16] = {0};
            /* Independent groups */
            place_kbar_slice(kbar_last, g_surv[0][idx0].kl, rem_nibs[0]);
            place_kbar_slice(kbar_prev, g_surv[0][idx0].kp, cons_nibs[0]);
            place_kbar_slice(kbar_last, g_surv[2][idx2].kl, rem_nibs[2]);
            place_kbar_slice(kbar_prev, g_surv[2][idx2].kp, cons_nibs[2]);
            place_kbar_slice(kbar_last, g_surv[4][idx4].kl, rem_nibs[4]);
            place_kbar_slice(kbar_prev, g_surv[4][idx4].kp, cons_nibs[4]);
            place_kbar_slice(kbar_last, g_surv[5][idx5].kl, rem_nibs[5]);
            place_kbar_slice(kbar_prev, g_surv[5][idx5].kp, cons_nibs[5]);
            place_kbar_slice(kbar_last, g_surv[6][idx6].kl, rem_nibs[6]);
            place_kbar_slice(kbar_prev, g_surv[6][idx6].kp, cons_nibs[6]);
            /* Joint (g1, g3, g7) triple */
            JointTriple jt = g_joint_triples[idxT];
            place_kbar_slice(kbar_last, g_surv[1][jt.idx_g1].kl, rem_nibs[1]);
            place_kbar_slice(kbar_prev, g_surv[1][jt.idx_g1].kp, cons_nibs[1]);
            place_kbar_slice(kbar_last, g_surv[3][jt.idx_g3].kl, rem_nibs[3]);
            place_kbar_slice(kbar_prev, g_surv[3][jt.idx_g3].kp, cons_nibs[3]);
            place_kbar_slice(kbar_last, g_surv[7][jt.idx_g7].kl, rem_nibs[7]);
            place_kbar_slice(kbar_prev, g_surv[7][jt.idx_g7].kp, cons_nibs[7]);

            uint8_t k_last_pp[16], k_prev_pp[16];
            memcpy(k_last_pp, kbar_last, 16); player(k_last_pp);
            memcpy(k_prev_pp, kbar_prev, 16); player(k_prev_pp);
            uint8_t rk_last[16], rk_prev[16];
            k_pp_to_rk(k_last_pp, rk_last);
            k_pp_to_rk(k_prev_pp, rk_prev);
            uint8_t rk_prev_full[16];
            build_rk_prev_full(rk_last, rk_prev, rk_prev_full);
            uint8_t mk_cand[16];
            recover_mk_from_rk_prev(rk_prev_full, mk_cand);

            int is_real = (memcmp(mk_cand, g_real_mk, 16) == 0);
            if (is_real) stage1_real_in = 1;

            /* Stage 2: 4R balanced verification at X_{R-3}. */
            int s2_pass = stage2_verify_mk(mk_cand);
            if (s2_pass) {
                stage2_pass_count++;
                if (is_real) stage2_real_pass = 1;
            }
            stage1_enum++;

            /* Counter advance: idx0 → idx2 → idx4 → idx5 → idx6 → idxT */
            idx0++;
            if (idx0 >= g_n_surv[0]) { idx0 = 0; idx2++;
                if (idx2 >= g_n_surv[2]) { idx2 = 0; idx4++;
                    if (idx4 >= g_n_surv[4]) { idx4 = 0; idx5++;
                        if (idx5 >= g_n_surv[5]) { idx5 = 0; idx6++;
                            if (idx6 >= g_n_surv[6]) { idx6 = 0; idxT++;
                                if (idxT >= n_triples) break;
                            }
                        }
                    }
                }
            }
        }
        printf("Stage 1 enumeration: %llu candidates  (real mk %s)\n",
               stage1_enum, stage1_real_in ? "IN" : "OUT");
        fprintf(res_f, "Stage 1 enumeration: %llu candidates  (real mk %s)\n",
                stage1_enum, stage1_real_in ? "IN" : "OUT");
        printf("\n### Stage 2 (4R balanced at X_{R-3}) ###\n");
        fprintf(res_f, "\n### Stage 2 (4R balanced at X_{R-3}) ###\n");
        printf("Stage 2 surviving mk: %d  (real mk %s)\n",
               stage2_pass_count, stage2_real_pass ? "PASS" : "FAIL");
        fprintf(res_f, "Stage 2 surviving mk: %d  (real mk %s)\n",
                stage2_pass_count, stage2_real_pass ? "PASS" : "FAIL");
        if (stage2_pass_count == 1 && stage2_real_pass) {
            printf("UNIQUE MASTER KEY RECOVERED.\n");
            fprintf(res_f, "UNIQUE MASTER KEY RECOVERED.\n");
        }
    } else {
        printf("(mk_keyspace > 2^22 or no joint triples: skipping enumeration)\n");
        fprintf(res_f, "(mk_keyspace > 2^22 or no joint triples: skipping enumeration)\n");
    }

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("\nTime: %.4fs\n", elapsed);
    fprintf(res_f, "\nTime: %.4fs\n", elapsed);

    fclose(res_f);
    free(g_peeled);
    return 0;
}
