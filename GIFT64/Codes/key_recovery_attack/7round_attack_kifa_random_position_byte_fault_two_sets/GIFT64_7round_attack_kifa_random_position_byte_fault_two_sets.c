/* === TWO FAULT SETS, RANDOM POSITION (KIFA FP 7 on GIFT-64, byte fault; paper
 *     Section 4.3) ===
 * X_r below is the input of round r (rounds 0..27, R = 28, X_28 = the ciphertext), as
 * in the paper; the code's state_r names are one lower (state_25 is X_26).
 *
 * Both fault sets fault a UNIFORMLY RANDOM byte of the state per structure
 * (random-position byte-fault model: the attacker does not control which of the 8
 * bytes is hit, and the attack never reads the position; it only prints it, the two
 * `Fault bytes` lines).
 *
 *   Set 1: NUM_STR (NS1) structures, a random byte of X_{R-7} = X_21 each.  Phases 1
 *          and 2 are those of ../7round_attack_kifa_random_position_byte_fault/ (the
 *          same code, fed by the same rand() and position draws, so a seed gives the
 *          same r1_keyspace and r2_keyspace lines): Phase 1 reads the 24
 *          position-invariant 5-round properties at X_26
 *          (5r_byte_fault/properties_5r_posinv.txt), Phase 2 the 4-round (X_25) and
 *          3-round (X_24) files of the chosen-position attack, which are
 *          position-invariant as they stand.  They fix K̄_27, K̄_26, K̄_25 and leave
 *          all 2^32 values of K̄_{R-4} = K̄_24.
 *   Set 2: NUM_STR2 (NS2) structures, a random byte of X_{R-9} = X_19 each, two rounds
 *          earlier, as DiFA injects its second set.  Phase 3 reads the 5-round
 *          properties at X_{R-4} = X_24 that are balanced at EVERY byte position of a
 *          fault at X_19.  The kernel-miner scan of all 8 byte positions of X_19
 *          (../../kifa_property/5r_byte_position_scan_x19/: 30 at every position, a
 *          24-dimensional common subspace) finds exactly the space of
 *          properties_5r_posinv.txt, so set 2 reads that file too.  Phase 3 decrypts
 *          set 2 through the three known rounds 27, 26, 25 to S(X_24) ⊕ K̄_24 and
 *          guesses K̄_24 per nibble (its two bits V̄, Ū); a guess survives if every
 *          property supported in that nibble sums to 0 over every set-2 structure.
 *          The (K̄_25, K̄_24) pairs Phase 2 left are kept if their K̄_24 part survives.
 *   Set 2's plaintexts are drawn from rand() after all of set 1's, and its positions
 *   from the position stream after all of set 1's, so set 1 is the one-set
 *   random-position attack's instance for the same seed.
 *
 * This source is ../7round_attack_kifa_byte_fault_two_sets/ with, and only with: this
 * header block; the property files (DEFAULT_PROP_5R, DEFAULT_PROP_SET2); the fault
 * position of each structure (RANDOM_POSITION, NUM_FAULT_POS, pos_rand8(),
 * s_f[fpos], the fault_bytes arrays); the two `Fault bytes` lines and the fault
 * position in two other printed lines ("a random byte of" for "byte 0 of"); and
 * comments.  The positions come from a
 * separate xorshift stream seeded from `seed` (the one-set random-position attack's),
 * not from rand().
 *
 * FP convention: FP 7 is counted from the first fault set (X_{R-7}); the second set is
 * two rounds deeper (X_{R-9}), as in DiFA, whose FP 6 on GIFT-64 is likewise counted
 * from its first set.
 *
 * Phase / prop mapping:
 *
 *   Phase 1 -- joint (K_{R-1}, K_{R-2}) per group (16-bit search, 256 x 256):
 *       5R props at X_26 (set 1; position-invariant set, 24 props)
 *
 *   Phase 2 -- joint (K_{R-3}, K_{R-4}) per group (per Combine-A candidate):
 *       4R props at X_25  -- effective; pins K_{R-3} = K_25
 *     + 3R props at X_24  -- hold for every guess of K_{R-4} = K_24 (every nibble value
 *                            of X_24 occurs an even number of times in a set-1
 *                            structure), so all 256 K_24 candidates per group survive
 *
 *   Phase 3 -- K_{R-4} = K_24 per nibble, for each (K_25, K_24) pair of Phase 2:
 *       5R props at X_24 (set 2; position-invariant set, 24 props)
 *
 *   Combine A x Combine C -> 4 round keys -> master key via reverse update_key.
 *   A unique master key is printed and checked by a full 28-round encryption of one
 *   known plaintext-ciphertext pair (the fault-free base plaintext of set-1 structure 0).
 *
 * CLI:  GIFT64_7round_attack_kifa_random_position_byte_fault_two_sets
 *           [num_str [num_str2 [seed]]]
 *       defaults num_str = 64, num_str2 = 16, seed from the clock; num_str2 = 0 runs the
 *       one-set random-position attack (Phase 3 then keeps every pair).
 * Property files default to ../../kifa_property/5r_byte_fault/
 *     properties_5r_posinv.txt (Phase 1 and set 2), properties_{3,4}r_byte_fault.txt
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
#define ATTACK_ROUNDS   7
#define FAULT_BITS      8                  /* byte fault */
#define STRUCT_SIZE     (1 << FAULT_BITS)
#define FAULT_ROUND     (GIFT64_ROUNDS - ATTACK_ROUNDS)   /* = 21 */
#define R_LAST          (GIFT64_ROUNDS - 1)               /* = 27 */
#define R_PREV          (R_LAST - 1)                      /* = 26 */
#define R_PREV2         (R_LAST - 2)                      /* = 25 */
#define R_PREV3         (R_LAST - 3)                      /* = 24 */
/* 7R attack: 3 prop slots, Stage 1..3 = 5R/4R/3R at depths 4/8/12. */
#define RANDOM_POSITION 1                  /* 1: a uniformly random byte per structure (both sets), not used by the attack */
#define NUM_FAULT_POS   8                  /* byte positions of the 64-bit state */
#define DEFAULT_PROP_5R "../../kifa_property/5r_byte_fault/properties_5r_posinv.txt"      /* Stage 1, depth 4  (position-invariant) */
#define DEFAULT_PROP_4R "../../kifa_property/5r_byte_fault/properties_4r_byte_fault.txt"  /* Stage 2, depth 8  */
#define DEFAULT_PROP_3R "../../kifa_property/5r_byte_fault/properties_3r_byte_fault.txt"  /* Stage 3, depth 12 */
/* Set 2: a random byte of X_{R-9} = X_19; its 5-round properties are read at X_{R-4} = X_24.
 * The 24 masks balanced at every byte position of X_19 (5r_byte_position_scan_x19/)
 * span the same space as properties_5r_posinv.txt. */
#define FAULT_ROUND2    (GIFT64_ROUNDS - ATTACK_ROUNDS - 2)   /* = 19 */
#define SET2_PROP_ROUND (FAULT_ROUND2 + 5)                    /* = 24 = R_PREV3 */
#define DEFAULT_PROP_SET2 "../../kifa_property/5r_byte_fault/properties_5r_posinv.txt"    /* Phase 3, X_24 (position-invariant) */

/* =========================================================================
 * Property loader
 * =======================================================================*/
#define MAX_PROPS 256
typedef struct { int support[16]; int size; } Prop;

static Prop g_props_s1[MAX_PROPS]; static int g_n_s1 = 0;  /* Stage 1 (depth 4) = 5R byte */
static Prop g_props_s2[MAX_PROPS]; static int g_n_s2 = 0;  /* Stage 2 (depth 8) = 4R byte */
static Prop g_props_s3[MAX_PROPS]; static int g_n_s3 = 0;  /* Stage 3 (depth 12) = 3R byte */
static Prop g_props_p3[MAX_PROPS]; static int g_n_p3 = 0;  /* Phase 3 (set 2, X_24) = 5R byte */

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
static int inv_p_src[NUM_GROUPS][16];      /* state_26 bit position feeding CONS-g bit i */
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
static int      g_num_str2;          /* set 2: number of structures (a random byte of X_19 each) */
static uint8_t* g_peeled2;           /* [num_str2 * STRUCT_SIZE * 8], set 2, same form as g_peeled */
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
            if (!s1_pass) break;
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
                    if (!pass) break;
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
/* peeled / num_str: g_peeled / g_num_str for set 1 (Phase 2), g_peeled2 / g_num_str2
 * for set 2 (Phase 3). */
static void compute_state25_buf(const uint8_t kbar_RL[8], const uint8_t kbar_RP[8],
                                 const uint8_t* peeled, int num_str,
                                 uint8_t* out_buf  /* [num_str * STRUCT_SIZE * 8] */) {
    uint8_t rc_prev[8] = {0}; rc_add(rc_prev, R_PREV);
    for (int s = 0; s < num_str; s++) {
        for (int j = 0; j < STRUCT_SIZE; j++) {
            const uint8_t* peel_in = peeled + (s * STRUCT_SIZE + j) * 8;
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
static void prep_stage34_input(const uint8_t* state25_buf, int num_str, uint8_t* out_buf) {
    uint8_t rc_prev2[8] = {0}; rc_add(rc_prev2, R_PREV2);
    for (int s = 0; s < num_str; s++) {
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
 * Phase 3 -- set 2 (byte fault at X_19), K̄_{R-4} = K̄_24 per nibble at X_24
 *
 * `buf` holds, for the num_str2 set-2 texts, inv_P(X_26 ⊕ RC[R_PREV2]) =
 * S(X_25) ⊕ K̄_25 (prep_stage34_input of set 2, peeled with the Phase-1 key).
 * For QR group g and a K̄_25 slice kl (REM-g nibbles of X_25), the CONS-g nibbles of
 * inv_P(X_25 ⊕ RC[R_PREV3]) = S(X_24) ⊕ K̄_24 follow exactly as in Phase 2
 * (inv_p_src / inv_p_rc_prev3).  For each such nibble z and each 2-bit guess vu of
 * K̄_24 there (V̄ at bit 0, Ū at bit 1), X_24's nibble is inv_S(z ⊕ vu); the guess
 * survives if every set-2 property supported in that nibble has XOR 0 over every
 * structure.  Only the parity of each value's multiplicity matters, so each structure
 * is reduced to a 16-bit odd-multiplicity mask per nibble first.
 * =======================================================================*/
static int parity8(uint8_t x) { x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return x & 1; }

/* ok[k] (k = 0..3, nibble cons_nibs[g][k] of K̄_24): bit vu set iff guess vu survives. */
static void set2_nibble_filter(int g, const uint8_t* buf, int num_str2, uint8_t kl,
                               const uint8_t masks[NIBS_PER_GROUP][MAX_PROPS],
                               const int n_masks[NIBS_PER_GROUP],
                               uint8_t ok[NIBS_PER_GROUP]) {
    for (int k = 0; k < NIBS_PER_GROUP; k++) ok[k] = 0xF;
    for (int s = 0; s < num_str2; s++) {
        uint16_t odd[NIBS_PER_GROUP] = {0};   /* bit z: value z of the nibble occurs an odd number of times */
        for (int j = 0; j < STRUCT_SIZE; j++) {
            const uint8_t* row = buf + ((size_t)s * STRUCT_SIZE + j) * 8;
            uint8_t x25[NIBS_PER_GROUP];      /* X_25 at the REM-g nibbles */
            for (int kk = 0; kk < NIBS_PER_GROUP; kk++)
                x25[kk] = inv_GS[apply_kbar_nib(read_nib(row, rem_nibs[g][kk]),
                                                slice_v(kl, kk), slice_u(kl, kk)) & 0xf];
            for (int k = 0; k < NIBS_PER_GROUP; k++) {
                uint8_t z = 0;                /* S(X_24) ⊕ K̄_24 at nibble cons_nibs[g][k] */
                for (int r = 0; r < 4; r++) {
                    int local_bit = 4 * k + r;
                    int src = inv_p_src[g][local_bit];
                    int kk2 = -1;
                    for (int t = 0; t < NIBS_PER_GROUP; t++) if (rem_nibs[g][t] == src / 4) { kk2 = t; break; }
                    uint8_t bit = (uint8_t)(((x25[kk2] >> (src & 3)) & 1) ^ inv_p_rc_prev3[g][local_bit]);
                    z |= (uint8_t)(bit << r);
                }
                odd[k] ^= (uint16_t)(1u << z);
            }
        }
        for (int k = 0; k < NIBS_PER_GROUP; k++) {
            for (uint8_t vu = 0; vu < 4; vu++) {
                if (!((ok[k] >> vu) & 1)) continue;
                for (int m = 0; m < n_masks[k]; m++) {
                    uint8_t sum = 0;
                    for (int z = 0; z < 16; z++)
                        if ((odd[k] >> z) & 1) sum ^= (uint8_t)parity8((uint8_t)(inv_GS[z ^ vu] & masks[k][m]));
                    if (sum) { ok[k] &= (uint8_t)~(1u << vu); break; }
                }
            }
        }
    }
}

/* Keep the Phase-2 survivors (kl = K̄_25 slice, kp = K̄_24 slice) of group g whose
 * K̄_24 nibbles all survive set 2.  Returns the number kept (written to `out`). */
static int set2_stage_group(int g, const uint8_t* buf, int num_str2,
                            const Surv* in, int n_in, Surv* out,
                            const uint8_t* p_real_kl, const uint8_t* p_real_kp,
                            int* p_real_in) {
    /* Set-2 properties whose support lies in one CONS-g nibble, as a 4-bit mask. */
    static uint8_t masks[NIBS_PER_GROUP][MAX_PROPS];
    int n_masks[NIBS_PER_GROUP] = {0};
    for (int k = 0; k < NIBS_PER_GROUP; k++) {
        int n_b = cons_nibs[g][k];
        for (int p = 0; p < g_n_p3; p++) {
            uint8_t m = 0; int ok = 1;
            for (int b = 0; b < g_props_p3[p].size; b++) {
                if (g_props_p3[p].support[b] / 4 != n_b) { ok = 0; break; }
                m ^= (uint8_t)(1u << (g_props_p3[p].support[b] & 3));
            }
            if (ok && m) masks[k][n_masks[k]++] = m;
        }
    }
    static uint8_t ok_kl[256][NIBS_PER_GROUP];
    uint8_t done[256] = {0};
    int n_out = 0, real_in = 0;
    for (int t = 0; t < n_in; t++) {
        uint8_t kl = in[t].kl, kp = in[t].kp;
        if (!done[kl]) { set2_nibble_filter(g, buf, num_str2, kl, masks, n_masks, ok_kl[kl]); done[kl] = 1; }
        int pass = 1;
        for (int k = 0; k < NIBS_PER_GROUP && pass; k++) {
            uint8_t vu = (uint8_t)(slice_v(kp, k) | (slice_u(kp, k) << 1));
            if (!((ok_kl[kl][k] >> vu) & 1)) pass = 0;
        }
        if (!pass) continue;
        out[n_out++] = in[t];
        if (p_real_kl && p_real_kp && kl == *p_real_kl && kp == *p_real_kp) real_in = 1;
    }
    if (p_real_in) *p_real_in = real_in;
    return n_out;
}

static void print_hex(FILE* f, const uint8_t* b, int n) {
    for (int i = 0; i < n; i++) fprintf(f, "%02x", b[i]);
}

/* =========================================================================
 * Entry point
 * =======================================================================*/
/* Format an unsigned __int128 as a decimal string (printf has no length
 * modifier for __int128).  Writes into buf and returns it. */
static const char* u128dec(unsigned __int128 v, char* buf) {
    char tmp[40];
    int i = 0;
    do { tmp[i++] = (char)('0' + (int)(v % 10)); v /= 10; } while (v);
    int j = 0;
    while (i) buf[j++] = tmp[--i];
    buf[j] = '\0';
    return buf;
}

/* Fault byte of each structure: a xorshift64 stream of its own, seeded from `seed`
 * in main() as in the one-set random-position attack (set 1 draws first, then set 2).
 * rand() is left alone, so the master key and the base plaintexts of a seed are those
 * of the chosen-position two-set attack. */
static uint64_t g_pos_rng = 0;
static unsigned pos_rand8(void) {
    g_pos_rng ^= g_pos_rng << 13; g_pos_rng ^= g_pos_rng >> 7; g_pos_rng ^= g_pos_rng << 17;
    return (unsigned)(g_pos_rng >> 32) & (NUM_FAULT_POS - 1);
}

int main(int argc, char** argv) {
    int       num_str   = 64;  /* set 1 (NS1), a random byte of X_21 per structure */
    int       num_str2  = 16;  /* set 2 (NS2), a random byte of X_19 per structure */
    unsigned  seed      = (unsigned)time(NULL);
    int       n_pos_args = 0;
    int       skip_4r   = 0;  /* --skip-4r: disable Phase 2 S1 (4R props) for verification */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--skip-4r") == 0) {
            skip_4r = 1;
        } else if (n_pos_args == 0) {
            num_str = atoi(argv[i]); n_pos_args++;
        } else if (n_pos_args == 1) {
            num_str2 = atoi(argv[i]); n_pos_args++;
        } else if (n_pos_args == 2) {
            seed = (unsigned)strtoul(argv[i], NULL, 10); n_pos_args++;
        }
    }
    if (num_str < 1) num_str = 1;
    if (num_str2 < 0) num_str2 = 0;

    clock_t t0 = clock();
    g_num_str = num_str;
    g_num_str2 = num_str2;
    gift64_init();
    init_groups();
    srand(seed);
    g_pos_rng = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)seed * 0x100000001B3ULL) ^ 0xD1B54A32D192ED03ULL;

    g_n_s1 = load_props(DEFAULT_PROP_5R, g_props_s1, MAX_PROPS);
    g_n_s2 = load_props(DEFAULT_PROP_4R, g_props_s2, MAX_PROPS);
    if (skip_4r) { g_n_s2 = 0; printf("[--skip-4r] Phase 2 S1 disabled (4R props skipped)\n"); }
    g_n_s3 = load_props(DEFAULT_PROP_3R, g_props_s3, MAX_PROPS);
    g_n_p3 = load_props(DEFAULT_PROP_SET2, g_props_p3, MAX_PROPS);

    FILE* res_f = fopen("result.txt", "w");
    if (!res_f) { perror("result.txt"); return 1; }

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", num_str);
    printf("NUM_STR2:   %d\n", num_str2);
    printf("Props_5R (Stage 1, depth 4):  %d\n", g_n_s1);
    printf("Props_4R (Stage 2, depth 8):  %d\n", g_n_s2);
    printf("Props_3R (Stage 3, depth 12): %d\n", g_n_s3);
    printf("Props_5R (set 2, Phase 3, X_24): %d\n", g_n_p3);
    printf("### %d-round key-recovery (GIFT-64, UNIFIED equivalent-K̄ pattern), two fault sets: "
           "a random byte of X_%d and a random byte of X_%d per structure ###\n", ATTACK_ROUNDS, FAULT_ROUND, FAULT_ROUND2);
    fprintf(res_f, "[seed]      %u\n", seed);
    fprintf(res_f, "NUM_STR:    %d\n", num_str);
    fprintf(res_f, "NUM_STR2:   %d\n", num_str2);
    fprintf(res_f, "Props 5R/4R/3R = %d/%d/%d\n", g_n_s1, g_n_s2, g_n_s3);
    fprintf(res_f, "Props set 2 (5R at X_%d) = %d\n", SET2_PROP_ROUND, g_n_p3);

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
    /* One known pair: the base plaintext of set-1 structure 0 and its fault-free
     * ciphertext, most significant byte first (as bf_k24_gift64 prints them). */
    uint8_t known_p[8], known_c[8];
    int* fault_bytes = (int*)malloc((size_t)num_str * sizeof(int));   /* printed only; the attack never reads it */
    int* fault_bytes2 = (int*)malloc((size_t)(num_str2 > 0 ? num_str2 : 1) * sizeof(int));   /* likewise, set 2 */
    if (!fault_bytes || !fault_bytes2) { perror("malloc fault_bytes"); return 1; }

    for (int s = 0; s < num_str; s++) {
        uint8_t base_p[8];
        for (int i = 0; i < 8; i++) base_p[i] = (uint8_t)rand();
        uint8_t st[8];
        for (int i = 0; i < 8; i++) st[i] = base_p[7 - i];
        if (s == 0) {
            uint8_t c[8];
            memcpy(known_p, base_p, 8);
            memcpy(c, st, 8);
            encrypt_reduced(c, rk, GIFT64_ROUNDS);
            for (int i = 0; i < 8; i++) known_c[i] = c[7 - i];
        }
        encrypt_reduced(st, rk, FAULT_ROUND);
        /* fault byte of THIS structure (state bits 8*fpos .. 8*fpos+7 of X_21) */
        int fpos = RANDOM_POSITION ? (int)pos_rand8() : 0;
        fault_bytes[s] = fpos;
        for (int i = 0; i < STRUCT_SIZE; i++) {
            uint8_t s_f[8];
            memcpy(s_f, st, 8);
            if (FAULT_BITS <= 4) s_f[fpos] = (uint8_t)((s_f[fpos] & 0xf0) | (i & 0xf));   /* nibble fault */
            else                  s_f[fpos] = (uint8_t)i;                                   /* byte fault   */
            encrypt_from(s_f, rk, FAULT_ROUND);
            rc_add(s_f, R_LAST);
            inv_player(s_f);
            memcpy(g_peeled + (s * STRUCT_SIZE + i) * 8, s_f, 8);
        }
    }

    /* -------- Set 2: a random byte of X_{R-9} = X_19, drawn after every set-1 draw -------- */
    g_peeled2 = (uint8_t*)malloc((size_t)(num_str2 > 0 ? num_str2 : 1) * STRUCT_SIZE * 8);
    if (!g_peeled2) { perror("malloc g_peeled2"); return 1; }
    int set2_bad = 0;   /* self-check only: structures whose real X_24 breaks a set-2 property */
    for (int s = 0; s < num_str2; s++) {
        uint8_t base_p[8];
        for (int i = 0; i < 8; i++) base_p[i] = (uint8_t)rand();
        uint8_t st[8];
        for (int i = 0; i < 8; i++) st[i] = base_p[7 - i];
        encrypt_reduced(st, rk, FAULT_ROUND2);
        /* fault byte of THIS structure (state bits 8*fpos .. 8*fpos+7 of X_19) */
        int fpos = RANDOM_POSITION ? (int)pos_rand8() : 0;
        fault_bytes2[s] = fpos;
        uint8_t acc24[8] = {0};              /* XOR of the real X_24 over the structure */
        for (int i = 0; i < STRUCT_SIZE; i++) {
            uint8_t s_f[8];
            memcpy(s_f, st, 8);
            s_f[fpos] = (uint8_t)i;                                /* byte fault */
            for (int r = FAULT_ROUND2; r < GIFT64_ROUNDS; r++) {   /* = encrypt_from */
                if (r == SET2_PROP_ROUND) for (int b = 0; b < 8; b++) acc24[b] ^= s_f[b];
                gift_round(s_f, rk[r], r);
            }
            rc_add(s_f, R_LAST);
            inv_player(s_f);
            memcpy(g_peeled2 + ((size_t)s * STRUCT_SIZE + i) * 8, s_f, 8);
        }
        for (int p = 0; p < g_n_p3; p++) {
            uint8_t par = 0;
            for (int b = 0; b < g_props_p3[p].size; b++) {
                int bit = g_props_p3[p].support[b];
                par ^= (uint8_t)((acc24[bit >> 3] >> (bit & 7)) & 1);
            }
            if (par) { set2_bad++; break; }
        }
    }
    printf("Fault bytes (random per structure):");
    for (int s = 0; s < num_str; s++) printf(" %d", fault_bytes[s]);
    printf("\n");
    fprintf(res_f, "Fault bytes (random per structure):");
    for (int s = 0; s < num_str; s++) fprintf(res_f, " %d", fault_bytes[s]);
    fprintf(res_f, "\n");
    printf("Fault bytes of set 2 (random per structure):");
    for (int s = 0; s < num_str2; s++) printf(" %d", fault_bytes2[s]);
    printf("\n");
    fprintf(res_f, "Fault bytes of set 2 (random per structure):");
    for (int s = 0; s < num_str2; s++) fprintf(res_f, " %d", fault_bytes2[s]);
    fprintf(res_f, "\n");
    /* Simulation self-check (reads the real X_24; the attack never uses it). */
    printf("set-2 self-check (real X_24, not used by the attack): the %d props hold on %d of %d set-2 structures\n",
           g_n_p3, num_str2 - set2_bad, num_str2);
    fprintf(res_f, "set-2 self-check (real X_24, not used by the attack): the %d props hold on %d of %d set-2 structures\n",
            g_n_p3, num_str2 - set2_bad, num_str2);

    /* ====================================================================
     * r1_keyspace = Stage 1+2 joint per group
     * ==================================================================*/
    static Surv s12_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
    int s12_n[NUM_GROUPS];
    int s12_real_all = 1;

    /* Measurement: Phase 1 uses 5R props only as S2. */
    for (int g = 0; g < NUM_GROUPS; g++) {
        uint8_t real_kl = extract_kbar_slice(g_real_key_eq[0], rem_nibs[g]);
        uint8_t real_kp = extract_kbar_slice(g_real_key_eq[1], cons_nibs[g]);
        int real_in = 0;
        /* 7R Stage 1' (joint K̄_{R-1, R-2}): only 5R balanced @ X_{R-2} as S2.
         * No S1 (4R or shallower would not be balanced at X_{R-1} for 7R fault). */
        int n = joint_stage_group(g, g_peeled, inv_p_rc_prev[g],
                                   NULL, 0, g_props_s1, g_n_s1,
                                   &real_kl, &real_kp,
                                   s12_surv[g], &real_in);
        s12_n[g] = n;
        if (!real_in) s12_real_all = 0;
    }

    unsigned __int128 n_combine_A = 1;   /* Phase-1 (Combine-A) survivor product */
    for (int g = 0; g < NUM_GROUPS; g++)
        n_combine_A *= (unsigned __int128)s12_n[g];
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
     * STAGE 3+4 joint per group, peeled with the recovered Phase-1 key (K[R_LAST], K[R_PREV])
     *
     * Per Combine-A candidate a full Stage 3+4 search would explode the
     * runtime; instead, when Phase 1 uniquely recovers (Combine-A == 1, the reported case),
     * we peel with the recovered Phase-1 survivor (genuine end-to-end; the real
     * key is used only for the survival flag); otherwise the real Phase-1 candidate
     * showing how far the Phase-2 props narrow (K[R_PREV2], K[R_PREV3]).
     * The 4R props (S1) are effective and pin K[R_PREV2]; the 3R props (S2)
     * at X_{R-4} are trivially balanced (independent of the K guess) due to
     * even-multiplicity fault distribution after inv_S, so they leave all
     * 256 candidates for K[R_PREV3] per group -- the 2^32 N_mk floor.
     * ==================================================================*/
    uint8_t* state25_full = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);
    uint8_t* stage34_in   = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 8);
    if (!state25_full || !stage34_in) { perror("malloc"); return 1; }

    /* For Stage 3+4 sanity check: real (K̄[R_PREV2], K̄[R_PREV3]) per group. */
    int s34_real_all = 0;       /* 0 = not yet tested (set when we run it) */
    int s34_skipped = 1;        /* set to 0 when Stage 3+4 actually runs   */
    static Surv s34_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
    int s34_n[NUM_GROUPS] = {0};
    unsigned __int128 n_combine_B = 1;   /* Phase-2 (Combine-B) survivor product */
    uint8_t p3_kbar_RL[8] = {0}, p3_kbar_RP[8] = {0};   /* the K̄_27, K̄_26 Phase 2 peels with */
    int p3_phase1_unique = 0;

    /* Stage 3+4 honours env var GIFT_SKIP_STAGE34: unset or =0 runs it; any
     * non-zero value skips it (used to characterize Stage-1+2 / Combine-A
     * narrowing while varying NUM_STR). */
    const char* skip_env = getenv("GIFT_SKIP_STAGE34");
    int skip_stage34 = (skip_env && atoi(skip_env) != 0);
    if (!skip_stage34) {
        int phase1_unique = (n_combine_A == 1);
        uint8_t kbar_RL[8] = {0}, kbar_RP[8] = {0};
        for (int g = 0; g < NUM_GROUPS; g++) {
            /* Phase 1 unique -> recovered survivor (genuine end-to-end); else the
             * real Phase-1 candidate (it is among the recovered set) as a
             * pre-convergence estimate, flagged in the r2_keyspace line below. */
            uint8_t kl = phase1_unique ? s12_surv[g][0].kl
                                       : extract_kbar_slice(g_real_key_eq[0], rem_nibs[g]);
            uint8_t kp = phase1_unique ? s12_surv[g][0].kp
                                       : extract_kbar_slice(g_real_key_eq[1], cons_nibs[g]);
            place_kbar_slice(kbar_RL, kl, rem_nibs[g]);
            place_kbar_slice(kbar_RP, kp, cons_nibs[g]);
        }
        compute_state25_buf(kbar_RL, kbar_RP, g_peeled, num_str, state25_full);
        prep_stage34_input(state25_full, num_str, stage34_in);
        memcpy(p3_kbar_RL, kbar_RL, 8);
        memcpy(p3_kbar_RP, kbar_RP, 8);
        p3_phase1_unique = phase1_unique;

        s34_skipped = 0;
        s34_real_all = 1;

        /* Measurement: Phase 2 uses 4R props as S1, 3R props as S2. */
        for (int g = 0; g < NUM_GROUPS; g++) {
            uint8_t real_kl3 = extract_kbar_slice(g_real_key_eq[2], rem_nibs[g]);
            uint8_t real_kl4 = extract_kbar_slice(g_real_key_eq[3], cons_nibs[g]);
            int real_in = 0;
            /* 7R Stage 2'+3' (joint K̄_{R-3, R-4}): 4R balanced @ X_{R-3} as S1,
             * 3R balanced @ X_{R-4} as S2.  One round deeper than the 6R attack's
             * Stage 3+4 (3R/2R).  The 4R props pin K̄_{R-3}; the 3R props pass
             * every K̄_{R-4} guess (256 per group, the 2^32 floor). */
            int n = joint_stage_group(g, stage34_in, inv_p_rc_prev3[g],
                                       g_props_s2, g_n_s2, g_props_s3, g_n_s3,
                                       &real_kl3, &real_kl4,
                                       s34_surv[g], &real_in);
            s34_n[g] = n;
            if (!real_in) s34_real_all = 0;
        }

        /* Product of per-group Phase-2 survivor counts (Combine-B).
         * __int128 holds the full range (paper reports up to ~2^98). */
        n_combine_B = 1;
        for (int g = 0; g < NUM_GROUPS; g++)
            n_combine_B *= (unsigned __int128)s34_n[g];
        printf("\n### r2_keyspace ###\n");
        printf("%s (computed using %s)\n",
               s34_real_all ? "mk in r2_keyspace" : "mk not in r2_keyspace",
               phase1_unique ? "recovered Stage-1+2 key (Phase 1 unique)"
                             : "real Stage-1+2 candidate (Phase 1 not unique; estimate)");
        printf("r2_keyspace length:");
        for (int g = 0; g < NUM_GROUPS; g++) printf(" %d", s34_n[g]);
        printf("\n");
        fprintf(res_f, "\n### r2_keyspace ###\n");
        fprintf(res_f, "%s (computed using %s)\n",
               s34_real_all ? "mk in r2_keyspace" : "mk not in r2_keyspace",
               phase1_unique ? "recovered Stage-1+2 key (Phase 1 unique)"
                             : "real Stage-1+2 candidate (Phase 1 not unique; estimate)");
        fprintf(res_f, "r2_keyspace length:");
        for (int g = 0; g < NUM_GROUPS; g++) fprintf(res_f, " %d", s34_n[g]);
        fprintf(res_f, "\n");

        /* Verify the real master key is reachable from real (K̄[RL], K̄[RP]) +
         * each Combine-B candidate.  Cap enumeration at 2^24 for runtime. */
        if (n_combine_B > 0 && n_combine_B <= ((unsigned __int128)1 << 24)) {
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

    /* ====================================================================
     * Phase 3 (r3_keyspace) -- set 2, K̄_24 per nibble at X_24, applied to every
     * Phase-2 survivor (K̄_25, K̄_24) of every group.  Set 2 is peeled with the same
     * K̄_27, K̄_26 as Phase 2 (the recovered ones when Phase 1 is unique, else the
     * real Phase-1 candidate, the estimate Phase 2 also makes) and, per group,
     * with each K̄_25 value Phase 2 left.  Combine-C = product of the per-group
     * counts; it replaces Combine-B in the master-key count.
     * ==================================================================*/
    static Surv s3_surv[NUM_GROUPS][MAX_SURV_PER_GROUP];
    int s3_n[NUM_GROUPS] = {0};
    int s3_real_all = 0;
    unsigned __int128 n_combine_C = 1;   /* Phase-3 (Combine-C) survivor product */
    char mkb[48];
    if (!s34_skipped) {
        size_t n2 = (size_t)(num_str2 > 0 ? num_str2 : 1) * STRUCT_SIZE * 8;
        uint8_t* state25_2   = (uint8_t*)malloc(n2);
        uint8_t* stage34_in2 = (uint8_t*)malloc(n2);
        if (!state25_2 || !stage34_in2) { perror("malloc"); return 1; }
        compute_state25_buf(p3_kbar_RL, p3_kbar_RP, g_peeled2, num_str2, state25_2);
        prep_stage34_input(state25_2, num_str2, stage34_in2);
        s3_real_all = 1;
        for (int g = 0; g < NUM_GROUPS; g++) {
            uint8_t real_kl3 = extract_kbar_slice(g_real_key_eq[2], rem_nibs[g]);
            uint8_t real_kl4 = extract_kbar_slice(g_real_key_eq[3], cons_nibs[g]);
            int real_in = 0;
            s3_n[g] = set2_stage_group(g, stage34_in2, num_str2, s34_surv[g], s34_n[g],
                                       s3_surv[g], &real_kl3, &real_kl4, &real_in);
            if (!real_in) s3_real_all = 0;
        }
        n_combine_C = 1;
        for (int g = 0; g < NUM_GROUPS; g++) n_combine_C *= (unsigned __int128)s3_n[g];
        free(state25_2);
        free(stage34_in2);

        const char* how = p3_phase1_unique ? "recovered Stage-1+2 key (Phase 1 unique)"
                                           : "real Stage-1+2 candidate (Phase 1 not unique; estimate)";
        for (int o = 0; o < 2; o++) {
            FILE* f = o ? res_f : stdout;
            fprintf(f, "set-1 key space after Phases 1-2 (the one-set attack's count): %s\n",
                    u128dec(n_combine_A * n_combine_B, mkb));
            fprintf(f, "\n### r3_keyspace ###\n");
            fprintf(f, "%s (set 2: %d structures, a random byte of X_%d each, %d props at X_%d; computed using %s)\n",
                    s3_real_all ? "mk in r3_keyspace" : "mk not in r3_keyspace",
                    num_str2, FAULT_ROUND2, g_n_p3, SET2_PROP_ROUND, how);
            fprintf(f, "r3_keyspace length:");
            for (int g = 0; g < NUM_GROUPS; g++) fprintf(f, " %d", s3_n[g]);
            fprintf(f, "\n");
        }
    }

    /* ----- mk_keyspace -----
     * Full master-key candidate count = Combine-A (Phase 1) x Combine-C (Phases 2+3).
     * When Stage 3+4 is skipped, Phases 2 and 3 are not run, so only Combine-A
     * (Phase 1) is reported. */
    int mk_in = s12_real_all && (s34_skipped || s3_real_all);
    unsigned __int128 mk_total = s34_skipped ? n_combine_A : n_combine_A * n_combine_C;
    printf("\n### mk_keyspace ###\n");
    printf("%s\n", mk_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    fprintf(res_f, "\n### mk_keyspace ###\n");
    fprintf(res_f, "%s\n", mk_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (s34_skipped) {
        printf("mk_keyspace length: %s (Combine-A only; Stage 3+4 SKIPPED)\n", u128dec(n_combine_A, mkb));
        fprintf(res_f, "mk_keyspace length: %s (Combine-A only; Stage 3+4 SKIPPED)\n", u128dec(n_combine_A, mkb));
    } else {
        printf("mk_keyspace length: %s\n", u128dec(mk_total, mkb));
        fprintf(res_f, "mk_keyspace length: %s\n", u128dec(mk_total, mkb));
    }

    /* Unique candidate: rebuild the master key from the recovered K̄_27, K̄_26, K̄_25,
     * K̄_24 and check it on the known pair with a full 28-round encryption.  The
     * real master key is compared only afterwards. */
    if (!s34_skipped && mk_total == 1) {
        uint8_t kbar_RP2[8] = {0}, kbar_RP3[8] = {0};
        for (int g = 0; g < NUM_GROUPS; g++) {
            place_kbar_slice(kbar_RP2, s3_surv[g][0].kl, rem_nibs[g]);
            place_kbar_slice(kbar_RP3, s3_surv[g][0].kp, cons_nibs[g]);
        }
        uint8_t kpp[4][8], rkc[4][16], mk_rec[16];
        memcpy(kpp[0], p3_kbar_RL, 8); memcpy(kpp[1], p3_kbar_RP, 8);
        memcpy(kpp[2], kbar_RP2, 8);   memcpy(kpp[3], kbar_RP3, 8);
        for (int b = 0; b < 4; b++) { player(kpp[b]); k_pp_to_rk(kpp[b], rkc[b]); }
        recover_mk(rkc[0], rkc[1], rkc[2], rkc[3], mk_rec);
        uint8_t rk_rec[GIFT64_ROUNDS][16], st[8], c[8];
        key_schedule(rk_rec, mk_rec);
        for (int i = 0; i < 8; i++) st[i] = known_p[7 - i];
        encrypt_reduced(st, rk_rec, GIFT64_ROUNDS);
        for (int i = 0; i < 8; i++) c[i] = st[7 - i];
        int enc_ok = memcmp(c, known_c, 8) == 0;
        int mk_eq = memcmp(mk_rec, g_real_mk, 16) == 0;
        for (int o = 0; o < 2; o++) {
            FILE* f = o ? res_f : stdout;
            fprintf(f, "recovered master key: "); print_hex(f, mk_rec, 16); fprintf(f, "\n");
            fprintf(f, "28-round encryption check (fault-free P, C of set-1 structure 0): P = ");
            print_hex(f, known_p, 8); fprintf(f, ", C = "); print_hex(f, known_c, 8);
            fprintf(f, ", E_mk(P) = "); print_hex(f, c, 8);
            fprintf(f, " -> %s\n", enc_ok ? "PASS" : "FAIL");
            fprintf(f, "recovered master key = the master key drawn for the seed: %s\n", mk_eq ? "yes" : "NO");
        }
    }

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("\nTime: %.4fs\n", elapsed);
    fprintf(res_f, "\nTime: %.4fs\n", elapsed);

    fclose(res_f);
    free(g_peeled);
    free(g_peeled2);
    free(fault_bytes);
    free(fault_bytes2);
    free(state25_full);
    free(stage34_in);
    return 0;
}
