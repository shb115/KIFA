/*
 * BAKSHEESH 7-round attack — paper reproduction (Ghosh/Kundu/Saha, ePrint
 * 2025/2053 "DIFA-Rent" §4.1). File-driven, generic skeleton.
 *
 * Self-contained: cipher primitives inlined (mirroring
 * BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c, kept there as a standalone
 * reference).  Properties read from disk
 * — one file per distinguisher stage — so future "new attacks" (other
 * ciphers / rounds / distinguishers) can reuse this layout by swapping
 * cipher primitives and property file paths.
 *
 * Pipeline (DIFA-Rent, ePrint 2025/2053, §4.1):
 *   Stage 1  — Algorithm 1 (CheckDistinguisher) per Remainder group.
 *              6R-BIZ (= 5R-BIZ + 1R LS) properties loaded from
 *              properties_6r_nibble_fault.txt (32 weight-3 at N^34).
 *   Stage 2  — Algorithm 2 (Master-Key Recovery) using cyclic key
 *              schedule K^34 = ROL_128(P(U^35), 1).  Peels the R_34
 *              prefix, inverts R_34's S-box at R_34-invertible nibbles,
 *              then verifies every property of the 5R-BIZ distinguisher
 *              (properties_5r_nibble_fault.txt, 128 single-bit at N^33) whose support
 *              falls inside the reconstructable-nibble mask.
 *   Merge    — A × B survivors fully determine U^35; every Stage-2
 *              property is enforced.
 *
 * CLI:
 *   difa_rent_nibble_fault [num_str [seed]]
 *     num_str  : number of input-set structures (paper default 6)
 *     seed     : PRNG seed (default: current time)
 *   property files are hardcoded to
 *   ../../difa_rent_property/6r_nibble_fault/properties_{6r,5r}_nibble_fault.txt .
 *
 * Outputs `result.txt` and `optimal_order_analysis.txt` in the cwd.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * BAKSHEESH cipher primitives (Baksi et al., IACR ePrint 2023/750)
 * Exact copy of the tables + primitives from BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c
 * (kept there as a standalone reference). No behavioural divergence.
 * =======================================================================*/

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
static const uint8_t bks_rc[35] = {
     2,33,16, 9,36,19,40,53,26,13,
    38,51,56,61,62,31,14, 7,34,49,
    24,45,54,59,28,47,22,43,20,11,
     4, 3,32,17, 8
};

static uint8_t bks_inv_sbox[16];
static void bks_init(void) { for (int i = 0; i < 16; i++) bks_inv_sbox[bks_sbox[i]] = (uint8_t)i; }

static void slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++)
        s[i] = bks_sbox[s[i] & 0xf] | (uint8_t)(bks_sbox[(s[i] >> 4) & 0xf] << 4);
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
    s[1]  ^= (uint8_t)((c      ) & 1);           /* bit 8  */
    s[1]  ^= (uint8_t)((c >> 1) & 1) << 5;        /* bit 13 */
    s[2]  ^= (uint8_t)((c >> 2) & 1) << 3;        /* bit 19 */
    s[4]  ^= (uint8_t)((c >> 3) & 1) << 3;        /* bit 35 */
    s[8]  ^= (uint8_t)((c >> 4) & 1) << 3;        /* bit 67 */
    s[13] ^= (uint8_t)((c >> 5) & 1) << 2;        /* bit 106*/
}
static void key_add(uint8_t s[16], const uint8_t k[16]) {
    for (int i = 0; i < 16; i++) s[i] ^= k[i];
}
static void key_schedule(uint8_t rk[36][16], const uint8_t mk[16]) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int i = 1; i < 36; i++) {
        for (int j = 0; j < 16; j++) {
            uint8_t curr     = rk[i - 1][j];
            uint8_t next_b   = rk[i - 1][(j + 1) % 16];
            uint8_t shifted  = (uint8_t)(curr >> 1);
            uint8_t carry_in = (uint8_t)((next_b & 0x01) << 7);
            rk[i][j] = (uint8_t)(shifted | carry_in);
        }
    }
}
static void encrypt_reduced(uint8_t s[16], uint8_t rk[36][16], int total_rounds) {
    if (total_rounds <= 0) return;
    key_add(s, rk[0]);
    if (total_rounds > 35) total_rounds = 35;
    for (int r = 1; r <= total_rounds; r++) {
        slayer(s); player(s); rc_add(s, r - 1); key_add(s, rk[r]);
    }
}
static void encrypt_from(uint8_t s[16], uint8_t rk[36][16], int start_round) {
    if (start_round == 0) key_add(s, rk[0]);
    for (int r = start_round + 1; r <= 35; r++) {
        slayer(s); player(s); rc_add(s, r - 1); key_add(s, rk[r]);
    }
}

static void inv_slayer(uint8_t s[16]) {
    for (int i = 0; i < 16; i++) {
        uint8_t lo = bks_inv_sbox[s[i] & 0xf];
        uint8_t hi = bks_inv_sbox[(s[i] >> 4) & 0xf];
        s[i] = (uint8_t)(lo | (hi << 4));
    }
}

/* =========================================================================
 * Generic property loader (weight-agnostic)
 *
 * Input file format (both 6R and 5R files use the same convention):
 *   [...header any text...]
 *   [<any label>]
 *       support=[b0, b1, ...]
 *   ...
 * The parser only looks for `support=[...]` lines and ignores everything
 * else — so tier tags, group labels, comments, etc. are transparent.
 * =======================================================================*/
#define MAX_PROPS 128
typedef struct { int support[32]; int size; } Prop;

static Prop g_props[MAX_PROPS];   /* Stage 1: 6R-BIZ at N^34           */
static int  g_num_props;
static Prop g_props2[MAX_PROPS];  /* Stage 2: 5R-BIZ at N^33           */
static int  g_num_props2;

static int load_props(const char* fn, Prop* arr) {
    FILE* f = fopen(fn, "r");
    if (!f) { perror(fn); exit(1); }
    char line[1024];
    int n = 0;
    while (n < MAX_PROPS && fgets(line, sizeof line, f)) {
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
 * Stage 1: Algorithm 1 (CheckDistinguisher)
 *    For each Remainder group g, exhaustive 16-bit subkey search retaining
 *    guesses that satisfy every group-internal 6R-BIZ property.
 * =======================================================================*/
static int      g_num_str;
static uint8_t* g_peeled;
static uint8_t  g_guessed[32];
static uint8_t  g_real_key_eq[16];
static int      g_is_guessed[32];
static int      g_real_found = 0;
static int      g_real_dropped = 0;   /* correct candidate lost to MAX_CAND */
static int      g_cand_truncated = 0; /* some group saturated MAX_CAND */

#define NUM_GROUPS     8
#define NIBS_PER_GROUP 4
#define MAX_CAND       65536    /* = 2^16: the FULL per-group candidate space
                                 * (4 nibbles x 16 values), so truncation is
                                 * impossible, not merely unlikely.  2 MB total. */
static uint8_t  alive[NUM_GROUPS][MAX_CAND][NIBS_PER_GROUP];
static int      n_alive[NUM_GROUPS];
static int      group_nib[NUM_GROUPS][NIBS_PER_GROUP];
static int      g_cur_group = -1;
static long long g_cand_count = 0;

/* Check a single 6R-BIZ property given current partial guess. */
static int check_prop(int p) {
    for (int s = 0; s < g_num_str; s++) {
        uint8_t sum = 0;
        for (int j = 0; j < 16; j++) {
            uint8_t pxor = 0;
            /* Collect unique nibbles touched by this property. */
            int nibs[8], nc = 0;
            for (int b = 0; b < g_props[p].size; b++) {
                int nib = g_props[p].support[b] / 4;
                int f = 0;
                for (int k = 0; k < nc; k++) if (nibs[k] == nib) f = 1;
                if (!f) nibs[nc++] = nib;
            }
            for (int k = 0; k < nc; k++) {
                int n = nibs[k];
                uint8_t zb = (g_peeled + (s * 16 + j) * 16)[n / 2];
                uint8_t zn = (n % 2 == 0) ? (zb & 0xf) : (zb >> 4);
                uint8_t xn = bks_inv_sbox[(zn ^ g_guessed[n]) & 0xf];
                for (int b = 0; b < g_props[p].size; b++)
                    if (g_props[p].support[b] / 4 == n)
                        pxor ^= (uint8_t)((xn >> (g_props[p].support[b] % 4)) & 1);
            }
            sum ^= pxor;
        }
        if (sum != 0) return 0;
    }
    return 1;
}

static void search(const int* nibs, const int* set_props, int p_count, int i, int tot) {
    if (i == tot) {
        g_cand_count++;
        int match = 1;
        for (int k = 0; k < tot; k++) {
            uint8_t real = (nibs[k] % 2 == 0)
                         ? (uint8_t)(g_real_key_eq[nibs[k] / 2] & 0xf)
                         : (uint8_t)(g_real_key_eq[nibs[k] / 2] >> 4);
            if (g_guessed[nibs[k]] != real) match = 0;
        }
        /* g_real_found must mean the correct candidate was KEPT, not merely
         * enumerated.  A group that saturates MAX_CAND discards candidates,
         * and counting a discarded one made mk in r1_keyspace a false positive. */
        if (g_cur_group >= 0 && n_alive[g_cur_group] < MAX_CAND) {
            int k = n_alive[g_cur_group]++;
            for (int m = 0; m < tot; m++) alive[g_cur_group][k][m] = g_guessed[nibs[m]];
            if (match) g_real_found = 1;
        } else if (g_cur_group >= 0) {
            g_cand_truncated = 1;
            if (match) g_real_dropped = 1;
        }
        return;
    }
    int n = nibs[i];
    g_is_guessed[n] = 1;
    for (int g = 0; g < 16; g++) {
        g_guessed[n] = (uint8_t)g;
        int ok = 1;
        for (int k = 0; k < p_count; k++) {
            int pp = set_props[k];
            int complete = 1;
            for (int b = 0; b < g_props[pp].size; b++)
                if (!g_is_guessed[g_props[pp].support[b] / 4]) { complete = 0; break; }
            if (complete) {
                int involves = 0;
                for (int b = 0; b < g_props[pp].size; b++)
                    if (g_props[pp].support[b] / 4 == n) { involves = 1; break; }
                if (involves && !check_prop(pp)) { ok = 0; break; }
            }
        }
        if (ok) search(nibs, set_props, p_count, i + 1, tot);
    }
    g_is_guessed[n] = 0;
}

/* Greedy nibble-order heuristic for a Remainder-group group. */
static void greedy_order(const int* group, int cs, int order[4],
                         int set_props[MAX_PROPS], int* spc) {
    int ov[32] = {0}, ocp[MAX_PROPS] = {0};
    int os = 0;
    while (os < cs) {
        int best = -1, max_new = -1;
        for (int i = 0; i < cs; i++) {
            if (ov[group[i]]) continue;
            int cnt = 0;
            for (int j = 0; j < g_num_props; j++) {
                if (ocp[j]) continue;
                int complete = 1;
                for (int b = 0; b < g_props[j].size; b++) {
                    int nib = g_props[j].support[b] / 4;
                    if (nib != group[i] && !ov[nib]) { complete = 0; break; }
                }
                if (complete) cnt++;
            }
            if (cnt > max_new) { max_new = cnt; best = group[i]; }
        }
        order[os++] = best;
        ov[best] = 1;
        for (int j = 0; j < g_num_props; j++) {
            if (ocp[j]) continue;
            int complete = 1;
            for (int b = 0; b < g_props[j].size; b++)
                if (!ov[g_props[j].support[b] / 4]) { complete = 0; break; }
            if (complete) ocp[j] = 1;
        }
    }
    *spc = 0;
    for (int j = 0; j < g_num_props; j++) {
        int in = 1;
        for (int b = 0; b < g_props[j].size; b++) {
            int f = 0;
            for (int k = 0; k < cs; k++)
                if (group[k] == g_props[j].support[b] / 4) { f = 1; break; }
            if (!f) { in = 0; break; }
        }
        if (in && *spc < MAX_PROPS) set_props[(*spc)++] = j;
    }
}

/* =========================================================================
 * Stage 2: Algorithm 2 (Master-Key Recovery) — file-driven & generic
 *
 * BAKSHEESH combo partition is hardcoded here (matches DIFA-Rent §4.1):
 *     COMBO_A = {0, 3, 4, 7}
 *     COMBO_B = {1, 2, 5, 6}
 * For a different cipher / attack reuse this skeleton by swapping the
 * partition + cipher primitives; the property-checking layer is unchanged.
 *
 * Distinguisher check is fully file-driven: load any balanced-property
 * file (any weight), a property is "usable" for a given combo iff all its
 * support nibbles lie in the R_34-invertible set.  For every usable
 * property, XOR-sum its support bits over the 16 faults — must be zero.
 * =======================================================================*/

static const int COMBO_A_GROUPS[4] = {0, 3, 4, 7};
static const int COMBO_B_GROUPS[4] = {1, 2, 5, 6};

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
static void place_cand(uint8_t u35[16], int gid, const uint8_t cand[NIBS_PER_GROUP]) {
    for (int k = 0; k < NIBS_PER_GROUP; k++) {
        int n = group_nib[gid][k];
        if (n % 2 == 0) u35[n / 2] = (uint8_t)((u35[n / 2] & 0xf0) | (cand[k] & 0xf));
        else            u35[n / 2] = (uint8_t)((u35[n / 2] & 0x0f) | ((cand[k] & 0xf) << 4));
    }
}
static inline void inv_s_one(uint8_t a[16], int n) {
    if (n % 2 == 0) {
        uint8_t lo = bks_inv_sbox[a[n / 2] & 0xf];
        a[n / 2] = (uint8_t)((a[n / 2] & 0xf0) | lo);
    } else {
        uint8_t hi = bks_inv_sbox[(a[n / 2] >> 4) & 0xf];
        a[n / 2] = (uint8_t)((a[n / 2] & 0x0f) | (hi << 4));
    }
}

typedef struct {
    int r34_inv[32];          /* N^33 nibble indices that are reconstructable */
    int r34_inv_cnt;
    int usable[MAX_PROPS];    /* indices of Stage-2 props all-inside-invertible */
    int n_usable;
} stage2_ctx_t;

/* Precompute r34_inv list + usable Stage-2 property indices for this combo. */
static void build_stage2_ctx(const int groups[4], stage2_ctx_t* ctx) {
    uint8_t u35_mask[16]; build_u35_known_mask(groups, u35_mask);
    uint8_t k35_mask[16]; memcpy(k35_mask, u35_mask, 16); player(k35_mask);
    uint8_t k34_mask[16]; shift_left_1(k34_mask, k35_mask);
    uint8_t tmp[16];
    for (int i = 0; i < 16; i++) tmp[i] = (uint8_t)(u35_mask[i] & k34_mask[i]);
    uint8_t slayer_mask[16]; memcpy(slayer_mask, tmp, 16); inv_player(slayer_mask);
    ctx->r34_inv_cnt = extract_invertible_nibbles(slayer_mask, ctx->r34_inv);

    /* A Stage-2 property is "usable" iff every support bit lies in a
     * nibble that the current combo can reconstruct. */
    ctx->n_usable = 0;
    for (int p = 0; p < g_num_props2; p++) {
        int all_in = 1;
        for (int b = 0; b < g_props2[p].size; b++) {
            int nib = g_props2[p].support[b] / 4;
            int found = 0;
            for (int k = 0; k < ctx->r34_inv_cnt; k++)
                if (ctx->r34_inv[k] == nib) { found = 1; break; }
            if (!found) { all_in = 0; break; }
        }
        if (all_in && ctx->n_usable < MAX_PROPS)
            ctx->usable[ctx->n_usable++] = p;
    }
}

/* Full merge ctx: every nibble invertible, every Stage-2 property usable. */
static void build_merge_ctx(stage2_ctx_t* ctx) {
    ctx->r34_inv_cnt = 0;
    for (int n = 0; n < 32; n++) ctx->r34_inv[ctx->r34_inv_cnt++] = n;
    ctx->n_usable = 0;
    for (int p = 0; p < g_num_props2; p++) ctx->usable[ctx->n_usable++] = p;
}

/* Verify one structure's 16 faulted ciphertexts:
 *     peel R_35 (XOR U^35, inv_S)              -> N^34
 *     XOR K^34, rc_add RC_33, inv_P            -> slayer(N^34)
 *     inv_S at R_34-invertible nibbles         -> N^33 (partial)
 * For each usable Stage-2 property, XOR-sum its support bits over the 16
 * faults; must be 0 (paper Algorithm 2 step 16, generalized). */
static int struct_ok(const uint8_t u35[16], const uint8_t k34[16],
                     int s, const stage2_ctx_t* ctx) {
    uint8_t n33[16][16];      /* [fault_j][byte] partial N^33 per fault */
    for (int j = 0; j < 16; j++) {
        uint8_t a[16];
        for (int i = 0; i < 16; i++) a[i] = g_peeled[(s * 16 + j) * 16 + i] ^ u35[i];
        inv_slayer(a);
        for (int i = 0; i < 16; i++) a[i] ^= k34[i];
        rc_add(a, 33);
        inv_player(a);
        for (int k = 0; k < ctx->r34_inv_cnt; k++) inv_s_one(a, ctx->r34_inv[k]);
        memcpy(n33[j], a, 16);
    }
    /* Each usable property: XOR support bits across 16 faults, expect 0. */
    for (int k = 0; k < ctx->n_usable; k++) {
        int p = ctx->usable[k];
        uint8_t sum = 0;
        for (int j = 0; j < 16; j++) {
            uint8_t pxor = 0;
            for (int b = 0; b < g_props2[p].size; b++) {
                int bit = g_props2[p].support[b];
                pxor ^= (uint8_t)((n33[j][bit >> 3] >> (bit & 7)) & 1);
            }
            sum ^= pxor;
        }
        if (sum != 0) return 0;
    }
    return 1;
}

/* Growable survivor buffer.  There is no cap: a candidate is never
 * discarded, so a missing real key can only mean the attack filtered it.
 * If memory truly runs out we abort loudly rather than truncate. */
typedef struct { uint8_t (*v)[16]; long long n, cap; } survbuf_t;
static void sb_push(survbuf_t* b, const uint8_t x[16]) {
    if (b->n == b->cap) {
        long long nc = b->cap ? b->cap * 2 : (1LL << 20);
        void* q = realloc(b->v, (size_t)nc * 16);
        if (!q) {
            fprintf(stderr, "FATAL: out of memory growing survivor buffer to %lld entries\n", nc);
            exit(2);
        }
        b->v = (uint8_t(*)[16])q; b->cap = nc;
    }
    memcpy(b->v[b->n++], x, 16);
}
static void sb_free(survbuf_t* b) { free(b->v); b->v = NULL; b->n = b->cap = 0; }

static long long run_combo(const int groups[4], survbuf_t* out) {
    stage2_ctx_t ctx; build_stage2_ctx(groups, &ctx);
    int c[4] = {
        n_alive[groups[0]], n_alive[groups[1]], n_alive[groups[2]], n_alive[groups[3]]
    };
    for (int i0 = 0; i0 < c[0]; i0++)
    for (int i1 = 0; i1 < c[1]; i1++)
    for (int i2 = 0; i2 < c[2]; i2++)
    for (int i3 = 0; i3 < c[3]; i3++) {
        uint8_t u35[16] = {0};
        place_cand(u35, groups[0], alive[groups[0]][i0]);
        place_cand(u35, groups[1], alive[groups[1]][i1]);
        place_cand(u35, groups[2], alive[groups[2]][i2]);
        place_cand(u35, groups[3], alive[groups[3]][i3]);
        uint8_t k35[16]; memcpy(k35, u35, 16); player(k35);
        uint8_t k34[16]; shift_left_1(k34, k35);
        int all_ok = 1;
        for (int s = 0; s < g_num_str; s++)
            if (!struct_ok(u35, k34, s, &ctx)) { all_ok = 0; break; }
        if (all_ok) sb_push(out, u35);
    }
    return out->n;
}

static long long final_merge(const uint8_t g1[][16], long long n1,
                             const uint8_t g2[][16], long long n2,
                             survbuf_t* out) {
    stage2_ctx_t ctx; build_merge_ctx(&ctx);
    for (long long i = 0; i < n1; i++) for (long long j = 0; j < n2; j++) {
        uint8_t u35[16];
        for (int k = 0; k < 16; k++) u35[k] = (uint8_t)(g1[i][k] ^ g2[j][k]);
        uint8_t k35[16]; memcpy(k35, u35, 16); player(k35);
        uint8_t k34[16]; shift_left_1(k34, k35);
        int ok = 1;
        for (int s = 0; s < g_num_str && ok; s++)
            if (!struct_ok(u35, k34, s, &ctx)) ok = 0;
        if (ok) sb_push(out, u35);
    }
    return out->n;
}

/* Check if the real partial U^35 (for a given 4-group subset) is among the
 * combo survivors.  Survivors store the 4 nibbles per group at their
 * natural positions; other 16 nibbles are zero-padded. */
static int real_in_combo(const uint8_t surv[][16], long long n, const int groups[4]) {
    for (int i = 0; i < n; i++) {
        int match = 1;
        for (int g = 0; g < 4; g++) {
            int gid = groups[g];
            int nibs[4] = { gid, gid + 8, gid + 16, gid + 24 };
            for (int k = 0; k < 4; k++) {
                int nb = nibs[k];
                uint8_t got  = (nb % 2 == 0) ? (surv[i][nb/2] & 0xf)
                                              : (surv[i][nb/2] >> 4);
                uint8_t real = (nb % 2 == 0) ? (g_real_key_eq[nb/2] & 0xf)
                                              : (g_real_key_eq[nb/2] >> 4);
                if (got != real) { match = 0; break; }
            }
            if (!match) break;
        }
        if (match) return 1;
    }
    return 0;
}

/* =========================================================================
 * Entry point
 * =======================================================================*/

int main(int argc, char** argv) {
    /* Unified CLI:  [num_str [seed]]
     * Property files are hardcoded defaults (use a different binary if you
     * need to swap them). */
    int       num_str = (argc >= 2) ? atoi(argv[1]) : 6;    /* paper default */
    unsigned  seed    = (argc >= 3) ? (unsigned)strtoul(argv[2], NULL, 10) : (unsigned)time(NULL);
    const char* prop6r = "../../difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt";
    const char* prop5r = "../../difa_rent_property/6r_nibble_fault/properties_5r_nibble_fault.txt";

    clock_t t0 = clock();

    g_num_str = num_str;
    bks_init();
    srand(seed);
    g_num_props  = load_props(prop6r, g_props);
    g_num_props2 = load_props(prop5r, g_props2);

    FILE* res_f = fopen("result.txt", "w");
    FILE* ana_f = fopen("optimal_order_analysis.txt", "w");
    if (!res_f || !ana_f) { perror("open output"); return 1; }

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", num_str);
    printf("Stage1_6R:  %s (%d props)\n", prop6r, g_num_props);
    printf("Stage2_5R:  %s (%d props)\n", prop5r, g_num_props2);
    printf("### 7-round key-recovery ###\n");
    fprintf(res_f, "[seed]      %u\n", seed);
    fprintf(res_f, "NUM_STR:    %d\n", num_str);
    fprintf(res_f, "Stage1_6R:  %s (%d props)\n", prop6r, g_num_props);
    fprintf(res_f, "Stage2_5R:  %s (%d props)\n", prop5r, g_num_props2);
    fprintf(res_f, "### 7-round key-recovery ###\n");

    /* --- Fault simulation (fault at N^28, 7R attack) --- */
    uint8_t mk[16];
    for (int i = 0; i < 16; i++) mk[i] = (uint8_t)rand();
    uint8_t rk[36][16];
    key_schedule(rk, mk);

    g_peeled = (uint8_t*)malloc((size_t)num_str * 16 * 16);
    int fault_round = 35 - 7;   /* attack_rounds = 7; fault_round = 28 */

    for (int s = 0; s < num_str; s++) {
        uint8_t base_p[16];
        for (int i = 0; i < 16; i++) base_p[i] = (uint8_t)rand();
        uint8_t st[16];
        for (int i = 0; i < 16; i++) st[i] = base_p[15 - i];
        encrypt_reduced(st, rk, fault_round);
        for (int i = 0; i < 16; i++) {
            uint8_t s_f[16];
            memcpy(s_f, st, 16);
            s_f[0] = (uint8_t)((s_f[0] & 0xf0) | i);
            encrypt_from(s_f, rk, fault_round);
            rc_add(s_f, 34);                /* peel final-round RC (index 34) */
            inv_player(s_f);
            memcpy(g_peeled + (s * 16 + i) * 16, s_f, 16);
        }
    }
    memcpy(g_real_key_eq, rk[35], 16);
    inv_player(g_real_key_eq);

    /* -------------------------------------------------------------
     * r1_keyspace — Stage 1 (paper Algorithm 1) per Remainder group.
     * Recovers 4 nibbles of K^35 (equivalently U^35 = inv_P(K^35))
     * per Remainder group {g, g+8, g+16, g+24}.  Result: 8 independent
     * sub-keyspaces each of size ≈ 2^4.
     * ------------------------------------------------------------- */
    printf("\n### r1_keyspace ###\n");
    fprintf(res_f, "\n### r1_keyspace ###\n");
    fprintf(ana_f, "=== Paper Algorithm 1 — per Remainder group ===\n\n");

    int r1_all_in = 1;
    for (int r = 0; r < NUM_GROUPS; r++) {
        n_alive[r] = 0;
        int group[NIBS_PER_GROUP] = { r, r + 8, r + 16, r + 24 };
        int order[NIBS_PER_GROUP], spc = 0;
        int set_props[MAX_PROPS];
        memcpy(group_nib[r], group, sizeof group);
        greedy_order(group, NIBS_PER_GROUP, order, set_props, &spc);
        for (int k = 0; k < NIBS_PER_GROUP; k++) group_nib[r][k] = order[k];
        fprintf(ana_f, "Set %d (Remainder group %d): nibbles {%d %d %d %d}, "
                       "%d internal props\n",
                r, r, order[0], order[1], order[2], order[3], spc);

        g_cand_count = 0;
        g_real_found = 0;
        g_cur_group  = r;
        search(order, set_props, spc, 0, NIBS_PER_GROUP);
        if (!g_real_found) r1_all_in = 0;
    }
    g_cur_group = -1;
    printf("%s\n", r1_all_in ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    printf("r1_keyspace length:");
    for (int r = 0; r < NUM_GROUPS; r++) printf(" %d", n_alive[r]);
    printf("\n");
    fprintf(res_f, "%s\n", r1_all_in ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    fprintf(res_f, "r1_keyspace length:");
    for (int r = 0; r < NUM_GROUPS; r++) fprintf(res_f, " %d", n_alive[r]);
    fprintf(res_f, "\n");

    /* -------------------------------------------------------------
     * r2_keyspace — Stage 2 (paper Algorithm 2).  Combines 4 Remainder
     * groups via the key schedule K^34 = ROL_128(P(U^35), 1), peels one
     * more round (R_34) and enforces every 5R-BIZ property whose support
     * lies in the R_34-invertible nibble mask of the combo.
     * Two partial recoveries: groups {0,3,4,7} and {1,2,5,6}.
     * ------------------------------------------------------------- */
    printf("\n### r2_keyspace ###\n");
    fprintf(res_f, "\n### r2_keyspace ###\n");

    /* No fixed cap: these grow on demand (see survbuf_t). */
    survbuf_t sa = {0}, sb = {0}, sf = {0};

    long long na = run_combo(COMBO_A_GROUPS, &sa);
    int real_a = real_in_combo(sa.v, na, COMBO_A_GROUPS);
    long long nb = run_combo(COMBO_B_GROUPS, &sb);
    int real_b = real_in_combo(sb.v, nb, COMBO_B_GROUPS);
    int r2_all_in = real_a && real_b;
    printf("%s\n", r2_all_in ? "mk in r2_keyspace" : "mk not in r2_keyspace");
    printf("r2_keyspace length: %lld %lld\n", na, nb);
    fprintf(res_f, "%s\n", r2_all_in ? "mk in r2_keyspace" : "mk not in r2_keyspace");
    fprintf(res_f, "r2_keyspace length: %lld %lld\n", na, nb);

    /* -------------------------------------------------------------
     * mk_keyspace — final A × B merge.  U^35 now fully specified at
     * every nibble; we enforce every 5R-BIZ property (128 balance
     * checks × num_str).  Output: candidate master-key set.
     * ------------------------------------------------------------- */
    printf("\n### mk_keyspace ###\n");
    fprintf(res_f, "\n### mk_keyspace ###\n");

    long long nf = final_merge(sa.v, na, sb.v, nb, &sf);
    int real_in_final = 0;
    for (long long i = 0; i < nf && !real_in_final; i++) {
        int match = 1;
        for (int j = 0; j < 16; j++)
            if (sf.v[i][j] != g_real_key_eq[j]) { match = 0; break; }
        if (match) real_in_final = 1;
    }
    printf("%s\n", real_in_final ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    printf("mk_keyspace length: %lld\n", nf);
    fprintf(res_f, "%s\n", real_in_final ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    fprintf(res_f, "mk_keyspace length: %lld\n", nf);

    /* Truncation report: any of these means the candidate set was cut short,
     * so a missing real key says nothing about the attack itself. */
    if (g_cand_truncated || g_real_dropped) {
        const char* t1 = g_cand_truncated ? "MAX_CAND" : "-";
        const char* t2 = g_real_dropped   ? "REAL-KEY-DROPPED" : "-";
        printf("TRUNCATED: %s %s\n", t1, t2);
        fprintf(res_f, "TRUNCATED: %s %s\n", t1, t2);
    }

    sb_free(&sa); sb_free(&sb); sb_free(&sf);

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("\nTime: %.4fs\n", elapsed);
    fprintf(res_f, "\nTime: %.4fs\n", elapsed);

    fclose(res_f);
    fclose(ana_f);
    free(g_peeled);
    return 0;
}
