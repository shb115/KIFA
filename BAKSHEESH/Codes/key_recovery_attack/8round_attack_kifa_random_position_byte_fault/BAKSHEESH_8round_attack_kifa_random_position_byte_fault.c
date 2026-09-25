/* === RANDOM-POSITION VARIANT (KIFA Attack 2 on BAKSHEESH) ===
 * Faults a UNIFORMLY RANDOM byte per structure (true random-position byte-fault
 * model: the attacker does NOT control which byte is hit).  Stage 2 uses the
 * position-invariant 6R core (112 properties = intersection of the per-byte
 * kernel bases over all 16 fault-byte positions), which stays balanced no matter
 * which byte is faulted.  Stage 1 7R properties (32) are already fully
 * position-invariant.  Companion to the chosen-position attack
 * 8round_attack_kifa_byte_fault (random byte fault, fixed position, 126 6R props).
 */
/*
 * BAKSHEESH 8-round attack (KIFA) — reads the kernel-mined balanced
 * properties under BAKSHEESH/Codes/kifa_property/7r_byte_fault/.
 *
 *   Stage 1 :  properties_7r_byte_fault.txt  (32 props at N^34, post-P)
 *              = 7R distinguisher (6R BIZ + LS extension), byte fault.
 *   Stage 2 :  properties_6r_posinv.txt (112 props at N^33, position-invariant)
 *              = 6R BIZ core.  May have discovery artifacts for fault positions
 *              differing from the validation run; the self-check reports them.
 *
 * Pipeline (DIFA-Rent, ePrint 2025/2053, §4.1 for 7R):
 *   Stage 1 — per Remainder group {g, g+8, g+16, g+24}: exhaustive
 *             16-bit subkey search with Stage-1 props.  Converges to
 *             ~2^4 candidates per group.
 *   Stage 2 — combo A = {0,3,4,7}, combo B = {1,2,5,6}.  Derive K^34 =
 *             ROL_128(P(U^35), 1), peel the R_34 prefix, inv_S at
 *             R_34-invertible nibbles, enforce every Stage-2 prop whose
 *             support lies in the reconstructable-nibble mask.
 *   Merge   — A × B → full U^35 → every Stage-2 prop enforced.
 *
 * A runtime self-check tests every loaded Stage-2 prop against the real
 * key on this simulation and reports how many fail.  It removes none: the
 * attack always runs with the full loaded set, because dropping props that
 * fail on the real key would use knowledge a real attacker does not have.
 *
 * CLI:  kifa_byte_fault [num_str [seed]]
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * BAKSHEESH cipher primitives (Baksi et al., IACR ePrint 2023/750)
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
    s[1]  ^= (uint8_t)((c      ) & 1);
    s[1]  ^= (uint8_t)((c >> 1) & 1) << 5;
    s[2]  ^= (uint8_t)((c >> 2) & 1) << 3;
    s[4]  ^= (uint8_t)((c >> 3) & 1) << 3;
    s[8]  ^= (uint8_t)((c >> 4) & 1) << 3;
    s[13] ^= (uint8_t)((c >> 5) & 1) << 2;
}
static void key_add(uint8_t s[16], const uint8_t k[16]) {
    for (int i = 0; i < 16; i++) s[i] ^= k[i];
}
static void key_schedule(uint8_t rk[36][16], const uint8_t mk[16]) {
    for (int i = 0; i < 16; i++) rk[0][i] = mk[15 - i];
    for (int i = 1; i < 36; i++) {
        for (int j = 0; j < 16; j++) {
            uint8_t curr = rk[i - 1][j];
            uint8_t nb   = rk[i - 1][(j + 1) % 16];
            rk[i][j] = (uint8_t)((curr >> 1) | ((nb & 0x01) << 7));
        }
    }
}
static void encrypt_reduced(uint8_t s[16], uint8_t rk[36][16], int N) {
    if (N <= 0) return;
    key_add(s, rk[0]);
    if (N > 35) N = 35;
    for (int r = 1; r <= N; r++) {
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
 * Attack-specific parameters (edit these to retarget other rounds/ciphers)
 * =======================================================================*/
#define ATTACK_ROUNDS   8
#define FAULT_BITS      8
#define STRUCT_SIZE     (1 << FAULT_BITS)
#define FAULT_ROUND     (35 - ATTACK_ROUNDS)   /* = 27 */
#define DEFAULT_PROP1   "../../kifa_property/7r_byte_fault/properties_7r_byte_fault.txt"
#define DEFAULT_PROP2   "../../kifa_property/7r_byte_fault/properties_6r_posinv.txt"

/* =========================================================================
 * Property loader
 * =======================================================================*/
#define MAX_PROPS 128
typedef struct { int support[32]; int size; } Prop;

static Prop g_props[MAX_PROPS];      /* Stage 1 : 6R LS at N^34   */
static int  g_num_props = 0;
static Prop g_props2[MAX_PROPS];     /* Stage 2 : kernel at N^33  */
static int  g_num_props2 = 0;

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
 * Stage 1: per Remainder group, exhaustive 16-bit subkey search with
 *          Stage-1 LS props at N^34.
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

static int check_prop(int p) {
    for (int s = 0; s < g_num_str; s++) {
        uint8_t sum = 0;
        for (int j = 0; j < STRUCT_SIZE; j++) {
            uint8_t pxor = 0;
            int nibs[8], nc = 0;
            for (int b = 0; b < g_props[p].size; b++) {
                int nib = g_props[p].support[b] / 4;
                int f = 0;
                for (int k = 0; k < nc; k++) if (nibs[k] == nib) f = 1;
                if (!f) nibs[nc++] = nib;
            }
            for (int k = 0; k < nc; k++) {
                int n = nibs[k];
                uint8_t zb = (g_peeled + (s * STRUCT_SIZE + j) * 16)[n / 2];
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
 * Stage 2: 4-group combo + merge with kernel props at N^33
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
    int r34_inv[32];        int r34_inv_cnt;
    int usable[MAX_PROPS];  int n_usable;
} stage2_ctx_t;

static void build_stage2_ctx(const int groups[4], stage2_ctx_t* ctx) {
    uint8_t u35_mask[16]; build_u35_known_mask(groups, u35_mask);
    uint8_t k35_mask[16]; memcpy(k35_mask, u35_mask, 16); player(k35_mask);
    uint8_t k34_mask[16]; shift_left_1(k34_mask, k35_mask);
    uint8_t tmp[16];
    for (int i = 0; i < 16; i++) tmp[i] = (uint8_t)(u35_mask[i] & k34_mask[i]);
    uint8_t slayer_mask[16]; memcpy(slayer_mask, tmp, 16); inv_player(slayer_mask);
    ctx->r34_inv_cnt = extract_invertible_nibbles(slayer_mask, ctx->r34_inv);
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

static void build_merge_ctx(stage2_ctx_t* ctx) {
    ctx->r34_inv_cnt = 0;
    for (int n = 0; n < 32; n++) ctx->r34_inv[ctx->r34_inv_cnt++] = n;
    ctx->n_usable = 0;
    for (int p = 0; p < g_num_props2; p++) ctx->usable[ctx->n_usable++] = p;
}

static int struct_ok(const uint8_t u35[16], const uint8_t k34[16],
                     int s, const stage2_ctx_t* ctx) {
    uint8_t n33[STRUCT_SIZE][16];
    for (int j = 0; j < STRUCT_SIZE; j++) {
        uint8_t a[16];
        for (int i = 0; i < 16; i++) a[i] = g_peeled[(s * STRUCT_SIZE + j) * 16 + i] ^ u35[i];
        inv_slayer(a);
        for (int i = 0; i < 16; i++) a[i] ^= k34[i];
        rc_add(a, 33);
        inv_player(a);
        for (int k = 0; k < ctx->r34_inv_cnt; k++) inv_s_one(a, ctx->r34_inv[k]);
        memcpy(n33[j], a, 16);
    }
    for (int k = 0; k < ctx->n_usable; k++) {
        int p = ctx->usable[k];
        uint8_t sum = 0;
        for (int j = 0; j < STRUCT_SIZE; j++) {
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

static int real_in_combo(const uint8_t surv[][16], long long n, const int groups[4]) {
    for (int i = 0; i < n; i++) {
        int match = 1;
        for (int g = 0; g < 4 && match; g++) {
            int gid = groups[g];
            int nibs[4] = { gid, gid + 8, gid + 16, gid + 24 };
            for (int k = 0; k < 4; k++) {
                int nb = nibs[k];
                uint8_t got  = (nb % 2 == 0) ? (surv[i][nb/2] & 0xf) : (surv[i][nb/2] >> 4);
                uint8_t real = (nb % 2 == 0) ? (g_real_key_eq[nb/2] & 0xf) : (g_real_key_eq[nb/2] >> 4);
                if (got != real) { match = 0; break; }
            }
        }
        if (match) return 1;
    }
    return 0;
}

/* Self-check (diagnostic only): count the Stage-2 props that do not balance
 * for the real key on this simulation.  Nothing is removed; the attack runs
 * with every loaded prop.  Returns the number of props that fail. */
static int self_check_props2(void) {
    uint8_t u35[16]; memcpy(u35, g_real_key_eq, 16);
    uint8_t k35[16]; memcpy(k35, u35, 16); player(k35);
    uint8_t k34[16]; shift_left_1(k34, k35);
    int n_fail = 0;
    for (int p = 0; p < g_num_props2; p++) {
        int ok = 1;
        for (int s = 0; s < g_num_str && ok; s++) {
            uint8_t n33[STRUCT_SIZE][16];
            for (int j = 0; j < STRUCT_SIZE; j++) {
                uint8_t a[16];
                for (int i = 0; i < 16; i++) a[i] = g_peeled[(s * STRUCT_SIZE + j) * 16 + i] ^ u35[i];
                inv_slayer(a);
                for (int i = 0; i < 16; i++) a[i] ^= k34[i];
                rc_add(a, 33);
                inv_player(a);
                for (int n = 0; n < 32; n++) inv_s_one(a, n);
                memcpy(n33[j], a, 16);
            }
            uint8_t sum = 0;
            for (int j = 0; j < STRUCT_SIZE; j++) {
                uint8_t px = 0;
                for (int b = 0; b < g_props2[p].size; b++) {
                    int bit = g_props2[p].support[b];
                    px ^= (uint8_t)((n33[j][bit >> 3] >> (bit & 7)) & 1);
                }
                sum ^= px;
            }
            if (sum != 0) ok = 0;
        }
        if (!ok) n_fail++;
    }
    /* Report only.  Dropping these props would use knowledge of the real key,
     * which a real attacker does not have, so the set is left intact. */
    return n_fail;
}

/* =========================================================================
 * Entry point
 * =======================================================================*/
int main(int argc, char** argv) {
    /* Unified CLI:  [num_str [seed]] */
    int       num_str = (argc >= 2) ? atoi(argv[1]) : 6;
    unsigned  seed    = (argc >= 3) ? (unsigned)strtoul(argv[2], NULL, 10) : (unsigned)time(NULL);
    const char* prop1 = DEFAULT_PROP1;
    const char* prop2 = DEFAULT_PROP2;

    clock_t t0 = clock();
    g_num_str = num_str;
    bks_init();
    srand(seed);
    g_num_props  = load_props(prop1, g_props,  MAX_PROPS);
    g_num_props2 = load_props(prop2, g_props2, MAX_PROPS);

    FILE* res_f = fopen("result.txt", "w");
    FILE* ana_f = fopen("optimal_order_analysis.txt", "w");
    if (!res_f || !ana_f) { perror("open output"); return 1; }

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", num_str);
    printf("Stage1_n34: %s (%d props)\n", prop1, g_num_props);
    printf("Stage2_n33: %s (%d props)\n", prop2, g_num_props2);
    fprintf(res_f, "[seed]      %u\n", seed);
    fprintf(res_f, "NUM_STR:    %d\n", num_str);
    fprintf(res_f, "Stage1_n34: %s (%d props)\n", prop1, g_num_props);
    fprintf(res_f, "Stage2_n33: %s (%d props)\n", prop2, g_num_props2);
    printf("### %d-round key-recovery (KIFA) ###\n", ATTACK_ROUNDS);
    fprintf(res_f, "### %d-round key-recovery (KIFA) ###\n", ATTACK_ROUNDS);

    /* --- Fault simulation --- */
    uint8_t mk[16];
    for (int i = 0; i < 16; i++) mk[i] = (uint8_t)rand();
    uint8_t rk[36][16];
    key_schedule(rk, mk);
    g_peeled = (uint8_t*)malloc((size_t)num_str * STRUCT_SIZE * 16);
    int* fault_bytes = (int*)malloc((size_t)num_str * sizeof(int));

    for (int s = 0; s < num_str; s++) {
        uint8_t base_p[16];
        for (int i = 0; i < 16; i++) base_p[i] = (uint8_t)rand();
        int fb = rand() % 16;            /* uniformly random fault byte for THIS structure */
        fault_bytes[s] = fb;
        uint8_t st[16];
        for (int i = 0; i < 16; i++) st[i] = base_p[15 - i];
        encrypt_reduced(st, rk, FAULT_ROUND);
        for (int i = 0; i < STRUCT_SIZE; i++) {
            uint8_t s_f[16];
            memcpy(s_f, st, 16);
            if (FAULT_BITS <= 4) s_f[fb] = (uint8_t)((s_f[fb] & 0xf0) | (i & 0xf));
            else                  s_f[fb] = (uint8_t)i;
            encrypt_from(s_f, rk, FAULT_ROUND);
            rc_add(s_f, 34);
            inv_player(s_f);
            memcpy(g_peeled + (s * STRUCT_SIZE + i) * 16, s_f, 16);
        }
    }
    memcpy(g_real_key_eq, rk[35], 16);
    inv_player(g_real_key_eq);

    printf("Fault bytes (random per structure):");
    for (int s = 0; s < num_str; s++) printf(" %d", fault_bytes[s]);
    printf("\n");
    fprintf(res_f, "Fault bytes (random per structure):");
    for (int s = 0; s < num_str; s++) fprintf(res_f, " %d", fault_bytes[s]);
    fprintf(res_f, "\n");

    int n_fail = self_check_props2();
    if (n_fail) {
        printf("[self-check] %d of %d Stage-2 props fail on the real key (reported only, none removed)\n",
               n_fail, g_num_props2);
        fprintf(res_f, "[self-check] %d of %d Stage-2 props fail on the real key (reported only, none removed)\n",
                n_fail, g_num_props2);
    }

    /* Stage 1 ------------------------------------------------------------ */
    printf("\n### r1_keyspace ###\n");
    fprintf(res_f, "\n### r1_keyspace ###\n");
    fprintf(ana_f, "=== Per-group greedy group analysis (n34 Stage-1 props) ===\n\n");
    int r1_all_in = 1;
    for (int r = 0; r < NUM_GROUPS; r++) {
        n_alive[r] = 0;
        int group[NIBS_PER_GROUP] = { r, r + 8, r + 16, r + 24 };
        int order[NIBS_PER_GROUP], spc = 0;
        int set_props[MAX_PROPS];
        memcpy(group_nib[r], group, sizeof group);
        greedy_order(group, NIBS_PER_GROUP, order, set_props, &spc);
        for (int k = 0; k < NIBS_PER_GROUP; k++) group_nib[r][k] = order[k];
        fprintf(ana_f, "Set %d (group %d): nibbles {%d %d %d %d}, %d internal props\n",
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

    /* Stage 2 ------------------------------------------------------------ */
    printf("\n### r2_keyspace ###\n");
    fprintf(res_f, "\n### r2_keyspace ###\n");
    /* No fixed cap: these grow on demand (see survbuf_t). */
    survbuf_t sa = {0}, sb = {0}, sf = {0};

    /* Feasibility guard: a converged (uniquely recoverable) seed reaches the
       LS floor 2^4 per group, i.e. a per-combine candidate product of
       (2^4)^4 = 65536; far above that the Stage-2 search (run_combo / merge
       loop sizes) explodes to 10^7-10^9 iterations and the seed cannot yield a
       unique key.  Cap the per-combine product so every run stays bounded. */
    const long long SEARCH_CAP = 10000000LL;
    long long prodA = (long long)n_alive[COMBO_A_GROUPS[0]] * n_alive[COMBO_A_GROUPS[1]]
               * n_alive[COMBO_A_GROUPS[2]] * n_alive[COMBO_A_GROUPS[3]];
    long long prodB = (long long)n_alive[COMBO_B_GROUPS[0]] * n_alive[COMBO_B_GROUPS[1]]
               * n_alive[COMBO_B_GROUPS[2]] * n_alive[COMBO_B_GROUPS[3]];
    int stage2_capped = (prodA > SEARCH_CAP || prodB > SEARCH_CAP);
    long long na = 0, nb = 0; int real_a = 0, real_b = 0;
    if (!stage2_capped) {
        na = run_combo(COMBO_A_GROUPS, &sa);
        real_a = real_in_combo(sa.v, na, COMBO_A_GROUPS);
        nb = run_combo(COMBO_B_GROUPS, &sb);
        real_b = real_in_combo(sb.v, nb, COMBO_B_GROUPS);
    }
    int r2_all_in = real_a && real_b;
    if (stage2_capped) {
        printf("r2_keyspace not converged (Stage-1 candidate product %lld/%lld exceeds cap)\n", prodA, prodB);
        printf("r2_keyspace length: %lld %lld\n", prodA, prodB);
        fprintf(res_f, "r2_keyspace not converged (Stage-1 candidate product %lld/%lld exceeds cap)\n", prodA, prodB);
        fprintf(res_f, "r2_keyspace length: %lld %lld\n", prodA, prodB);
    } else {
        printf("%s\n", r2_all_in ? "mk in r2_keyspace" : "mk not in r2_keyspace");
        printf("r2_keyspace length: %lld %lld\n", na, nb);
        fprintf(res_f, "%s\n", r2_all_in ? "mk in r2_keyspace" : "mk not in r2_keyspace");
        fprintf(res_f, "r2_keyspace length: %lld %lld\n", na, nb);
    }

    /* Merge -------------------------------------------------------------- */
    printf("\n### mk_keyspace ###\n");
    fprintf(res_f, "\n### mk_keyspace ###\n");
    long long nf = 0;
    if (stage2_capped) {
        long long big = prodA > prodB ? prodA : prodB;            /* honest lower bound (>1: non-unique) */
        printf("mk_keyspace not converged (Stage-2 search skipped)\n");
        printf("mk_keyspace length: %lld\n", big);
        fprintf(res_f, "mk_keyspace not converged (Stage-2 search skipped)\n");
        fprintf(res_f, "mk_keyspace length: %lld\n", big);
    } else if ((long long)na * nb > SEARCH_CAP) {
        nf = na > nb ? na : nb;                                   /* merge loop too large -> non-unique */
        printf("mk_keyspace not converged (merge %lld*%lld exceeds cap)\n", na, nb);
        printf("mk_keyspace length: %lld\n", nf);
        fprintf(res_f, "mk_keyspace not converged (merge %lld*%lld exceeds cap)\n", na, nb);
        fprintf(res_f, "mk_keyspace length: %lld\n", nf);
    } else {
        nf = final_merge(sa.v, na, sb.v, nb, &sf);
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
    }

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
    free(fault_bytes);
    return 0;
}
