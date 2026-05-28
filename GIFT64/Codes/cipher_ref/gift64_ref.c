/*
 * GIFT-64 reference implementation (standalone).
 *
 * Primitives (S-box GS, bit permutation perm64, round constants RC_,
 * round-key addition key_add, and the 128-bit-key-state key schedule
 * update_key) are byte-identical to the cipher core used by the K-DIFA
 * attacks under GIFT64/Codes/key_recovery_attack/.  This file is NOT used
 * by the attacks; it is provided so a reader can build and exercise the
 * cipher on its own (mirrors BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c and
 * DEFAULT/Codes/cipher_ref/default_ref.c).
 *
 * Reference: Banik, Pandey, Peyrin, Sasaki, Sim, Todo — "GIFT: A Small
 * Present" (CHES 2017, ePrint 2017/622).
 *
 * Byte/bit convention (same as the attack code):
 *   - the 64-bit block lives in s[0..7]; plaintext is loaded byte-reversed
 *     (s[i] = p[7 - i]) and the 128-bit master key byte-reversed
 *     (rk[0][i] = mk[15 - i]); the 28-round body is SubCells -> PermBits ->
 *     AddRoundKey -> AddRoundConstant.  The key state uses the same
 *     update_key as GIFT-128 (only V = K[0..1], U = K[2..3] are tapped).
 *   - The known-answer vectors in main() are the official GIFT-64-128 test
 *     vectors published by the GIFT authors (github.com/giftcipher/gift,
 *     under "implementations/test vectors/"), printed MSB-first; a PASS
 *     confirms this core matches the GIFT specification, not merely itself.
 *
 * Build:  make           (or  gcc -O2 -Wall gift64_ref.c -o gift64_ref)
 * Run:    ./gift64_ref   (prints PASS/FAIL per known-answer vector)
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define GIFT64_ROUNDS 28

static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};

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
 * V_i -> b_{4i+0}, U_i -> b_{4i+1} for i in 0..15. */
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
static void update_key(uint8_t K[16]) {
    uint16_t k[8];
    for (int i = 0; i < 8; i++) k[i] = (uint16_t)(K[2*i] | ((uint16_t)K[2*i+1] << 8));
    uint16_t nk[8];
    for (int i = 0; i < 6; i++) nk[i] = k[i + 2];
    nk[6] = rotr16(k[0], 12);
    nk[7] = rotr16(k[1], 2);
    for (int i = 0; i < 8; i++) { K[2*i] = (uint8_t)(nk[i] & 0xff); K[2*i+1] = (uint8_t)(nk[i] >> 8); }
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

/* Full 28-round GIFT-64 encryption.  Plaintext p (8 bytes) and master key
 * mk (16 bytes) are byte-reversed on load (matching the attack code);
 * ciphertext is returned in the same state-byte order. */
static void gift64_enc(uint8_t c[8], const uint8_t p[8], const uint8_t mk[16]) {
    uint8_t rk[GIFT64_ROUNDS][16];
    uint8_t s[8];
    key_schedule(rk, mk);
    for (int i = 0; i < 8; i++) s[i] = p[7 - i];
    for (int r = 0; r < GIFT64_ROUNDS; r++) gift_round(s, rk[r], r);
    memcpy(c, s, 8);
}

int main(void) {
    gift64_init();

    /* Official GIFT-64-128 known-answer vectors (MSB-first), verbatim from
     * github.com/giftcipher/gift  (implementations/test vectors/GIFT64_*):
     *   #  plaintext         key                               ciphertext
     *   1  0000000000000000  00000000000000000000000000000000  f62bc3ef34f775ac
     *   2  fedcba9876543210  fedcba9876543210fedcba9876543210  c1b71f66160ff587
     *   3  c450c7727a9b8a7d  bd91731eb6bc2713a1f9f6ffc75044e7  e3272885fa94ba8b */
    const uint8_t p[3][8] = {
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10},
        {0xc4,0x50,0xc7,0x72,0x7a,0x9b,0x8a,0x7d}
    };
    const uint8_t mk[3][16] = {
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10},
        {0xbd,0x91,0x73,0x1e,0xb6,0xbc,0x27,0x13,0xa1,0xf9,0xf6,0xff,0xc7,0x50,0x44,0xe7}
    };
    const uint8_t c_ref[3][8] = {   /* official ciphertext, MSB-first */
        {0xf6,0x2b,0xc3,0xef,0x34,0xf7,0x75,0xac},
        {0xc1,0xb7,0x1f,0x66,0x16,0x0f,0xf5,0x87},
        {0xe3,0x27,0x28,0x85,0xfa,0x94,0xba,0x8b}
    };

    int all_ok = 1;
    for (int t = 0; t < 3; t++) {
        uint8_t c[8], nat[8];
        gift64_enc(c, p[t], mk[t]);
        for (int i = 0; i < 8; i++) nat[i] = c[7 - i];   /* state order -> MSB-first */
        int ok = (memcmp(nat, c_ref[t], 8) == 0);
        all_ok &= ok;
        printf("vector %d  C = ", t + 1);
        for (int i = 0; i < 8; i++) printf("%02x", nat[i]);
        printf("   %s\n", ok ? "PASS (matches GIFT spec)" : "FAIL");
    }
    return all_ok ? 0 : 1;
}
