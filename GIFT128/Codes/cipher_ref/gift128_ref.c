/*
 * GIFT-128 reference implementation (standalone).
 *
 * Primitives (S-box GS, bit permutation perm128, round constants RC_,
 * round-key addition key_add, and the 128-bit-key-state key schedule
 * update_key) are byte-identical to the cipher core used by the K-DIFA
 * attacks under GIFT128/Codes/key_recovery_attack/.  This file is NOT used
 * by the attacks; it is provided so a reader can build and exercise the
 * cipher on its own (mirrors BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c and
 * DEFAULT/Codes/cipher_ref/default_ref.c).
 *
 * Reference: Banik, Pandey, Peyrin, Sasaki, Sim, Todo — "GIFT: A Small
 * Present" (CHES 2017, ePrint 2017/622).
 *
 * Byte/bit convention (same as the attack code):
 *   - plaintext and master key are loaded byte-reversed into the state
 *     (s[i] = in[15 - i]); the 40-round body is SubCells -> PermBits ->
 *     AddRoundKey -> AddRoundConstant.
 *   - The known-answer vectors in main() are the official GIFT-128-128 test
 *     vectors published by the GIFT authors (github.com/giftcipher/gift,
 *     under "implementations/test vectors/"), printed MSB-first; a PASS
 *     confirms this core matches the GIFT specification, not merely itself.
 *     (E.g. the all-zero vector gives CD0BD738388AD3F668B15A36CEB6FF92.)
 *
 * Build:  make           (or  gcc -O2 -Wall gift128_ref.c -o gift128_ref)
 * Run:    ./gift128_ref  (prints PASS/FAIL per known-answer vector)
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define GIFT128_ROUNDS 40

static const uint8_t GS[16] = {0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe};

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
static void update_key(uint8_t K[16]) {
    uint16_t k[8];
    for (int i = 0; i < 8; i++) k[i] = (uint16_t)(K[2*i] | ((uint16_t)K[2*i+1] << 8));
    uint16_t nk[8];
    for (int i = 0; i < 6; i++) nk[i] = k[i + 2];
    nk[6] = rotr16(k[0], 12);
    nk[7] = rotr16(k[1], 2);
    for (int i = 0; i < 8; i++) { K[2*i] = (uint8_t)(nk[i] & 0xff); K[2*i+1] = (uint8_t)(nk[i] >> 8); }
}
static void key_schedule(uint8_t rk[GIFT128_ROUNDS][16], const uint8_t* mk) {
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

/* Full 40-round GIFT-128 encryption.  Plaintext p and master key mk are
 * byte-reversed on load (matching the attack code); ciphertext is returned
 * in the same state-byte order. */
static void gift128_enc(uint8_t c[16], const uint8_t p[16], const uint8_t mk[16]) {
    uint8_t rk[GIFT128_ROUNDS][16];
    uint8_t s[16];
    key_schedule(rk, mk);
    for (int i = 0; i < 16; i++) s[i] = p[15 - i];
    for (int r = 0; r < GIFT128_ROUNDS; r++) gift_round(s, rk[r], r);
    memcpy(c, s, 16);
}

int main(void) {
    gift128_init();

    /* Official GIFT-128-128 known-answer vectors (MSB-first), verbatim from
     * github.com/giftcipher/gift  (implementations/test vectors/GIFT128_*):
     *   #  plaintext                         key                               ciphertext
     *   1  000..(all zero)..000              000..(all zero)..000              cd0bd738388ad3f668b15a36ceb6ff92
     *   2  fedcba9876543210fedcba9876543210  fedcba9876543210fedcba9876543210  8422241a6dbf5a9346af468409ee0152
     *   3  e39c141fa57dba43f08a85b6a91f86c1  d0f5c59a7700d3e799028fa9f90ad837  13ede67cbdcc3dbf400a62d6977265ea */
    const uint8_t p[3][16] = {
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10},
        {0xe3,0x9c,0x14,0x1f,0xa5,0x7d,0xba,0x43,0xf0,0x8a,0x85,0xb6,0xa9,0x1f,0x86,0xc1}
    };
    const uint8_t mk[3][16] = {
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10},
        {0xd0,0xf5,0xc5,0x9a,0x77,0x00,0xd3,0xe7,0x99,0x02,0x8f,0xa9,0xf9,0x0a,0xd8,0x37}
    };
    const uint8_t c_ref[3][16] = {   /* official ciphertext, MSB-first */
        {0xcd,0x0b,0xd7,0x38,0x38,0x8a,0xd3,0xf6,0x68,0xb1,0x5a,0x36,0xce,0xb6,0xff,0x92},
        {0x84,0x22,0x24,0x1a,0x6d,0xbf,0x5a,0x93,0x46,0xaf,0x46,0x84,0x09,0xee,0x01,0x52},
        {0x13,0xed,0xe6,0x7c,0xbd,0xcc,0x3d,0xbf,0x40,0x0a,0x62,0xd6,0x97,0x72,0x65,0xea}
    };

    int all_ok = 1;
    for (int t = 0; t < 3; t++) {
        uint8_t c[16], nat[16];
        gift128_enc(c, p[t], mk[t]);
        for (int i = 0; i < 16; i++) nat[i] = c[15 - i];   /* state order -> MSB-first */
        int ok = (memcmp(nat, c_ref[t], 16) == 0);
        all_ok &= ok;
        printf("vector %d  C = ", t + 1);
        for (int i = 0; i < 16; i++) printf("%02x", nat[i]);
        printf("   %s\n", ok ? "PASS (matches GIFT spec)" : "FAIL");
    }
    return all_ok ? 0 : 1;
}
