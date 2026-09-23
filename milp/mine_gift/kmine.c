/*
 * Kernel-miner arm, driven by the artifact's own reference cipher source,
 * included below by relative path -- nothing here re-implements the cipher.
 *
 * For each trial: random master key, random base plaintext, encrypt to X_fstate,
 * sweep state byte `pos` over all 256 values, propagate `nr` rounds and stop
 * after the last SubCells layer (PRE-P frame; `post` also applies PermBits),
 * XOR-accumulate.  One 128-bit parity row per trial is printed, LSB = state bit 0.
 * The balanced subspace is the GF(2) null space of the stacked rows.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define main gift_ref_main
#include "../../GIFT128/Codes/cipher_ref/gift128_ref.c"
#undef main

static uint64_t rs;
static uint64_t rnd64(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static void rndbuf(uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)rnd64(); }

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s fstate rounds bytepos trials seed [post]\n", argv[0]);
        return 1;
    }
    int fstate = atoi(argv[1]);
    int nr = atoi(argv[2]);
    int pos = atoi(argv[3]);
    int trials = atoi(argv[4]);
    rs = (uint64_t)strtoull(argv[5], NULL, 10) | 1;
    int post = (argc > 6 && !strcmp(argv[6], "post"));

    gift128_init();
    uint8_t rk[GIFT128_ROUNDS][16];
    for (int t = 0; t < trials; t++) {
        uint8_t mk[16], p[16], base[16], s[16], acc[16];
        rndbuf(mk, 16); rndbuf(p, 16);
        key_schedule(rk, mk);
        for (int i = 0; i < 16; i++) base[i] = p[15 - i];
        for (int r = 0; r < fstate; r++) gift_round(base, rk[r], r);
        memset(acc, 0, 16);
        for (int v = 0; v < 256; v++) {
            memcpy(s, base, 16);
            s[pos] = (uint8_t)v;
            for (int r = fstate; r < fstate + nr - 1; r++) gift_round(s, rk[r], r);
            slayer(s);
            if (post) player(s);
            for (int i = 0; i < 16; i++) acc[i] ^= s[i];
        }
        for (int i = 15; i >= 0; i--) printf("%02x", acc[i]);
        printf("\n");
    }
    return 0;
}
