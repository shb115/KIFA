/*
 * Brute-force balancedness experiment, driven by the ARTIFACT's own reference
 * cipher sources, included below by relative path (only `main` is renamed away).
 * Nothing here re-implements a cipher, and no copy of one is shipped beside it.
 *
 * Frame: we stop right after the SubCells layer of the last propagated round,
 * i.e. the PRE-P frame a^r of the MILP model.  With --post the PermBits of that
 * round is applied as well (POST-P frame).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define main gift_ref_main
#include "../../GIFT128/Codes/cipher_ref/gift128_ref.c"
#undef main
#define main bak_ref_main
#include "../../BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c"
#undef main

static uint64_t rs;
static uint64_t rnd64(void) {
    rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs;
}
static void rndbuf(uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)rnd64(); }

static int getbit(const uint8_t s[16], int i) { return (s[i >> 3] >> (i & 7)) & 1; }

/* ---- GIFT-128: X_t = state after t rounds ---- */
static void gift_state_after(uint8_t s[16], const uint8_t p[16],
                             uint8_t rk[GIFT128_ROUNDS][16], int t) {
    for (int i = 0; i < 16; i++) s[i] = p[15 - i];
    for (int r = 0; r < t; r++) gift_round(s, rk[r], r);
}

/* ---- BAKSHEESH: N^t = state after t rounds (rk[0] whitening first) ---- */
static void bak_state_after(uint8_t s[16], const uint8_t p[16],
                            uint8_t rk[36][16], int t) {
    for (int i = 0; i < 16; i++) s[i] = p[15 - i];
    baksheesh_key_add(s, rk[0]);
    for (int r = 1; r <= t; r++) baksheesh_round(s, rk, r);
}

int main(int argc, char **argv) {
    /* argv: cipher fault_state rounds width pos trials seed [post] */
    if (argc < 8) {
        fprintf(stderr,
                "usage: %s gift|bak fault_state rounds nibble|byte pos trials seed [post]\n",
                argv[0]);
        return 1;
    }
    const char *ciph = argv[1];
    int fstate = atoi(argv[2]);       /* fault at X_fstate / N^fstate            */
    int nr = atoi(argv[3]);           /* number of rounds propagated             */
    int isbyte = (strcmp(argv[4], "byte") == 0);
    int pos = atoi(argv[5]);          /* nibble index, or byte index             */
    int trials = atoi(argv[6]);
    rs = (uint64_t)strtoull(argv[7], NULL, 10) | 1;
    int post = (argc > 8 && strcmp(argv[8], "post") == 0);

    gift128_init();
    int alive[128], mlive[32][16];
    for (int i = 0; i < 128; i++) alive[i] = 1;
    for (int i = 0; i < 32; i++) for (int j = 0; j < 16; j++) mlive[i][j] = 1;
    int ncube = isbyte ? 256 : 16;

    for (int t = 0; t < trials; t++) {
        uint8_t mk[16], p[16], base[16], s[16], acc[16];
        rndbuf(mk, 16); rndbuf(p, 16);
        uint8_t grk[GIFT128_ROUNDS][16], brk[36][16];
        if (!strcmp(ciph, "gift")) { key_schedule(grk, mk); gift_state_after(base, p, grk, fstate); }
        else { baksheesh_key_schedule(brk, mk); bak_state_after(base, p, brk, fstate); }

        memset(acc, 0, 16);
        for (int v = 0; v < ncube; v++) {
            memcpy(s, base, 16);
            if (isbyte) s[pos] = (uint8_t)v;
            else {
                int by = pos >> 1;
                if (pos & 1) s[by] = (uint8_t)((s[by] & 0x0f) | (v << 4));
                else         s[by] = (uint8_t)((s[by] & 0xf0) | v);
            }
            if (!strcmp(ciph, "gift")) {
                for (int r = fstate; r < fstate + nr - 1; r++) gift_round(s, grk[r], r);
                slayer(s);
                if (post) player(s);
            } else {
                for (int r = fstate + 1; r < fstate + nr; r++) baksheesh_round(s, brk, r);
                baksheesh_slayer(s);
                if (post) baksheesh_player(s);
            }
            for (int i = 0; i < 16; i++) acc[i] ^= s[i];
        }
        for (int i = 0; i < 128; i++) if (getbit(acc, i)) alive[i] = 0;
        /* every single-S-box linear mask, for the MILP mask-absorption comparison */
        for (int nb = 0; nb < 32; nb++)
            for (int lam = 1; lam < 16; lam++) {
                int par = 0;
                for (int t = 0; t < 4; t++)
                    if ((lam >> t) & 1) par ^= getbit(acc, 4 * nb + t);
                if (par) mlive[nb][lam] = 0;
            }
    }
    int n = 0;
    for (int i = 0; i < 128; i++) n += alive[i];
    printf("%d:", n);
    for (int i = 0; i < 128; i++) if (alive[i]) printf(" %d", i);
    printf("\n");
    printf("MASKS:");
    for (int nb = 0; nb < 32; nb++)
        for (int lam = 1; lam < 16; lam++)
            if (mlive[nb][lam]) printf(" %d,%d", nb, lam);
    printf("\n");
    return 0;
}
