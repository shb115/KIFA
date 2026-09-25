/*
 * GIFT-128 kernel-miner row emitter.
 *
 * Driven by the artifact's own reference cipher, GIFT128/Codes/cipher_ref/gift128_ref.c,
 * included below by relative path (only its `main` is renamed away) -- the same file
 * milp/mine_gift/kmine.c includes.  Nothing here re-implements the cipher: S-box,
 * PermBits, key addition, round constants and key schedule are the ones the GIFT-128
 * attacks use (gift128_ref.c documents that they are byte-identical to the attack
 * sources).  Same scheme as GIFT64/Codes/kifa_mining/kmine64.c and
 * BAKSHEESH/Codes/kifa_mining/kmine_bak.c; unlike milp/mine_gift/kmine.c it also
 * takes nibble faults and a separate key count / structures-per-key.
 *
 * One output row per fault structure:
 *   - draw a random 128-bit master key (a fresh one every `spk` structures),
 *     run the key schedule;
 *   - draw a random base plaintext, encrypt it to X_fstate (the state entering
 *     round fstate, i.e. after fstate full rounds; encrypt_reduced() in the attacks);
 *   - sweep the faulted nibble (16 values) or byte (256 values) over all values,
 *     propagate `rounds` rounds and stop right after the last SubCells layer
 *     (observe_state = pre_permbits: rounds fstate .. fstate+rounds-2 in full,
 *     then the S-box layer of round fstate+rounds-1), XOR-accumulate;
 *   - print the 128-bit accumulated parity as 32 hex digits, most significant
 *     first, bit i = state bit i (state bit i = bit (i & 7) of s[i >> 3]).
 * A mask m is balanced on a structure iff <row, m> = 0 over GF(2).
 *
 * Fault position: nibble n = state bits 4n..4n+3 (low nibble of s[n >> 1] for even
 * n, high nibble for odd n); byte b = state bits 8b..8b+7 = s[b].  The GIFT-128
 * attacks fault nibble 0 of X_33 (7R nibble attack) and byte 0 of X_32 (8R byte
 * attack).
 *
 * usage: kmine_gift128 fstate rounds nibble|byte pos keys spk seed
 *   rows printed = keys * spk.  spk = 1 gives a fresh key per structure
 *   (csv_key_mode = per_trial); keys = 1000, spk = 1000 is the validation set.
 *        kmine_gift128 perm
 *   prints P128[0..127] of the reference cipher (used by scripts/kernel_position_scan.py
 *   to put the shipped POST-P property files into the PRE-P frame).
 *
 * Build: make   (or  gcc -O2 -Wall kmine_gift128.c -o kmine_gift128)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define main gift128_ref_main
#include "../cipher_ref/gift128_ref.c"
#undef main

/* splitmix64: a well-mixed stream even for adjacent seeds. */
static uint64_t rs;
static uint64_t rnd64(void)
{
    uint64_t z = (rs += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static void rndbuf(uint8_t *b, int n) { for (int i = 0; i < n; i++) b[i] = (uint8_t)rnd64(); }

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "perm")) {
        gift128_init();
        for (int i = 0; i < 128; i++) printf("%d%c", P128[i], i == 127 ? '\n' : ' ');
        return 0;
    }
    if (argc < 8) {
        fprintf(stderr, "usage: kmine_gift128 fstate rounds nibble|byte pos keys spk seed\n"
                        "       kmine_gift128 perm\n");
        return 1;
    }
    int fstate = atoi(argv[1]);
    int nr = atoi(argv[2]);
    int isbyte;
    if (!strcmp(argv[3], "byte")) isbyte = 1;
    else if (!strcmp(argv[3], "nibble")) isbyte = 0;
    else { fprintf(stderr, "width must be nibble or byte\n"); return 1; }
    int pos = atoi(argv[4]);
    long keys = atol(argv[5]);
    long spk = atol(argv[6]);
    rs = (uint64_t)strtoull(argv[7], NULL, 10);
    if (nr < 1 || fstate < 0 || fstate + nr > GIFT128_ROUNDS || keys < 1 || spk < 1 ||
        pos < 0 || pos >= (isbyte ? 16 : 32)) {
        fprintf(stderr, "argument out of range\n");
        return 1;
    }
    int ncube = isbyte ? 256 : 16;

    gift128_init();
    uint8_t rk[GIFT128_ROUNDS][16];
    for (long k = 0; k < keys; k++) {
        uint8_t mk[16];
        rndbuf(mk, 16);
        key_schedule(rk, mk);
        for (long t = 0; t < spk; t++) {
            uint8_t p[16], base[16], s[16], acc[16];
            rndbuf(p, 16);
            for (int i = 0; i < 16; i++) base[i] = p[15 - i];
            for (int r = 0; r < fstate; r++) gift_round(base, rk[r], r);
            memset(acc, 0, 16);
            for (int v = 0; v < ncube; v++) {
                memcpy(s, base, 16);
                if (isbyte) s[pos] = (uint8_t)v;
                else {
                    int by = pos >> 1;
                    if (pos & 1) s[by] = (uint8_t)((s[by] & 0x0f) | (v << 4));
                    else         s[by] = (uint8_t)((s[by] & 0xf0) | v);
                }
                for (int r = fstate; r < fstate + nr - 1; r++) gift_round(s, rk[r], r);
                slayer(s);
                for (int i = 0; i < 16; i++) acc[i] ^= s[i];
            }
            for (int i = 15; i >= 0; i--) printf("%02x", acc[i]);
            putchar('\n');
        }
    }
    return 0;
}
