/*
 * BAKSHEESH kernel-miner row emitter.
 *
 * Driven by the artifact's own reference cipher, BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c,
 * included below by relative path (only its `main` is renamed away) -- the same file
 * milp/cref/harness.c includes to brute-force every shipped BAKSHEESH property row.
 * Nothing here re-implements the cipher.  Same scheme as GIFT64/Codes/kifa_mining/kmine64.c.
 *
 * One output row per fault structure:
 *   - draw a random 128-bit master key (a fresh one every `spk` structures),
 *     run the key schedule;
 *   - draw a random base plaintext and encrypt it to N^fstate (whitening key rk[0],
 *     then rounds 1 .. fstate, as encrypt_reduced() in the attacks);
 *   - sweep the faulted nibble (16 values) or byte (256 values) over all values,
 *     propagate `rounds` rounds and stop right after the last SubCells layer
 *     (observe_state = pre_permbits: rounds fstate+1 .. fstate+rounds-1 in full,
 *     then the S-box layer of round fstate+rounds), XOR-accumulate;
 *   - print the 128-bit accumulated parity as 32 hex digits, most significant
 *     first, bit i = state bit i (state bit i = bit (i & 7) of s[i >> 3]).
 * A mask m is balanced on a structure iff <row, m> = 0 over GF(2).
 *
 * Fault position: byte b = state bits 8b..8b+7 = s[b]; nibble n = state bits
 * 4n..4n+3.  The BAKSHEESH 8R byte attacks fault byte 0 of N^27.
 *
 * usage: kmine_bak fstate rounds nibble|byte pos keys spk seed
 *   rows printed = keys * spk.  spk = 1 gives a fresh key per structure
 *   (csv_key_mode = per_trial); keys = 1000, spk = 1000 is the validation set.
 *        kmine_bak perm
 *   prints baksheesh_bit_perm[0..127] (used by scripts/kernel_position_scan.py to
 *   put the shipped POST-P property files into the PRE-P frame).
 *
 * Build: make   (or  gcc -O2 -Wall kmine_bak.c -o kmine_bak)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define main baksheesh_ref_main
#include "../cipher_ref/baksheesh_ref.c"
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
        for (int i = 0; i < 128; i++)
            printf("%d%c", baksheesh_bit_perm[i], i == 127 ? '\n' : ' ');
        return 0;
    }
    if (argc < 8) {
        fprintf(stderr, "usage: kmine_bak fstate rounds nibble|byte pos keys spk seed\n"
                        "       kmine_bak perm\n");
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
    if (nr < 1 || fstate < 0 || fstate + nr > BAKSHEESH_ROUND || keys < 1 || spk < 1 ||
        pos < 0 || pos >= (isbyte ? 16 : 32)) {
        fprintf(stderr, "argument out of range\n");
        return 1;
    }
    int ncube = isbyte ? 256 : 16;

    uint8_t rk[36][16];
    for (long k = 0; k < keys; k++) {
        uint8_t mk[16];
        rndbuf(mk, 16);
        baksheesh_key_schedule(rk, mk);
        for (long t = 0; t < spk; t++) {
            uint8_t p[16], base[16], s[16], acc[16];
            rndbuf(p, 16);
            for (int i = 0; i < 16; i++) base[i] = p[15 - i];
            baksheesh_key_add(base, rk[0]);
            for (int r = 1; r <= fstate; r++) baksheesh_round(base, rk, r);
            memset(acc, 0, 16);
            for (int v = 0; v < ncube; v++) {
                memcpy(s, base, 16);
                if (isbyte) s[pos] = (uint8_t)v;
                else {
                    int by = pos >> 1;
                    if (pos & 1) s[by] = (uint8_t)((s[by] & 0x0f) | (v << 4));
                    else         s[by] = (uint8_t)((s[by] & 0xf0) | v);
                }
                for (int r = fstate + 1; r < fstate + nr; r++) baksheesh_round(s, rk, r);
                baksheesh_slayer(s);
                for (int i = 0; i < 16; i++) acc[i] ^= s[i];
            }
            for (int i = 15; i >= 0; i--) printf("%02x", acc[i]);
            putchar('\n');
        }
    }
    return 0;
}
