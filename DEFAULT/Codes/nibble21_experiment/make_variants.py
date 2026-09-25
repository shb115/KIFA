#!/usr/bin/env python3
"""
Make the two nibble-21 attack sources of this directory from the artifact's chosen-position
9-round nibble attacks (the companions of the paper's random-position attacks):

  ../key_recovery_attack/9round_attack_kifa_nibble_fault_simple_ks/DEFAULT_9round_attack_kifa_nibble_fault_simple_ks.c
      -> DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21.c
  ../key_recovery_attack/9round_attack_kifa_nibble_fault/DEFAULT_9round_attack_kifa_nibble_fault.c
      -> DEFAULT_9round_attack_kifa_nibble_fault_nibble21.c

Every change is a literal text substitution that must match exactly once (listed in
HEADER below); the sources in key_recovery_attack/ are only read.  With --check nothing
is written: the substitution is redone in memory and compared byte for byte with the
two shipped sources (exit 0 iff both are identical).

usage: python3 DEFAULT/Codes/nibble21_experiment/make_variants.py [--check]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ATT = os.path.join(os.path.dirname(HERE), "key_recovery_attack")

HEADER = """/* === NIBBLE-21 VARIANT: fixed fault at nibble FAULT_NIBBLE (default 21) of X_19 ===
 * Made by DEFAULT/Codes/nibble21_experiment/make_variants.py from the artifact source of the
 * same name without "_nibble21" (../key_recovery_attack/<name>/); `make_variants.py --check`
 * confirms this file is exactly that transformation.  Changes, and nothing else:
 *   - the fault nibble: FAULT_NIBBLE (default 21, the high nibble of byte 10, bits 84..87)
 *     instead of 0.  No rand() call is added, so a seed gives the same master key and the
 *     same base plaintexts as the nibble-0 attack of the same name;
 *   - the property files: by default the nibble-21 files of kifa_property/ here (the full
 *     balanced spaces measured at nibble 21: 35 dimensions at X_27, 67 at X_26, 99 at X_25,
 *     the nibble-0 props first); built with -DNIBBLE0_FILES, the nibble-0 files the paper
 *     attacks read (../kifa_property/{8r,7r,6r}_nibble_fault/);
 *   - three extra checks, printed after the Single-nibble masks line:
 *       the key-independent combinations of each file (key-dependent part 0 after the
 *       reduction; derive_sn drops them) are counted, and at X_27 they are evaluated on the
 *       data under key guesses 0, 5, a, f in every nibble (they must not depend on it);
 *       every prop of every loaded file is evaluated on the real round keys (all must be
 *       balanced); and, for the simple key schedule, the Stage-3 single-nibble masks must
 *       be exactly the bit-2 unit masks 4p+2.  A failed check sets exit code 2 (or 3).
 * Everything else, including the full-state check of the final candidates against every
 * prop of the three files, is the artifact code.  Run it from this directory (the
 * property paths are relative to it).
 */
"""

PATHS_OLD = ('#define PROP_S1 "../../kifa_property/8r_nibble_fault/properties_8r_nibble_fault.txt"\n'
             '#define PROP_S2 "../../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt"\n'
             '#define PROP_S3 "../../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt"\n')
PATHS_NEW = ('#ifndef FAULT_NIBBLE\n'
             '#define FAULT_NIBBLE    21                    /* nibble of X_19 faulted in every structure (21 = high nibble of byte 10, bits 84..87) */\n'
             '#endif\n'
             '#ifdef NIBBLE0_FILES                         /* nibble-21 data, the nibble-0 property files of the paper attacks */\n'
             '#define PROP_S1 "../kifa_property/8r_nibble_fault/properties_8r_nibble_fault.txt"\n'
             '#define PROP_S2 "../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt"\n'
             '#define PROP_S3 "../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt"\n'
             '#else                                        /* the full balanced spaces measured at nibble 21 */\n'
             '#define PROP_S1 "kifa_property/properties_8r_nibble_fault_nibble21.txt"\n'
             '#define PROP_S2 "kifa_property/properties_7r_nibble_fault_nibble21.txt"\n'
             '#define PROP_S3 "kifa_property/properties_6r_nibble_fault_nibble21.txt"\n'
             '#endif\n')

CHECKS = r'''    /* key-independent X_27 combinations: all components affine, so their sums do not depend on the key guess */
    long long ki1_viol = 0;
    for (int t = 0; t < g_nki[0]; t++) {
        for (int g = 0; g < 16; g += 5) {          /* guesses 0, 5, a, f in every nibble: same value expected */
            uint64_t v = 0;
            for (int n = 0; n < 32; n++) { int u = nib_get(g_ki[0][t].b, n); if (u) v ^= PV1[n][g][u]; }
            ki1_viol += __builtin_popcountll(v);
        }
    }
    /* every prop of every loaded file on the real round keys (X_27: rk[3], X_26: rk[2], X_25: rk[1]) */
    long long realkey_viol = 0;
    {
        uint8_t kbr[3][16]; for (int d = 0; d < 3; d++) { memcpy(kbr[d], g_rk[3 - d], 16); inv_player(kbr[d]); }
        for (int s = 0; s < g_num_str; s++) {
            uint8_t sum[3][16]; memset(sum, 0, sizeof sum);
            for (int c = 0; c < STRUCT_SIZE; c++) {
                uint8_t x[16]; memcpy(x, g_ct + ((size_t)s * STRUCT_SIZE + c) * 16, 16);
                for (int d = 0; d < 3; d++) { rc_add(x, 27 - d); inv_player(x); key_add(x, kbr[d]); inv_slayer(x); for (int i = 0; i < 16; i++) sum[d][i] ^= x[i]; }
            }
            for (int i = 0; i < g_n1; i++) realkey_viol += mdot(&g_m1[i], sum[0]);
            for (int i = 0; i < g_n2; i++) realkey_viol += mdot(&g_m2[i], sum[1]);
            if (SIMPLE_KS) for (int i = 0; i < g_n3; i++) realkey_viol += mdot(&g_m3[i], sum[2]);
        }
    }
'''

SUBS = [
    (PATHS_OLD, PATHS_NEW),
    ('int fp = RANDOM_POSITION ? rand() % NUM_FAULT_POS : 0;',
     'int fp = RANDOM_POSITION ? rand() % NUM_FAULT_POS : FAULT_NIBBLE;'),
    ('else out("Fault:      %s at X_%d of the last DEFAULT-LAYER (%d ciphertexts per structure)\\n", FAULT_BITS == 4 ? "nibble 0" : "byte 0", FAULT_ROUND, STRUCT_SIZE);',
     'else out("Fault:      nibble %d at X_%d of the last DEFAULT-LAYER (%d ciphertexts per structure)\\n", FAULT_NIBBLE, FAULT_ROUND, STRUCT_SIZE);'),
    ('static int derive_sn(const Mask *ms, int cnt, Mask sn[32]) {\n    uint32_t pimg[32]; Mask pm[32]; int has[32] = {0};\n    for (int k = 0; k < cnt; k++) {\n        uint32_t im = mimg(&ms[k]); Mask m = ms[k];\n        while (im) { int h = 31 - __builtin_clz(im); if (!has[h]) { pimg[h] = im; pm[h] = m; has[h] = 1; break; }\n                     im ^= pimg[h]; mxor(&m, &pm[h]); }\n    }',
     'static Mask g_ki[3][128]; static int g_nki[3];   /* key-independent combinations of each file */\n'
     'static int g_derive_slot = 0;\n'
     'static int derive_sn(const Mask *ms, int cnt, Mask sn[32]) {\n    uint32_t pimg[32]; Mask pm[32]; int has[32] = {0};\n    int slot = g_derive_slot++; g_nki[slot] = 0;\n    for (int k = 0; k < cnt; k++) {\n        uint32_t im = mimg(&ms[k]); Mask m = ms[k];\n        while (im) { int h = 31 - __builtin_clz(im); if (!has[h]) { pimg[h] = im; pm[h] = m; has[h] = 1; break; }\n                     im ^= pimg[h]; mxor(&m, &pm[h]); }\n        if (!im) g_ki[slot][g_nki[slot]++] = m;   /* reduced to key-dependent image 0: all components affine */\n    }'),
    ('    if (SIMPLE_KS) for (int p = 0; p < 32; p++) { Mask mm = SN3[p]; nib_set(mm.b, p, 0); for (int i = 0; i < 16; i++) if (mm.b[i]) { fprintf(stderr, "Stage-3 mask %d has components off its nibble (unsupported)\\n", p); return 3; } }\n',
     '    if (SIMPLE_KS) for (int p = 0; p < 32; p++) { Mask mm = SN3[p]; nib_set(mm.b, p, 0); for (int i = 0; i < 16; i++) if (mm.b[i]) { fprintf(stderr, "Stage-3 mask %d has components off its nibble (unsupported)\\n", p); return 3; } }\n'
     '    if (SIMPLE_KS) for (int p = 0; p < 32; p++) { Mask u2; memset(&u2, 0, sizeof u2); u2.b[(4 * p + 2) >> 3] |= (uint8_t)(1 << ((4 * p + 2) & 7));\n'
     '        if (memcmp(&u2, &SN3[p], sizeof u2)) { fprintf(stderr, "Stage-3 mask %d is not the bit-2 unit mask\\n", p); return 3; } }\n'),
    ('    /* single-nibble masks: key-dependent part on nibble n, affine parts (key-independent) evaluated with guess 0 */\n',
     CHECKS + '    /* single-nibble masks: key-dependent part on nibble n, affine parts (key-independent) evaluated with guess 0 */\n'),
    ('    out("\\nSingle-nibble masks (span dim / key-dependent rank of each file): Stage 1 %d/%d, Stage 2 %d/%d", sd1, r1, sd2, r2);\n    if (SIMPLE_KS) out(", Stage 3 %d/%d", sd3, r3);\n',
     '    out("\\nSingle-nibble masks (span dim / key-dependent rank of each file): Stage 1 %d/%d, Stage 2 %d/%d", sd1, r1, sd2, r2);\n    if (SIMPLE_KS) out(", Stage 3 %d/%d", sd3, r3);\n'
     '    out("\\nKey-independent (affine-only) combinations dropped by derive_sn: Stage 1 %d, Stage 2 %d", g_nki[0], g_nki[1]);\n    if (SIMPLE_KS) out(", Stage 3 %d", g_nki[2]);\n'
     '    out("\\nStage-1 key-independent combinations on the data (guesses 0,5,a,f): %lld violations (0 expected)", ki1_viol);\n'
     '    out("\\nReal round keys: %lld (prop, structure) pairs unbalanced over all loaded files (0 expected)", realkey_viol);\n'
     '    if (ki1_viol || realkey_viol) exit_code_pre = 2;\n'),
    ('    int exit_code = 0;\n', '    int exit_code = exit_code_pre;\n'),
    ('    int sd1 = span_dim(g_m1, g_n1), r1 = derive_sn(g_m1, g_n1, SN1);\n',
     '    int exit_code_pre = 0;\n    int sd1 = span_dim(g_m1, g_n1), r1 = derive_sn(g_m1, g_n1, SN1);\n'),
]

NAMES = ("9round_attack_kifa_nibble_fault_simple_ks", "9round_attack_kifa_nibble_fault")


def variant(name):
    src = os.path.join(ATT, name, "DEFAULT_%s.c" % name)
    s = open(src, encoding="utf-8", newline="").read()
    for a, b in SUBS:
        assert s.count(a) == 1, "%s: %d matches for %r" % (src, s.count(a), a[:70])
        s = s.replace(a, b)
    return HEADER + s


def main(check):
    ok = True
    for name in NAMES:
        out = os.path.join(HERE, "DEFAULT_%s_nibble21.c" % name)
        text = variant(name)
        if check:
            same = os.path.exists(out) and open(out, encoding="utf-8", newline="").read() == text
            ok &= same
            print("%-58s identical to the regeneration: %s" % (os.path.basename(out), same))
        else:
            with open(out, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            print("wrote %s" % os.path.basename(out))
    return ok


if __name__ == "__main__":
    sys.exit(0 if main("--check" in sys.argv[1:]) else 1)
