#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

// --- EXACT COPY FROM default.c (DO NOT MODIFY) ---
const uint8_t default_layer_sbox[16] = {0x0, 0x3, 0x7, 0xe, 0xd, 0x4, 0xa, 0x9, 0xc, 0xf, 0x1, 0x8, 0xb, 0x2, 0x6, 0x5};
const uint8_t default_core_sbox[16] = {0x1, 0x9, 0x6, 0xf, 0x7, 0xc, 0x8, 0x2, 0xa, 0xe, 0xd, 0x0, 0x4, 0x3, 0xb, 0x5};
const uint8_t default_bit_perm[128] = {0, 33, 66, 99, 96, 1, 34, 67, 64, 97, 2, 35, 32, 65, 98, 3, 4, 37, 70, 103, 100, 5, 38, 71, 68, 101, 6, 39, 36, 69, 102, 7, 8, 41, 74, 107, 104, 9, 42, 75, 72, 105, 10, 43, 40, 73, 106, 11, 12, 45, 78, 111, 108, 13, 46, 79, 76, 109, 14, 47, 44, 77, 110, 15, 16, 49, 82, 115, 112, 17, 50, 83, 80, 113, 18, 51, 48, 81, 114, 19, 20, 53, 86, 119, 116, 21, 54, 87, 84, 117, 22, 55, 52, 85, 118, 23, 24, 57, 90, 123, 120, 25, 58, 91, 88, 121, 26, 59, 56, 89, 122, 27, 28, 61, 94, 127, 124, 29, 62, 95, 92, 125, 30, 63, 60, 93, 126, 31};
const uint8_t default_rc[28] = {1, 3, 7, 15, 31, 62, 61, 59, 55, 47, 30, 60, 57, 51, 39, 14, 29, 58, 53, 43, 22, 44, 24, 48, 33, 2, 5, 11};

uint8_t inv_sbox[16];
void init_inv() { for(int i=0; i<16; i++) inv_sbox[default_layer_sbox[i]]=i; }
void slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_layer_sbox[s[i]&0xf]|(default_layer_sbox[s[i]>>4]<<4); }
void core_slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_core_sbox[s[i]&0xf]|(default_core_sbox[s[i]>>4]<<4); }
void player(uint8_t s[16]) { uint8_t t[16]={0}; for(int i=0; i<128; i++) if((s[i/8]>>(i%8))&1) t[default_bit_perm[i]/8]|=(1<<(default_bit_perm[i]%8)); memcpy(s,t,16); }
void inv_player(uint8_t s[16]) { uint8_t t[16]={0}; for(int i=0; i<128; i++) if((s[default_bit_perm[i]/8]>>(default_bit_perm[i]%8))&1) t[i/8]|=(1<<(i%8)); memcpy(s,t,16); }
void rc_add(uint8_t s[16], int r) { uint8_t c = default_rc[r]; s[15]^=0x80; s[2]^=((c>>5)&1)<<7|((c>>4)&1)<<3; s[1]^=((c>>3)&1)<<7|((c>>2)&1)<<3; s[0]^=((c>>1)&1)<<7|(c&1)<<3; }
void key_add(uint8_t s[16], const uint8_t k[16]) { for(int i=0; i<16; i++) s[i]^=k[i]; }

void default_key_schedule(uint8_t rk[4][16], const uint8_t mk[16]) {
    uint8_t mk_t[16]; for(int i=0; i<16; i++) mk_t[i]=mk[15-i];
    memcpy(rk[0], mk_t, 16); memcpy(rk[1], mk_t, 16);
    for(int i=0; i<4; i++) { slayer(rk[1]); player(rk[1]); rk[1][15]^=0x80; }
    memcpy(rk[2], rk[1], 16); for(int i=0; i<4; i++) { slayer(rk[2]); player(rk[2]); rk[2][15]^=0x80; }
    memcpy(rk[3], rk[2], 16); for(int i=0; i<4; i++) { slayer(rk[3]); player(rk[3]); rk[3][15]^=0x80; }
}

typedef struct { int support[4], size; } Prop;
Prop props[32];
int props_group[32];
void load_props(const char* fn) {
    FILE* f=fopen(fn, "r"); if(!f) { perror(fn); exit(1); }
    char line[256]; int n=-1, g=-1;
    while(fgets(line, 256, f)) {
        if(line[0]=='[' && sscanf(line, "[Prop %d] group=%d", &n, &g)==2) {
            props[n].size=0; props_group[n]=g;
            while(fgets(line, 256, f)) {
                if(strstr(line, "support=[")) {
                    char* p=strchr(line, '['); p++; char* t=strtok(p, ", ]\n");
                    while(t) { props[n].support[props[n].size++]=atoi(t); t=strtok(NULL, ", ]\n"); }
                    break;
                }
                if(line[0]=='[') { fseek(f, -strlen(line), SEEK_CUR); break; }
            }
        }
    }
    fclose(f);
}

int main(int argc, char** argv) {
    /* Unified CLI:  [num_str [seed]] */
    int      num_str = (argc >= 2) ? atoi(argv[1]) : 8;
    unsigned seed    = (argc >= 3) ? (unsigned)strtoul(argv[2], NULL, 10) : (unsigned)time(NULL);
    clock_t t0 = clock();
    init_inv(); srand(seed); load_props("../../difa_rent_property/7r_nibble_fault/properties_7r_nibble_fault.txt");

    FILE* out = fopen("result.txt", "w");
    if(!out) { perror("fopen result.txt"); return 1; }

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", num_str);
    printf("### 8-round key-recovery ###\n");
    fprintf(out, "[seed]      %u\n", seed);
    fprintf(out, "NUM_STR:    %d\n", num_str);
    fprintf(out, "### 8-round key-recovery ###\n");

    uint8_t mk[16], rk[4][16]; for(int i=0; i<16; i++) mk[i]=rand();
    default_key_schedule(rk, mk);

    uint8_t *ct = malloc(num_str * 16 * 16);
    for(int s_idx=0; s_idx<num_str; s_idx++) {
        uint8_t state[16]; for(int i=0; i<16; i++) state[i]=rand();
        for(int r=0; r<28; r++) { slayer(state); player(state); rc_add(state, r); key_add(state, rk[r%4]); }
        for(int r=0; r<24; r++) { core_slayer(state); player(state); rc_add(state, r); key_add(state, rk[r%4]); }
        for(int r=0; r<20; r++) { slayer(state); player(state); rc_add(state, r); key_add(state, rk[r%4]); }
        for(int i=0; i<16; i++) {
            uint8_t s_f[16]; memcpy(s_f, state, 16); s_f[0] = (s_f[0] & 0xf0) | i;
            for(int r=20; r<28; r++) { slayer(s_f); player(s_f); rc_add(s_f, r); key_add(s_f, rk[r%4]); }
            memcpy(ct + (s_idx*16 + i)*16, s_f, 16);
        }
    }

    uint8_t *peeled = malloc(num_str * 16 * 16);
    for(int s=0; s<num_str; s++) for(int i=0; i<16; i++) {
        memcpy(peeled + (s*16 + i)*16, ct + (s*16 + i)*16, 16);
        rc_add(peeled + (s*16 + i)*16, 27);
        inv_player(peeled + (s*16 + i)*16);
    }

    uint8_t g_real_key_eq[16]; memcpy(g_real_key_eq, rk[3], 16); inv_player(g_real_key_eq);

    int r1_count[8];
    int r1_real_in[8];
    for(int g_idx=0; g_idx<8; g_idx++) {
        int nibs[4] = {g_idx, g_idx+8, g_idx+16, g_idx+24};
        uint8_t real_kn[4];
        for(int k=0; k<4; k++) real_kn[k] = (nibs[k]%2==0)?(g_real_key_eq[nibs[k]/2]&0xf):(g_real_key_eq[nibs[k]/2]>>4);

        int count = 0, real_seen = 0;
        for(uint32_t guess=0; guess<65536; guess++) {
            uint8_t g[4] = {guess&0xf, (guess>>4)&0xf, (guess>>8)&0xf, (guess>>12)&0xf};
            int all_balanced = 1;
            for(int p_idx=0; p_idx<32; p_idx++) {
                if(props_group[p_idx] != g_idx) continue;
                for(int s=0; s<num_str; s++) {
                    uint8_t sum = 0;
                    for(int i=0; i<16; i++) {
                        uint8_t pxor = 0;
                        for(int b=0; b<props[p_idx].size; b++) {
                            int bit_idx = props[p_idx].support[b];
                            int nib = bit_idx / 4;
                            int k_idx = 0; if(nib==nibs[1]) k_idx=1; else if(nib==nibs[2]) k_idx=2; else if(nib==nibs[3]) k_idx=3;
                            uint8_t z_byte = (peeled + (s*16+i)*16)[nib/2];
                            uint8_t z_nib = (nib%2==0)?(z_byte&0xf):(z_byte>>4);
                            uint8_t x = inv_sbox[z_nib ^ g[k_idx]];
                            pxor ^= (x >> (bit_idx%4)) & 1;
                        }
                        sum ^= pxor;
                    }
                    if(sum != 0) { all_balanced = 0; break; }
                }
                if(!all_balanced) break;
            }
            if(all_balanced) {
                count++;
                if (g[0]==real_kn[0] && g[1]==real_kn[1] && g[2]==real_kn[2] && g[3]==real_kn[3]) real_seen = 1;
            }
        }
        r1_count[g_idx] = count;
        r1_real_in[g_idx] = real_seen;
    }

    /* ----- r1_keyspace ----- */
    int r1_all_in = 1;
    for(int g_idx=0; g_idx<8; g_idx++) if (!r1_real_in[g_idx]) r1_all_in = 0;
    printf("\n### r1_keyspace ###\n");
    printf("%s\n", r1_all_in ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    printf("r1_keyspace length:");
    for(int g_idx=0; g_idx<8; g_idx++) printf(" %d", r1_count[g_idx]);
    printf("\n");
    fprintf(out, "\n### r1_keyspace ###\n");
    fprintf(out, "%s\n", r1_all_in ? "mk in r1_keyspace" : "mk not in r1_keyspace");
    fprintf(out, "r1_keyspace length:");
    for(int g_idx=0; g_idx<8; g_idx++) fprintf(out, " %d", r1_count[g_idx]);
    fprintf(out, "\n");

    /* ----- mk_keyspace ----- */
    unsigned long long mk_total = 1ULL;
    int overflow = 0;
    for(int g_idx=0; g_idx<8; g_idx++) {
        unsigned long long prev = mk_total;
        mk_total *= (unsigned long long)r1_count[g_idx];
        if (r1_count[g_idx] > 0 && mk_total / (unsigned long long)r1_count[g_idx] != prev) overflow = 1;
    }
    printf("\n### mk_keyspace ###\n");
    printf("%s\n", r1_all_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (overflow) printf("mk_keyspace length: > 2^64\n");
    else          printf("mk_keyspace length: %llu\n", mk_total);
    fprintf(out, "\n### mk_keyspace ###\n");
    fprintf(out, "%s\n", r1_all_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if (overflow) fprintf(out, "mk_keyspace length: > 2^64\n");
    else          fprintf(out, "mk_keyspace length: %llu\n", mk_total);

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("\nTime: %.4fs\n", elapsed);
    fprintf(out, "\nTime: %.4fs\n", elapsed);

    fclose(out); free(ct); free(peeled);
    return 0;
}
