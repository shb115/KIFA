#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>

// --- DEFAULT Cipher Components ---
const uint8_t default_layer_sbox[16] = {0x0, 0x3, 0x7, 0xe, 0xd, 0x4, 0xa, 0x9, 0xc, 0xf, 0x1, 0x8, 0xb, 0x2, 0x6, 0x5};
const uint8_t default_core_sbox[16] = {0x1, 0x9, 0x6, 0xf, 0x7, 0xc, 0x8, 0x2, 0xa, 0xe, 0xd, 0x0, 0x4, 0x3, 0xb, 0x5};
const uint8_t default_bit_perm[128] = {0, 33, 66, 99, 96, 1, 34, 67, 64, 97, 2, 35, 32, 65, 98, 3, 4, 37, 70, 103, 100, 5, 38, 71, 68, 101, 6, 39, 36, 69, 102, 7, 8, 41, 74, 107, 104, 9, 42, 75, 72, 105, 10, 43, 40, 73, 106, 11, 12, 45, 78, 111, 108, 13, 46, 79, 76, 109, 14, 47, 44, 77, 110, 15, 16, 49, 82, 115, 112, 17, 50, 83, 80, 113, 18, 51, 48, 81, 114, 19, 20, 53, 86, 119, 116, 21, 54, 87, 84, 117, 22, 55, 52, 85, 118, 23, 24, 57, 90, 123, 120, 25, 58, 91, 88, 121, 26, 59, 56, 89, 122, 27, 28, 61, 94, 127, 124, 29, 62, 95, 92, 125, 30, 63, 60, 93, 126, 31};
const uint8_t default_rc[28] = {1, 3, 7, 15, 31, 62, 61, 59, 55, 47, 30, 60, 57, 51, 39, 14, 29, 58, 53, 43, 22, 44, 24, 48, 33, 2, 5, 11};

uint8_t inv_sbox[16];
void init_inv() { for(int i=0; i<16; i++) inv_sbox[default_layer_sbox[i]]=i; }
void slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_layer_sbox[s[i]&0xf]|(default_layer_sbox[s[i]>>4]<<4); }
void core_slayer(uint8_t s[16]) { for(int i=0; i<16; i++) s[i]=default_core_sbox[s[i]&0xf]|(default_core_sbox[s[i]>>4]<<4); }
void player(uint8_t s[16]) { uint8_t t[16]={0,}; for(int i=0; i<128; i++) { int src_byte = i / 8; int src_bit = i % 8; int dest_byte = default_bit_perm[i] / 8; int dest_bit = default_bit_perm[i] % 8; uint8_t bit = (s[src_byte] >> src_bit) & 1; t[dest_byte] |= (bit << dest_bit); } memcpy(s, t, 16); }
void inv_player(uint8_t s[16]) { uint8_t t[16]={0,}; for(int i=0; i<128; i++) { int src_byte = default_bit_perm[i] / 8; int src_bit = default_bit_perm[i] % 8; int dest_byte = i / 8; int dest_bit = i % 8; uint8_t bit = (s[src_byte] >> src_bit) & 1; t[dest_byte] |= (bit << dest_bit); } memcpy(s, t, 16); }
void rc_add(uint8_t s[16], int r) { uint8_t c = default_rc[r]; s[15]^=0x80; s[2]^=((c>>5)&1)<<7|((c>>4)&1)<<3; s[1]^=((c>>3)&1)<<7|((c>>2)&1)<<3; s[0]^=((c>>1)&1)<<7|(c&1)<<3; }
void key_add(uint8_t s[16], const uint8_t k[16]) { for(int i=0; i<16; i++) s[i]^=k[i]; }

void default_key_schedule(uint8_t rk[4][16], const uint8_t mk[16]) {
    uint8_t mk_t[16]; for(int i=0; i<16; i++) mk_t[i]=mk[15-i];
    memcpy(rk[0], mk_t, 16); memcpy(rk[1], mk_t, 16);
    for(int i=0; i<4; i++) { slayer(rk[1]); player(rk[1]); rk[1][15] ^= 0x80; }
    memcpy(rk[2], rk[1], 16); for(int i=0; i<4; i++) { slayer(rk[2]); player(rk[2]); rk[2][15] ^= 0x80; }
    memcpy(rk[3], rk[2], 16); for(int i=0; i<4; i++) { slayer(rk[3]); player(rk[3]); rk[3][15] ^= 0x80; }
}

typedef struct { int support[32], size; } Prop;
Prop props[128];
int num_props = 0;

void load_props(const char* fn) {
    FILE* f=fopen(fn, "r"); if(!f) { perror(fn); exit(1); }
    char line[1024]; num_props = 0;
    while(fgets(line, 1024, f)) {
        if(strstr(line, "support=[")) {
            char* p=strchr(line, '['); p++; char* t=strtok(p, ", ]\n");
            props[num_props].size=0;
            while(t) { props[num_props].support[props[num_props].size++]=atoi(t); t=strtok(NULL, ", ]\n"); }
            num_props++;
        }
    }
    fclose(f);
}

int g_num_str;
uint8_t *g_peeled;
uint8_t g_guessed[32], g_real_key_eq[16];
int g_is_guessed[32], g_real_found = 0;
long long g_cand_count = 0;

/* Per-group cap on visited tree nodes.  Without an internal-node cap,
 * an unfilterable group (NUM_STR too small for the prop set) can spin
 * essentially forever.  At deep nodes each visit triggers ~100KB of
 * check_prop work, so 100k visits already costs a few seconds.  Override
 * at runtime via env ATTACK_SEARCH_CAP. */
#define DEFAULT_SEARCH_CAP 100000ULL
unsigned long long g_search_cap = DEFAULT_SEARCH_CAP;
unsigned long long g_node_visits = 0;
int g_search_aborted = 0;

int check_prop(int p_idx) {
    for(int s=0; s<g_num_str; s++) {
        uint8_t sum = 0;
        for(int j=0; j<16; j++) {
            uint8_t pxor = 0;
            int nibs[32], n_count = 0;
            for(int b=0; b<props[p_idx].size; b++) {
                int nib = props[p_idx].support[b] / 4;
                int f = 0; for(int k=0; k<n_count; k++) if(nibs[k]==nib) f=1;
                if(!f) nibs[n_count++] = nib;
            }
            for(int k=0; k<n_count; k++) {
                int n = nibs[k];
                uint8_t z_byte = (g_peeled + (s*16+j)*16)[n/2];
                uint8_t z_nib = (n%2==0) ? (z_byte&0xf) : (z_byte>>4);
                uint8_t x_nib = inv_sbox[z_nib ^ g_guessed[n]];
                for(int b=0; b<props[p_idx].size; b++) if(props[p_idx].support[b]/4 == n) pxor ^= (x_nib >> (props[p_idx].support[b]%4)) & 1;
            }
            sum ^= pxor;
        }
        if(sum != 0) return 0;
    }
    return 1;
}

void search(int set_nibs[], int set_props[], int p_count, int n_idx, int n_total) {
    if(g_search_aborted) return;
    if(++g_node_visits > g_search_cap) { g_search_aborted = 1; return; }
    if(n_idx == n_total) {
        g_cand_count++;
        int match = 1;
        for(int i=0; i<n_total; i++) {
            uint8_t real = (set_nibs[i]%2==0) ? (g_real_key_eq[set_nibs[i]/2]&0xf) : (g_real_key_eq[set_nibs[i]/2]>>4);
            if(g_guessed[set_nibs[i]] != real) match = 0;
        }
        if(match) g_real_found = 1;
        return;
    }
    int n = set_nibs[n_idx];
    g_is_guessed[n] = 1;
    for(int g=0; g<16; g++) {
        g_guessed[n] = g;
        int ok = 1;
        for(int i=0; i<p_count; i++) {
            int p = set_props[i];
            int comp = 1;
            for(int b=0; b<props[p].size; b++) if(!g_is_guessed[props[p].support[b]/4]) { comp=0; break; }
            if(comp) {
                int involves = 0; for(int b=0; b<props[p].size; b++) if(props[p].support[b]/4 == n) involves=1;
                if(involves && !check_prop(p)) { ok=0; break; }
            }
        }
        if(ok) search(set_nibs, set_props, p_count, n_idx + 1, n_total);
        if(g_search_aborted) break;
    }
    g_is_guessed[n] = 0;
}

int main(int argc, char** argv) {
    /* Unified CLI:  [num_str [seed]] */
    g_num_str        = (argc >= 2) ? atoi(argv[1]) : 16;
    unsigned seed    = (argc >= 3) ? (unsigned)strtoul(argv[2], NULL, 10) : (unsigned)time(NULL);
    if (getenv("ATTACK_SEARCH_CAP")) g_search_cap = strtoull(getenv("ATTACK_SEARCH_CAP"), NULL, 10);
    const char* prop_file = "../../kifa_property/7r_nibble_fault/properties_7r_nibble_fault.txt";
    clock_t t0 = clock();
    init_inv(); srand(seed); load_props(prop_file);
    FILE* res_f = fopen("result.txt", "w");
    FILE* ana_f = fopen("optimal_order_analysis.txt", "w");

    printf("[seed]      %u\n", seed);
    printf("NUM_STR:    %d\n", g_num_str);
    printf("### 8-round key-recovery ###\n");
    fprintf(res_f, "[seed]      %u\n", seed);
    fprintf(res_f, "NUM_STR:    %d\n", g_num_str);
    fprintf(res_f, "### 8-round key-recovery ###\n");

    // Simulation
    uint8_t mk[16], rk[4][16]; for(int i=0; i<16; i++) mk[i]=rand();
    default_key_schedule(rk, mk);
    g_peeled = malloc(g_num_str * 16 * 16);
    for(int s=0; s<g_num_str; s++) {
        uint8_t state[16]; for(int i=0; i<16; i++) state[i]=rand();
        for(int r=0; r<28; r++) { slayer(state); player(state); rc_add(state, r); key_add(state, rk[r%4]); }
        for(int r=0; r<24; r++) { core_slayer(state); player(state); rc_add(state, r); key_add(state, rk[r%4]); }
        for(int r=0; r<20; r++) { slayer(state); player(state); rc_add(state, r); key_add(state, rk[r%4]); }
        for(int i=0; i<16; i++) {
            uint8_t s_f[16]; memcpy(s_f, state, 16); s_f[0]=(s_f[0]&0xf0)|i;
            for(int r=20; r<28; r++) { slayer(s_f); player(s_f); rc_add(s_f, r); key_add(s_f, rk[r%4]); }
            rc_add(s_f, 27); inv_player(s_f); memcpy(g_peeled + (s*16+i)*16, s_f, 16);
        }
    }
    memcpy(g_real_key_eq, rk[3], 16); inv_player(g_real_key_eq);

    // --- Automatic Analysis ---
    int nib_to_props[32][128], nib_p_count[32]={0};
    for(int p=0; p<num_props; p++) {
        int nibs[32], nc=0;
        for(int b=0; b<props[p].size; b++) {
            int nib = props[p].support[b]/4; int f=0;
            for(int k=0; k<nc; k++) if(nibs[k]==nib) f=1;
            if(!f) nibs[nc++]=nib;
        }
        for(int k=0; k<nc; k++) nib_to_props[nibs[k]][nib_p_count[nibs[k]]++] = p;
    }

    int visited[32]={0}, set_cnt=0;
    long long r1_count[32];
    int r1_real_in[32];
    int r1_skipped[32] = {0};
    int r1_group_size[32];
    fprintf(ana_f, "=== Automatic Attack Path Analysis ===\n\n");
    for(int start=0; start<32; start++) {
        if(visited[start] || nib_p_count[start]==0) continue;
        int group[32], cs=0, queue[32], head=0, tail=0;
        queue[tail++] = start; visited[start] = 1;
        while(head < tail) {
            int n = queue[head++]; group[cs++] = n;
            for(int i=0; i<nib_p_count[n]; i++) {
                int p = nib_to_props[n][i];
                for(int b=0; b<props[p].size; b++) {
                    int neighbor = props[p].support[b]/4;
                    if(!visited[neighbor]) { visited[neighbor]=1; queue[tail++]=neighbor; }
                }
            }
        }
        // Optimize
        int order[32], os=0, ov[32]={0}, ocp[128]={0};
        fprintf(ana_f, "Set %d: {", set_cnt);
        for(int i=0; i<cs; i++) fprintf(ana_f, "%d%s", group[i], i==cs-1?"":" "); fprintf(ana_f, "}\n");
        while(os < cs) {
            int best_n = -1, max_new = -1;
            for(int i=0; i<cs; i++) {
                if(ov[group[i]]) continue;
                int new_cnt = 0;
                for(int j=0; j<num_props; j++) {
                    if(ocp[j]) continue;
                    int comp = 1; for(int b=0; b<props[j].size; b++) { int nib = props[j].support[b]/4; if(nib!=group[i] && !ov[nib]) comp=0; }
                    if(comp) new_cnt++;
                }
                if(new_cnt > max_new) { max_new = new_cnt; best_n = group[i]; }
            }
            order[os++] = best_n; ov[best_n] = 1;
            fprintf(ana_f, "  Add Nibble %d -> Verified Props: ", best_n);
            int first=1;
            for(int j=0; j<num_props; j++) {
                if(ocp[j]) continue;
                int comp = 1; for(int b=0; b<props[j].size; b++) if(!ov[props[j].support[b]/4]) comp=0;
                if(comp) { ocp[j]=1; fprintf(ana_f, "%s%d", first?"":", ", j); first=0; }
            }
            fprintf(ana_f, "%s\n", first?"None":"");
        }
        // Run Attack
        int set_props[128], spc=0;
        for(int j=0; j<num_props; j++){
            int in=1; for(int b=0; b<props[j].size; b++){
                int f=0; for(int k=0; k<cs; k++) if(group[k]==props[j].support[b]/4) f=1;
                if(!f) in=0;
            } if(in) set_props[spc++]=j;
        }
        g_cand_count = 0; g_real_found = 0; g_search_aborted = 0; g_node_visits = 0;
        search(order, set_props, spc, 0, cs);
        r1_group_size[set_cnt] = cs;
        if (g_search_aborted) {
            r1_count[set_cnt]   = 0;       /* sentinel: see r1_skipped */
            r1_real_in[set_cnt] = 1;       /* assumed (search bailed) */
            r1_skipped[set_cnt] = 1;
        } else {
            r1_count[set_cnt]   = g_cand_count;
            r1_real_in[set_cnt] = g_real_found;
            r1_skipped[set_cnt] = 0;
        }
        set_cnt++;
    }

    /* ----- r1_keyspace ----- */
    int r1_all_in = 1;
    for(int i=0; i<set_cnt; i++) if(!r1_real_in[i]) r1_all_in = 0;
    int any_skipped = 0;
    for(int i=0; i<set_cnt; i++) if(r1_skipped[i]) any_skipped = 1;
    printf("\n### r1_keyspace ###\n");
    printf("%s%s\n", r1_all_in ? "mk in r1_keyspace" : "mk not in r1_keyspace",
           any_skipped ? " (some sets SKIPPED — keyspace = upper bound 16^cs)" : "");
    printf("r1_keyspace length:");
    for(int i=0; i<set_cnt; i++) {
        if (r1_skipped[i]) printf(" 2^%d*", 4 * r1_group_size[i]);
        else               printf(" %lld",  r1_count[i]);
    }
    printf("\n");
    fprintf(res_f, "\n### r1_keyspace ###\n");
    fprintf(res_f, "%s%s\n", r1_all_in ? "mk in r1_keyspace" : "mk not in r1_keyspace",
           any_skipped ? " (some sets SKIPPED)" : "");
    fprintf(res_f, "r1_keyspace length:");
    for(int i=0; i<set_cnt; i++) {
        if (r1_skipped[i]) fprintf(res_f, " 2^%d*", 4 * r1_group_size[i]);
        else               fprintf(res_f, " %lld",  r1_count[i]);
    }
    fprintf(res_f, "\n");

    /* ----- mk_keyspace ----- */
    unsigned long long mk_total = 1ULL;
    int overflow = 0;
    double mk_log2 = 0.0;
    for(int i=0; i<set_cnt; i++) {
        if (r1_skipped[i]) { mk_log2 += 4.0 * r1_group_size[i]; overflow = 1; continue; }
        unsigned long long prev = mk_total;
        mk_total *= (unsigned long long)r1_count[i];
        if (r1_count[i] > 0 && mk_total / (unsigned long long)r1_count[i] != prev) overflow = 1;
        if (r1_count[i] > 0) mk_log2 += log2((double)r1_count[i]);
    }
    printf("\n### mk_keyspace ###\n");
    printf("%s\n", r1_all_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if      (overflow && any_skipped) printf("mk_keyspace length: ~ 2^%.1f (> 2^64)\n", mk_log2);
    else if (overflow)                printf("mk_keyspace length: > 2^64\n");
    else                              printf("mk_keyspace length: %llu\n", mk_total);
    fprintf(res_f, "\n### mk_keyspace ###\n");
    fprintf(res_f, "%s\n", r1_all_in ? "mk in mk_keyspace" : "mk not in mk_keyspace");
    if      (overflow && any_skipped) fprintf(res_f, "mk_keyspace length: ~ 2^%.1f (> 2^64)\n", mk_log2);
    else if (overflow)                fprintf(res_f, "mk_keyspace length: > 2^64\n");
    else                              fprintf(res_f, "mk_keyspace length: %llu\n", mk_total);

    double elapsed = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("\nTime: %.4fs\n", elapsed);
    fprintf(res_f, "\nTime: %.4fs\n", elapsed);

    fclose(res_f); fclose(ana_f); free(g_peeled);
    return 0;
}
