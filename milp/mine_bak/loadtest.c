/* Load test for the shipped property-file FORMAT.
 *
 * load_props() below is the attack's own loader, reproduced from
 *   BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/
 *     BAKSHEESH_8round_attack_kifa_byte_fault.c
 * (the `load_props` function, and MAX_PROPS = 128 from the same file).  It is a
 * faithful copy of the logic, re-wrapped onto fewer lines; diff the two by eye
 * before trusting this test, because the point of the test is that the files the
 * miner writes are accepted by the loader the attack actually uses.
 *
 * Usage:  ./loadtest <property-file> [<property-file> ...]
 * Every path comes from the command line; nothing is hard-coded. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MAX_PROPS 128
typedef struct { int support[32]; int size; } Prop;
static int load_props(const char* fn, Prop* arr, int max_n) {
    FILE* f = fopen(fn, "r");
    if (!f) { perror(fn); exit(1); }
    char line[1024];
    int n = 0;
    while (n < max_n && fgets(line, sizeof line, f)) {
        char* tag = strstr(line, "support=["); if (!tag) continue;
        char* p = strchr(tag, "["[0]); if (!p) continue; p++;
        char* t = strtok(p, ", ]\n");
        arr[n].size = 0;
        while (t && arr[n].size < 32) { arr[n].support[arr[n].size++] = atoi(t); t = strtok(NULL, ", ]\n"); }
        n++;
    }
    fclose(f); return n;
}
int main(int argc, char** argv) {
    static Prop a[MAX_PROPS];
    for (int i = 1; i < argc; i++) {
        int n = load_props(argv[i], a, MAX_PROPS);
        int wh[33] = {0}; int bad = 0;
        for (int j = 0; j < n; j++) { wh[a[j].size]++;
            for (int q = 0; q < a[j].size; q++) if (a[j].support[q] < 0 || a[j].support[q] > 127) bad++; }
        printf("%-58s loaded %3d props (max %d)  weights:", argv[i], n, MAX_PROPS);
        for (int w = 1; w <= 32; w++) if (wh[w]) printf(" w%d=%d", w, wh[w]);
        printf("  out-of-range supports: %d  truncated: %s\n", bad, n == MAX_PROPS ? "MAYBE" : "no");
    }
    return 0;
}
