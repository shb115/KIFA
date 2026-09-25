# DEFAULT fixed-position (nibble 21) experiment.  Builds, in this directory:
#   DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21                (s21)
#   DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21_nibble0_files  (s21o: -DNIBBLE0_FILES)
#   DEFAULT_9round_attack_kifa_nibble_fault_nibble21                          (r21)
#   DEFAULT_9round_attack_kifa_nibble_fault_nibble21_nibble0_files            (r21o: -DNIBBLE0_FILES)
#   check_nibble21_properties                                                 (the property check)
# The attacks are built like every attack of the artifact (CFLAGS, default -O2); the check
# with -O3 and, where the compiler has it, OpenMP.  Nothing is built with -march=native.
# Run every binary from this directory: the property paths are relative to it.
# Honours CC / CFLAGS / LDFLAGS from the environment (set by the top-level Makefile).

ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall -Wno-unused-result -Wno-misleading-indentation
LDFLAGS ?= -lm
PYTHON  ?= $(shell command -v python3 2>/dev/null || command -v python 2>/dev/null || echo python3)
OMPFLAGS := $(shell $(CC) -fopenmp -dM -E -x c - </dev/null 2>/dev/null | grep -q _OPENMP && echo -fopenmp)

S   := DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21
R   := DEFAULT_9round_attack_kifa_nibble_fault_nibble21
BIN := $(S) $(S)_nibble0_files $(R) $(R)_nibble0_files check_nibble21_properties

.PHONY: all attacks check clean variants-check
all: $(BIN)
attacks: $(S) $(S)_nibble0_files $(R) $(R)_nibble0_files
check: check_nibble21_properties

$(S): $(S).c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)
$(S)_nibble0_files: $(S).c
	$(CC) $(CFLAGS) -DNIBBLE0_FILES $< -o $@ $(LDFLAGS)
$(R): $(R).c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)
$(R)_nibble0_files: $(R).c
	$(CC) $(CFLAGS) -DNIBBLE0_FILES $< -o $@ $(LDFLAGS)
check_nibble21_properties: check_nibble21_properties.c
	$(CC) $(CFLAGS) -O3 $(OMPFLAGS) $< -o $@ $(LDFLAGS) $(OMPFLAGS)

# the two attack sources are a literal transformation of ../key_recovery_attack/ (make_variants.py)
variants-check:
	$(PYTHON) make_variants.py --check

clean:
	rm -f $(BIN) $(addsuffix .exe,$(BIN)) *.o result.txt
