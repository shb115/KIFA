# BAKSHEESH 7-round nibble attack under DIFA-Rent's and the kernel miner's property sets.
# Builds, in this directory, from two sources that differ in exactly two lines:
#   BAKSHEESH_7round_attack_difa_rent_nibble_fault               arm B: the SHIPPED source
#       ../../BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault/*.c,
#       compiled here unchanged (the shipped folder is only read, nothing is written there)
#   BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props  arm C: the variant of this
#       directory (make_variant.py), the kernel miner's 48 / 128 masks
# Both with the artifact's attack flags (default -O2); nothing is built with -march=native.
# The binaries read their property files relative to the working directory
# (../../{difa_rent,kifa}_property/6r_nibble_fault/); run_bak7r.py gives every run its own
# working directory in a temporary tree, so run them through it.
# Honours CC / CFLAGS / LDFLAGS from the environment (set by the top-level Makefile).

ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall -Wno-unused-result -Wno-misleading-indentation
LDFLAGS ?= -lm
PYTHON  ?= $(shell command -v python3 2>/dev/null || command -v python 2>/dev/null || echo python3)

SHIPPED_DIR := ../../BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault
B := BAKSHEESH_7round_attack_difa_rent_nibble_fault
C := BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props

.PHONY: all variant-check span-check clean
all: $(B) $(C)

$(B): $(SHIPPED_DIR)/$(B).c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)
$(C): $(C).c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

# the variant is exactly the two-line transformation of the shipped source
variant-check:
	$(PYTHON) make_variant.py --check

# GF(2) spans, R-group fit and key-dependent image ranks of the two property sets
span-check:
	$(PYTHON) span_check.py

clean:
	rm -f $(B) $(C) *.o *.exe
