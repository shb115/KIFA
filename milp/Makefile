# milp/ — division-property MILP, miners and arm construction.
#
# Targets (run from this directory, or with `make -C milp <target>`):
#   make selftest      S-box / model acceptance tests   (pure Python, no solver)
#   make tools         build harness, kmine, loadtest   (needs a C compiler)
#   make loadtest-run  check the mined files load in the attack's own loader
#   make check-arms    rebuild the three arms and diff them against the shipped files;
#                      then the same for GIFT-64 arm A (mine_gift64/compare.py --check)
#                      and for DEFAULT arms A and B (mine_default/compare.py --check)
#   make check-nibble  DiFA's bit-level bits under a nibble fault vs the kernel miner's
#                      nibble-fault position scans: GIFT-64 5R and 4R (Section 4.3) and
#                      BAKSHEESH 7R (Section 4.4); nibble_difa.py, seconds, no solver
#   make validate      brute-force every shipped arm row against the reference ciphers
#   make clean         remove the built binaries
#
# Mining is deliberately NOT a target here: it needs an MILP solver and hours
# of CPU.  See README.md for the commands and their cost; the mining scripts
# take --solver glpk|cbc|gurobi and otherwise read KIFA_SOLVER (default glpk).
#
#   TRIALS=<n>               brute-force trials for `validate` (default 10000)

# A plain `CC ?= gcc` would NOT take effect, because GNU make pre-defines
# CC=cc as a built-in default, which `?=` treats as "already set".  Same
# treatment as the top-level Makefile.
ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall
LDFLAGS ?= -lm
PYTHON  ?= $(shell command -v python3 2>/dev/null || command -v python 2>/dev/null || echo python3)
TRIALS  ?= 10000

BINS = cref/harness mine_gift/kmine mine_bak/loadtest

.PHONY: all selftest tools loadtest-run check-arms check-nibble validate clean help

all: selftest tools

selftest:
	$(PYTHON) selftest.py

tools: $(BINS)

# harness.c and kmine.c #include the artifact's own cipher_ref sources by
# relative path, so they must be compiled from their own directory.
cref/harness: cref/harness.c ../GIFT128/Codes/cipher_ref/gift128_ref.c \
              ../BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c
	cd cref && $(CC) $(CFLAGS) -o harness harness.c $(LDFLAGS)

mine_gift/kmine: mine_gift/kmine.c ../GIFT128/Codes/cipher_ref/gift128_ref.c
	cd mine_gift && $(CC) $(CFLAGS) -o kmine kmine.c $(LDFLAGS)

mine_bak/loadtest: mine_bak/loadtest.c
	cd mine_bak && $(CC) $(CFLAGS) -o loadtest loadtest.c

loadtest-run: mine_bak/loadtest
	./mine_bak/loadtest Results/bak/milp_property/7r_byte_fault/*.txt

check-arms:
	$(PYTHON) arms/build_arms.py --check
	$(PYTHON) mine_gift64/compare.py --check
	$(PYTHON) mine_default/compare.py --check

check-nibble:
	$(PYTHON) nibble_difa.py --cipher gift64
	$(PYTHON) nibble_difa.py --cipher baksheesh

validate: cref/harness
	$(PYTHON) arms/validate_arms.py $(TRIALS)

clean:
	rm -f $(BINS) $(addsuffix .exe,$(BINS))
	rm -rf __pycache__ */__pycache__

help:
	@sed -n '1,20p' $(firstword $(MAKEFILE_LIST)) | sed 's/^# \{0,1\}//'
