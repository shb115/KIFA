# K-DIFA artifact — top-level orchestrator.
#
# High-level targets (run from artifact root):
#   make                         build all 8 attack binaries
#   make build                   alias for the default target
#   make validation              build effective-mask / surviving tools
#   make cipher-ref              build standalone reference cipher binaries (optional)
#   make BAKSHEESH               build one cipher's attacks
#                                (also: DEFAULT, GIFT128, GIFT64)
#   make trial [ARGS="..."]      $(PYTHON) scripts/run_attack_evaluation.py
#   make trial-quick             trial with --quick
#   make analyze                 cross-cipher summary table (paper data)
#   make analyze-reproduce       analyze --reproduce (locally-generated CSVs)
#   make reproduce [ARGS="..."]  ./reproduce.sh
#   make reproduce-quick         ./reproduce.sh --quick
#   make clean                   remove all binaries (incl. stray .exe)
#   make distclean               clean + rm Results/reproduce/
#
# Common overrides:
#   CC=clang make                 different compiler
#   make trial ARGS="--cipher BAKSHEESH --seeds 50"
#   make reproduce ARGS="--surviving-analysis"

CIPHERS         := BAKSHEESH DEFAULT GIFT128 GIFT64
ATTACK_DIRS     := $(wildcard */Codes/key_recovery_attack/*/)
VALIDATION_DIRS := $(wildcard */Codes/key_recovery_validation/)
CIPHER_REF_DIRS := $(wildcard */Codes/cipher_ref/)

# Default to gcc, but respect an explicit `CC=...` from the environment or
# command line.  (A plain `CC ?= gcc` would NOT take effect, because GNU make
# pre-defines CC=cc as a built-in default, which `?=` treats as "already set".)
ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall -Wno-unused-result -Wno-misleading-indentation
LDFLAGS ?= -lm
ARGS    ?=

# Python interpreter: prefer python3, fall back to python (stock Ubuntu ships
# only python3; some setups only have python).  Override with `make PYTHON=...`.
PYTHON  ?= $(shell command -v python3 2>/dev/null || command -v python 2>/dev/null || echo python3)

export CC CFLAGS LDFLAGS

.PHONY: all build validation cipher-ref $(CIPHERS) \
        trial trial-quick analyze analyze-reproduce \
        reproduce reproduce-quick clean distclean help

all: build

build:
	@for d in $(ATTACK_DIRS); do "$(MAKE)" -C "$$d" || exit 1; done

validation:
	@for d in $(VALIDATION_DIRS); do "$(MAKE)" -C "$$d" || exit 1; done

cipher-ref:
	@for d in $(CIPHER_REF_DIRS); do "$(MAKE)" -C "$$d" || exit 1; done

$(CIPHERS):
	@for d in $@/Codes/key_recovery_attack/*/; do "$(MAKE)" -C "$$d" || exit 1; done

trial: build
	$(PYTHON) scripts/run_attack_evaluation.py $(ARGS)

trial-quick: build
	$(PYTHON) scripts/run_attack_evaluation.py --quick $(ARGS)

analyze:
	$(PYTHON) scripts/analyze_attack_evaluation.py $(ARGS)

analyze-reproduce:
	$(PYTHON) scripts/analyze_attack_evaluation.py --reproduce $(ARGS)

reproduce:
	./reproduce.sh $(ARGS)

reproduce-quick:
	./reproduce.sh --quick $(ARGS)

clean:
	@for d in $(ATTACK_DIRS) $(VALIDATION_DIRS) $(CIPHER_REF_DIRS); do "$(MAKE)" -C "$$d" clean; done

distclean: clean
	rm -rf */Results/reproduce

help:
	@sed -n '1,22p' $(firstword $(MAKEFILE_LIST)) | sed 's/^# \{0,1\}//'
