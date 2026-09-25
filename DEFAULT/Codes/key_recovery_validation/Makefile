# Per-directory builder.  Compiles every *.c in this folder to its own binary:
#   check_default_properties   kernel dimensions, membership and validation of the four
#                              property files at fault position 0, and the Stage-1
#                              algebra of paper Section 4.1 (`make properties`)
#   check_default_positions    the same at every fault position, for the random-position
#                              attacks (`make positions`)
# Honours CC / CFLAGS / LDFLAGS from the environment (set by the top-level Makefile).

# Default to gcc but respect an explicit CC=... (see top-level Makefile note).
ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall -Wno-unused-result -Wno-misleading-indentation
LDFLAGS ?= -lm

# Both tools validate 10^6 structures per fault model, key schedule (and, for
# check_default_positions, fault position): 1000 keys x 1000 structures per key.  They
# are therefore built with -O3, -march=native and OpenMP, each where the compiler
# accepts it; the -O3 comes after CFLAGS and so overrides its -O2.  The loop over keys
# runs on OMP_NUM_THREADS threads and the counts do not depend on the thread count.
# -march=native ties a binary to the CPU that built it, so it is for local builds only:
# the Dockerfile builds the image with `make validation OPTFLAGS=-O3`.  Override with
# `make OPTFLAGS=... OMPFLAGS=` (an empty OMPFLAGS builds one-thread binaries that print
# the same counts).
OPTFLAGS := -O3 $(shell $(CC) -march=native -E -x c - </dev/null >/dev/null 2>&1 && echo -march=native)
OMPFLAGS := $(shell $(CC) -fopenmp -dM -E -x c - </dev/null 2>/dev/null | grep -q _OPENMP && echo -fopenmp)

SRC := $(wildcard *.c)
BIN := $(SRC:.c=)

.PHONY: all clean properties positions
all: $(BIN)
properties: check_default_properties
positions: check_default_positions

$(BIN): %: %.c
	$(CC) $(CFLAGS) $(OPTFLAGS) $(OMPFLAGS) $< -o $@ $(LDFLAGS) $(OMPFLAGS)

clean:
	rm -f $(BIN) *.o *.exe
