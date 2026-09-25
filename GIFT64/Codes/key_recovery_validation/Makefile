# Per-directory builder.  Compiles every *.c in this folder to its own binary:
#   count_effective_gift64   effective-mask counts (diagnostic)
#   surviving_gift64         per-K-bar-nibble surviving counts (diagnostic)
#   bf_k24_gift64            optional: exhaustive search over K_24 (2^32 guesses) with one
#                            known plaintext-ciphertext pair, which finishes the 2^32
#                            candidates the two 7R byte attacks leave
#   check_gift64_byte_fault  byte-fault check for the two 7R attacks at every byte position
#                            of X_{R-7} = X_21: bit balance of X_{R-4} = X_24 and
#                            X_{R-3} = X_25, even nibble multiplicities at X_24 (why
#                            K-bar_{R-4} = K-bar_24 cannot be filtered), the X_{R-2} = X_26
#                            property files, and two controls (`make check` builds it)
# Honours CC / CFLAGS / LDFLAGS from the environment (set by the top-level Makefile).

# Default to gcc but respect an explicit CC=... (see top-level Makefile note).
ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall -Wno-unused-result -Wno-misleading-indentation
LDFLAGS ?= -lm

# bf_k24_gift64 and check_gift64_byte_fault include ../cipher_ref/gift64_ref.c and are
# built with -O3 (after CFLAGS, so it overrides its -O2) and with OpenMP where the
# compiler accepts it; the loop over V_24 (bf_k24_gift64) or over the keys
# (check_gift64_byte_fault) then runs on OMP_NUM_THREADS threads.  No -march=native, so
# the binaries run on any CPU of their architecture.  An empty OMPFLAGS
# (`make OMPFLAGS=`) builds one-thread binaries with the same output apart from the time.
OPTFLAGS := -O3
OMPFLAGS := $(shell $(CC) -fopenmp -dM -E -x c - </dev/null 2>/dev/null | grep -q _OPENMP && echo -fopenmp)

SRC   := $(wildcard *.c)
BIN   := $(SRC:.c=)
REF   := bf_k24_gift64 check_gift64_byte_fault
PLAIN := $(filter-out $(REF),$(BIN))

.PHONY: all clean check
all: $(BIN)
check: check_gift64_byte_fault

$(PLAIN): %: %.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(REF): %: %.c ../cipher_ref/gift64_ref.c
	$(CC) $(CFLAGS) $(OPTFLAGS) $(OMPFLAGS) $< -o $@ $(LDFLAGS) $(OMPFLAGS)

clean:
	rm -f $(BIN) *.o *.exe
