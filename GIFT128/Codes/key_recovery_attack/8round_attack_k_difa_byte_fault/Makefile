# Per-directory builder.  Compiles every *.c in this folder to its own binary.
# Honours CC / CFLAGS / LDFLAGS from the environment (set by the top-level Makefile).

CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wno-unused-result -Wno-misleading-indentation
LDFLAGS ?= -lm

SRC := $(wildcard *.c)
BIN := $(SRC:.c=)

.PHONY: all clean
all: $(BIN)

$(BIN): %: %.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f $(BIN) *.o *.exe
