# BAKSHEESH kernel-miner position scans (paper Section 4.1).
#
# Targets (run from this directory, or with `make -C BAKSHEESH/Codes/kifa_mining <target>`):
#   make               build kmine_bak (includes ../cipher_ref/baksheesh_ref.c by relative path)
#   make scan          build kmine_bak, rerun both scans with
#                      scripts/kernel_position_scan.py --cipher BAKSHEESH --out
#                      into BAKSHEESH/Results/reproduce/position_scan/ (gitignored),
#                      then diff -r each rerun scan folder (README.txt and all
#                      position folders) against the shipped one:
#                        ../kifa_property/7r_byte_position_scan/  byte00..byte15/
#                        ../kifa_property/6r_byte_position_scan/  byte00..byte15/
#                      Prints one IDENTICAL or DIFFERS line per scan and exits
#                      non-zero on a difference.  Never writes the shipped folders.
#                      About 14 minutes on 20 cores (13 to 17 measured).
#   make scan-check    only the diff step of `make scan`, on the existing rerun
#   make scan-inplace  build kmine_bak, then rewrite the two shipped scan folders in
#                      place (fixed seeds: byte-identical unless the driver or
#                      the emitter changed); about 14 minutes on 20 cores
#   make clean         remove the built binary
#
# To write a rerun somewhere else:
#   python3 scripts/kernel_position_scan.py --cipher BAKSHEESH --out DIR

# A plain `CC ?= gcc` would NOT take effect, because GNU make pre-defines
# CC=cc as a built-in default.  Same treatment as the top-level Makefile.
ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall
LDFLAGS ?=
PYTHON  ?= $(shell command -v python3 2>/dev/null || command -v python 2>/dev/null || echo python3)

CIPHER   := BAKSHEESH
DRIVER   := ../../../scripts/kernel_position_scan.py
SHIPPED  := ../kifa_property
SCAN_OUT := ../../Results/reproduce/position_scan
SCANS    := 7r_byte_position_scan 6r_byte_position_scan

# diff -r of every rerun scan folder against the shipped one; one line per scan.
define scan_check
	@rc=0; for s in $(SCANS); do \
	  out=$$(diff -rqs "$(SHIPPED)/$$s" "$(SCAN_OUT)/$$s" 2>&1); d=$$?; \
	  n=$$(printf '%s\n' "$$out" | grep -c ' are identical$$'); \
	  if [ $$d -eq 0 ]; then \
	    echo "IDENTICAL  $(CIPHER)/Codes/kifa_property/$$s = $(CIPHER)/Results/reproduce/position_scan/$$s ($$n files)"; \
	  else \
	    echo "DIFFERS    $(CIPHER)/Codes/kifa_property/$$s vs $(CIPHER)/Results/reproduce/position_scan/$$s ($$n files identical; differences:)"; \
	    printf '%s\n' "$$out" | grep -v ' are identical$$' | sed 's/^/           /'; rc=1; \
	  fi; \
	done; exit $$rc
endef

.PHONY: all scan scan-check scan-inplace clean help

all: kmine_bak

kmine_bak: kmine_bak.c ../cipher_ref/baksheesh_ref.c
	$(CC) $(CFLAGS) -o kmine_bak kmine_bak.c $(LDFLAGS)

scan: kmine_bak
	rm -rf $(addprefix $(SCAN_OUT)/,$(SCANS))
	$(PYTHON) $(DRIVER) --cipher $(CIPHER) --out $(SCAN_OUT)
	$(scan_check)

scan-check:
	$(scan_check)

scan-inplace: kmine_bak
	$(PYTHON) $(DRIVER) --cipher $(CIPHER)

clean:
	rm -f kmine_bak kmine_bak.exe

help:
	@sed -n '1,22p' $(firstword $(MAKEFILE_LIST)) | sed 's/^# \{0,1\}//'
