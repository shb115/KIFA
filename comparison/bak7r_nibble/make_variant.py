#!/usr/bin/env python3
"""
Make the kernel-property variant of the shipped BAKSHEESH 7-round DIFA-Rent nibble attack:

  ../../BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault/
      BAKSHEESH_7round_attack_difa_rent_nibble_fault.c
  -> BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props.c   (this directory)

The variant differs from the shipped source in exactly two lines, the two property-file
paths of main(): `difa_rent_property` becomes `kifa_property`, so Stage 1 reads the kernel
miner's 48 6-round masks at X_34 and Stage 2 its 128 5-round masks at X_33, in the same
frame (post-P at X_34, X_33) and the same file format, at the same relative depth
(../../<dir>/6r_nibble_fault/properties_{6r,5r}_nibble_fault.txt).  Nothing else changes:
the key and plaintext draws, the per-R-group Stage 1, the two Stage-2 combinations, the
merge and the output format are the shipped code.  The header comments are inherited
verbatim, so where they say "32 weight-3" they describe the shipped file, not this one;
the variant prints the file it loads and its count ("Stage1_6R: ... (48 props)").

Each substitution must match exactly once; the shipped source is only read.  With
--check nothing is written: the substitution is redone in memory, compared byte for byte
with the variant in this directory, and the line diff against the shipped source is
checked to be exactly the two path lines (exit 0 iff both hold).

usage: python3 make_variant.py [--check]
"""
import difflib
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SHIPPED = os.path.join(ROOT, "BAKSHEESH", "Codes", "key_recovery_attack",
                       "7round_attack_difa_rent_nibble_fault",
                       "BAKSHEESH_7round_attack_difa_rent_nibble_fault.c")
VARIANT = os.path.join(HERE, "BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props.c")

EDITS = [
    (b'    const char* prop6r = "../../difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt";\n',
     b'    const char* prop6r = "../../kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt";\n'),
    (b'    const char* prop5r = "../../difa_rent_property/6r_nibble_fault/properties_5r_nibble_fault.txt";\n',
     b'    const char* prop5r = "../../kifa_property/6r_nibble_fault/properties_5r_nibble_fault.txt";\n'),
]


def transform(src):
    for old, new in EDITS:
        n = src.count(old)
        if n != 1:
            sys.exit("make_variant: expected exactly one match, found %d, of %r" % (n, old))
        src = src.replace(old, new)
    return src


def main():
    check = "--check" in sys.argv[1:]
    with open(SHIPPED, "rb") as f:
        src = f.read()
    out = transform(src)
    print("shipped source: %s" % os.path.relpath(SHIPPED, ROOT).replace(os.sep, "/"))
    print("  sha256 %s" % hashlib.sha256(src).hexdigest())
    diff = [l for l in difflib.unified_diff(src.decode("utf-8").splitlines(),
                                            out.decode("utf-8").splitlines(), lineterm="", n=0)
            if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    two_lines = (len(diff) == 4 and all("_property/6r_nibble_fault/properties_" in l for l in diff))
    print("line diff against the shipped source: %d removed, %d added%s" % (
        sum(l.startswith("-") for l in diff), sum(l.startswith("+") for l in diff),
        " (the two property paths only)" if two_lines else " -- UNEXPECTED"))
    for l in diff:
        print("  " + l)
    if check:
        try:
            with open(VARIANT, "rb") as f:
                have = f.read()
        except OSError:
            have = None
        same = (have == out)
        print("variant %s: %s" % (os.path.basename(VARIANT),
                                  "IDENTICAL to the transformation" if same else "DIFFERS"))
        if same:
            print("  sha256 %s" % hashlib.sha256(have).hexdigest())
        sys.exit(0 if (same and two_lines) else 1)
    with open(VARIANT, "wb") as f:
        f.write(out)
    print("wrote %s" % os.path.basename(VARIANT))
    sys.exit(0 if two_lines else 1)


if __name__ == "__main__":
    main()
