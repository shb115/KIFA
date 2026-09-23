#!/bin/bash
# Build the arm trees' binaries and check the integrity claims the comparison
# rests on.  Run this after build_arm_trees.py and before run_comparison.py.
# Any FAIL means the sweep would not measure what it claims to measure.
#
#   bash gate.sh                 # all arms found under _trees/
#   bash gate.sh A-DiFA C-kernel # just these
#
# GATE 4 is the important one: it proves each arm's attack sources differ from
# the artifact's shipped sources in exactly the two #define property-path lines
# and nothing else, so any difference in outcome is attributable to the
# property sets alone.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TREES="$HERE/_trees"

# <cipher>/<attack> inside an arm tree; the artifact's own copy of the same
# attack lives at <cipher>/Codes/key_recovery_attack/<attack>.
DIRS="BAKSHEESH/8round_attack_kifa_byte_fault
BAKSHEESH/8round_attack_kifa_random_position_byte_fault
GIFT128/8round_attack_kifa_byte_fault"
ref_dir() {  # arm-tree relative dir -> the artifact's corresponding dir
  echo "${1%%/*}/Codes/key_recovery_attack/${1#*/}"
}
PY="$(command -v python3 || command -v python)"

if [ ! -d "$TREES" ]; then
  echo "no $TREES -- run 'python3 build_arm_trees.py' first"; exit 1
fi
if [ "$#" -gt 0 ]; then
  ARMS="$*"
else
  ARMS=$(cd "$TREES" && ls -d */ 2>/dev/null | sed 's#/##' | tr '\n' ' ')
fi
if [ -z "${ARMS// /}" ]; then echo "no arm trees under $TREES"; exit 1; fi
if [ -z "$PY" ]; then echo "need python3 (or python) on PATH"; exit 1; fi
echo "arms: $ARMS"
# Print the trees path RELATIVE to the artifact root.  This log is shipped as
# evidence under Results/evidence/, and an absolute path would carry whatever
# the runner's home directory happens to be.
echo "trees: ${TREES#$ROOT/}"
FAIL=0

echo
echo "### GATE 1: compile"
for a in $ARMS; do
  for d in $DIRS; do
    [ -d "$TREES/$a/$d" ] || continue
    ( cd "$TREES/$a/$d" && make -s clean >/dev/null 2>&1; make -s >/dev/null 2>&1 ) \
      || { echo "FAIL compile $a/$d"; FAIL=1; }
  done
done
echo "compile done"

echo
echo "### GATE 2+3: property files are LF-only, and no header line carries the loader token"
# Done in Python rather than grep: these read raw bytes, and MSYS grep on
# Windows misreports both checks for files under long non-ASCII paths.
"$PY" - "$TREES" <<'PY' || FAIL=1
import pathlib, sys
root = pathlib.Path(sys.argv[1])
crlf, tok, n = [], [], 0
for p in sorted(root.rglob('properties_*.txt')):
    n += 1
    b = p.read_bytes()
    if b'\r' in b:
        crlf.append(p)
    for line in b.split(b'\n'):
        if line.startswith(b'#') and b'support=[' in line:
            tok.append(p)
            break
for p in crlf:
    print('FAIL CRLF (the loader would read \\r as part of the last index): %s'
          % p.relative_to(root))
for p in tok:
    print('FAIL header contains the loader token "support=[": %s' % p.relative_to(root))
print('checked %d property file(s): %d with CRLF, %d with a header token'
      % (n, len(crlf), len(tok)))
sys.exit(1 if (crlf or tok or n == 0) else 0)
PY

echo
echo "### GATE 4: attack sources differ from the shipped ones ONLY in the 2 #define lines"
for a in $ARMS; do
  for d in $DIRS; do
    [ -d "$TREES/$a/$d" ] || continue
    for c in "$TREES/$a/$d"/*.c; do
      b=$(basename "$c")
      ref="$ROOT/$(ref_dir "$d")/$b"
      if [ ! -f "$c" ]; then echo "FAIL missing source $a/$d/$b"; FAIL=1; continue; fi
      if [ ! -f "$ref" ]; then echo "FAIL missing reference $(ref_dir "$d")/$b"; FAIL=1; continue; fi
      nd=$(diff "$ref" "$c" | grep -c '^[<>]')
      bad=$(diff "$ref" "$c" | grep '^[<>]' | grep -vc '#define DEFAULT_PROP')
      if [ "$nd" != "4" ] || [ "$bad" != "0" ]; then
        echo "FAIL source diff $a/$b : changed_lines=$nd (want 4) non_define=$bad (want 0)"
        FAIL=1
      else
        echo "OK  $a/$b : $nd changed lines, all #define DEFAULT_PROP*"
      fi
    done
  done
done
echo "source-diff check done"

# The same check again, shown rather than counted, so the log is evidence and
# not just a verdict.  One representative arm/attack; the rest are identical in
# form.  `ref` and `c` are still set from the last loop iteration, so recompute.
for a in $ARMS; do
  rc="$TREES/$a/GIFT128/8round_attack_kifa_byte_fault/GIFT128_8round_attack_kifa_byte_fault.c"
  rr="$ROOT/GIFT128/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/GIFT128_8round_attack_kifa_byte_fault.c"
  if [ -f "$rc" ] && [ -f "$rr" ]; then
    echo
    echo "### exact diff, $a GIFT-128 8R byte (representative; shipped source -> arm source)"
    diff "$rr" "$rc"
    break
  fi
done

echo
echo "### GATE 5: property counts as the binaries see them"
# The count the loader will report: one 'support=[' token per property row.
"$PY" - "$TREES" $ARMS <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
for arm in sys.argv[2:]:
    d = root / arm
    for p in sorted(d.rglob('properties_*.txt')):
        n = p.read_bytes().count(b'support=[')
        print('  %-12s %-54s %4d rows' % (arm, p.relative_to(d).as_posix(), n))
PY
# Optional deeper check: the attack's own loader, if the sibling milp/ tree is
# present.  Absent, GATE 5's token count above is the check.
LOADTEST="$ROOT/milp/mine_bak/loadtest"
if [ -x "$LOADTEST" ]; then
  echo "  (loadtest found; running the attack's own load_props() on each file)"
  for a in $ARMS; do
    for f in $(find "$TREES/$a" -path '*_property/*' -name 'properties_*.txt' | sort); do
      echo "  $a ${f#$TREES/$a/} :: $("$LOADTEST" "$f" 2>&1 | head -3 | tr '\n' ' ')"
    done
  done
else
  echo "  (milp/mine_bak/loadtest not built -- skipping the loader smoke test)"
fi

echo
if [ "$FAIL" = "0" ]; then
  echo "ALL GATES PASS"
else
  echo "GATES FAILED -- do not trust a sweep run from these trees"
fi
exit $FAIL
