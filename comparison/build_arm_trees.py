#!/usr/bin/env python3
"""Build the per-arm attack trees for the miner comparison.

Each arm is a fresh copy of the artifact's OWN attack sources.  The only edit
made to any attack source is the two `#define DEFAULT_PROP*` lines that name
the property files; everything else is byte-identical to what ships in
`<cipher>/Codes/key_recovery_attack/`.  `gate.sh` checks exactly that, so the
claim "the arms differ in their property sets and in nothing else" is something
a reader can verify rather than take on trust.

An arm tree contains only what the binaries need:

    _trees/<arm>/BAKSHEESH/<attack>/{*.c,Makefile}
    _trees/<arm>/BAKSHEESH/<arm-property-dir>/7r_byte_fault/*.txt
    _trees/<arm>/GIFT128/<attack>/{*.c,Makefile}
    _trees/<arm>/GIFT128/<arm-property-dir>/6r_byte_fault/*.txt

The attack sources are single self-contained .c files, so no reference-cipher
or header directory has to be copied.  A full build of all seven arms is about
a megabyte and takes a couple of seconds.

The `Codes/key_recovery_attack/` levels of the artifact's own layout are
deliberately NOT mirrored here: this is a scratch build area, not a second copy
of the repository, and dropping them keeps the deepest path 26 characters
shorter.  That matters on Windows, where the full path to the longest attack
name otherwise exceeds the 260-character MAX_PATH limit and the compiler
reports the source file as missing.  If you are on Windows and still hit it,
pass `--out` a short directory such as `C:\\kifa_trees`.

The seven arms
--------------
Three are the comparison proper:

    A-DiFA        DiFA (ACNS 2023): balanced INDIVIDUAL OUTPUT BITS.
    B-DIFA-Rent   DIFA-Rent (ePrint 2025/2053): arm A plus the one-round
                  linear-structure extension, applied at both depths.
    C-kernel      the kernel miner, i.e. the sets this artifact ships in
                  <cipher>/Codes/kifa_property/.

Four are controls, and they are the reason seven trees exist for a three-arm
comparison:

    B-prev        arm B's Stage 1 with arm A's Stage 2.  This is how arm B was
                  built in an earlier version of this artifact, when the linear-structure
                  extension was applied at only one depth.  It is also an
                  exact-size positive control: the kernel Stage-2 set minus
                  precisely the 2 (byte) / 16 (position-invariant) dimensions
                  that arm B is claimed to recover.
    ctrl-S2m10    the kernel sets with 10, 20 and 40 Stage-2 basis vectors
    ctrl-S2m20    dropped at random under a fixed seed.  If the attack were
    ctrl-S2m40    insensitive to the Stage-2 set, these would score like the
                  kernel; they do not, which is what makes "arm B scores like
                  the kernel" evidence of equal span rather than of a blunt
                  instrument.

Usage
-----
    python3 build_arm_trees.py                 # build all seven arms
    python3 build_arm_trees.py --arms A-DiFA,C-kernel
    python3 build_arm_trees.py --list          # show the arm table and exit

Output goes to `comparison/_trees/`, which is gitignored.
"""
from __future__ import annotations

import argparse
import os
import random
import re
import shutil
import sys
from pathlib import Path

# os.path.abspath, not Path.resolve(): on Windows resolve() expands a subst drive or
# an 8.3 short root back to the long physical path (see README.md "Dependencies").
HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent                      # the artifact root
OUT = HERE / '_trees'

# Property-file basenames, per cipher and stage.
BAK_S1 = 'properties_7r_byte_fault.txt'     # Stage 1, 7R at N^34
BAK_S2B = 'properties_6r_byte_fault.txt'    # Stage 2, 6R, fixed fault position
BAK_S2P = 'properties_6r_posinv.txt'        # Stage 2, 6R, position-invariant
G6 = 'properties_6r_byte_fault.txt'         # GIFT-128 Stage 1, 6R at X_38
G5 = 'properties_5r_byte_fault.txt'         # GIFT-128 Stage 2, 5R at X_37

BB = '8round_attack_kifa_byte_fault'
BR = '8round_attack_kifa_random_position_byte_fault'

# Where each arm's property sets come from, inside the artifact.
#   arm A -> <cipher>/Codes/difa_property/
#   arm B -> <cipher>/Codes/difa_rent_property/
#   arm C -> <cipher>/Codes/kifa_property/   (the shipped sets themselves)
SRC_DIR = {
    'A': dict(bak=ROOT / 'BAKSHEESH' / 'Codes' / 'difa_property' / '7r_byte_fault',
              gift=ROOT / 'GIFT128' / 'Codes' / 'difa_property' / '6r_byte_fault'),
    'B': dict(bak=ROOT / 'BAKSHEESH' / 'Codes' / 'difa_rent_property' / '7r_byte_fault',
              gift=ROOT / 'GIFT128' / 'Codes' / 'difa_rent_property' / '6r_byte_fault'),
    'C': dict(bak=ROOT / 'BAKSHEESH' / 'Codes' / 'kifa_property' / '7r_byte_fault',
              gift=ROOT / 'GIFT128' / 'Codes' / 'kifa_property' / '6r_byte_fault'),
}

CTRL_K = (10, 20, 40)
CTRL_SEED = 20260922        # fixed, so the controls rebuild identically


# --------------------------------------------------------------------------
# property-file helpers
# --------------------------------------------------------------------------
def sup_lines(path: Path):
    """Every `support=[...]` row of a property file, in file order."""
    return [tuple(int(x) for x in m.group(1).split(','))
            for m in re.finditer(r'support=\[([^]]*)\]', path.read_text())]


def write_props(path: Path, rows, header: str) -> None:
    """Write a property file in the artifact's own format, LF-only.

    The loader treats any line starting with '#' as a comment, so the header
    must never itself contain the token `support=[` -- gate.sh checks this.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'w', newline='\n', encoding='utf-8') as f:
        for line in header.strip().split('\n'):
            f.write('# ' + line.strip() + '\n')
        f.write('\n')
        for i, r in enumerate(rows):
            f.write('[Prop %d] weight=%d\n' % (i, len(r)))
            f.write('    support=[%s]\n' % ', '.join(str(x) for x in r))


def copy_props(src: Path, dst: Path) -> None:
    """Copy a property file, forcing LF endings (this may run on Windows)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(dst, 'w', newline='\n', encoding='utf-8') as f:
        f.write(src.read_text(encoding='utf-8').replace('\r\n', '\n'))


def make_dropper(srcpath: Path, k: int):
    """A positive control: `srcpath` with k basis vectors removed."""
    def build(dst: Path) -> None:
        rows = sup_lines(srcpath)
        seed = CTRL_SEED + k
        idx = sorted(random.Random(seed).sample(range(len(rows)), k))
        drop = set(idx)
        keep = [r for i, r in enumerate(rows) if i not in drop]
        write_props(dst, keep,
                    'POSITIVE CONTROL ctrl-S2m%d: the kernel Stage-2 set with %d basis '
                    'vectors removed.\n'
                    'Source %s had %d rows; this file has %d.\n'
                    'Removed file-order indices, Random(%d).sample: %s'
                    % (k, k, srcpath.name, len(rows), len(keep), seed,
                       ' '.join(map(str, idx))))
    return build


# --------------------------------------------------------------------------
# the arm table
# --------------------------------------------------------------------------
def arm_table():
    a, b, c = SRC_DIR['A'], SRC_DIR['B'], SRC_DIR['C']
    arms = {}

    def add(name, pdir, bak_s1, bak_s2b, bak_s2p, gift6, gift5, note):
        arms[name] = dict(pdir=pdir, bak_s1=bak_s1, bak_s2b=bak_s2b,
                          bak_s2p=bak_s2p, gift6=gift6, gift5=gift5, note=note)

    add('A-DiFA', 'armA_property',
        a['bak'] / BAK_S1, a['bak'] / BAK_S2B, a['bak'] / BAK_S2P,
        a['gift'] / G6, a['gift'] / G5,
        'DiFA (ACNS 2023) - balanced individual output bits only')
    add('B-DIFA-Rent', 'armB_property',
        b['bak'] / BAK_S1, b['bak'] / BAK_S2B, b['bak'] / BAK_S2P,
        b['gift'] / G6, b['gift'] / G5,
        'DIFA-Rent (ePrint 2025/2053) - LS extension applied at BOTH depths')
    add('C-kernel', 'armC_property',
        c['bak'] / BAK_S1, c['bak'] / BAK_S2B, c['bak'] / BAK_S2P,
        c['gift'] / G6, c['gift'] / G5,
        'kernel miner - the sets this artifact ships in kifa_property/')
    add('B-prev', 'armBprev_property',
        b['bak'] / BAK_S1, a['bak'] / BAK_S2B, a['bak'] / BAK_S2P,
        a['gift'] / G6, a['gift'] / G5,
        'control: arm B as built in an earlier version of this artifact (Stage 2 = arm A); '
        'doubles as the exact-size positive control')
    for k in CTRL_K:
        add('ctrl-S2m%d' % k, 'ctrl%d_property' % k,
            c['bak'] / BAK_S1, make_dropper(c['bak'] / BAK_S2B, k),
            make_dropper(c['bak'] / BAK_S2P, k),
            c['gift'] / G6, make_dropper(c['gift'] / G5, k),
            'control: kernel Stage 1, kernel Stage 2 minus %d basis vectors' % k)
    return arms


# --------------------------------------------------------------------------
# tree construction
# --------------------------------------------------------------------------
ATTACKS = (('BAKSHEESH', BB), ('BAKSHEESH', BR), ('GIFT128', BB))

# macro -> (property subdirectory, basename) per attack
PATCH = {
    ('BAKSHEESH', BB): [('DEFAULT_PROP1', '7r_byte_fault', BAK_S1),
                        ('DEFAULT_PROP2', '7r_byte_fault', BAK_S2B)],
    ('BAKSHEESH', BR): [('DEFAULT_PROP1', '7r_byte_fault', BAK_S1),
                        ('DEFAULT_PROP2', '7r_byte_fault', BAK_S2P)],
    ('GIFT128', BB): [('DEFAULT_PROP_6R', '6r_byte_fault', G6),
                      ('DEFAULT_PROP_5R', '6r_byte_fault', G5)],
}


def build_arm(name: str, spec: dict, out_root: Path) -> Path:
    root = out_root / name
    if root.exists():
        shutil.rmtree(root)
    pdir = spec['pdir']

    # 1. copy the attack sources, unmodified for now
    for cipher, attack in ATTACKS:
        src = ROOT / cipher / 'Codes' / 'key_recovery_attack' / attack
        dst = root / cipher / attack
        dst.mkdir(parents=True, exist_ok=True)
        for f in sorted(src.iterdir()):
            if f.is_file() and (f.suffix in ('.c', '.h') or f.name == 'Makefile'):
                shutil.copyfile(f, dst / f.name)

    # 2. lay down this arm's property files
    bp = root / 'BAKSHEESH' / pdir / '7r_byte_fault'
    gp = root / 'GIFT128' / pdir / '6r_byte_fault'
    for src, dst in ((spec['bak_s1'], bp / BAK_S1),
                     (spec['bak_s2b'], bp / BAK_S2B),
                     (spec['bak_s2p'], bp / BAK_S2P),
                     (spec['gift6'], gp / G6),
                     (spec['gift5'], gp / G5)):
        if callable(src):
            src(dst)                    # a control, generated not copied
        else:
            copy_props(src, dst)

    # 3. repoint the two #define lines -- the ONLY edit to any attack source
    for cipher, attack in ATTACKS:
        d = root / cipher / attack
        for cfile in sorted(d.glob('*.c')):
            text = cfile.read_text(encoding='utf-8')
            for macro, sub, base in PATCH[(cipher, attack)]:
                new = '../%s/%s/%s' % (pdir, sub, base)
                patched = re.sub(r'(#define %s\s+)"[^"]*"' % macro,
                                 lambda m: m.group(1) + '"' + new + '"', text)
                if patched == text:
                    sys.exit('ERROR: #define %s not found (or already equal) in %s'
                             % (macro, cfile))
                text = patched
            with open(cfile, 'w', newline='\n', encoding='utf-8') as f:
                f.write(text)
    return root


def main() -> int:
    arms = arm_table()
    ap = argparse.ArgumentParser(description='Build the comparison arm trees.')
    ap.add_argument('--arms', default=None,
                    help='comma-separated subset (default: all %d)' % len(arms))
    ap.add_argument('--out', default=None,
                    help='where to build the trees (default: comparison/_trees). '
                         'Use a short path on Windows if you hit MAX_PATH.')
    ap.add_argument('--list', action='store_true', help='print the arm table and exit')
    args = ap.parse_args()

    if args.list:
        for n, s in arms.items():
            print('%-12s %-20s %s' % (n, s['pdir'], s['note']))
        return 0

    want = list(arms) if not args.arms else [a.strip() for a in args.arms.split(',')]
    for n in want:
        if n not in arms:
            sys.exit('unknown arm %r; known: %s' % (n, ', '.join(arms)))

    # fail early and clearly if the arm property sets are not in the tree
    for n in want:
        for key in ('bak_s1', 'bak_s2b', 'bak_s2p', 'gift6', 'gift5'):
            src = arms[n][key]
            if not callable(src) and not src.exists():
                sys.exit('ERROR: missing property file %s\n'
                         '       (needed by arm %s)' % (src, n))

    out_root = Path(os.path.abspath(args.out)) if args.out else OUT
    out_root.mkdir(parents=True, exist_ok=True)

    def show(p: Path) -> str:
        try:
            return p.relative_to(ROOT).as_posix()
        except ValueError:
            return str(p)

    for n in want:
        r = build_arm(n, arms[n], out_root)
        rows = sum(len(sup_lines(p)) for p in sorted(r.rglob('properties_*.txt')))
        print('built %-12s -> %s   (%d property rows)  %s'
              % (n, show(r), rows, arms[n]['note']))
    print('\n%d arm tree(s) under %s' % (len(want), show(out_root)))
    longest = max((len(str(p)) for p in out_root.rglob('*.c')), default=0)
    if longest >= 250:
        print('WARNING: deepest source path is %d characters.  Windows MAX_PATH is 260;\n'
              '         if the compiler reports a missing .c file, rebuild with\n'
              '         --out pointing at a shorter directory.' % longest)
    print('next: bash gate.sh   (compiles them and checks the source-diff claim)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
