"""Parse the artifact property files and translate POST-P supports to PRE-P.

The property files read here are the artifact's OWN files under
<cipher>/Codes/<method>_property/.  Nothing is copied: `path()` resolves a short
name to the real file, so every check below runs against exactly the sets the
attack binaries load.
"""
import re
import os

from dp_core import P128_INV

# milp/props.py -> milp/ -> artifact root
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: short name -> path relative to the artifact root.
ARTIFACT_PROPS = {
    "BAK_difarent_5r_nibble.txt":
        "BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_5r_nibble_fault.txt",
    "BAK_difarent_6r_nibble.txt":
        "BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt",
    "BAK_kifa_5r_nibble.txt":
        "BAKSHEESH/Codes/kifa_property/6r_nibble_fault/properties_5r_nibble_fault.txt",
    "BAK_kifa_6r_nibble.txt":
        "BAKSHEESH/Codes/kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt",
    "BAK_kifa_6r_byte.txt":
        "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_6r_byte_fault.txt",
    "BAK_kifa_7r_byte.txt":
        "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_7r_byte_fault.txt",
    "GIFT_kifa_4r_nibble.txt":
        "GIFT128/Codes/kifa_property/5r_nibble_fault/properties_4r_nibble_fault.txt",
    "GIFT_kifa_5r_nibble.txt":
        "GIFT128/Codes/kifa_property/5r_nibble_fault/properties_5r_nibble_fault.txt",
    "GIFT_kifa_5r_byte.txt":
        "GIFT128/Codes/kifa_property/6r_byte_fault/properties_5r_byte_fault.txt",
    "GIFT_kifa_6r_byte.txt":
        "GIFT128/Codes/kifa_property/6r_byte_fault/properties_6r_byte_fault.txt",
    # aliases used by the BAKSHEESH byte-fault comparison scripts
    "kernel_properties_6r_byte_fault.txt":
        "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_6r_byte_fault.txt",
    "kernel_properties_7r_byte_fault.txt":
        "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_7r_byte_fault.txt",
    "kernel_properties_6r_posinv.txt":
        "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_6r_posinv.txt",
}


def path(name):
    """Resolve a short property-set name to the artifact file it denotes."""
    try:
        rel = ARTIFACT_PROPS[name]
    except KeyError:
        raise KeyError("unknown property set %r; known: %s"
                       % (name, ", ".join(sorted(ARTIFACT_PROPS)))) from None
    p = os.path.join(ROOT, rel)
    if not os.path.exists(p):
        raise IOError("%s -> %s : not found (run from a complete artifact tree)"
                      % (name, rel))
    return p


def parse(path):
    sups = []
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"support\s*=\s*\[([0-9,\s]*)\]", line)
        if m:
            s = [int(t) for t in m.group(1).split(",") if t.strip()]
            sups.append(sorted(s))
    return sups


def to_pre(sups):
    return [sorted(P128_INV[b] for b in s) for s in sups]


def classify_pre(s):
    """Return (nibble, lambda) if the pre-P support sits inside one nibble, else None."""
    nb = set(b // 4 for b in s)
    if len(nb) != 1:
        return None
    n = nb.pop()
    lam = 0
    for b in s:
        lam |= 1 << (b % 4)
    return n, lam


if __name__ == "__main__":
    for f in sorted(ARTIFACT_PROPS):
        p = path(f)
        sups = parse(p)
        pre = to_pre(sups)
        hist = {}
        for s in sups:
            hist[len(s)] = hist.get(len(s), 0) + 1
        cls = [classify_pre(s) for s in pre]
        inside = sum(1 for c in cls if c is not None)
        lams = sorted(set((c[1]) for c in cls if c))
        print("%-42s n=%3d  weights=%s  single-nibble(pre-P)=%d  lambdas=%s"
              % (f, len(sups), hist, inside, [hex(l) for l in lams]))
