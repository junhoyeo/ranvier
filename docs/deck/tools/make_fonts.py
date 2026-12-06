#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the static, subsetted fonts the deck bundles.

Usage:
    python3 tools/make_fonts.py <GoogleSans[GRAD,opsz,wght].ttf> <GoogleSansCode[wght].ttf> <out-dir>

Inputs are the variable fonts from https://github.com/google/fonts (ofl/googlesans and
ofl/googlesanscode, SIL Open Font License 1.1, no Reserved Font Name). Each output is one
weight pinned to a static instance and cut down to Latin text, punctuation, arrows and the
few symbols the deck uses, so every machine builds the same PDF from the same bytes.
Requires fontTools.
"""
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

RANGES = [
    (0x0020, 0x007E),  # Basic Latin
    (0x00A0, 0x017F),  # Latin-1 Supplement, Latin Extended-A
    (0x0370, 0x03FF),  # Greek (tau)
    (0x2000, 0x206F),  # General Punctuation
    (0x20A0, 0x20BF),  # Currency
    (0x2190, 0x21FF),  # Arrows
    (0x2200, 0x22FF),  # Mathematical Operators
    (0x25A0, 0x25FF),  # Geometric Shapes
    (0x2713, 0x2717),  # Check marks
]

SANS = {"Regular": 400, "Medium": 500, "Bold": 700}
CODE = {"Regular": 400, "Bold": 700}


def unicodes():
    return [cp for lo, hi in RANGES for cp in range(lo, hi + 1)]


def build(source, limits, target):
    font = TTFont(source)
    static = instancer.instantiateVariableFont(font, limits, updateFontNames=True)
    options = subset.Options()
    options.layout_features = ["*"]
    options.name_IDs = ["*"]
    options.name_languages = ["*"]
    options.notdef_outline = True
    options.glyph_names = False
    options.hinting = False
    options.legacy_kern = False
    subsetter = subset.Subsetter(options=options)
    subsetter.populate(unicodes=unicodes())
    subsetter.subset(static)
    static.save(target)
    kept = len(static.getGlyphOrder())
    print(f"{target.name}: {target.stat().st_size} bytes, {kept} glyphs")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    sans, code, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    for style, weight in SANS.items():
        build(sans, {"wght": weight, "opsz": 18, "GRAD": 0}, out / f"GoogleSans-{style}.ttf")
    for style, weight in CODE.items():
        build(code, {"wght": weight}, out / f"GoogleSansCode-{style}.ttf")


if __name__ == "__main__":
    main()
