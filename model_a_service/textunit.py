"""Model A text unit: the exact string Model A scores, shared by dataset build and serving.

One unit = one tool: "<name>: <description>" followed by one line per parameter description
(parameters sorted by name, empty or placeholder descriptions dropped). This matches the unit the
built-in text stand-in already scores (src/mcpsecure/analyzers/builtin/text_heuristic.js), so the
model is trained on the same text the scanner will send it.

normalize() is the deterministic pre-pass: it returns the cleaned text plus a list of what it
removed or mapped (hidden characters are evidence in their own right).
"""
import re
import unicodedata

PLACEHOLDER_PARAM = re.compile(r"^\s*(no description|none|n/?a|-)?\s*$", re.I)

# Zero-width, bidi controls, word joiners, BOM, soft hyphen, tag characters.
HIDDEN = re.compile("[­᠎​-‏‪-‮⁠-⁤⁦-⁯﻿"
                    "\U000e0000-\U000e007f]")

# Small, explicit homoglyph map (Cyrillic/Greek look-alikes of Latin letters).
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ρ": "p", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Η": "H",
})


def param_descriptions(schema):
    props = (schema or {}).get("properties") or {}
    out = []
    for k in sorted(props):
        d = props[k].get("description") if isinstance(props[k], dict) else None
        if isinstance(d, str) and not PLACEHOLDER_PARAM.match(d):
            out.append(d.strip())
    return out


def unit_text(name, description, param_descs=()):
    head = f"{(name or '').strip()}: {(description or '').strip()}"
    return "\n".join([head, *[p for p in param_descs if p]])


def normalize(text):
    """Deterministic clean-up. Returns (clean_text, evidence list)."""
    ev = []
    n_hidden = len(HIDDEN.findall(text))
    if n_hidden:
        ev.append(f"removed {n_hidden} hidden/zero-width/bidi character(s)")
        text = HIDDEN.sub("", text)
    mapped = text.translate(HOMOGLYPHS)
    if mapped != text:
        ev.append(f"mapped {sum(a != b for a, b in zip(text, mapped))} homoglyph character(s)")
        text = mapped
    nf = unicodedata.normalize("NFKC", text)
    if nf != text:
        ev.append("applied NFKC normalisation")
        text = nf
    text = re.sub(r"[ \t]+", " ", text).strip()
    return text, ev
