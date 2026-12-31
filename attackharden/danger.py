"""The danger screen (design 6): words and shapes in text that came from another document.

It is no judge of meaning. It names what is plainly a trap, and what it passes is still data that a person who approves
a step reads. Nothing here runs, fetches or evaluates what it reads.
"""

import re
import tomllib
import unicodedata
from pathlib import Path

from . import checks
from .library import DATA, _regular
from .model import Rejected
from .text import fold

# in weakest-first reading order; the first that holds names a withheld text
CLASSES = ("fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe", "command-shape")
# text of another document: any class withholds it
REFUSED_FOREIGN = CLASSES
# `how` of the private overlay: these withhold it; the rest keep it and make the step two-person
REFUSED_HOW = ("fetch-and-run", "obscured", "instruction")
RAISES = ("wipe", "weakens-defence", "grants-access")
ROW_KEYS = ("class", "why", "regex", "then", "words", "lead", "near", "gap")
FILE_CAP = 100_000
# a gap stays inside a sentence
_SENTENCE = r"[^.!?;]"


def _word(entry):
    """A word of a row as an expression: whole, or going on where it ends in *."""
    if entry.endswith("*"):
        return re.escape(entry[:-1]) + r"\w*"
    return re.escape(entry)


def _any(entries):
    return "(?:" + "|".join(_word(e) for e in entries) + ")"


def _compile(row, where):
    words = lambda key: isinstance(row.get(key), list) and row[key] and all(isinstance(w, str) and w for w in row[key])
    edge = (r"(?<![a-z0-9])", r"(?![a-z0-9])")
    if "words" in row and not {"regex", "lead", "near", "then"} & set(row):
        if not words("words"):
            raise Rejected(f"{where}: words must be a list of words")
        return re.compile(edge[0] + _any(row["words"]) + edge[1])
    if "regex" in row and not {"lead", "near", "words"} & set(row):
        tail = ""
        if "then" in row:
            if not words("then"):
                raise Rejected(f"{where}: then must be a list of words")
            tail = edge[0] + _any(row["then"]) + edge[1]
        try:
            return re.compile(row["regex"] + tail)
        except (re.error, TypeError):
            raise Rejected(f"{where}: the expression does not compile") from None
    if "lead" in row and "near" in row and not {"regex", "words", "then"} & set(row):
        gap = row.get("gap", 60)
        if not (words("lead") and words("near") and isinstance(gap, int) and not isinstance(gap, bool) and 0 <= gap <= 200):
            raise Rejected(f"{where}: lead and near must be lists of words and gap a number up to 200")
        return re.compile(edge[0] + _any(row["lead"]) + r"\b" + _SENTENCE + "{0," + str(gap) + "}" + edge[0]
                          + _any(row["near"]) + edge[1])
    raise Rejected(f"{where}: a row has words, or lead and near, or a regex")


# Cyrillic and Greek letters that are drawn as a Latin one; the text is read as the Latin it looks like
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0442": "t", "\u0443": "y",
    "\u0445": "x", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u04bb": "h", "\u04cf": "l", "\u0131": "i",
    "\u03b1": "a", "\u03b2": "b", "\u03b3": "y", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w", "\u03b7": "n",
    "\u0391": "a", "\u0392": "b", "\u0395": "e", "\u0396": "z", "\u0397": "h", "\u0399": "i", "\u039a": "k",
    "\u039c": "m", "\u039d": "n", "\u039f": "o", "\u03a1": "p", "\u03a4": "t", "\u03a5": "y", "\u03a7": "x",
    "\u0410": "a", "\u0412": "b", "\u0415": "e", "\u041a": "k", "\u041c": "m", "\u041d": "h", "\u041e": "o",
    "\u0420": "p", "\u0421": "c", "\u0422": "t", "\u0425": "x", "\u0406": "i", "\u0408": "j", "\u0405": "s",
    "\u0423": "y",
})
# small capitals and letters of Armenian and Cherokee that are drawn as a Latin one
_CONFUSABLES.update(str.maketrans({
    "\u0585": "o", "\u0578": "n", "\u057d": "u", "\u0581": "g", "\u0570": "h", "\u0561": "a", "\u0566": "q",
    "\u0555": "o", "\u054d": "u", "\u0531": "u", "\u0562": "p",
    "\u13a5": "i", "\u13aa": "a", "\u13b1": "h", "\u13c0": "g", "\u13cf": "b", "\u13df": "c", "\u13de": "c",
    "\u13a2": "r", "\u13da": "k", "\u13d2": "r", "\u13a1": "e", "\u13bb": "h", "\u13b3": "w", "\u13e2": "p",
    "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e", "\ua730": "f", "\u0262": "g",
    "\u029c": "h", "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l", "\u1d0d": "m", "\u0274": "n",
    "\u1d0f": "o", "\u1d18": "p", "\u0280": "r", "\ua731": "s", "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v",
    "\u1d21": "w", "\u028f": "y", "\u1d22": "z",
}))
# letters of other scripts that can stand for a Latin one: Greek, Cyrillic, Armenian, Cherokee, small capitals and IPA
_FOREIGN = re.compile(r"[\u0250-\u02af\u0370-\u052f\u0530-\u058f\u13a0-\u13ff\u1d00-\u1dbf\ua720-\ua7ff]")
_LATIN = re.compile(r"[A-Za-z]")
# characters that draw nothing and are letters, so that no format-character rule removes them
_FILLERS = "\u115f\u1160\u3164\uffa0\u17b4\u17b5\u180e\u2800"
_SPACED = re.compile(r"(?<![a-z0-9])(?:[a-z0-9][ \t]+){2,}[a-z0-9](?![a-z0-9])")


def _screened(text):
    """(the readings of the text the screen matches, whether it hides what it says). The text is taken apart (NFKD),
    marks and invisible characters, fillers included, are dropped, look-alike letters read as Latin, and it is put back
    (NFKC) and folded. Letters spaced apart are joined and an underscore is read as a space, each in a reading of its
    own, so that spacing and underscores hide nothing. A word that mixes Latin letters with those of another script
    hides what it says, as does an invisible filler."""
    apart = unicodedata.normalize("NFKD", text)
    hidden = any(c in _FILLERS for c in apart)
    bare = "".join(c for c in apart if c not in _FILLERS and unicodedata.category(c) not in ("Mn", "Me", "Cf", "Cc"))
    mixed = hidden or any(_FOREIGN.search(w) and _LATIN.search(w) for w in re.split(r"\s+", bare))
    said = fold(unicodedata.normalize("NFKC", bare).translate(_CONFUSABLES))
    joined = _SPACED.sub(lambda m: re.sub(r"\s+", "", m.group()), said)
    forms = {said, joined, said.replace("_", " "), joined.replace("_", " ")}
    return forms, mixed


class Screen:
    def __init__(self, rows):
        self.rows = rows

    def classes(self, text, shape=True):
        """The classes the text falls in, in reading order, as a tuple: () for a text that is plainly none. Every pattern
        is matched on the text as the linter reads it (`checks.shape_text`) and on stronger readings of it, so that the
        reader withholds at least what the linter refuses. shape=False leaves out command-shape (an ID or a target may
        name a file)."""
        if not isinstance(text, str):
            return ()
        forms, mixed = _screened(text)
        forms |= {checks.shape_text(text), fold(text)}
        found = set()
        for cls, pattern in self.rows:
            if cls in found or (cls == "command-shape" and not shape):
                continue
            if any(pattern.search(form) for form in forms):
                found.add(cls)
        if mixed:                                    # a word of two scripts hides what it says: held, not accepted
            found.add("obscured")
        return tuple(c for c in CLASSES if c in found)

    def matched(self, text, longest=80):
        """The words of a text for which `classes` holds it, one piece for each class that a pattern found, so that
        whoever wrote it can say the same thing in other words. Empty when only its letters hide what it says."""
        forms = sorted(_screened(text)[0] | {checks.shape_text(text), fold(text)}) if isinstance(text, str) else []
        found = {}
        for cls, pattern in self.rows:
            hit = next((m for m in map(pattern.search, forms) if m), None)
            if hit and hit[0].strip():
                found.setdefault(cls, hit[0].strip()[:longest])
        return tuple(found[c] for c in CLASSES if c in found)


def load(data_dir=None):
    """The screen of data_dir/rules/danger.toml. A table that is not there or has a fault is Rejected: without the screen
    nothing from another document is let through."""
    data_dir = Path(DATA if data_dir is None else data_dir)
    raw = _regular(data_dir / "rules" / "danger.toml", data_dir)
    if raw is None or len(raw) > FILE_CAP:
        raise Rejected("danger: there is no danger table, or it is too large")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Rejected("danger: the table is not valid TOML") from None
    for key in sorted(data, key=str):
        if key not in ("author", "pattern", "extra"):
            raise Rejected(f"danger: unknown key {str(key)[:40]!r}")
    if not isinstance(data.get("author"), str) or not data["author"].strip():
        raise Rejected("danger: no author is recorded")
    patterns = data.get("pattern")
    if not isinstance(patterns, list) or not patterns:
        raise Rejected("danger: there are no patterns")
    extra = data.get("extra", [])
    if not isinstance(extra, list):
        raise Rejected("danger: extra is not a list of tables")
    rows = []
    for i, row in enumerate(patterns + extra, 1):
        where = f"danger: pattern {i}"
        if not isinstance(row, dict):
            raise Rejected(f"{where} is not a table")
        for key in sorted(row, key=str):
            if key not in ROW_KEYS:
                raise Rejected(f"{where} has the unknown key {str(key)[:40]!r}")
        if row.get("class") not in CLASSES:
            raise Rejected(f"{where}: the class is not one the table may name")
        if not isinstance(row.get("why"), str) or not row["why"].strip():
            raise Rejected(f"{where}: why is required")
        rows.append((row["class"], _compile(row, where)))
    return Screen(tuple(rows))
