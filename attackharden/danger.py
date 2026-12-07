"""The danger screen (design 6): words and shapes in text that came from another document.

It is no judge of meaning. It names what is plainly a trap, and what it passes is still data that a person who approves
a step reads. Nothing here runs, fetches or evaluates what it reads.
"""

import re
import tomllib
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


class Screen:
    def __init__(self, rows):
        self.rows = rows

    def classes(self, text, shape=True):
        """The classes the text falls in, in reading order, as a tuple: () for a text that is plainly none. The text is
        folded first. shape=False leaves out command-shape (an ID or a target may name a file)."""
        if not isinstance(text, str):
            return ()
        said = fold(text)
        found = {cls for cls, pattern in self.rows if pattern.search(said)}
        if shape and checks.command_shape(text):
            found.add("command-shape")
        return tuple(c for c in CLASSES if c in found)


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
        if key not in ("author", "pattern"):
            raise Rejected(f"danger: unknown key {str(key)[:40]!r}")
    if not isinstance(data.get("author"), str) or not data["author"].strip():
        raise Rejected("danger: no author is recorded")
    patterns = data.get("pattern")
    if not isinstance(patterns, list) or not patterns:
        raise Rejected("danger: there are no patterns")
    rows = []
    for i, row in enumerate(patterns, 1):
        where = f"danger: pattern {i}"
        if not isinstance(row, dict):
            raise Rejected(f"{where} is not a table")
        for key in sorted(row, key=str):
            if key not in ROW_KEYS:
                raise Rejected(f"{where} has the unknown key {str(key)[:40]!r}")
        if row.get("class") not in CLASSES or row["class"] == "command-shape":
            raise Rejected(f"{where}: the class is not one the table may name")
        if not isinstance(row.get("why"), str) or not row["why"].strip():
            raise Rejected(f"{where}: why is required")
        rows.append((row["class"], _compile(row, where)))
    return Screen(tuple(rows))
