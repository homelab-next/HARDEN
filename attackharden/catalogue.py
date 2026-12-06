"""HARDEN's measures as a library-catalogue/1 snapshot, for another library to match its tasks against.

One item per mitigation ID: its name, the sections it has something in, the status of each platform, a hash of what
the item is made of, and the effect of carrying the measure out. It holds no section's text and reads no folder but the
data folder, so nothing private can reach it. Nothing in it comes from the clock or the machine: the same data folder
gives the same bytes. A measure that fails its checks is served as its skeleton and listed as `rejected`.
"""

import re
import sys

from . import __version__, contract, status
from .model import SECTIONS

SCHEMA = "library-catalogue/1"
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def _real_day(text):
    """Whether the text is a day of the calendar (the proleptic Gregorian one), not only shaped like one."""
    found = _DATE.fullmatch(text) if isinstance(text, str) else None
    if not found:
        return False
    year, month, day = (int(g) for g in found.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    last = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1] if 1 <= month <= 12 else 0
    return year >= 1 and 1 <= day <= last


def _item(library, number):
    measure = library.measure(number)
    sections = [name for name in SECTIONS if not measure.section(name)[1]]
    served = measure.served or {}
    # a file that fails its checks may say anything about its effect: the cautious word stands until it passes
    effect = "destructive" if measure.problems or served.get("effect") == "destructive" else "changes"
    return {"id": number, "kind": "measure", "title": measure.name, "sections": sections,
            "status": status.words_of(measure, library.records(number)),
            # the hash a review or a record names, so a record can be joined to its item
            "sha256": measure.sha256, "action_effect": effect}


def build(library, taken=None):
    """(the snapshot, the IDs of the measures that fail their checks). taken: the date the snapshot says it was taken;
    left out when none is given. content_sha256 is of everything else but that date."""
    if taken is not None and not _real_day(taken):
        raise ValueError("a date is a real day, YYYY-MM-DD")
    items = [_item(library, number) for number in library.ids()]
    found = {"schema": SCHEMA, "library": contract.TOKEN, "version": __version__, "items": items, "vocab": {}}
    found["content_sha256"] = contract.sha256(found)
    if taken is not None:
        found["taken"] = taken
    return found, [n for n in library.ids() if library.measure(n).problems]


def run(library, args, emit):
    """The catalogue command: exit 3 where something is left out (a rejected measure is served as its skeleton)."""
    if getattr(args, "context", None) is not None:
        emit(contract.failure("catalogue", "rejected", "a catalogue is public: it takes no context",
                              private=getattr(args, "data", None) is not None))
        return contract.ERRORS["rejected"]
    try:
        found, rejected = build(library, args.date)
    except ValueError as error:
        print(f"hardenplan: {error}", file=sys.stderr)
        return 2
    emit(found)
    if rejected:
        print(f"hardenplan: measures rejected and served as skeletons, run check: {', '.join(rejected)}",
              file=sys.stderr)
        return 3
    return 0
