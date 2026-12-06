"""How far a measure can be trusted: computed from records that name a hash, never typed.

skeleton: MITRE's text only. external: MITRE says there is nothing to do on the defender's own systems. rejected: a
written measure fails its checks. drafted: written and sound. reviewed: the latest review of this hash passes and is by a
person who is not the author. tested is declared and not reachable until ASSESS exists.
"""

import unicodedata

from .model import STATUSES

TIERS = {"skeleton": "none", "external": "none", "rejected": "none", "drafted": "draft", "reviewed": "checked",
         "tested": "proven"}


def _name(who):
    """A name as far as it tells two apart: its letters and digits, whatever the case or form."""
    return "".join(c for c in unicodedata.normalize("NFKC", str(who)).casefold() if c.isalnum())


def _person(who):
    """The name of a `person:` principal, else None: a model or a bare name is never a person's."""
    who = unicodedata.normalize("NFKC", str(who)).strip()
    kind, _, rest = who.partition(":")
    return _name(rest) if kind.strip().casefold() == "person" and _name(rest) else None


def _reviewed(entries, sha256, author):
    """Whether the latest review of this hash passes, and some passing review is a person's other than the author."""
    mine = [e for e in entries if e.get("sha256") == sha256]
    if not mine or mine[-1].get("verdict") != "pass":
        # a fail written after the last pass decides, whatever the dates say
        return False
    own = _name(author) if isinstance(author, str) else ""
    own = _person(author) or own
    return any(e.get("verdict") == "pass" and _person(e.get("reviewer")) not in (None, own) for e in mine)


def of(measure, platform, records):
    row = measure.classes_row or {}
    if "no-measure" in (row.get("classes") or []):
        return "external"
    if measure.written is None and not measure.problems:
        return "skeleton"
    if measure.problems:
        return "rejected"
    written = measure.written
    if str(platform).casefold() not in {str(p).casefold() for p in (written.get("platform") or {})}:
        return "skeleton"
    if _reviewed((records or {}).get("review", []), measure.sha256, written.get("author")):
        return "reviewed"
    return "drafted"


def words_of(measure, records):
    """{platform in lower case: word} for every platform the measure lists."""
    return {p: of(measure, p, records) for p in measure.platforms}


def tier(word):
    return TIERS.get(word, "none") if isinstance(word, str) else "none"


def weakest(words):
    """The weakest word of {scope: word}; an unknown word is weaker than every known one."""
    given = list(words.values())
    if not given:
        return "skeleton"
    return min(given, key=lambda w: STATUSES.index(w) if w in STATUSES else -1)


def of_rules(library):
    """The status of the rules folder as a whole: skeleton with none, drafted, or reviewed by a person other than the
    author of the classes table."""
    if not library.rules:
        return "skeleton"
    records = library.records("rules")
    author = (library._classes_author or "")
    return "reviewed" if _reviewed(records.get("review", []), library.rules_sha256, author) else "drafted"
