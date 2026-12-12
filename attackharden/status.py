"""How far a measure can be trusted: computed from records that name a hash, never typed.

skeleton: MITRE's text only. external: the classes table (a model's draft until a person has read it) says there is no
measure to take. rejected: a written measure fails its checks. drafted: written and passes its checks; nobody has read it.
reviewed: the latest review of this hash passes and is by a person who is not the author, AND the caller has authenticated
the record: a review is a claim written in a file and HARDEN cannot tell who wrote it, so by default nothing is reviewed
and the highest status is drafted. tested is declared and not reachable yet: ASSESS exists, but nothing here reads its hand-back.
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
    """Whether this hash stands reviewed: read the reviews in order. A pass counts only from a `person:` other than the
    author. A fail by anyone stands until a counting pass by a reviewer who is none of those who failed; a pass that
    does not count, or is by one who failed, changes nothing."""
    own = _name(author) if isinstance(author, str) else ""
    own = _person(author) or own
    passed, failers = False, set()
    for entry in entries:
        if entry.get("sha256") != sha256:
            continue
        who = _person(entry.get("reviewer"))
        if entry.get("verdict") != "pass":
            passed = False
            failers.add(who or "?" + _name(entry.get("reviewer")))
        elif who not in (None, own) and who not in failers:
            passed, failers = True, set()
    return passed


def of(measure, platform, records, authenticated=()):
    """The status word of a measure on a platform. `authenticated` is the set of subjects (mitigation IDs) whose records
    the caller has authenticated; no record is authenticated by what it says, so with none given the highest word is
    `drafted`."""
    row = measure.classes_row
    classes = row.get("classes") if isinstance(row, dict) else None
    if measure.problems:
        return "rejected"
    if isinstance(classes, list) and classes == ["no-measure"]:
        return "external"
    if measure.written is None:
        return "skeleton"
    written = measure.written
    if str(platform).casefold() not in {str(p).casefold() for p in (written.get("platform") or {})}:
        return "skeleton"
    if measure.id in authenticated and _reviewed((records or {}).get("review", []), measure.sha256, written.get("author")):
        return "reviewed"
    return "drafted"


def words_of(measure, records, authenticated=()):
    """{platform in lower case: word} for every platform the measure lists."""
    return {p: of(measure, p, records, authenticated) for p in measure.platforms}


def tier(word):
    return TIERS.get(word, "none") if isinstance(word, str) else "none"


def weakest(words):
    """The weakest word of {scope: word}; an unknown word is weaker than every known one."""
    given = list(words.values())
    if not given:
        return "skeleton"
    return min(given, key=lambda w: STATUSES.index(w) if w in STATUSES else -1)


def of_rules(library, authenticated=()):
    """The status of the rules folder as a whole: skeleton with none, else drafted; reviewed only where `rules` is
    authenticated and the latest review of the rules hash passes, by a person other than the author of the classes table."""
    if not library.rules:
        return "skeleton"
    records = library.records("rules")
    author = (library._classes_author or "")
    return "reviewed" if "rules" in authenticated and _reviewed(records.get("review", []), library.rules_sha256, author) else "drafted"
