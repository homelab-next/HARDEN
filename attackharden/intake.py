"""Reading the hand-over of the response plan (design 1).

Every value of the document is hostile data. `parse` refuses what cannot be a document at all; `read` is pure, never
raises, requires nothing and refuses nothing: what is missing is replaced by the most cautious reading and said, as a
default or as an incomplete row; what is not understood is left out and noted; every text is held to one printable line,
cut at a cap, and passed through the danger screen. A text is never placed in a question, a rule or a command: it is
shown as data under its own key.
"""

import hashlib
import json
import re
from collections import Counter

from . import contract
from .model import ALONE, EFFECTS, REVERSIBLE, ROLES, SEVERITIES, BadInput
from .text import one_line, safe_subject

SCHEMA = "clear-plan/1"
MAX_BYTES = 8_000_000
MAX_DEPTH = 32
# how much of a list is read, and how much of a row's lists; what is past a cap is said, never silently dropped
ROW_CAP = 1_000
STEP_CAP = 20_000
ITEM_CAP = 200
TEMPORARY_CAP = 1_000
WHERE_CAP = 5_000
TOTAL_WHERE_CAP = 20_000
NAMED_CAP = 200
NOTE_CAP = 200
NOT_STATED = "(not stated)"
LINE_CAP, WEAKNESS_CAP, ID_CAP = 300, 1000, 200
SPACED = re.compile(r"[ \t]*[Mm][0-9]{4}[ \t]*")
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")
FINDING = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,39}")
FLAGGED = {
    "text-cut": ("a text over its cap is cut and ends in an ellipsis", "a text of the response plan is longer than the plan holds",
                 "a shorter text in the response plan"),
    "not-a-text": ("a field that is no text is read as not stated", "a field of the response plan holds a value that is not a text",
                   "a text in that field of the response plan"),
    "hashed-id": ("an ID that is not a plain ID is shown as a hash of it", "an ID or a target of the response plan is not a plain ID",
                  "a plain ID in the response plan"),
}
ACTION = re.compile(r"[a-z][a-z0-9-]{0,59}")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,39}")
ATTACK_VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}")
SHA = re.compile(r"[0-9a-f]{64}")
DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
HANDOVER_KEYS = ("harden", "if_confirmed", "temporary", "temporary_with_no_lift", "hunt", "assess", "open_research")
MITIGATION_KEYS = ("mitigation", "name", "techniques", "where", "weakness", "findings")
CAUTIOUS = {"action_effect": "destructive", "reversible": "no", "approver": "incident-lead"}
FIELDS = ("input", "temporary", "harden", "if_confirmed", "not_planned", "incomplete", "defaults", "notes", "cut")


class HandOver:
    """What was read: `input`, `temporary`, `harden`, `if_confirmed`, `not_planned`, `incomplete`, `defaults`, `notes`,
    and `cut` (the mitigations of `harden` whose scope lost a host to a cap). Every list is in a fixed order, so the same document in any order is an equal value."""

    def __init__(self, **found):
        for name in FIELDS:
            setattr(self, name, found[name])

    def as_dict(self):
        return {name: getattr(self, name) for name in FIELDS}

    def __eq__(self, other):
        return isinstance(other, HandOver) and self.as_dict() == other.as_dict()

    __hash__ = None

    def __repr__(self):
        return f"HandOver({len(self.temporary)} temporary, {len(self.harden)} harden, {len(self.incomplete)} incomplete)"


def parse(raw):
    """The document in the bytes, or BadInput: not JSON, a key twice, a number that is not a number, nesting over 32,
    over 8 MB, not an object, another schema. The message never repeats the document's own text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise BadInput("the input is not bytes")
    if len(raw) > MAX_BYTES:
        raise BadInput("the input is over 8 MB")

    def pairs(items):
        found = {}
        for key, value in items:
            if key in found:
                raise BadInput("a key is given twice")
            found[key] = value
        return found

    def constant(_name):
        raise BadInput("the input holds a number that is not a number")

    def number(text):
        value = float(text)
        if value != value or value in (float("inf"), float("-inf")):
            raise BadInput("the input holds a number that is not finite")
        return value

    try:
        document = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant,
                              parse_float=number)
    except BadInput:
        raise
    except (ValueError, RecursionError):
        raise BadInput("the input is not JSON") from None
    stack = [(document, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > MAX_DEPTH:
                raise BadInput("the input is nested over 32 deep")
            stack.extend((inner, depth + 1) for inner in (value.values() if isinstance(value, dict) else value))
    if not isinstance(document, dict):
        raise BadInput("the input is not an object")
    if document.get("schema") != SCHEMA:
        raise BadInput(f"the input is not a {SCHEMA} document")
    if "hardening" in document:
        raise BadInput("the response plan already carries a hardening block: give the plan it was made from")
    return document


def mitigation_id(value):
    """The ID a mitigation of the input is read as: `M` and four digits, after ASCII spaces and tabs at either end are
    set aside and the letter is put in upper case; else None. No other reading is made."""
    if isinstance(value, str) and SPACED.fullmatch(value):
        return "M" + value.strip(" \t")[1:]
    return None


def subject(value, library, rules, screen):
    """A text that is not data of ours as part of an ID or a subject, the reader's way: itself where it is plainly an
    ID the screen passes, else its `x-` form."""
    return _Reader(library, rules, screen).ident(value, "", quiet=True)[0]


def _x(text):
    """`x-` and the first 16 hex digits of the hash of a text: a name for what is not plainly an ID."""
    return "x-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _calendar(text):
    """Whether text is a real date as YYYY-MM-DD."""
    found = DATE.fullmatch(text) if isinstance(text, str) else None
    if not found:
        return False
    year, month, day = (int(g) for g in found.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    last = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1] if 1 <= month <= 12 else 0
    return 2000 <= year <= 2999 and 1 <= day <= last


class _Reader:
    def __init__(self, library, rules, screen):
        self.library, self.rules, self.screen = library, rules, screen
        self.notes, self.defaults, self.incomplete, self.not_planned = set(), {}, set(), {}
        self.non_text = {}
        self.cut, self.flags, self.forms = set(), {}, {}

    # what is said

    def note(self, text):
        self.notes.add(one_line(text, 300)[0])

    def default(self, what, used, why, closes):
        self.defaults[what] = {"what": what, "used": used, "why": why, "closes": closes}

    def no_date(self, asked):
        """The default of a plan with no date: nothing can be overdue. A date that was given and is no real date is said so."""
        why = ("the --as-of given is not a real date from 2000 to 2999, so it is ignored" if asked is not None
               else "there is no --as-of, and the date of the response plan is never the date of this plan")
        self.default("no-date", "no plan date: nothing can be overdue, and no due date is counted from a plan date",
                     why, "--as-of YYYY-MM-DD")

    def lack(self, target, decision, lacks):
        self.incomplete.add((target, decision, lacks))

    def flag(self, kind, where):
        """What was changed on the way in, for the default of that kind: the field that was cut, was no text, or was
        replaced by a hash."""
        self.flags.setdefault(kind, set()).add(where)

    def named(self):
        """The defaults of what the reader changed, one for each kind, naming the fields (a few, then a count)."""
        if self.non_text:
            measures = sorted(self.non_text)
            shown = ", ".join(measures[:5]) + (f" and {len(measures) - 5} more" if len(measures) > 5 else "")
            self.default("where-non-text", f"{shown}: {sum(self.non_text.values())} item(s) dropped from a where",
                         "a where item that is not text is not a host, and is dropped before the scope caps are counted",
                         "the hand-over with only text in its where")
        for kind, (used, why, closes) in FLAGGED.items():
            fields = sorted(self.flags.get(kind, ()))
            if fields:
                shown = ", ".join(fields[:5]) + (f" and {len(fields) - 5} more" if len(fields) > 5 else "")
                self.default(kind, f"{used}: {shown}", why, closes)

    # text

    def prose(self, value, cap, where):
        """(the text as one line, the class that withheld it or None). A value that is not a text is "" and is flagged,
        so that nothing reads as "none"; a text over the cap is cut and ends in an ellipsis."""
        if not isinstance(value, str):
            if value is not None:
                self.note(f"{where}: not a text, left out")
                self.flag("not-a-text", where)
            return "", None
        line, cut = one_line(value, cap)
        if cut:
            line = one_line(value, cap - 1)[0] + "\u2026"
            self.note(f"{where}: cut at {cap} characters")
            self.flag("text-cut", where)
        found = self.screen.classes(line)
        if found:
            self.note(f"{where}: withheld ({found[0]})")
            return f"[withheld: {found[0]}]", found[0]
        return line, None

    def form(self, item):
        """The form a host or an ID of a list is held in: itself where it is plainly an ID the screen passes, else its
        `x-` form. Remembered, for a host is read once however often it is repeated."""
        found = self.forms.get(item) if isinstance(item, str) else None
        if found is None:
            if isinstance(item, str) and TARGET.fullmatch(item) and not self.screen.classes(item, shape=False):
                found = item
            else:
                found = _x(item if isinstance(item, str) else "\x00" + repr(item))
            if isinstance(item, str):
                self.forms[item] = found
        return found

    def ident(self, value, where, quiet=False):
        """(an ID or a target that is safe to hold, whether it had to be replaced). A text that is plainly an ID and that
        the screen passes is itself; any other is `x-` and 16 hex digits of the hash of what it was; so is a thing that
        is not a text."""
        if not isinstance(value, str):
            return _x("\x00" + repr(value)), True
        plain = safe_subject(value)
        if plain != value:
            if not quiet:
                self.flag("hashed-id", where)
            return plain, True
        found = self.screen.classes(value, shape=False)
        if not found:
            return value, False
        if not quiet:
            self.note(f"{where}: replaced, it was withheld ({found[0]})")
            self.flag("hashed-id", where)
        return _x(value), True

    def items(self, value, pattern, where, cap=ITEM_CAP):
        """A list of IDs as a sorted list with no repeat; one that is no ID of its kind, or that the screen holds, is its
        `x-` form. `cap` None reads the whole list."""
        if value is None:
            return []
        if not isinstance(value, list):
            self.note(f"{where}: not a list, left out")
            return []
        if cap is not None and len(value) > cap:
            self.note(f"{where}: {len(value) - cap} past the cap of {cap} were not read")
        out, replaced = set(), 0
        for item in (value if cap is None else value[:cap]):
            if pattern is TARGET:
                made = self.form(item)
                replaced += made != item
                out.add(made)
            elif isinstance(item, str) and pattern.fullmatch(item) and not self.screen.classes(item, shape=False):
                out.add(item)
            else:
                out.add(_x(item if isinstance(item, str) else "\x00" + repr(item)))
                replaced += 1
        if replaced:
            self.note(f"{where}: {replaced} entries are not plain IDs, each is a hash")
            self.flag("hashed-id", where)
        return sorted(out)

    def word(self, value, allowed):
        return value if isinstance(value, str) and value in allowed else None

    # the mitigations

    def mitigations(self, document_handover, name, targets=frozenset()):
        """The rows of `name` merged by mitigation. The scope of a mitigation is the union of the `where` of all its rows;
        the targets of the temporary measures are kept whatever the caps, the others are the first in string order up
        to 5,000 for the measure and, for `harden`, to 20,000 in all (design 1.3). What is left out is counted."""
        raw = document_handover.get(name)
        if raw is None:
            return []
        if not isinstance(raw, list):
            self.note(f"{name}: not a list, left out")
            return []
        if len(raw) > ROW_CAP:
            self.note(f"{name}: {len(raw) - ROW_CAP} rows past the cap of {ROW_CAP} were not read")
            self.lack(name, "decision:scope", f"{len(raw) - ROW_CAP} rows past the cap were not read")
        merged = {}
        for i, row in enumerate(raw[:ROW_CAP]):
            label = f"{name}[{i}]"
            if not isinstance(row, dict):
                self.lack(label, f"decision:unhandled:{label}", "the row is not a table")
                continue
            number = mitigation_id(row.get("mitigation"))
            if number is None:
                self.lack(label, f"decision:unhandled:{label}", "the row has no usable mitigation ID")
                continue
            extra = len([k for k in row if k not in MITIGATION_KEYS])
            if extra:
                self.note(f"{name}[{number}]: {extra} unknown key(s) ignored")
            if number not in self.library.ids():
                self.not_planned[number] = {"mitigation": number, "why": "the skeleton has no such ID",
                                            "nearest": self.library.nearest(number)}
                self.lack(number, f"decision:unhandled:{number}", "the ID is not in the skeleton")
                if name == "harden":
                    continue                     # one that is only suspected is still listed, under its own words
            into = merged.setdefault(number, {"techniques": set(), "where": set(), "findings": set(), "weakness": set()})
            into["techniques"].update(self.items(row.get("techniques"), TECHNIQUE, f"{name}[{number}].techniques"))
            where = row.get("where")
            if isinstance(where, list):
                text = [w for w in where if isinstance(w, str)]
                if len(text) != len(where):         # not a host: dropped before anything is counted (design 1.3 rule 6)
                    self.non_text[number] = self.non_text.get(number, 0) + len(where) - len(text)
                where = text
            into["where"].update(self.items(where, TARGET, f"{name}[{number}].where", None))
            into["findings"].update(self.items(row.get("findings"), FINDING, f"{name}[{number}].findings"))
            weakness, _ = self.prose(row.get("weakness"), WEAKNESS_CAP, f"{name}[{number}].weakness")
            if weakness:
                into["weakness"].add(weakness)
        # the caps: targets first, then the others in string order, per measure and then in all
        kept, short = {}, {}
        # a measure that is not planned (a class of people, or no measure) has no scope in the plan: none is counted
        counted = {n: r for n, r in merged.items() if not set(self.rules.classes(n)[0]) & set(ALONE)}
        budget = TOTAL_WHERE_CAP - sum(len(row["where"] & targets) for row in counted.values())
        total_cut = 0
        for number, row in sorted(merged.items()):
            if number not in counted:
                kept[number], short[number] = set(row["where"]), 0
                continue
            keep = row["where"] & targets
            others = sorted(row["where"] - keep)
            take = others[:max(0, WHERE_CAP - len(keep))]
            if name == "harden":
                fits = max(0, min(len(take), budget))
                budget -= fits
                total_cut += len(take) - fits
                take = take[:fits]
            kept[number] = keep | set(take)
            short[number] = len(row["where"]) - len(kept[number])
        for number, count in sorted(short.items()):
            if count:
                self.note(f"{name}[{number}]: {count} hosts left out of the scope")
                self.lack(number, f"decision:unhandled:{number}", f"scope: {count} hosts left out")
                if name == "harden":
                    self.cut.add(number)
        if total_cut:
            self.note(f"{name}: {total_cut} hosts left out by the cap over all measures")
            self.lack("scope", "decision:scope", f"scope: {total_cut} hosts left out by the cap over all measures")
        known = set(self.library.ids())
        return [{"mitigation": number, "name": self.library.measure(number).name if number in known else "not in the skeleton",
                 "techniques": sorted(row["techniques"]), "where": sorted(kept[number]),
                 "weakness": self.joined(row["weakness"], f"{name}[{number}].weakness"),
                 "findings": sorted(row["findings"])} for number, row in sorted(merged.items())]

    def joined(self, sentences, where):
        """The sentences of one mitigation's rows as one weakness, screened again once they are joined: two texts that each
        pass can say together what neither says alone (design 6.3). A joined text that fails is withheld whole."""
        line = one_line(" ".join(sorted(sentences)), WEAKNESS_CAP)[0]
        found = self.screen.classes(line)
        if found and not line.startswith("[withheld:"):
            self.note(f"{where}: withheld once joined ({found[0]})")
            return f"[withheld: {found[0]}]"
        return line

    # the temporary measures

    def temporary(self, document, handover):
        raw = handover.get("temporary")
        if raw is None:
            return []
        if not isinstance(raw, list):
            self.note("temporary: not a list, left out")
            return []
        # the first TEMPORARY_CAP distinct entries in the order of the input (never in sorted order, which junk that sorts
        # first could use to push the real ones out); the others are named
        seen, entries, past = set(), [], []
        for entry in raw:
            key = entry if isinstance(entry, str) else repr(entry)
            if (isinstance(entry, str), key) in seen:
                continue
            seen.add((isinstance(entry, str), key))
            (entries if len(entries) < TEMPORARY_CAP else past).append(entry)
        if past:
            names = [self.form(e) for e in past[:NAMED_CAP]]
            self.note(f"temporary: {len(past)} entries past the cap of {TEMPORARY_CAP} were not read")
            shown, size = [], 0
            for n in names:
                if size + len(n) > 150:
                    break
                shown.append(n)
                size += len(n) + 2
            more = f" and {len(past) - len(shown)} more" if len(past) > len(shown) else ""
            self.lack("temporary", "decision:scope",
                      f"{len(past)} temporary entries past the cap were not read: {', '.join(shown)}{more}")
            chunk, size = [], 0
            for n in names + [None]:
                if n is None or size + len(n) > 240:
                    if chunk:
                        self.note("temporary: not read: " + ", ".join(chunk))
                    chunk, size = [], 0
                if n is not None:
                    chunk.append(n)
                    size += len(n) + 2
        texts = sorted({t for t in entries if isinstance(t, str)})
        odd = sorted({repr(t) for t in entries if not isinstance(t, str)})
        no_lift = handover.get("temporary_with_no_lift")
        listed = isinstance(no_lift, list)
        kept = {t for t in no_lift if isinstance(t, str)} if listed else set()
        steps, by_id, lifts, aims = document.get("steps"), {}, {}, {}
        if not isinstance(steps, list):
            if steps is not None:
                self.note("steps: not a list, left out")
            steps = []
        elif len(steps) > STEP_CAP:
            self.note(f"steps: {len(steps) - STEP_CAP} past the cap of {STEP_CAP} were not read")
        wanted = set(texts)
        lifting = self.rules.clear_lift_actions
        for step in steps[:STEP_CAP]:
            if not isinstance(step, dict) or not isinstance(step.get("id"), str):
                continue
            action, target = step.get("action"), step.get("target")
            if step["id"] in wanted:
                same = by_id.setdefault(step["id"], [])
                if step not in same and len(same) < 2:
                    same.append(step)
                if isinstance(target, str) and target:
                    aims.setdefault(step["id"], set()).add(self.form(target))
            if isinstance(action, str) and action in lifting and isinstance(target, str) and target:
                lifts.setdefault(self.form(target), set()).add(self.form(step["id"]))
        subjects = {t: self.ident(t, "temporary[]", quiet=True) for t in texts}
        count = Counter(s for s, _ in subjects.values())
        for t in texts:                              # two texts that give one subject both take the x- form
            if count[subjects[t][0]] > 1:
                subjects[t] = (_x(t), True)
        rows = [self.temporary_row(t, subjects[t], by_id.get(t, []), aims.get(t, set()), listed, t in kept, lifts)
                for t in texts]
        taken = {r["subject"] for r in rows}
        for value in odd:                  # an entry that is no text has its own prefix, and never shares a subject
            prefix = "\x01"
            while _x(prefix + value) in taken:
                prefix += "\x01"
            subject = _x(prefix + value)
            taken.add(subject)
            rows.append(self.temporary_row(None, (subject, True), [], set(), False, False, lifts))
        return sorted(rows, key=lambda r: r["subject"])

    def temporary_row(self, text, subject, steps, aims, listed, kept, lifts):
        """The row of a temporary measure. `aims` is the union of the targets of every step with its ID; the row's own
        `target` is the one of the one step, and "" where there is none or the ID is shared."""
        subject, replaced = subject
        where = f"temporary[{subject}]"
        if replaced and text is not None:
            self.note(f"{where}: the ID is not a plain ID, its subject is a hash of it")
            self.flag("hashed-id", where)
        step = steps[0] if len(steps) == 1 else None
        if step is None:
            self.lack(subject, f"decision:normalize:{subject}",
                      "more than one different step has that ID" if len(steps) > 1 else "no step of that ID is in the plan")
            step = {}
        withheld, defaulted = set(), []
        if replaced:
            withheld.add("id")
        row = {"subject": subject, "clear_step": subject}
        action = step.get("action")
        row["action"] = action if isinstance(action, str) and ACTION.fullmatch(action) else ""
        if step and not row["action"]:
            self.note(f"{where}.action: not a plain action name, left out")
        target, _ = self.ident(step.get("target"), f"{where}.target") if isinstance(step.get("target"), str) else ("", False)
        row["target"] = target
        row["targets"] = sorted(aims | ({target} if target else set()))
        for key in ("title", "breaks", "rollback", "verify"):
            row[key], found = self.prose(step.get(key), LINE_CAP, f"{where}.{key}")
            if found:
                withheld.add(key)
            elif key in ("breaks", "rollback") and step.get(key) is not None and not isinstance(step.get(key), str):
                row[key] = NOT_STATED                # "" would read as "breaks nothing"
                defaulted.append(key)
            elif key == "breaks" and not row[key]:
                row[key] = NOT_STATED
        for key, allowed in (("action_effect", EFFECTS), ("reversible", REVERSIBLE), ("approver", ROLES)):
            word = self.word(step.get(key), allowed)
            if word is None:
                word = CAUTIOUS[key]
                defaulted.append(key)
            row[key] = word
        # a list says which measures nothing lifts; where it is absent, the response plan lifts a measure whose target
        # one of its lift steps names
        found = set().union(*(lifts.get(t, set()) for t in row["targets"])) if row["targets"] else set()
        row["clear_lifts"] = bool(listed and not kept) or bool(not listed and found)
        row["clear_lift"] = next(iter(found)) if row["clear_lifts"] and len(found) == 1 else None
        row["labels_defaulted"] = sorted(defaulted)
        row["withheld"] = sorted(withheld)
        return row


def _empty(reader, as_of):
    return {"input": {"clear_plan_sha256": None, "clear_plan_hash_ok": False, "clear_version": None, "record_id": None,
                      "record_sha256": None, "record_confirmed": False, "attack_version": None,
                      "severity": reader.rules.severity_default, "return_to_hunt": False, "clear_incomplete": 0,
                      "as_of": as_of, "clear_as_of": None}}


def read(document, library, rules, screen, as_of=None):
    """The hand-over in a parsed document. Pure; never raises; nothing is required or refused."""
    reader = _Reader(library, rules, screen)
    given = as_of if _calendar(as_of) else None
    try:
        return _read(reader, document, given, as_of)
    except Exception as failure:                     # the last resort: the plan is still made, from nothing
        reader.note(f"the hand-over could not be read ({type(failure).__name__})")
        reader.lack("handover", "decision:input", "the hand-over could not be read")
        return _finish(reader, {**_empty(reader, given)["input"]}, [], [], [])


def _read(reader, document, given, as_of_asked):
    rules, library = reader.rules, reader.library
    if as_of_asked is not None and given is None:
        reader.note("as-of: not a date, left out")
    if not isinstance(document, dict):
        if document is not None:
            reader.note("the input is not an object, so there is none")
        reader.default("no-input", "a plan with the hand-over step alone", "there is no input from the response plan",
                       "the response plan, with --from")
        if given is None:
            reader.no_date(as_of_asked)
        return _finish(reader, _empty(reader, given)["input"], [], [], [])
    try:
        body = {k: v for k, v in document.items() if k != "sha256"}
        recomputed = contract.sha256(body)
    except Exception:
        recomputed = None
    ok = recomputed is not None and document.get("sha256") == recomputed
    if not ok:
        reader.default("hash-not-verified", "planned, with the question of the input saying so",
                       "the hash of the document is absent or is not its own", "a document that carries its own hash")
    dated = given                                     # the plan's date is --as-of and nothing else, never CLEAR's
    if dated is None:
        reader.no_date(as_of_asked)
    declared = document.get("declaration")
    word = declared.get("severity") if isinstance(declared, dict) else None
    # only an absent declaration, or an object with no severity, is the default; a declaration that is there and is no
    # object (null, text, a number) is damaged and reads as the most cautious
    if "declaration" not in document or (isinstance(declared, dict) and "severity" not in declared):
        severity = rules.severity_default
        reader.default("severity", f"the default, {severity}", "the response plan declares no severity", "declaration.severity")
    elif isinstance(word, str) and word in SEVERITIES:
        severity = word
    else:
        severity = SEVERITIES[-1]
        reader.default("severity", f"{severity}", "the severity is damaged or not one of the known words, and is read as the most cautious",
                       "declaration.severity")
    attack = document.get("attack_version")
    attack = attack if isinstance(attack, str) and ATTACK_VERSION.fullmatch(attack) else None
    if attack != library.attack_version:
        reader.default("attack-version", "planned; IDs are still matched exactly",
                       "the ATT&CK version of the input is not the one of this library", "attack_version in the input")
    hunt = document.get("return_to_hunt")
    if not (hunt is None or isinstance(hunt, bool)):
        reader.note("return_to_hunt: not true or false, read as true")
    incomplete = document.get("incomplete")
    if incomplete is not None and not isinstance(incomplete, list):
        reader.note("incomplete: not a list, counted as one")
    version = document.get("version")
    record_id = document.get("record_id")
    sha = document.get("record_sha256")
    info = {
        "clear_plan_sha256": recomputed, "clear_plan_hash_ok": ok,
        "clear_version": version if isinstance(version, str) and VERSION.fullmatch(version) else None,
        "record_id": reader.ident(record_id, "record_id")[0] if isinstance(record_id, str) else None,
        "record_sha256": sha if isinstance(sha, str) and SHA.fullmatch(sha) else None,
        "record_confirmed": document.get("record_confirmed") is True, "attack_version": attack,
        "severity": severity, "return_to_hunt": not (hunt is None or hunt is False),
        "clear_incomplete": len(incomplete) if isinstance(incomplete, list) else (0 if incomplete is None else 1),
        "as_of": dated, "clear_as_of": document["as_of"] if _calendar(document.get("as_of")) else None,
    }
    handover = document.get("handover")
    if not isinstance(handover, dict):
        if handover is not None:
            reader.note("handover: not an object, left out")
        reader.default("no-handover", "an empty hand-over", "the document has no hand-over", "handover in the input")
        handover = {}
    else:
        extra = len([k for k in handover if k not in HANDOVER_KEYS])
        if extra:
            reader.note(f"handover: {extra} unknown key(s) ignored")
    if not isinstance(handover.get("temporary_with_no_lift"), list):
        reader.default("no-lift-list", "a measure counts as lifted by the response plan only where its lift step is found",
                       "the list of temporary measures that nothing lifts is absent", "temporary_with_no_lift in the hand-over")
    temporary = reader.temporary(document, handover)
    aims = {t for row in temporary for t in row["targets"]}
    harden = reader.mitigations(handover, "harden", aims)
    perhaps = reader.mitigations(handover, "if_confirmed", aims)
    return _finish(reader, info, harden, perhaps, temporary)


def _finish(reader, info, harden, perhaps, temporary):
    reader.named()
    notes = sorted(reader.notes)
    if len(notes) > NOTE_CAP:
        notes = notes[:NOTE_CAP] + [f"{len(notes) - NOTE_CAP} more notes were left out"]
    return HandOver(
        input=info, temporary=temporary, harden=harden, if_confirmed=perhaps,
        not_planned=[reader.not_planned[k] for k in sorted(reader.not_planned)],
        incomplete=[{"target": t, "decision": d, "lacks": l} for t, d, l in sorted(reader.incomplete)],
        defaults=[reader.defaults[k] for k in sorted(reader.defaults)], notes=notes, cut=sorted(reader.cut))
