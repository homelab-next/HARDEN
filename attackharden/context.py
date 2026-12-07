"""The private overlay (design 7): what an organisation knows that the public library cannot.

`--context DIR`, else `FAMILY_PRIVATE_DIR`; the flag wins. HARDEN opens one file, `harden/binding.toml` of that folder,
follows no link, and writes nothing. The top level of the folder is only looked at, to say which of its parts this slice
does not read yet. Without a folder every output is byte for byte what it is with none.

A pack can only add caution (H24): it may show how and when a measure is done, name who holds a role, add a lock-out
check for a protected target, shorten a period and annotate. A key that would relax anything (a gate, a status, an
effect, a reversibility, a skip, a default) refuses that item and changes nothing. Text from a pack is untrusted: one
printable line, screened. A command is allowed in `how` only; a pipe into an interpreter, hidden text and words addressed
to a reader are withheld there, and text that weakens a defence is kept and the step takes two people.

Nothing is required: a folder with no binding, one that cannot be read, or one with a fault in an item gives the plain
plan with a note. No clock is read, no path is repeated in anything made here.
"""

import errno
import hashlib
import json
import os
import re
import stat
import tomllib
from pathlib import Path

from . import gates, plan
from .graph import Graph
from .model import ROLES
from .text import one_line

FILE_CAP = 200_000       # bytes of binding.toml
DEPTH_CAP = 32
ITEM_CAP = 200           # items of one kind
TEXT_CAP = 300           # characters of one text
RELAXING = ("gate", "status", "action_effect", "reversible", "skip", "default")
KEYS = {"measure": ("how", "window"), "protected": ("target",), "role": ("holder",), "normalize": ("days",)}
WITHHELD_IN_HOW = ("fetch-and-run", "obscured", "instruction")
WEAKENING = ("wipe", "weakens-defence", "grants-access")
FITS = ("generic", "partly-fitted", "fitted")
# the parts of the family's pack that this slice does not read
UNUSED = (("context.toml", False), ("acceptances.toml", False), ("proposals", True))
ID = re.compile(r"M[0-9]{4}")
PRIVATE_NOTE = "private: this plan holds text from your private folder; keep it out of any public place"


class Pack:
    """What was read. `how`, `window`, `holders` are maps to one line of text; `how_classes` says which weakening classes
    a kept `how` falls in; `protected` is a tuple of targets; `days` a period or None; `block` the `context` block of a
    plan that this pack makes (its `fit` and `used` are completed by `lay`)."""

    def __init__(self):
        self.how, self.how_classes, self.window, self.holders = {}, {}, {}, {}
        self.protected, self.days = (), None
        self.block = {"pack_sha256": None, "fit": "generic", "used": [], "defaults": [], "refused": [], "unused": [],
                      "notes": []}


def folder(flag, environ):
    """The context folder: the flag, else FAMILY_PRIVATE_DIR, else None. A flag that is given and empty (`--context ""`)
    says there is none and is never replaced by the variable. Whether the folder is there is for `read` to say."""
    if flag is not None:
        return Path(flag) if isinstance(flag, str) and flag else None
    given = environ.get("FAMILY_PRIVATE_DIR")
    return Path(given) if isinstance(given, str) and given else None


def _open(name, flags, parent=None):
    """A file descriptor of `name` opened without following a link (O_NOFOLLOW), from the directory `parent` that is
    already open where one is given; None where it is not there, is a link, or is not what `flags` ask for."""
    try:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent) if parent is not None else \
            os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR, errno.ENXIO):
            return None
        raise


def _read_file(name, cap=FILE_CAP, parent=None):
    """The bytes of a regular file that is not a link, at most cap + 1 of them; None where it is not one. The file is
    opened without following a link and its kind is asked of the open file, so no link swapped in between a check and
    the open is read. With `parent` (an open directory) the name is looked up in that directory."""
    fd = _open(name, os.O_RDONLY | os.O_NONBLOCK, parent)
    if fd is None:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(cap + 1)
    finally:
        os.close(fd)


def _depth(value, level=0):
    if level > DEPTH_CAP:
        return level
    if isinstance(value, dict):
        return max([_depth(v, level + 1) for v in value.values()] + [level + 1])
    if isinstance(value, list):
        return max([_depth(v, level + 1) for v in value] + [level + 1])
    return level


def _text(value, screen, pack, what, in_how=False):
    """(one line, the classes it falls in) or None where the text is left out; the reason is noted."""
    if not isinstance(value, str) or not value.strip():
        pack.block["refused"].append(f"{what}: it is no text")
        return None
    line, cut = one_line(value, TEXT_CAP)
    if cut:
        pack.block["notes"].append(f"{what}: the text is cut at {TEXT_CAP} characters")
    classes = screen.classes(line, shape=not in_how)
    hold = WITHHELD_IN_HOW if in_how else classes
    held = [c for c in classes if c in hold]
    if held:
        pack.block["refused"].append(f"{what}: withheld by the screen")
        return None
    return line, tuple(classes)


def _relaxing(item, pack, what):
    """Whether the item has a key that would relax a rule; if so it is refused, with the key named."""
    keys = [k for k in RELAXING if k in item]
    if keys:
        pack.block["refused"].append(f"{what}: the key {keys[0]} would relax a rule, so the item is refused")
    return bool(keys)


def _table(data, name):
    found = data.get(name, {})
    return found if isinstance(found, dict) else {}


def _capped(rows, pack, kind):
    """The first ITEM_CAP rows; what is past the cap is said, never dropped without a word."""
    if len(rows) > ITEM_CAP:
        pack.block["notes"].append(f"{len(rows) - ITEM_CAP} {kind} item(s) past the cap of {ITEM_CAP} are left out")
    return rows[:ITEM_CAP]


def _items(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def read(path, library, screen):
    """The Pack of a context folder. Never raises for what is wrong or missing: the plain plan is what is then made."""
    pack = Pack()
    notes = pack.block["notes"]
    root = Path(path)
    top = _open(root, os.O_RDONLY | os.O_DIRECTORY)
    if top is None:
        notes.append("the context folder is not a folder, or is a link: nothing is read")
        return pack
    try:
        for name, folder_ in UNUSED:
            part = root / name
            if part.is_symlink() or (part.is_dir() if folder_ else part.is_file()):
                pack.block["unused"].append(f"{name}: read from H2")
        here = _open("harden", os.O_RDONLY | os.O_DIRECTORY, top)
        if here is None:
            if (root / "harden").is_symlink():
                notes.append("harden is a link, which is not read through")
            else:
                notes.append("the folder has no harden/ part: the plan is the plain one")
            return pack
        try:
            try:
                raw = _read_file("binding.toml", parent=here)
            except OSError:
                raw = None
            if raw is None:
                notes.append("harden/binding.toml is a link, which is not read through"
                             if os.path.islink(root / "harden" / "binding.toml") else "harden/binding.toml is not there")
                return pack
        finally:
            os.close(here)
    finally:
        os.close(top)
    if len(raw) > FILE_CAP:
        notes.append(f"harden/binding.toml is over {FILE_CAP} bytes and is left out")
        return pack
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        notes.append("harden/binding.toml is not valid TOML in UTF-8 and is left out")
        return pack
    if _depth(data) > DEPTH_CAP:
        notes.append(f"harden/binding.toml is nested over {DEPTH_CAP} levels and is left out")
        return pack
    pack.block["pack_sha256"] = hashlib.sha256(raw).hexdigest()
    _measures(data, library, screen, pack)
    _protected(data, screen, pack)
    _roles(data, screen, pack)
    _period(data, library, pack)
    return pack


def _measures(data, library, screen, pack):
    for number, item in _capped(sorted(_table(data, "measure").items(), key=lambda kv: str(kv[0])), pack, "measure"):
        what = f"measure {number}" if isinstance(number, str) and ID.fullmatch(number) else "a measure item"
        if not (isinstance(number, str) and number in library.ids()):
            pack.block["refused"].append(f"{what}: no mitigation has this ID, so the item is left out")
            continue
        if not isinstance(item, dict) or _relaxing(item, pack, what):
            if not isinstance(item, dict):
                pack.block["refused"].append(f"{what}: the item is no table")
            continue
        if any(k not in KEYS["measure"] for k in item):
            pack.block["notes"].append(f"{what}: a key this slice does not know is ignored")
        if "how" in item:
            found = _text(item["how"], screen, pack, f"how of {number}", in_how=True)
            if found:
                pack.how[number] = found[0]
                weak = [c for c in found[1] if c in WEAKENING]
                if weak:
                    pack.how_classes[number] = tuple(weak)
                pack.block["used"].append(f"how of {number}" + (" (flagged by the screen: its steps take two people)" if weak else ""))
        if "window" in item:
            found = _text(item["window"], screen, pack, f"window of {number}")
            if found:
                pack.window[number] = found[0]
                pack.block["used"].append(f"window of {number}")


def _protected(data, screen, pack):
    found = []
    for item in _capped(_items(data.get("protected")), pack, "protected"):
        if _relaxing(item, pack, "a protected target"):
            continue
        said = _text(item.get("target"), screen, pack, "a protected target")
        if said and said[0] not in found:
            found.append(said[0])
    pack.protected = tuple(sorted(found))


def _roles(data, screen, pack):
    for role, item in _capped(sorted(_table(data, "role").items(), key=lambda kv: str(kv[0])), pack, "role"):
        what = f"role {role}" if role in ROLES else "a role item"
        if role not in ROLES:
            pack.block["refused"].append(f"{what}: it is no role of the plan, so the item is left out")
        elif not isinstance(item, dict) or _relaxing(item, pack, what):
            continue
        else:
            said = _text(item.get("holder"), screen, pack, f"holder of {role}")
            if said:
                pack.holders[role] = said[0]
                pack.block["used"].append(f"holder of {role}")


_DAYS = {}


def _default_days(library):
    """The rules' default period of a temporary measure, read once for each data folder."""
    key = (str(library.data_dir), library.content_sha256)
    if key not in _DAYS:
        from . import rules as rule_files
        _DAYS[key] = rule_files.load(library.data_dir).default_days
    return _DAYS[key]


def _period(data, library, pack):
    item = data.get("normalize")
    if item is None:
        return
    if not isinstance(item, dict) or _relaxing(item, pack, "the period"):
        return
    days = item.get("days")
    if days is None:
        return
    cap = _default_days(library)
    if type(days) is not int or days < 1:
        pack.block["refused"].append("the period: it is not a whole number of days from 1")
    elif days > cap:
        pack.block["refused"].append(f"the period: {days} days is longer than the rules' {cap}, which a pack may not do")
    else:
        pack.days = days
        pack.block["used"].append(f"a period of {days} days where it is shorter than the rules'")


# ---------------------------------------------------------------- laying a pack over a plan

def _lockout(found, number, rules, steps, why):
    """The lock-out check of a measure, and what it brings with it (H07, H11), added to the plan."""
    act = rules.actions["lockout-check"]
    measure = next(m for m in found["measures"] if m["mitigation"] == number)
    pilot = steps[f"apply-pilot@{number}"]
    new = {"id": f"lockout-check@{number}", "action": "lockout-check", "subject": number, "kind": act.kind,
           "phase": act.phase, "wave": 0, "action_effect": act.effect, "reversible": act.reversible,
           "gate": gates.of(act.effect, act.reversible, severity=found["input"]["severity"]),
           "approver": pilot["approver"], "second": None, "after": [], "only_if": None,
           "title": plan.line(f"{act.title}: {measure['name']}"), "do": act.do, "how": None, "breaks": act.breaks,
           "rollback": act.rollback, "verify": {"text": act.verify, "assess": None}, "because": ["H07"],
           "status": measure["status"], "classes": list(act.classes)}
    found["steps"].append(new)
    steps[new["id"]] = new
    measure["steps"] = sorted(set(measure["steps"]) | {new["id"]})
    found["edges"].append({"from": new["id"], "to": pilot["id"], "kind": "lifecycle", "rule": "H07", "why": why["H07"]})
    pilot["because"] = sorted(set(pilot["because"]) | {"H07"})
    for other in found["measures"]:
        later, earlier = sorted((number, other["mitigation"]), reverse=True)
        if other["mitigation"] == number or f"lockout-check@{other['mitigation']}" not in steps:
            continue
        a, b = set(measure["where"]), set(other["where"])
        if not a or not b or a & b:
            for name in ("apply-pilot", "record-baseline", "lockout-check", "notify-affected"):
                if f"{name}@{later}" not in steps:
                    continue
                edge = {"from": f"verify-rollout@{earlier}", "to": f"{name}@{later}", "kind": "rule", "rule": "H11",
                        "why": why["H11"]}
                if not any((e["from"], e["to"]) == (edge["from"], edge["to"]) for e in found["edges"]):
                    found["edges"].append(edge)
                target = steps[f"{name}@{later}"]
                target["because"] = sorted(set(target["because"]) | {"H11"})


def _raise(step):
    step["gate"] = gates.stricter(step["gate"], "two-person")
    step["second"] = plan.second_of(step["approver"])


def _rewire(found):
    """`after`, the waves and the order of the steps again from the edges. Raises Cycle."""
    before = {}
    for e in found["edges"]:
        before.setdefault(e["to"], set()).add(e["from"])
    graph = Graph()
    for n in [s["id"] for s in found["steps"]] + [d["id"] for d in found["decisions"]]:
        graph.add(n)
    for e in found["edges"]:
        graph.edge(e["from"], e["to"], e["kind"], e["rule"], e["why"])
    waves = graph.waves()
    for s in found["steps"]:
        s["after"] = sorted(before.get(s["id"], ()))
        s["wave"] = waves[s["id"]]
    phases = ("coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover")
    found["steps"].sort(key=lambda s: (s["wave"], phases.index(s["phase"]), s["id"]))
    found["edges"].sort(key=lambda e: (e["from"], e["to"]))


def _periods(found, days):
    """Rows whose period is longer than `days` are shortened to it; a row never gets a longer one."""
    today = plan.day_number(found["as_of"])
    changed = []
    for row in found["normalize"]:
        if row["due_in_days"] <= days:
            continue
        row["due_in_days"] = days
        start = plan.day_number(row["due_start"])
        if start is not None:
            row["due"] = plan._text(start + days)
            row["overdue"] = bool(today is not None and today > start + days)
        row["period_why"] = f"{days} days: shortened by the private context; was {row['period_why']}"
        changed.append(row["subject"])
    for d in found["decisions"]:
        row = next((r for r in found["normalize"] if r["decision"] == d["id"]), None)
        if row is not None and d.get("due") is not None:
            d["due"] = row["due"]
    found["normalize"].sort(key=lambda r: (not r["overdue"], r["subject"]))
    return changed


def lay(made, pack, rules):
    """The plan with the pack laid over it: pure, and only ever more cautious (H24). Adds `how`, `window` and
    `approver_holder` where the pack has them, raises the gate of a step whose `how` weakens a defence, shortens periods,
    adds the lock-out check of a measure that holds a protected target, and adds `context`. Raises Cycle."""
    found = json.loads(json.dumps(made))
    steps = {s["id"]: s for s in found["steps"]}
    block = {k: list(v) if isinstance(v, list) else v for k, v in pack.block.items()}
    why = {r["id"]: r["why"] for r in rules.order}
    graph_changed = False
    scope = {w for m in found["measures"] for w in m["where"]}
    matched = sorted(set(pack.protected) & scope)
    if matched:
        block["used"].append(f"{len(matched)} protected target(s) are in a planned scope: a measure that holds one is a "
                             "lock-out measure")
    if len(pack.protected) > len(matched):
        block["notes"].append(f"{len(pack.protected) - len(matched)} protected target(s) match no planned measure's scope "
                              "and change nothing")
    for m in found["measures"]:
        number = m["mitigation"]
        if f"lockout-check@{number}" in steps or not set(m["where"]) & set(pack.protected):
            continue
        if f"apply-pilot@{number}" not in steps:
            continue
        _lockout(found, number, rules, steps, why)
        for s in found["steps"]:
            if s["subject"] == number and "change" in s["classes"]:
                _raise(s)
        block["used"].append(f"{number} holds a protected target: a lock-out check, two people on every change")
        graph_changed = True
    if graph_changed:
        _rewire(found)
    for s in found["steps"]:
        number = s["subject"]
        if s["kind"] == "halt" and "change" in s["classes"]:
            if number in pack.how:
                s["how"] = pack.how[number]
                if number in pack.how_classes:
                    _raise(s)
            if number in pack.window:
                s["window"] = pack.window[number]
        if s["approver"] in pack.holders:
            s["approver_holder"] = pack.holders[s["approver"]]
    if pack.days is not None:
        shortened = _periods(found, pack.days)
        if shortened:
            block["used"].append(f"{len(shortened)} period(s) shortened to {pack.days} days")
    planned = [m["mitigation"] for m in found["measures"]]
    said = sum(1 for n in planned if n in pack.how)
    lacking = [n for n in planned if n not in pack.how]
    if lacking:
        block["defaults"].append(f"how: not said here for {len(lacking)} of {len(planned)} measures (null)")
    if not any(s["approver"] in pack.holders for s in found["steps"]):
        block["defaults"].append("approver_holder: the role's title only")
    used = bool(pack.how or pack.window or pack.holders or pack.protected or pack.days is not None)
    block["fit"] = ("fitted" if planned and said == len(planned) and pack.window.keys() >= set(planned) else
                    "partly-fitted" if used else "generic")
    block["used"] = sorted(set(block["used"]))
    block["refused"], block["notes"] = sorted(set(block["refused"])), sorted(set(block["notes"]))
    block["unused"], block["defaults"] = sorted(set(block["unused"])), sorted(set(block["defaults"]))
    # a plan made with a pack holds the organisation's own words: the plan's shape has no key for a mark (the linter
    # refuses an unknown one), so the block says so in its notes, as the answers of the commands and the server do
    if block["pack_sha256"] is not None:        # only where a binding was read: a pack that read nothing holds nothing private
        block["notes"].append(PRIVATE_NOTE)
    found["context"] = block
    return plan.seal(found)
