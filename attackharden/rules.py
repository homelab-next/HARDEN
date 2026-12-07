"""The rules, the actions and the classes of the plan, read as data (design 3).

The order rules H01 to H22, the sixteen actions, the classes of the 44 mitigations, the periods for a temporary
measure, the roles and the severity words are files under the data folder. Of the rules H01 to H24, the data applies
those it can say as an edge between two named kinds of step (`applied`); the others (`engine_held`) are held by the
engine, because they need more than one edge, an absence, a later-by-ID choice or a branch on a label; their rows in
order.toml carry the number, the reason and the risk, and the engine says in each edge which rule it came from. Every
rule is in one of the two lists, and none in both. A file that fails its checks is `Rejected`, and nothing is planned
from it.
"""

import re
import tomllib
from collections import namedtuple
from pathlib import Path

from . import checks, contract
from .library import DATA, ID, _folder, _regular, _row_problems, rules_hash
from .model import ALONE, CLASSES, EFFECTS, LOCKOUT, PHASES, REVERSIBLE, ROLES, SEVERITIES, Rejected
from .text import one_line

Action = namedtuple("Action", "title kind phase classes effect reversible do verify rollback breaks")

RULE_KEYS = ("id", "kind", "first", "then", "relate", "when", "why", "risk")
KINDS = ("before", "gate")
RELATES = ("same", "covers", "overlap", "plan")
# what a rule's `when` may say; the engine reads these and no others
CONDITIONS = ("measure", "lockout", "not-reversible", "below-min-status", "not-clear-lifts", "answer-lift",
              "answer-adopt", "if-confirmed")
# the decisions of design 3.3 and the two words that name a set of steps
DECISIONS = ("input", "scope", "content", "irreversible", "rollout", "normalize", "unhandled")
SPECIAL = ("any", "changing")
ACTION_KEYS = ("author", "title", "kind", "phase", "classes", "effect", "reversible", "do", "verify", "rollback", "breaks")
ACTION_KINDS = ("coordinate", "normalize", "halt")
# an action of these classes only looks, checks or records; one of the class `change` changes
READ_ONLY = ("look", "verify", "record", "inventory", "baseline", "notice", "lockout-check")
ACTION_CAP = 400
WORD = re.compile(r"[a-z][a-z0-9-]{0,59}")
CONTENT = ("order", "classes", "normalize", "roles", "severity", "danger", "denied")


def _table(folder, name, allowed, where):
    """One rules file as a table with no key outside `allowed`, else Rejected."""
    raw = _regular(Path(folder, name), folder.parent)
    if raw is None:
        raise Rejected(f"{where}: there is no plain file {name}")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Rejected(f"{where}: {name} is not valid TOML") from None
    for key in sorted(data, key=str):
        if key not in allowed:
            raise Rejected(f"{where}: {name} has the unknown key {str(key)[:40]!r}")
    return data, raw


def _text(value, where, denied):
    if not isinstance(value, str) or not value.strip():
        raise Rejected(f"{where} must be a text")
    if one_line(value, ACTION_CAP) != (value, False):
        raise Rejected(f"{where} must be one printable line within {ACTION_CAP} characters")
    if checks.command_shape(value):
        raise Rejected(f"{where} holds a command shape")
    found = checks.denied_terms(value, denied)
    if found:
        raise Rejected(f"{where} holds the denied term {found[0]!r}")


class Rules:
    def __init__(self, data_dir):
        data_dir = Path(data_dir)
        folder = data_dir / "rules"
        denied_raw = _regular(folder / "denied.toml", data_dir)
        denied = checks.load_denied(denied_raw) if denied_raw is not None else []
        self.actions = self._actions(data_dir, denied)
        classes = {c for a in self.actions.values() for c in a.classes}
        names = set(self.actions)
        self.order = self._order(folder, classes, names, denied)
        self._classes, self.classes_author = self._class_rows(folder)
        self._normalize(folder)
        self._words(folder)
        self.sha256 = rules_hash(data_dir)

    # actions

    def _actions(self, data_dir, denied):
        found = {}
        for path in _folder(data_dir / "actions", data_dir):
            if path.suffix != ".toml":
                continue
            where = f"actions/{path.name}"
            data, _ = _table(path.parent, path.name, ACTION_KEYS, where)
            if not isinstance(data.get("author"), str) or not data["author"].strip():
                raise Rejected(f"{where}: author is required")
            for key in ("title", "do", "verify", "rollback", "breaks"):
                _text(data.get(key), f"{where}: {key}", denied)
            classes = data.get("classes")
            if not (isinstance(classes, list) and classes and all(isinstance(c, str) and WORD.fullmatch(c) for c in classes)):
                raise Rejected(f"{where}: classes must be a list of plain words")
            if data.get("kind") not in ACTION_KINDS or data.get("phase") not in PHASES:
                raise Rejected(f"{where}: kind or phase is not a known word")
            if data.get("effect") not in EFFECTS or data.get("reversible") not in REVERSIBLE:
                raise Rejected(f"{where}: effect or reversible is not a known word")
            read_only, change = set(classes) & set(READ_ONLY), "change" in classes
            if read_only and (change or data["effect"] != "read-only"):
                raise Rejected(f"{where}: an action that only looks, checks or records is read-only and changes nothing")
            if change and data["effect"] == "read-only":
                raise Rejected(f"{where}: an action of the class change is not read-only")
            found[path.stem] = Action(data["title"], data["kind"], data["phase"], tuple(classes), data["effect"],
                                      data["reversible"], data["do"], data["verify"], data["rollback"], data["breaks"])
        if not found:
            raise Rejected("actions: there are no actions")
        return found

    # order

    def _order(self, folder, classes, names, denied):
        data, _ = _table(folder, "order.toml", ("author", "rule", "engine_held"), "rules")
        rows = data.get("rule")
        if not isinstance(rows, list) or not rows:
            raise Rejected("rules: order.toml has no rules")
        known = classes | names | set(SPECIAL)
        out, seen = [], set()
        for i, row in enumerate(rows, 1):
            where = f"rules: rule {i}"
            if not isinstance(row, dict):
                raise Rejected(f"{where} is not a table")
            for key in sorted(row, key=str):
                if key not in RULE_KEYS:
                    raise Rejected(f"{where} has the unknown key {str(key)[:40]!r}")
            for key in RULE_KEYS:
                if key not in row:
                    raise Rejected(f"{where} has no {key}")
            rid = row["id"]
            if not (isinstance(rid, str) and re.fullmatch(r"H\d\d", rid)) or rid in seen:
                raise Rejected(f"{where}: the id is not an H number or is used twice")
            seen.add(rid)
            where = f"rules: {rid}"
            if row["kind"] not in KINDS or row["relate"] not in RELATES:
                raise Rejected(f"{where}: kind or relate is not a known word")
            for key in ("first", "then"):
                value = row[key]
                decision = isinstance(value, str) and value.startswith("decision:") and value[9:] in DECISIONS
                if not (isinstance(value, str) and (value in known or decision)):
                    raise Rejected(f"{where}: {key} names {str(value)[:40]!r}, which is no class, action or decision")
            if not (isinstance(row["when"], list) and all(c in CONDITIONS for c in row["when"])):
                raise Rejected(f"{where}: when holds a condition that is not known")
            _text(row["why"], f"{where}: why", denied)
            _text(row["risk"], f"{where}: risk", denied)
            if not row["why"].startswith(rid):
                raise Rejected(f"{where}: why must begin with the rule's number")
            out.append({**row, "when": list(row["when"])})
        held = data.get("engine_held")
        if not (isinstance(held, list) and all(isinstance(h, str) and re.fullmatch(r"H\d\d", h) for h in held)
                and len(set(held)) == len(held)):
            raise Rejected("rules: order.toml: engine_held must be a list of rule numbers, each once")
        every = {f"H{i:02d}" for i in range(1, 25)}
        if not set(held) <= every:
            raise Rejected("rules: order.toml: engine_held names a rule that is not one of H01 to H24")
        # H23 and H24 have no row: the engine and the context reader hold them
        if not {"H23", "H24"} <= set(held):
            raise Rejected("rules: order.toml: H23 and H24 are the engine's and must be in engine_held")
        self.engine_held = tuple(sorted(held))
        self.applied = tuple(r["id"] for r in out if r["id"] not in held)
        if set(self.applied) | set(held) != every:
            raise Rejected("rules: order.toml: every rule from H01 to H24 is applied from a row or is engine_held")
        return tuple(out)

    # classes

    def _class_rows(self, folder):
        data, _ = _table(folder, "classes.toml", ("author", "mitigation"), "rules")
        author = data.get("author")
        if not (isinstance(author, str) and author.strip()):
            raise Rejected("rules: classes.toml records no author")
        rows = data.get("mitigation", {})
        if not isinstance(rows, dict):
            raise Rejected("rules: classes.toml: mitigation must be a table of rows")
        # a row that is not sound is read as no row: the lock-out pair
        return {m: r for m, r in rows.items() if isinstance(m, str) and ID.fullmatch(m) and not _row_problems(r)}, author

    def classes(self, mid):
        """(the classes, the approver) of a mitigation as written; with no sound row, the lock-out pair and the system
        owner. For a decision about lock-out, ask `lockout_capable`: a row as written is only a draft."""
        row = self._classes.get(mid) if isinstance(mid, str) else None
        if row is None:
            return tuple(LOCKOUT), "system-owner"
        return tuple(row["classes"]), row["approver"]

    def lockout_capable(self, mid):
        """Whether a mitigation may lock people out, for the caution of a plan. A mitigation with no sound row is. A row
        is `drafted` until a person has reviewed it (a status is never typed into the table), so a `drafted` row that
        stands for a change counts as lock-out-capable whatever classes it names; only `people` and `no-measure`, which
        make no change, do not."""
        classes, _ = self.classes(mid)
        if self.classes_status(mid) == "drafted":
            return not set(classes) <= set(ALONE)
        return bool(set(classes) & set(LOCKOUT))

    def classes_status(self, mid):
        """`drafted` for each row: a status is never typed into the table."""
        return "drafted" if isinstance(mid, str) and mid in self._classes else None

    # periods, roles, severity

    def _normalize(self, folder):
        data, _ = _table(folder, "normalize.toml", ("author", "default_days", "default_why", "clear_lift_actions", "known_actions", "days", "why"), "rules")
        base = data.get("default_days")
        if not (isinstance(base, int) and not isinstance(base, bool) and 1 <= base <= 365):
            raise Rejected("rules: normalize.toml: default_days must be a number of days from 1 to 365")
        lifts = data.get("clear_lift_actions")
        if not (isinstance(lifts, list) and all(isinstance(a, str) and WORD.fullmatch(a) for a in lifts)):
            raise Rejected("rules: normalize.toml: clear_lift_actions must be a list of action names")
        known = data.get("known_actions")
        if not (isinstance(known, list) and all(isinstance(a, str) and WORD.fullmatch(a) for a in known)):
            raise Rejected("rules: normalize.toml: known_actions must be a list of action names")
        days = data.get("days", {})
        if not isinstance(days, dict) or not set(days) <= set(known) or any(not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= base
                                             for v in days.values()):
            raise Rejected("rules: normalize.toml: a period must be from 1 day to the default")
        why = data.get("why", {})
        default_why = data.get("default_why")
        if not (isinstance(default_why, str) and default_why.strip() and one_line(default_why, ACTION_CAP) == (default_why, False)):
            raise Rejected("rules: normalize.toml: default_why must be one line saying why the default period stands")
        if not isinstance(why, dict) or set(why) != set(days) or any(
                not (isinstance(v, str) and v.strip() and one_line(v, ACTION_CAP) == (v, False)) for v in why.values()):
            raise Rejected("rules: normalize.toml: each shorter period must have a why of one line")
        self.default_days, self.clear_lift_actions, self._days = base, frozenset(lifts), dict(days)
        self.known_actions = frozenset(known)
        self._why, self._default_why = dict(why), default_why

    def _words(self, folder):
        roles, _ = _table(folder, "roles.toml", ("author", "role"), "rules")
        found = roles.get("role")
        if not isinstance(found, dict) or tuple(sorted(found)) != tuple(sorted(ROLES)):
            raise Rejected("rules: roles.toml does not hold exactly the roles")
        for name, row in found.items():
            if not (isinstance(row, dict) and set(row) == {"title", "decides"}
                    and all(isinstance(v, str) and one_line(v) == (v, False) for v in row.values())):
                raise Rejected(f"rules: roles.toml: {name} must have a title and decides, each one line")
        self.roles = {name: dict(row) for name, row in found.items()}
        data, _ = _table(folder, "severity.toml", ("author", "words", "default", "unknown", "raises"), "rules")
        if tuple(data.get("words", ())) != SEVERITIES or data.get("default") not in SEVERITIES \
                or data.get("unknown") != SEVERITIES[-1]:
            raise Rejected("rules: severity.toml does not hold the severity words, a default and CRITICAL as the unknown")
        raises = data.get("raises")
        if not (isinstance(raises, list) and raises and all(r in SEVERITIES for r in raises)):
            raise Rejected("rules: severity.toml: raises must name severity words")
        self.severity_default, self._raises = data["default"], frozenset(raises)

    def days(self, action, severity):
        """Days a temporary measure may stand: the period of its action or the default, halved (rounded down, at least 1)
        for a raising word or a word that is not a severity word. No word gives more."""
        base = self._days.get(action, self.default_days) if isinstance(action, str) else self.default_days
        if not isinstance(severity, str) or severity not in SEVERITIES or severity in self._raises:
            return max(1, base // 2)
        return base

    def shortest(self, severity):
        """(days, why) of a row whose action cannot be told (no step, a shared ID, an empty target): the shortest period
        of the rules, halved as `days` halves."""
        base = min([self.default_days, *self._days.values()])
        halved = not isinstance(severity, str) or severity not in SEVERITIES or severity in self._raises
        days = max(1, base // 2) if halved else base
        why = "the shortest period of the rules, because what this row is cannot be told"
        if days != base:
            word = severity if isinstance(severity, str) and severity in SEVERITIES else "that is not a known word"
            why += f"; halved for severity {word}"
        return days, f"{days} days: {why}"

    def period(self, action, severity):
        """(days, why): the period of `days` and one line that says its source, and that it was halved and for what."""
        days = self.days(action, severity)
        short = isinstance(action, str) and action in self._days
        base = self._days[action] if short else self.default_days
        why = self._why[action] if short else self._default_why
        if days != base:
            word = severity if isinstance(severity, str) and severity in SEVERITIES else "that is not a known word"
            why += f"; halved for severity {word}"
        return days, f"{days} days: {why}"


def load(data_dir=None):
    return Rules(DATA if data_dir is None else data_dir)
