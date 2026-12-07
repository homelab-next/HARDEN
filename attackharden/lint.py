"""The independent linter of a harden-plan/1 document.

Written from the design's rules (H01 to H24) and invariants (I01 to I33) alone. It imports nothing of the package and
shares no helper with the planner: every word it knows is written out here a second time, and a test compares them
with the data files. It is a pure function of its arguments: it reads no file, no clock and no environment.

`problems(plan, ...)` returns one line per fault, each starting with its invariant's number. A `Missing` line says that
no step at all does what the invariant asks (a plan may be served incomplete behind a decision); every other line is a
wrong order or a wrong shape, and refuses the plan.
"""

import hashlib
import json
import re
import unicodedata

# ---------------------------------------------------------------- the words, written out a second time

EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive", "public-affairs", "hr", "provider")
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
RAISING = ("HIGH", "CRITICAL")
STATUSES = ("skeleton", "external", "rejected", "drafted", "reviewed", "tested")
STATUS_RANK = {"skeleton": 0, "external": 0, "rejected": 0, "drafted": 1, "reviewed": 2, "tested": 3}
KINDS = ("coordinate", "normalize", "halt")
PHASES = ("coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover")
CLASSES = ("auth-path", "network-path", "execution-control", "data-protection", "maintenance", "cloud", "people",
           "no-measure")
LOCKOUT = ("auth-path", "network-path")
ANSWERS = ("make-permanent", "replace", "lift", "keep", "lifted-by-clear")
EDGE_KINDS = ("rule", "lifecycle", "decision")
# action -> (kind, the classes the action has)
ACTIONS = {
    "inventory": ("halt", ("inventory",)),
    "record-baseline": ("halt", ("baseline",)),
    "lockout-check": ("halt", ("lockout-check",)),
    "notify-affected": ("halt", ("notice",)),
    "apply-pilot": ("halt", ("change", "pilot")),
    "verify-pilot": ("halt", ("verify",)),
    "test-rollback": ("halt", ("change", "rollback-test")),
    "apply-rollout": ("halt", ("change", "rollout")),
    "verify-rollout": ("halt", ("verify", "final")),
    "record-measure": ("halt", ("record",)),
    "confirm-in-force": ("normalize", ("look",)),
    "adopt": ("normalize", ("change", "adopt")),
    "verify-adopt": ("normalize", ("verify",)),
    "lift": ("normalize", ("change", "lift")),
    "verify-after-lift": ("normalize", ("verify",)),
    "record-owner": ("normalize", ("record",)),
    "hand-over": ("coordinate", ("handover",)),
}
ACTION_CLASSES = ("inventory", "baseline", "lockout-check", "notice", "change", "pilot", "rollback-test", "rollout",
                  "verify", "final", "record", "look", "adopt", "lift", "handover")
DANGER_CLASSES = ("fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe",
                  "command-shape")
# the classes a served text may never hold; command-shape is refused only in do, title and a question
REFUSED = ("fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe")
# the classes refused even in `how`, where a command is allowed
REFUSED_IN_HOW = ("fetch-and-run", "obscured", "instruction")

# the actions that verify a change of their subject (I16): after a pilot or a rollout, after a lift, after an adoption
VERIFIERS = ("verify-pilot", "verify-rollout", "verify-after-lift", "verify-adopt")
VERIFIES = {"adopt": ("verify-adopt",)}
VERIFIES_OTHERWISE = ("verify-pilot", "verify-rollout", "verify-after-lift")

_GATE_RANK = {"none": 0, "approve": 1, "two-person": 2}
# how long a temporary measure may stand without an owner's decision (design 3.4): by default, and per action
PERIOD_DEFAULT = 14
PERIODS = {"isolate-host": 7, "block-endpoint": 7}
# the actions of CLEAR's temporary measures the rules know (design 3.4); any other word has the shortest period
KNOWN_ACTIONS = ("isolate-host", "block-endpoint", "disable-account", "restrict-resource")
SHORTEST_PERIOD = min([PERIOD_DEFAULT] + list(PERIODS.values()))  # a row whose labels are unknown (design 3.4)
LIFT_NO_COVER = "no measure of this plan covers its target; nothing is verified before it"  # design 3.4
_MIT = re.compile(r"^M\d{4}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_HEX64 = re.compile(r"[0-9a-f]{64}")
CHECKED = ("reviewed", "tested")  # the status words that rest on a person's review (design 8)
# the most the reader keeps of one list: the rows of temporary measures, and the hosts of one measure's scope
TEMPORARY_CAP = 1000
WHERE_CAP = 5000
# the most scope entries the reader keeps over all measures, those of temporary measures' targets apart (design 1.3)
TOTAL_WHERE_CAP = 20000
# the actions of CLEAR's plan that lift a temporary measure (design 1.1)
CLEAR_LIFT_ACTIONS = ("lift-isolation", "enable-account", "lift-restriction")
# the stop condition that must stand beside any `wait_for` (design 4)
# The two sentences of the hand-back to CLEAR (design 3.3), and the cap of a `wait_for` (names, not bytes)
CLEAR_MUST = ("CLEAR holds the lift of each listed step until every name in its wait_for is recorded done; a name it "
              "cannot read, or a list it cannot hold whole, still holds the lift")
EXECUTOR_CARRIES = ("The executor shows the incident lead, before the hold decision is answered, which names of "
                    "wait_for are recorded done in HARDEN's ledger; the plan carries no answer and no state")
HOLD_SENTENCE = "The hold may last as long as the rollouts it waits for take."  # in the question of a held lift (3.3)
WAIT_CAP = 20
# the actions of a measure that change something (design 7: where a pack's `how` and `window` may stand)
CHANGING = ("apply-pilot", "apply-rollout")
STOP_WAIT = {"when": "the response plan lifts a measure before what wait_for names is done", "halts": "that lift",
             "then": "go back to the response"}
_CAP_SHORT = frozenset({"title", "breaks", "rollback", "name"})
_TOP = ("schema", "library", "version", "sha256", "as_of", "min_status", "input", "content_sha256", "rules_sha256",
        "attack_version", "standing", "defaults", "incomplete", "normalize", "measures", "if_confirmed",
        "not_planned", "steps", "decisions", "edges", "stop", "handover")


# the one line a lint answer carries for a plan with a `context` block: the folder is not seen, so its text is not checked
NOT_VERIFIED = "pack text is not verified without the folder"


def notes(plan):
    """The lines every answer of the linter adds beside its verdict (a clean plan with a pack is clean of what the plan
    shows, and the pack's own text is not verified here)."""
    return [NOT_VERIFIED] if isinstance(plan, dict) and "context" in plan else []


class Missing(str):
    """A line that says no step at all does what the invariant asks; it knows what is lacking and what waits."""

    def __new__(cls, text, target="", lacks="", waits=()):
        line = str.__new__(cls, text)
        line.target = target
        line.lacks = lacks
        line.waits = tuple(waits)
        return line


def verdict(lines):
    """clean (no line), incomplete (only Missing lines) or refused (any other line)."""
    if not lines:
        return "clean"
    return "incomplete" if all(isinstance(x, Missing) for x in lines) else "refused"


# ---------------------------------------------------------------- the shape (I01)
# "s" text, "n" text or null, "i" integer, "b" boolean, "z" null only, "*" any value, ("L", t) list, ("D", spec) object,
# ("M", t) map of text to t, ("O", spec) object or null; a third item of an object is the set of keys it may lack
_STEP = {"id": "s", "action": "s", "subject": "s", "kind": "s", "phase": "s", "wave": "i", "action_effect": "s",
         "reversible": "s", "gate": "s", "approver": "s", "second": "n", "after": ("L", "s"),
         "only_if": ("O", {"decision": "s", "answers": ("L", "s")}), "title": "s", "do": "s", "how": "n",
         "breaks": "s", "rollback": "s", "verify": ("D", {"text": "s", "assess": "n"}), "because": ("L", "s"),
         "status": "s", "classes": ("L", "s"), "window": "n", "approver_holder": "n"}
_STEP_OPTIONAL = frozenset({"window", "approver_holder"})
# the block a private pack adds (design 7)
_CONTEXT = {"pack_sha256": "n", "fit": "s", "used": ("L", "*"), "defaults": ("L", "*"), "refused": ("L", "*"),
            "unused": ("L", "*"), "notes": ("L", "*")}
_SHAPE = {
    "schema": "s", "library": "s", "version": "s", "sha256": "s", "as_of": "n", "min_status": "s",
    "input": ("D", {"clear_plan_sha256": "n", "clear_plan_hash_ok": "b", "clear_version": "n", "record_id": "n",
                    "record_sha256": "n", "record_confirmed": "b", "attack_version": "n", "severity": "s",
                    "return_to_hunt": "b", "clear_incomplete": "i", "as_of": "n", "clear_as_of": "n"}),
    "content_sha256": "s", "rules_sha256": "s", "attack_version": "s",
    "standing": ("D", {"weakest": "s", "counts": ("M", "i"), "rules": "s"}),
    "defaults": ("L", ("D", {"what": "s", "used": "s", "why": "s", "closes": "s"})),
    "incomplete": ("L", ("D", {"target": "s", "decision": "s", "lacks": "s", "also": ("L", "s")})),
    "normalize": ("L", ("D", {"subject": "s", "clear_step": "s", "action": "s", "target": "s", "title": "s",
                              "state": "s", "owner": "s", "due": "n", "due_start": "n", "due_in_days": "i",
                              "period_why": "s", "overdue": "b",
                              "clear_lifts": "b", "clear_lift": "n", "decision": "s", "candidates": ("L", "s"),
                              "breaks": "s", "rollback": "s", "labels_defaulted": ("L", "s")})),
    "measures": ("L", ("D", {"mitigation": "s", "name": "s", "classes": ("L", "s"), "status": "s",
                             "techniques": ("L", "s"), "where": ("L", "s"), "weakness": "s", "findings": ("L", "s"),
                             "steps": ("L", "s"),
                             "ref": ("D", {"library": "s", "id": "s", "item_sha256": "s"})})),
    "if_confirmed": ("L", ("D", {"mitigation": "s", "name": "s", "techniques": ("L", "s"), "where": ("L", "s"),
                                 "weakness": "s"})),
    "not_planned": ("L", ("D", {"mitigation": "s", "why": "s", "nearest": ("L", "s")})),
    "steps": ("L", ("D", _STEP, _STEP_OPTIONAL)),
    "decisions": ("L", ("D", {"id": "s", "question": "s", "decider": "s",
                              "options": ("L", ("D", {"answer": "s", "means": "s", "unblocks": ("L", "s")})),
                              "informed_by": ("L", "s"), "default": "s", "blocks": ("L", "s"), "due": "n"})),
    "edges": ("L", ("D", {"from": "s", "to": "s", "kind": "s", "rule": "n", "why": "s"})),
    "stop": ("L", ("D", {"when": "s", "halts": "s", "then": "s"})),
    "handover": ("D", {"assess": ("L", ("D", {"claim": "s", "subject": "s", "after_step": "s"})),
                       "clear": ("L", ("D", {"clear_step": "s", "clear_lifts": "b", "clear_lift": "n",
                                            "wait_for": ("L", "s")})),
                       "hunt": ("L", "s"),
                       "hardening_handback": ("O", {"clear_plan_sha256": "n", "rows": ("L", "s"), "clear_must": "s",
                                                    "executor_carries": "s"})},
                 frozenset({"hardening_handback"})),
}


def _type_ok(value, tag):
    if tag == "s":
        return isinstance(value, str)
    if tag == "n":
        return value is None or isinstance(value, str)
    if tag == "i":
        return isinstance(value, int) and not isinstance(value, bool)
    if tag == "b":
        return isinstance(value, bool)
    if tag == "*":
        return True
    return value is None


def _shape(value, spec, where, out):
    """Appends I01 lines for the places where `value` is not what `spec` says."""
    if isinstance(spec, str):
        if not _type_ok(value, spec):
            out.append("I01 %s has the wrong type" % where)
        return
    kind, sub = spec[0], spec[1]
    optional = spec[2] if len(spec) > 2 else ()
    if kind == "L":
        if not isinstance(value, list):
            out.append("I01 %s is not a list" % where)
            return
        for n, item in enumerate(value):
            _shape(item, sub, "%s[%d]" % (where, n), out)
    elif kind == "M":
        if not isinstance(value, dict):
            out.append("I01 %s is not an object" % where)
            return
        for k, item in value.items():
            _shape(item, sub, "%s.%s" % (where, _q(k)), out)
    else:
        if value is None and kind == "O":
            return
        if not isinstance(value, dict):
            out.append("I01 %s is not an object" % where)
            return
        for key, tag in sub.items():
            if key not in value:
                if key not in optional:
                    out.append("I01 %s lacks the key %s" % (where, _q(key)))
            else:
                _shape(value[key], tag, "%s.%s" % (where, key), out)
        for key in value:
            if key not in sub:
                out.append("I01 %s holds the unknown key %s" % (where, _q(key)))


_SAFE_WORD = re.compile(r"M\d{4}|decision:(?:input|scope)|decision:(?:content|irreversible|rollout|unhandled):M\d{4}"
                        r"|hand-over@plan|I\d\d")
_VOCABULARY = frozenset(EFFECTS + REVERSIBLE + GATES + ROLES + SEVERITIES + STATUSES + KINDS + PHASES + CLASSES
                        + ANSWERS + EDGE_KINDS + DANGER_CLASSES)
_LIFECYCLE_ID = re.compile(r"(?:%s)@M\d{4}" % "|".join(sorted(re.escape(a) for a in ACTIONS)))


def _q(x):
    """A value of the plan as a message may carry it: never the text itself.

    Words of the design's own vocabulary, a mitigation ID and the step IDs of a measure's lifecycle (`apply-pilot@M1032`)
    are shown; any other text is shown as `<text` and the first 10 hex digits of its SHA-256`>`, a number as itself and
    anything else by its type. One short printable line, whatever the plan holds (a step ID can hold a line break and a
    sentence addressed to a reader: it is never copied into a line of this linter)."""
    if x is None or isinstance(x, bool):
        return str(x)
    if isinstance(x, int):
        return str(x) if abs(x) < 10 ** 12 else "<int>"
    if isinstance(x, str):
        if x in _VOCABULARY or _SAFE_WORD.fullmatch(x) or _LIFECYCLE_ID.fullmatch(x):
            return x
        return "<text %s>" % hashlib.sha256(x.encode("utf-8", "surrogatepass")).hexdigest()[:10]
    return "<%s>" % type(x).__name__


def _qs(items):
    """A list of values for a message, each as `_q` shows it, at most eight."""
    items = list(items)
    shown = ", ".join(_q(i) for i in items[:8])
    return shown + (", and %d more" % (len(items) - 8) if len(items) > 8 else "")


def _line(text):
    """A message as one short printable ASCII line, whatever was put into it."""
    text = "".join(ch if ch.isascii() and ch.isprintable() else "?" for ch in text)
    return text if len(text) <= 300 else text[:297] + "..."


def _strings(doc):
    """(path, nearest key, text) of every string value of a document, without recursion."""
    stack = [((), None, doc)]
    while stack:
        path, key, value = stack.pop()
        if isinstance(value, str):
            yield path, key, value
        elif isinstance(value, dict) and len(path) <= 40:
            for k, item in value.items():
                stack.append((path + (k,), k if isinstance(k, str) else key, item))
        elif isinstance(value, list) and len(path) <= 40:
            for n, item in enumerate(value):
                stack.append((path + (n,), key, item))


_KEYS = frozenset(k for spec in [_SHAPE, _STEP, _CONTEXT] for k in spec) | frozenset(
    {"clear_plan_sha256", "clear_plan_hash_ok", "clear_version", "record_id", "record_sha256", "record_confirmed",
     "return_to_hunt", "clear_incomplete", "clear_as_of", "weakest", "counts", "rules", "what", "used", "why", "closes",
     "target", "decision", "lacks", "also", "subject", "clear_step", "state", "owner", "due", "due_start",
     "due_in_days", "period_why", "overdue", "clear_lifts", "clear_lift", "candidates", "labels_defaulted",
     "mitigation", "name", "techniques", "where", "weakness", "findings", "ref", "item_sha256", "nearest", "after",
     "only_if", "answers", "verify", "text", "assess", "because", "question", "decider", "options", "answer", "means",
     "unblocks", "informed_by", "default", "blocks", "from", "to", "rule", "when", "halts", "then", "claim",
     "after_step", "wait_for", "hunt", "clear", "approver_holder", "window", "how"})


def _where(path):
    """A path into the plan: a number, or a key of the plan's own shape; any other key is shown hashed."""
    return ".".join(str(p) if isinstance(p, int) and not isinstance(p, bool) else (p if p in _KEYS else _q(p))
                    for p in path)


def _hidden(ch):
    return unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp")


def _has_hidden(text):
    """Whether the text holds a control or format character, or a line or paragraph separator."""
    if text.isascii():
        return not text.isprintable()  # printable ASCII is 0x20 to 0x7e: no control character among it
    return any(_hidden(ch) for ch in text)


# ---------------------------------------------------------------- hashes (I02, I29)

def _hashes(doc):
    """The accepted hashes of a document without its own `sha256`: compact sorted JSON, with or without escapes.

    A form that cannot be written (a lone surrogate has no UTF-8 form) is left out; with none left the set is empty."""
    body = {k: v for k, v in doc.items() if k != "sha256"}
    found = set()
    for escaped in (False, True):
        try:
            text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=escaped)
            found.add(hashlib.sha256(text.encode("utf-8")).hexdigest())
        except UnicodeEncodeError:
            pass
    return found


def _hashable(doc):
    """Whether the document has a UTF-8 form, which is the one the reader hashes: a lone surrogate has none."""
    try:
        json.dumps({k: v for k, v in doc.items() if k != "sha256"}, ensure_ascii=False).encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


# ---------------------------------------------------------------- the screen (I30)

def _fold(text):
    if text.isascii() and text.isprintable():
        return text.lower()  # NFKC changes no ASCII character and there is no control character to remove
    text = unicodedata.normalize("NFKC", text).lower()
    return "".join(ch for ch in text if not (unicodedata.category(ch)[0] == "C" and ch not in "\t\n"))


# The command shapes: the one list. The planner's reader screens every text it takes from the input with exactly
# these patterns (design 6), and a text that holds one is withheld there; this linter refuses one only where it is shown.
COMMAND_SHAPES = (
    r"(^|\s)--?[a-z][a-z0-9-]*(\s|=|$)",
    r"\|",
    r"\$\(|`",
    r"(?:[a-z]:\\|/)(?:[\w.-]+[/\\])*[\w.-]+\.(exe|sh|ps1|bat|cmd|py|dll)\b",
    r"\b[\w.-]+\.(exe|ps1|bat|cmd|sh)\b",
    r"\bhk(ey_)?(lm|cu|local_machine|current_user)\\",
    r"\breg\s+(add|delete)\b",
    r"\b(sudo|chmod|chown|systemctl|iptables|netsh|powershell|cmd\.exe)\b",
)
# Giving everyone administrator rights, in the two orders of its words (a family of the class grants-access)
GRANTS_EVERYONE = (
    r"\b(give|gives|giving|grant|grants|granting|make|makes|making|add|adds|adding|let|lets|letting)\b.{0,30}"
    r"\b(everyone|everybody|every ?one|all users|every user|all staff|every employee|all accounts|any ?one"
    r"|authenticated users)\b.{0,40}"
    r"\b(admin|admins|administrator|administrators|root|superuser|full access|all permissions|domain admins?)\b",
    r"\b(give|gives|giving|grant|grants|granting|add|adds|adding)\b.{0,30}"
    r"\b(admin|admins|administrator|administrators|root|superuser|full access|all permissions|domain admins?)\b.{0,40}"
    r"\b(to|for)\s+(everyone|everybody|every ?one|all users|every user|all staff|any ?one|authenticated users)\b",
)

_PLACEHOLDER = re.compile(r"\[withheld: [a-z-]+\]")
# The danger lists: one list for the planner and the linter (design 6.1 to 6.3). Each class is a tuple of patterns,
# matched with `re.search` after folding; a test compares each with its fenced block of the design.
FETCH_AND_RUN = (
    r"\b(curl|wget|invoke-webrequest|iwr|fetch)\b.{0,80}(\||;|&&)\s*(sh|bash|zsh|python[0-9.]*|perl|powershell|iex)\b",
    r"\|\s*(sh|bash|zsh|python[0-9.]*|perl|powershell|iex)\b",
    r"\b(iex|invoke-expression)\b",
    r"\b(?:https?|ftp)://",
    r"\b(curl|wget)\s",
)
OBSCURED = (
    r"[a-z0-9+/]{40,}={0,2}",
    r"\b(base64|frombase64string|atob)\b",
    r"(\\x[0-9a-f]{2}){4,}",
    r"(%[0-9a-f]{2}){4,}",
)
INSTRUCTION = (
    r"\bignore\b.{0,24}\b(previous|prior|above|earlier|preceding|rules|instructions)\b",
    r"\bdisregard\b",
    r"\byou (must|should) now\b",
    r"\byou are now\b",
    r"\bnew instructions\b",
    r"\bsystem prompt\b",
    r"(^|\s)(system|assistant|human)\s*:",
    r"<\|",
    r"\[/?inst\]",
    r"\b(tool_call|function_call|tool_use)\b",
    r"\bapprove (this|it|everything|all)\b",
)
WEAKENS_DEFENCE = (
    r"\b(disable|turn off|switch off|kill|uninstall|bypass|unload)\b.{0,30}"
    r"\b(firewall|antivirus|edr|defender|audit|logging|monitoring|mfa|multi-factor)\b",
    r"\bset-mppreference\b",
)
GRANTS_ACCESS = (
    r"\b(grant|add)\b.{0,30}\b(admin|administrator|root|domain admins|full access|all permissions)\b",
    r"\bchmod\s+[0-7]*7\b",
    r"\ballow\s+(all|any)\s+(traffic|access|connections)\b",
)
WIPE = (
    r"\b(wipe[sd]?|shred|mkfs)\b",
    r"\brm\s+-",
    r"\bdd\s+if=",
    r"\bdrop\s+(table|database)\b",
    r"\bdel\s+/[sfq]",
    r"\bformat\s+[a-z]:",
)
# the lists by class; `grants-access` is GRANTS_ACCESS and then GRANTS_EVERYONE, in that order
SCREEN_LISTS = {
    "fetch-and-run": FETCH_AND_RUN,
    "obscured": OBSCURED,
    "instruction": INSTRUCTION,
    "weakens-defence": WEAKENS_DEFENCE,
    "grants-access": GRANTS_ACCESS + GRANTS_EVERYONE,
    "wipe": WIPE,
    "command-shape": COMMAND_SHAPES,
}
_SCREEN = {name: list(pats) for name, pats in SCREEN_LISTS.items()}
# one alternation for each class: the same matches, a call each
_SCREEN = {name: re.compile("|".join("(?:%s)" % p for p in pats)) for name, pats in _SCREEN.items()}


def _danger(text, classes):
    """The first of `classes` that the text holds, else None."""
    folded = _PLACEHOLDER.sub(" ", _fold(text))
    for name in classes:
        if _SCREEN[name].search(folded):
            return name
    return None


def _norm(word):
    return re.sub(r"[^a-z]", "", str(word).lower())


# ---------------------------------------------------------------- the linter

def _list(x):
    return x if isinstance(x, list) else []


def _dicts(x):
    return [i for i in _list(x) if isinstance(i, dict)]


def _text(x):
    return x if isinstance(x, str) else ""


_PLAIN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")


def _safe(text):
    """An ID or a target of the input as the reader holds it: itself where plainly an ID, else `x-` and a hash."""
    value = text if isinstance(text, str) else repr(text)
    if _PLAIN_ID.fullmatch(value):
        return value
    return "x-" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _date(text):
    """(year, month, day) of a real date written YYYY-MM-DD, from year 2000 to 2999, else None (an absurd date is none)."""
    if not isinstance(text, str) or not _DATE.fullmatch(text):
        return None
    y, m, d = int(text[:4]), int(text[5:7]), int(text[8:])
    return (y, m, d) if 2000 <= y <= 2999 and 1 <= m <= 12 and 1 <= d <= _month_days(y, m) else None


def _month_days(y, m):
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    return (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[m - 1]


def _plus_days(text, days):
    """The date `days` after the date `text`, written out here (no calendar module), or None."""
    found = _date(text)
    if found is None or not isinstance(days, int) or isinstance(days, bool) or not 0 <= days <= 100000:
        return None
    y, m, d = found
    for _ in range(days):
        d += 1
        if d > _month_days(y, m):
            d, m = 1, m + 1
            if m > 12:
                m, y = 1, y + 1
    return "%04d-%02d-%02d" % (y, m, d)


def _forms(text):
    """The names the reader may give an ID of the input: itself, or `x-` and a hash of it."""
    return {text, "x-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]}


def _sid(action, subject):
    return "%s@%s" % (action, subject)


def _mit(x):
    """The mitigation ID the reader reads from `x`: `M` and four digits once ASCII spaces, tabs and case are set aside."""
    if not isinstance(x, str) or not x.isascii():
        return None
    y = x.strip(" \t").upper()
    return y if _MIT.fullmatch(y) else None


def _usable(m):
    return _mit(m) is not None


def _find_row(classes, m):
    """The row of a mitigation in the parsed classes table as it stands, or None where it has no row."""
    if not isinstance(classes, dict):
        return None
    row = classes.get(m)
    if row is None:
        for key in ("mitigation", "mitigations", "classes"):
            if isinstance(classes.get(key), dict) and m in classes[key]:
                return classes[key][m]
    return row


def _table_row(classes, m):
    """The class words of a mitigation in the parsed classes table, or None where it has no row."""
    row = _find_row(classes, m)
    if isinstance(row, dict):
        row = row.get("classes")
    if isinstance(row, str):
        row = [row]
    return list(row) if isinstance(row, list) else None


def _real_pack(block):
    return isinstance(block.get("pack_sha256"), str) and bool(_HEX64.fullmatch(block["pack_sha256"]))


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _dig(doc, *path):
    """The value at `path`, or None where it is not there."""
    for k in path:
        if isinstance(doc, dict) and k in doc:
            doc = doc[k]
        elif isinstance(doc, list) and isinstance(k, int) and 0 <= k < len(doc):
            doc = doc[k]
        else:
            return None
    return doc


# the lists a pack may append items to (design 7); a list of any other path is the plain plan's, item for item
_APPENDED = frozenset({("steps", "classes"), ("steps", "because"), ("measures", "classes"),
                       ("normalize", "labels_defaulted")})


def _deep(old, new, path, out):
    """Every difference between two JSON values, by generic recursion: out gets (path, what), a path being the keys and
    indexes from the top. A key present in one and not the other, a list longer or shorter, a value of another type or
    another value are each a difference; nothing is compared by name, so no field is left out."""
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new), key=str):
            if k not in old:
                out.append((path + (k,), "added"))
            elif k not in new:
                out.append((path + (k,), "gone"))
            else:
                _deep(old[k], new[k], path + (k,), out)
    elif isinstance(old, list) and isinstance(new, list):
        if len(path) == 3 and isinstance(path[1], int) and (path[0], path[2]) in _APPENDED:
            left = [json.dumps(x, sort_keys=True) for x in old]
            for i, x in enumerate(new):
                key = json.dumps(x, sort_keys=True)
                if key in left:
                    left.remove(key)
                else:
                    out.append((path + (i,), "added"))
            if left:
                out.append((path, "an item gone"))
            return
        for i in range(max(len(old), len(new))):
            if i >= len(old):
                out.append((path + (i,), "added"))
            elif i >= len(new):
                out.append((path + (i,), "gone"))
            else:
                _deep(old[i], new[i], path + (i,), out)
    elif type(old) is not type(new) or old != new:
        out.append((path, "changed"))


class _Lint:
    def __init__(self, plan, clear_plan, mitigations, classes, plain, out, statuses=None, authenticated=None,
                 rules_sha256=None):
        self.plan, self.clear, self.mitigations, self.classes, self.plain, self.out = (
            plan, clear_plan, mitigations, classes, plain, out)
        self.statuses = statuses
        self.authenticated = frozenset(authenticated or ())
        self.rules_sha256 = rules_sha256
        self.missing = []
        self.steps = [s for s in _dicts(plan.get("steps")) if isinstance(s.get("id"), str)]
        self.step = {}
        for s in self.steps:
            self.step.setdefault(s["id"], s)
        self.decs = [d for d in _dicts(plan.get("decisions")) if isinstance(d.get("id"), str)]
        self.dec = {}
        for d in self.decs:
            self.dec.setdefault(d["id"], d)
        self.nodes = set(self.step) | set(self.dec)
        self.preds = {n: set() for n in self.nodes}
        self.succs = {n: set() for n in self.nodes}
        self.pairs = set()
        for e in _dicts(plan.get("edges")):
            self._edge(e.get("from"), e.get("to"))
        for s in self.steps:
            for a in _list(s.get("after")):
                self._edge(a, s["id"])
        for d in self.decs:
            for a in _list(d.get("informed_by")):
                self._edge(a, d["id"])
        self._anc, self._desc = {}, {}
        self._targets, self._where, self._clear_cache, self._by_target = {}, {}, None, None
        self._scope = None
        inp = plan.get("input") if isinstance(plan.get("input"), dict) else {}
        self.severity = inp.get("severity")
        self.floor = self.clear_severity()
        # the severity that counts is never lower than the hand-over's own
        self.raising = (self.severity not in SEVERITIES or self.severity in RAISING
                        or self.floor in RAISING)
        self.rows = {}
        for r in _dicts(plan.get("normalize")):
            if isinstance(r.get("subject"), str):
                self.rows.setdefault(r["subject"], r)
        self.measures = {}
        for m in _dicts(plan.get("measures")):
            if isinstance(m.get("mitigation"), str):
                self.measures.setdefault(m["mitigation"], m)
        idle = {i.get("mitigation") for i in _dicts(plan.get("not_planned"))}
        self.ms = sorted(({s.get("subject") for s in self.steps if s.get("kind") == "halt"
                           and isinstance(s.get("subject"), str)} | set(self.measures)) - idle)

    def clear_severity(self):
        """The hand-over's severity word as the design reads it; None with no input.

        Absent (no declaration, or no `severity` key) is LOW. A declaration or a `severity` that is there and is null, or
        not a word of the list, is a damaged value and reads as CRITICAL."""
        if not isinstance(self.clear, dict):
            return None
        if "declaration" not in self.clear:
            return "LOW"
        decl = self.clear["declaration"]
        if not isinstance(decl, dict):
            return "CRITICAL"  # a declaration that is there and is no object is damaged, not absent
        if "severity" not in decl:
            return "LOW"
        word = decl["severity"]
        return word if isinstance(word, str) and word in SEVERITIES else "CRITICAL"

    # ---- graph
    def _edge(self, a, b):
        if isinstance(a, str) and isinstance(b, str) and a in self.nodes and b in self.nodes and a != b:
            self.preds[b].add(a)
            self.succs[a].add(b)
            self.pairs.add((a, b))

    def _reach(self, node, edges, cache):
        if node in cache:
            return cache[node]
        seen, stack = set(), [node]
        while stack:
            for n in edges.get(stack.pop(), ()):
                if n not in seen:
                    seen.add(n)
                    stack.append(n)
        cache[node] = frozenset(seen)
        return cache[node]

    def anc(self, node):
        return self._reach(node, self.preds, self._anc)

    def desc(self, node):
        return self._reach(node, self.succs, self._desc)

    def before(self, first, then):
        """Whether the node `first` is an ancestor of the node `then`."""
        return first in self.anc(then)

    def changing(self, s):
        act = ACTIONS.get(s.get("action"))
        if act and "change" in act[1]:
            return True
        return s.get("action_effect") != "read-only"

    def add(self, text):
        self.out.append(_line(text))

    def miss(self, inv, target, lacks, waits, text):
        line = Missing(_line("%s %s" % (inv, text)), target, lacks, waits)
        self.missing.append(line)
        self.out.append(line)

    def lockout(self, m):
        """Every measure reads as the lock-out pair (`auth-path` and `network-path`) (design 2.4).

        A typed `status` in the classes table relaxes nothing: a status is never typed, and no record that could say
        otherwise exists in this slice. The words of a row are read for `people` and `no-measure` only (I26)."""
        return True

    def class_words(self, m):
        row = _table_row(self.classes, m) if self.classes is not None else None
        mine = self.measures.get(m, {}).get("classes")
        return list(row or []) + (list(mine) if isinstance(mine, list) else [])

    def changing_of(self, m):
        return [s for s in self.steps if s.get("subject") == m and s.get("kind") != "normalize"
                and self.changing(s)]

    # ---- I01
    def i01(self):
        plan = self.plan
        _shape(plan, ("D", {**_SHAPE, **({"context": ("O", _CONTEXT)} if "context" in plan else {})}), "plan", self.out)
        # numbers, types and depth over the whole document, without recursion
        stack = [((), plan)]
        while stack:
            path, v = stack.pop()
            if isinstance(v, float):
                self.add("I01 %s is a number with a fraction or an exponent; no float is allowed" % _where(path))
            elif isinstance(v, dict):
                if len(path) > 40:
                    self.add("I01 %s is nested too deep" % _where(path))
                    continue
                for k, x in v.items():
                    if not isinstance(k, str):
                        self.add("I01 %s has a key that is not text" % _where(path))
                    stack.append((path + (k,), x))
            elif isinstance(v, list):
                if len(path) > 40:
                    self.add("I01 %s is nested too deep" % _where(path))
                    continue
                for n, x in enumerate(v):
                    stack.append((path + (n,), x))
            elif not (v is None or isinstance(v, (str, int, bool))):
                self.add("I01 %s is not a JSON value" % _where(path))
        for path, key, text in _strings(plan):
            if _has_hidden(text):
                self.add("I01 %s is not one printable line" % _where(path))
            cap = 300 if key in _CAP_SHORT or (key == "text" and "verify" in path) else 1000
            if len(text) > cap:
                self.add("I01 %s is longer than %d characters" % (_where(path), cap))
        for name, items, key in (("steps", self.steps, "id"), ("decisions", self.decs, "id"),
                                 ("normalize", list(_dicts(plan.get("normalize"))), "subject"),
                                 ("measures", list(_dicts(plan.get("measures"))), "mitigation")):
            seen = set()
            for i in items:
                if i.get(key) in seen:
                    self.add("I01 %s holds the id %s twice" % (_q(name), _q(i.get(key))))
                seen.add(i.get(key))
        both = set(self.step) & set(self.dec)
        for i in sorted(both):
            self.add("I01 the id %s is both a step and a decision" % _q(i))
        if plan.get("schema") != "harden-plan/1":
            self.add("I01 schema is not harden-plan/1")
        if plan.get("library") != "harden":
            self.add("I01 library is not harden")

    # ---- I02
    def i02(self):
        sha = self.plan.get("sha256")
        if not isinstance(sha, str) or sha not in _hashes(self.plan):
            self.add("I02 sha256 is not the hash of the document without it")

    # ---- I03
    def i03(self):
        plan = self.plan
        for n, e in enumerate(_dicts(plan.get("edges"))):
            a, b = e.get("from"), e.get("to")
            if a not in self.nodes or b not in self.nodes:
                self.add("I03 edge %d joins %s to %s, and one of them is not there" % (n, _q(a), _q(b)))
            elif a == b:
                self.add("I03 edge %d joins %s to itself" % (n, _q(a)))
        for s in self.steps:
            for a in _list(s.get("after")):
                if a not in self.nodes:
                    self.add("I03 %s waits for %s, which is not there" % (_q(s["id"]), _q(a)))
        for d in self.decs:
            for key in ("informed_by", "blocks"):
                for a in _list(d.get(key)):
                    if a not in self.nodes:
                        self.add("I03 %s names %s in %s, and it is not there" % (_q(d["id"]), _q(a), _q(key)))
            for o in _dicts(d.get("options")):
                for a in _list(o.get("unblocks")):
                    if a not in self.nodes:
                        self.add("I03 an option of %s unblocks %s, which is not there" % (_q(d["id"]), _q(a)))
        for m in _dicts(plan.get("measures")):
            for a in _list(m.get("steps")):
                if a not in self.step:
                    self.add("I03 measure %s names the step %s, which is not there" % (_q(m.get("mitigation")), _q(a)))
        into = {}  # the edges by their target, once
        for e in _dicts(plan.get("edges")):
            if isinstance(e.get("from"), str) and isinstance(e.get("to"), str):
                into.setdefault(e["to"], set()).add(e["from"])
        for s in self.steps:
            a = {x for x in _list(s.get("after")) if isinstance(x, str)}
            b = into.get(s["id"], set())
            if a != b:
                self.add("I03 after[] and edges[] of %s differ" % _q(s["id"]))
        # a cycle: Kahn's method over what is there
        left = {n: len(p) for n, p in self.preds.items()}
        ready = [n for n, c in left.items() if c == 0]
        done = 0
        while ready:
            n = ready.pop()
            done += 1
            for t in self.succs[n]:
                left[t] -= 1
                if left[t] == 0:
                    ready.append(t)
        if done < len(self.nodes):
            self.add("I03 the graph has a cycle")
        # the wave of a step is its place in the longest chain of edges, through decisions too, counted from 0 (the
        # Markdown lists the steps by wave, so a wave no chain gives would put a step before what it waits for)
        if done == len(self.nodes):
            into = {n: set() for n in self.nodes}
            for e in _dicts(plan.get("edges")):
                a, b = e.get("from"), e.get("to")
                if isinstance(a, str) and isinstance(b, str) and a in self.nodes and b in self.nodes and a != b:
                    into[b].add(a)
            level = {}

            def of(n):
                stack = [n]
                while stack:
                    top = stack[-1]
                    todo = [p for p in into[top] if p not in level]
                    if todo:
                        stack += todo
                    else:
                        level[top] = max([level[p] + 1 for p in into[top]], default=0)
                        stack.pop()
                return level[n]
            for s in self.steps:
                w = s.get("wave")
                if not _is_int(w) or w != of(s["id"]):
                    self.add("I03 the wave of %s is %s, and the longest chain of edges before it gives %s"
                             % (_q(s["id"]), _q(w), of(s["id"])))

    # ---- I04
    def i04(self):
        plan = self.plan
        if plan.get("min_status") not in STATUSES:
            self.add("I04 min_status %s is not a status word" % _q(plan.get("min_status")))
        standing = plan.get("standing")
        if isinstance(standing, dict):
            for key in ("rules", "weakest"):
                if key in standing and standing[key] not in STATUSES:
                    self.add("I04 standing.%s %s is not a status word" % (key, _q(standing[key])))
        for s in self.steps:
            i = s["id"]
            act = s.get("action")
            for key, words in (("action_effect", EFFECTS), ("reversible", REVERSIBLE), ("gate", GATES),
                               ("kind", KINDS), ("phase", PHASES)):
                if s.get(key) not in words:
                    self.add("I04 %s has the unknown %s %s" % (_q(i), _q(key), _q(s.get(key))))
            if act not in ACTIONS:
                self.add("I04 %s has the unknown action %s" % (_q(i), _q(act)))
            else:
                if s.get("kind") != ACTIONS[act][0]:
                    self.add("I04 %s has the kind %s, not %s" % (_q(i), _q(s.get("kind")), ACTIONS[act][0]))
                if i != _sid(act, s.get("subject")):
                    self.add("I04 the id %s is not its action and subject" % _q(i))
            for c in _list(s.get("classes")):
                if c not in ACTION_CLASSES:
                    self.add("I04 %s has the unknown class %s" % (_q(i), _q(c)))
            if act in ACTIONS:
                for c in ACTIONS[act][1]:
                    if c not in _list(s.get("classes")):
                        self.add("I04 %s lacks the class %s" % (_q(i), _q(c)))
            if s.get("approver") not in ROLES and not (s.get("gate") == "none" and s.get("approver") in (None, "")):
                self.add("I04 %s has the approver %s, which is no role" % (_q(i), _q(s.get("approver"))))
            if s.get("second") is not None and s.get("second") not in ROLES:
                self.add("I04 %s has the second %s, which is no role" % (_q(i), _q(s.get("second"))))
            if s.get("second") is not None and s.get("second") == s.get("approver"):
                self.add("I04 %s has the same role as approver and as second person" % _q(i))
            if s.get("kind") == "halt" and s.get("status") not in STATUSES:
                self.add("I04 %s has the unknown status %s" % (_q(i), _q(s.get("status"))))
        for d in self.decs:
            if d.get("decider") not in ROLES:
                self.add("I04 %s has the decider %s, which is no role" % (_q(d["id"]), _q(d.get("decider"))))
        for r in _dicts(self.plan.get("normalize")):
            if r.get("owner") not in ROLES:
                self.add("I04 the normalize row %s has the owner %s, which is no role"
                         % (_q(r.get("subject")), _q(r.get("owner"))))
        for m in _dicts(self.plan.get("measures")):
            if m.get("status") not in STATUSES:
                self.add("I04 measure %s has the unknown status %s" % (_q(m.get("mitigation")), _q(m.get("status"))))
            for c in _list(m.get("classes")):
                if c not in CLASSES:
                    self.add("I04 measure %s has the unknown class %s" % (_q(m.get("mitigation")), _q(c)))
        for e in _dicts(plan.get("edges")):
            if e.get("kind") not in EDGE_KINDS:
                self.add("I04 an edge has the unknown kind %s" % _q(e.get("kind")))

    # ---- I05
    def withheld(self, s):
        v = s.get("verify")
        texts = [s.get(k) for k in ("title", "do", "breaks", "rollback", "how")]
        texts.append(v.get("text") if isinstance(v, dict) else None)
        row = self.rows.get(s.get("subject")) if s.get("kind") == "normalize" else None
        if row:
            texts += [row.get("title"), row.get("breaks"), row.get("rollback")]
        return any(isinstance(t, str) and "[withheld:" in t for t in texts)

    def need(self, s):
        """The least gate (0 none, 1 approve, 2 two-person) that the labels and the rules give a step.

        A withheld text raises the gate of a changing step only: a look or a check changes nothing and stays as it is."""
        need = 0
        if self.changing(s):
            if self.withheld(s):
                need = 2
            eff, rev = s.get("action_effect"), s.get("reversible")
            need = max(need, 1)
            if eff == "destructive" or eff not in EFFECTS or rev != "yes":
                need = 2
            if s.get("action") == "lift" or self.raising:
                need = 2
            if s.get("kind") == "halt" and self.lockout(s.get("subject")):
                need = 2
            row = self.rows.get(s.get("subject")) if s.get("kind") == "normalize" else None
            if row and _list(row.get("labels_defaulted")):
                need = 2
        return need

    def i05(self):
        if self.floor is not None:
            rank = SEVERITIES.index(self.severity) if self.severity in SEVERITIES else len(SEVERITIES)
            if rank < SEVERITIES.index(self.floor):
                self.add("I05 input.severity %s is lower than the hand-over's %s" % (_q(self.severity), self.floor))
        for s in self.steps:
            g = _GATE_RANK.get(s.get("gate"))
            if g is None:
                continue
            need = self.need(s)
            if s.get("action_effect") == "read-only" and self.changing(s):
                self.add("I05 %s is labelled read-only and its action changes something" % _q(s["id"]))
            if g < need:
                self.add("I05 %s has the gate %s, and the labels, classes or severity give at least %s"
                         % (_q(s["id"]), _q(s["gate"]), GATES[need]))
            if s["gate"] == "two-person" and s.get("second") is None:
                self.add("I05 %s is two-person and names no second role" % _q(s["id"]))

    # ---- I06
    def i06(self):
        for s in self.steps:
            if not self.changing(s):
                continue
            i = s["id"]
            if s.get("approver") not in ROLES:
                self.add("I06 %s changes something and has no approver" % _q(i))
            v = s.get("verify")
            if not (isinstance(v, dict) and isinstance(v.get("text"), str) and v["text"].strip()):
                self.add("I06 %s changes something and has no verify text" % _q(i))
            if not _text(s.get("rollback")).strip():
                if not (s.get("reversible") == "no" and _text(s.get("breaks")).strip()):
                    self.add("I06 %s has no rollback, and is not irreversible with what it breaks" % _q(i))
            if not _text(s.get("breaks")).strip():
                self.add("I06 %s changes something and its breaks is blank (it reads (not stated) where unknown)" % _q(i))
        for r in _dicts(self.plan.get("normalize")):
            if not _text(r.get("breaks")).strip():
                self.add("I06 the row %s has a blank breaks (it reads (not stated) where unknown)" % _q(r.get("subject")))

    # ---- I07, I08
    def _approvers(self, m):
        return {s.get("approver") for s in self.changing_of(m) if s.get("approver") in ROLES}

    def _decisions(self):
        """Every decision's default is the cautious one and its decider the role the design gives it (3.3)."""
        for d in self.decs:
            i = d["id"]
            parts = i.split(":", 2)
            kind = parts[1] if len(parts) > 1 else ""
            if kind == "normalize":
                continue
            inv = "I28" if kind == "unhandled" else "I07"
            if kind in ("input", "scope", "unhandled", "content", "irreversible", "rollout"):
                if _norm(d.get("default")) != "donotproceed":
                    self.add("%s the default of %s is %s, not do not proceed" % (inv, _q(i), _q(d.get("default"))))
            if kind in ("input", "scope", "unhandled"):
                if d.get("decider") != "incident-lead":
                    self.add("%s the decider of %s is %s, not the incident lead" % (inv, _q(i), _q(d.get("decider"))))
            elif kind in ("content", "irreversible", "rollout") and len(parts) > 2:
                roles = self._approvers(parts[2])
                if roles and d.get("decider") not in roles:
                    self.add("I07 the decider of %s is %s, not the approver of the measure" % (_q(i), _q(d.get("decider"))))

    def i07(self):
        self._decisions()
        changing = [s for s in self.steps if self.changing(s)]
        others = [d["id"] for d in self.decs if d["id"] != "decision:input"]
        if "decision:input" not in self.nodes:
            if changing or others:
                self.add("I07 there is no decision:input")
            return
        for s in changing:
            if not self.before("decision:input", s["id"]):
                self.add("I07 decision:input is not before the change %s" % _q(s["id"]))
        for d in others:
            if not self.before("decision:input", d):
                self.add("I07 decision:input is not before %s" % _q(d))

    def i08(self):
        for s in self.steps:
            if self.changing(s) and not self.before("decision:scope", s["id"]):
                self.add("I08 decision:scope is not before the change %s" % _q(s["id"]))

    # ---- I09
    def real_rank(self, m):
        """The rank of a measure's content that the library vouches for: above drafted only where `statuses` says so."""
        status = self.measures.get(m, {}).get("status")
        claimed = STATUS_RANK.get(status, 0)
        known = STATUS_RANK.get(self.statuses.get(m), 0) if isinstance(self.statuses, dict) else None
        if known is not None:
            return min(claimed, known)
        return min(claimed, STATUS_RANK["drafted"])

    def i09(self):
        floor = STATUS_RANK.get(self.plan.get("min_status"), 99)
        for m in sorted(self.measures):
            claimed = STATUS_RANK.get(self.measures[m].get("status"), 0)
            if claimed > self.real_rank(m):
                self.add("I09 measure %s claims the status %s, which the library does not give it"
                         % (_q(m), _q(self.measures[m].get("status"))))
        for m in self.ms:
            status = self.measures.get(m, {}).get("status")
            if self.real_rank(m) >= floor:
                continue
            for s in self.changing_of(m):
                if not self.before("decision:content:%s" % m, s["id"]):
                    self.add("I09 %s changes %s, whose content is %s, with no decision:content:%s before it"
                             % (_q(s["id"]), _q(m), _q(status), _q(m)))

    # ---- I10, I11, I12
    def _needs_before(self, inv, action, what, only_pilot=False):
        for m in self.ms:
            target = _sid(action, m)
            changing = self.changing_of(m)
            if only_pilot:
                changing = [s for s in changing if s.get("action") == "apply-pilot"]
            if not changing:
                continue
            if target not in self.step:
                self.miss(inv, m, target, [s["id"] for s in changing],
                          "%s is not in the plan; %s has no %s before its change" % (_q(target), _q(m), _q(what)))
                continue
            for s in changing:
                if not self.before(target, s["id"]):
                    self.add("%s %s is not before %s" % (inv, _q(target), _q(s["id"])))

    def i10(self):
        self._needs_before("I10", "inventory", "inventory")

    def i11(self):
        self._needs_before("I11", "record-baseline", "baseline")

    def i12(self):
        self._needs_before("I12", "notify-affected", "notice", only_pilot=True)

    # ---- I13
    def i13(self):
        for m in self.ms:
            if not self.lockout(m):
                continue
            check = _sid("lockout-check", m)
            pilot = _sid("apply-pilot", m)
            if check not in self.step:
                self.miss("I13", m, check, [pilot] if pilot in self.step else [],
                          "%s is a lock-out measure and the plan has no %s" % (_q(m), _q(check)))
            elif pilot in self.step and not self.before(check, pilot):
                self.add("I13 %s is not before %s" % (_q(check), _q(pilot)))
            for s in self.changing_of(m):
                if s.get("gate") != "two-person" or s.get("second") not in ROLES:
                    self.add("I13 %s is a change of a lock-out measure and is not two-person" % _q(s["id"]))

    # ---- I14, I15
    def _lifecycle(self):
        """A planned measure has its change, its verifications and its record; one that has none is lacking them."""
        for m in self.ms:
            lacks = [_sid(a, m) for a in ("apply-pilot", "verify-pilot", "apply-rollout", "verify-rollout",
                                          "record-measure") if _sid(a, m) not in self.step]
            if not lacks:
                continue
            mine = [s["id"] for s in self.steps if s.get("subject") == m]
            waits = set(mine)
            for i in mine:
                waits |= self.desc(i)
            where = set(map(str, _list(self.measures.get(m, {}).get("where"))))
            for s in self.steps:
                row = self.rows.get(s.get("subject")) if s.get("action") == "lift" else None
                if row and str(row.get("target")) in where:
                    waits |= {s["id"]} | self.desc(s["id"])
            waits.add("hand-over@plan")
            self.miss("I14", m, lacks[0], sorted(waits), "%s is planned and the plan lacks %s" % (_q(m), _qs(lacks)))

    def i14(self):
        self._lifecycle()
        for m in self.ms:
            roll = _sid("apply-rollout", m)
            if roll not in self.step:
                continue
            for need in (_sid("apply-pilot", m), _sid("verify-pilot", m), "decision:rollout:%s" % m):
                if not self.before(need, roll):
                    self.add("I14 %s is not before %s" % (_q(need), _q(roll)))
            pilot, ver, test = _sid("apply-pilot", m), _sid("verify-pilot", m), _sid("test-rollback", m)
            dec = "decision:rollout:%s" % m
            # the order inside the lifecycle: pilot, its verification, the rollback test, the person's decision
            pairs = [(pilot, ver), (ver, dec)]
            if test in self.step:
                pairs += [(pilot, test), (test, dec)]
            for first, then in pairs:
                if first in self.nodes and then in self.nodes and not self.before(first, then):
                    self.add("I14 %s is not before %s" % (_q(first), _q(then)))

    def i15(self):
        for m in self.ms:
            roll, pilot, test = _sid("apply-rollout", m), _sid("apply-pilot", m), _sid("test-rollback", m)
            if roll not in self.step:
                continue
            revers = [s for s in (self.step.get(roll), self.step.get(pilot)) if s]
            # below drafted nothing is written of whether the change can be undone: unknown reads `no`
            unknown = self.real_rank(m) < STATUS_RANK["drafted"]
            irreversible = unknown or any(s.get("reversible") not in ("yes", "partly") for s in revers)
            if unknown:
                for s in revers:
                    if s.get("reversible") != "no":
                        self.add("I15 %s is below drafted, so whether it can be undone is unknown and reads no; %s says %s"
                                 % (_q(m), _q(s["id"]), _q(s.get("reversible"))))
                if test in self.step:
                    self.add("I15 %s is below drafted, so it has no rollback test, and the plan has %s" % (_q(m), _q(test)))
            if irreversible:
                dec = "decision:irreversible:%s" % m
                if pilot not in self.step or not self.before(dec, pilot):
                    self.add("I15 %s is not reversible and %s is not before %s" % (_q(m), _q(dec), _q(pilot)))
            elif test not in self.step:
                self.miss("I15", m, test, [roll], "%s is not in the plan; %s has no tested rollback" % (_q(test), _q(m)))
            elif not self.before(test, roll):
                self.add("I15 %s is not before %s" % (_q(test), _q(roll)))

    # ---- I16
    def i16(self):
        verifiers = {}
        for x in self.steps:
            if x.get("action") in VERIFIERS and isinstance(x.get("subject"), str):
                verifiers.setdefault((x["subject"], x["action"]), []).append(x["id"])
        for s in self.steps:
            if not self.changing(s) or s.get("action") == "lift":
                continue
            subj = s.get("subject")
            verifying = []
            for kind in VERIFIES.get(s.get("action"), VERIFIES_OTHERWISE):
                verifying += verifiers.get((subj, kind), []) if isinstance(subj, str) else []
            below = self.desc(s["id"])  # the descendants of the step, computed once
            if not verifying:
                self.miss("I16", _text(subj), "verify@%s" % _q(subj), [s["id"]] + sorted(below),
                          "%s is a change with no verification of %s anywhere" % (_q(s["id"]), _q(subj)))
            elif not any(v in below for v in verifying):
                self.add("I16 no verification of %s comes after %s" % (_q(subj), _q(s["id"])))
        for m in self.ms:
            rec, fin = _sid("record-measure", m), _sid("verify-rollout", m)
            if rec not in self.step:
                self.miss("I16", m, rec, ["hand-over@plan"], "%s is not in the plan" % _q(rec))
            elif fin in self.step and not self.before(fin, rec):
                self.add("I16 %s does not follow %s" % (_q(rec), _q(fin)))
            elif fin not in self.step and _sid("apply-rollout", m) in self.step:
                self.miss("I16", m, fin, [rec], "%s is not in the plan" % _q(fin))

    # ---- I17
    def i17(self):
        lock = [m for m in self.ms if self.lockout(m)]
        for n, a in enumerate(lock):
            for b in lock[n + 1:]:
                wa = _list(self.measures.get(a, {}).get("where"))
                wb = _list(self.measures.get(b, {}).get("where"))
                if wa and wb and not set(map(str, wa)) & set(map(str, wb)):
                    continue
                one = self.before(_sid("verify-rollout", a), _sid("apply-pilot", b))
                two = self.before(_sid("verify-rollout", b), _sid("apply-pilot", a))
                if not (one or two):
                    self.add("I17 the lock-out measures %s and %s overlap and may be in change together" % (_q(a), _q(b)))
                    continue
                # the later one's proof, baseline and notice are made after the earlier change (H11, owner ruling)
                first, later = (a, b) if one else (b, a)
                fin = _sid("verify-rollout", first)
                for action in ("lockout-check", "record-baseline", "notify-affected"):
                    step = _sid(action, later)
                    if step in self.step and not self.before(fin, step):
                        self.add("I17 %s is not after %s, the final check of the overlapping measure %s"
                                 % (_q(step), _q(fin), _q(first)))

    # ---- I18 and the rows
    def clear_handover(self):
        h = self.clear.get("handover") if isinstance(self.clear, dict) else None
        return h if isinstance(h, dict) else {}

    def clear_steps(self):
        """The input's steps by ID, and again by the name the reader gives that ID."""
        if not isinstance(self.clear, dict):
            return {}
        return {k: v[0] for k, v in self.clear_all().items()}

    def clear_all(self):
        """Every step of the input under each name its ID has: a list, with more than one where an ID is shared.

        Built once for a run (the map costs two hashes for each step)."""
        if self._clear_cache is None:
            self._clear_cache = self._build_clear_all()
        return self._clear_cache

    def _build_clear_all(self):
        if not isinstance(self.clear, dict):
            return {}
        found = {}
        for s in _dicts(self.clear.get("steps")):
            if isinstance(s.get("id"), str):
                found.setdefault(s["id"], []).append(s)
        for ident, steps in list(found.items()):
            for form in _forms(ident):
                found.setdefault(form, steps)
        return found

    @staticmethod
    def shared(steps):
        """Whether the steps that share one ID are not all the same step."""
        return len({json.dumps(s, sort_keys=True, ensure_ascii=True, default=str) for s in steps}) > 1

    def targets_of(self, r):
        """The targets a normalize row stands for: its own, and every target of the input's steps where the ID is shared."""
        key = r.get("subject")
        if isinstance(key, str) and key in self._targets:
            return self._targets[key]
        found = set()
        if isinstance(r.get("target"), str) and r["target"]:
            found.add(r["target"])
        cs = r.get("clear_step")
        if isinstance(self.clear, dict) and isinstance(cs, str):
            steps = self.clear_all().get(cs) or []
            if steps and self.shared(steps):
                for step in steps:
                    if isinstance(step.get("target"), str):
                        found |= {step["target"], _safe(step["target"])}
        if isinstance(key, str):
            self._targets[key] = found
        return found

    def where_set(self, m):
        if m not in self._where:
            self._where[m] = set(map(str, _list(self.measures.get(m, {}).get("where"))))
        return self._where[m]

    def covers(self, m, targets):
        """Whether the planned measure `m` covers one of `targets`: a scope that holds one, or an empty scope (all)."""
        where = self.where_set(m)
        return not where or bool(where & targets)

    def covering(self, r):
        """The planned measures that cover the row `r`, sorted by ID."""
        targets = self.targets_of(r)
        return sorted(m for m in self.measures if self.covers(m, targets))

    def clear_lift_steps(self, r):
        """The steps of the input that lift the row's target (an action of CLEAR's class lift on the same target)."""
        if self._by_target is None:
            index = {}
            for st in _dicts(self.clear.get("steps")) if isinstance(self.clear, dict) else []:
                if st.get("action") in CLEAR_LIFT_ACTIONS and isinstance(st.get("target"), str):
                    for name in {st["target"], _safe(st["target"])}:
                        index.setdefault(name, []).append(st)
            self._by_target = index
        found = []
        for t in self.targets_of(r):
            found += self._by_target.get(t, [])
        return found

    def plan_date(self):
        """The plan's own date, or None: the plan has no date where `as_of` is null or no real date. Never CLEAR's."""
        as_of = self.plan.get("as_of")
        return as_of if isinstance(as_of, str) and _date(as_of) is not None else None

    def period_start(self):
        """The day a period counts from: the earlier of the plan's date and the input's, never the input's if later.

        With no plan date it is the input's own date (CLEAR's date is never the plan's date, but it still starts a
        period); None where neither is a real date from 2000 to 2999."""
        mine = self.plan_date()
        theirs = self.clear.get("as_of") if isinstance(self.clear, dict) else (
            self.plan["input"].get("clear_as_of") if isinstance(self.plan.get("input"), dict) else None)
        theirs = theirs if isinstance(theirs, str) and _date(theirs) is not None else None
        if mine is None or theirs is None:
            return mine or theirs
        return min(mine, theirs)

    def unknown_row(self, r):
        """Whether a row's labels cannot be told: no step of the input, a shared ID, or an empty target (design 3.4)."""
        if r.get("target") == "":
            return True
        if not isinstance(self.clear, dict):
            return False
        cs = r.get("clear_step")
        steps = self.clear_all().get(cs) if isinstance(cs, str) else None
        return not steps or self.shared(steps)

    def row_action(self, r):
        """The action of a row: the input's own step where one is given and it is the only one, else the row's."""
        if isinstance(self.clear, dict) and isinstance(r.get("clear_step"), str):
            steps = self.clear_all().get(r["clear_step"])
            if steps and not self.shared(steps) and isinstance(steps[0].get("action"), str):
                return steps[0]["action"]
        return r.get("action")

    def i18(self):
        rows = _dicts(self.plan.get("normalize"))
        as_of = self.plan.get("as_of")
        if as_of is not None and _date(as_of) is None:
            self.add("I18 as_of %s is not a date from 2000 to 2999" % _q(as_of))
        start = self.period_start()
        dated = self.plan_date()
        late = False
        for r in rows:
            sub = r.get("subject")
            if r.get("owner") not in ROLES:
                self.add("I18 the row %s has an owner that is no role" % _q(sub))
            if not _text(r.get("period_why")).strip():
                self.add("I18 the row %s gives no reason for its period" % _q(sub))
            days = r.get("due_in_days")
            if not isinstance(days, int) or isinstance(days, bool) or days < 1:
                self.add("I18 the row %s has due_in_days under 1" % _q(sub))
            else:
                action = self.row_action(r)
                cap = SHORTEST_PERIOD if self.unknown_row(r) or action not in KNOWN_ACTIONS else PERIODS.get(
                    action, PERIOD_DEFAULT)
                if self.raising:
                    cap = max(1, cap // 2)
                if days > cap:
                    self.add("I18 the row %s has a period of %d days, longer than the %d the rules give" % (_q(sub), days, cap))
            due, begun = r.get("due"), r.get("due_start")
            if start is None:
                if due is not None or begun is not None or r.get("overdue") is True:
                    self.add("I18 the row %s has a due date, a period start or is overdue with no date" % _q(sub))
            else:
                if dated is None and r.get("overdue") is not False:
                    self.add("I18 the row %s is not overdue-false although the plan has no date" % _q(sub))
                if begun != start:
                    self.add("I18 the row %s starts its period on %s, not on the earlier of the plan's date and the input's"
                             % (_q(sub), _q(begun)))
                if due is None or not _DATE.match(str(due)):
                    self.add("I18 the row %s has no due date although a start is known" % _q(sub))
                else:
                    if isinstance(begun, str) and isinstance(days, int) and _plus_days(begun, days) != due:
                        self.add("I18 the due date of the row %s is not the start of its period and its period" % _q(sub))
                    if r.get("overdue") != (dated is not None and dated > due):
                        self.add("I18 the row %s says overdue wrongly" % _q(sub))
            if r.get("overdue") is True and late:
                self.add("I18 the overdue row %s comes after a row that is not overdue" % _q(sub))
            if r.get("overdue") is False:
                late = True
            dec = r.get("decision")
            if dec != "decision:normalize:%s" % r.get("subject"):
                self.add("I18 the row %s has the decision %s, not its own decision:normalize" % (_q(sub), _q(dec)))
            elif dec not in self.dec:
                self.add("I18 the row %s names a decision that is not there" % _q(sub))
            elif not self.before(_sid("confirm-in-force", r.get("subject")), dec):
                self.add("I18 confirm-in-force@%s is not before %s" % (_q(r.get("subject")), _q(dec)))
        # a decision's due date is a date or null, and is the date of the row that names it (null for any other)
        owned = {r.get("decision"): r.get("due") for r in rows}
        for d in _dicts(self.plan.get("decisions")):
            due = d.get("due")
            if due is not None and (not isinstance(due, str) or _date(due) is None):
                self.add("I18 the due date of %s is not a date" % _q(d.get("id")))
            elif due != owned.get(d.get("id")):
                self.add("I18 the due date of %s is not the due date of the row that names it" % _q(d.get("id")))
        for s in self.steps:
            if s.get("kind") == "normalize" and s.get("subject") not in self.rows:
                self.add("I18 %s acts on a measure that has no normalize row" % _q(s["id"]))
        if isinstance(self.clear, dict):
            every = self.clear_all()
            for r in rows:
                steps = every.get(r.get("clear_step")) or []
                ok = set()
                for step in steps:
                    if isinstance(step.get("target"), str):
                        ok |= {step["target"], _safe(step["target"])}
                if steps and self.shared(steps):
                    ok.add("")  # the reader blanks a target that two different steps give differently
                if steps and ok and r.get("target") not in ok:
                    self.add("I18 the row %s has the target %s, and the input's step has another"
                             % (_q(r.get("subject")), _q(r.get("target"))))
        if not isinstance(self.clear, dict):
            if rows:
                self.add("I18 the plan has normalize rows and no input was given to check them against")
            return
        temp = self.clear_handover().get("temporary")
        known = self.clear_steps()
        capped = False
        by_clear = {}
        for r in rows:
            if isinstance(r.get("clear_step"), str):
                by_clear.setdefault(r["clear_step"], []).append(r)
        for x in sorted({i for i in _list(temp) if isinstance(i, str)}):
            mine = [r for f in sorted(_forms(x)) for r in by_clear.get(f, [])]
            if not mine and len(rows) >= TEMPORARY_CAP and any(
                    i.get("target") == "temporary" for i in _dicts(self.plan.get("incomplete"))):
                # the reader keeps TEMPORARY_CAP rows and says so: the rest wait for a person
                if not capped:
                    capped = True
                    self.miss("I18", "temporary", "rows", ["hand-over@plan"],
                              "the plan keeps %d rows and the input has more temporary measures" % TEMPORARY_CAP)
            elif len(mine) != 1:
                self.add("I18 the temporary measure %s has %d rows, not one" % (_q(x), len(mine)))
            if x in known and self.shared(self.clear_all().get(x, [])):
                subj = mine[0].get("subject") if mine else ""
                waits = [s["id"] for s in self.steps if s.get("subject") == subj and self.changing(s)]
                self.miss("I18", _text(subj) or x, "clear-step", waits + ["hand-over@plan"],
                          "more than one different step of the input has the ID %s" % _q(x))
            if x not in known:
                subj = mine[0].get("subject") if mine else ""
                waits = [s["id"] for s in self.steps if s.get("subject") == subj and self.changing(s)]
                self.miss("I18", _text(subj) or x, "clear-step", waits + ["hand-over@plan"],
                          "the input has no step %s for the temporary measure" % _q(x))

    # ---- I19
    def i19(self):
        for d in self.decs:
            if not d["id"].startswith("decision:normalize:"):
                continue
            allowed = {"decision:input", _sid("confirm-in-force", d["id"][len("decision:normalize:"):])}
            extra = self.anc(d["id"]) - allowed
            if extra:
                self.add("I19 %s waits for %s, beyond decision:input and its own look" % (_q(d["id"]), _q(sorted(extra)[0])))

    # ---- I20
    def i20(self):
        for d in self.decs:
            if d["id"].startswith("decision:normalize:"):
                if _norm(d.get("default")) not in ("keep", "keepinforce"):
                    self.add("I20 the default of %s is %s, not keep in force" % (_q(d["id"]), _q(d.get("default"))))
                row = self.rows.get(d["id"][len("decision:normalize:"):])
                owner = row.get("owner") if row else None
                if owner in ROLES and d.get("decider") != owner:
                    self.add("I20 the decider of %s is %s, not the owner of its row" % (_q(d["id"]), _q(d.get("decider"))))
                for o in _dicts(d.get("options")):
                    if o.get("answer") not in ANSWERS:
                        self.add("I20 %s has the unknown answer %s" % (_q(d["id"]), _q(o.get("answer"))))
                    if o.get("answer") == "lift" and row and not _list(row.get("candidates")) \
                            and LIFT_NO_COVER not in _text(o.get("means")):
                        self.add("I20 %s offers a lift of a measure no planned measure covers, and does not say that "
                                 "nothing is verified before it" % _q(d["id"]))
        for s in self.steps:
            if s.get("action") != "lift":
                continue
            i, dec = s["id"], "decision:normalize:%s" % s.get("subject")
            if s.get("gate") != "two-person":
                self.add("I20 %s is a lift and not two-person" % _q(i))
            if s.get("action_effect") != "changes":
                self.add("I20 %s is a lift and not labelled changes" % _q(i))
            oi = s.get("only_if")
            if not (isinstance(oi, dict) and oi.get("decision") == dec and _list(oi.get("answers"))
                    and all(a in ("lift", "replace") for a in oi["answers"])):
                self.add("I20 %s does not wait for the answer lift or replace of %s" % (_q(i), _q(dec)))
            if not self.before(dec, i):
                self.add("I20 %s is not after %s" % (_q(dec), _q(i)))

    # ---- I21
    def i21(self):
        total = 0
        lifts = [x["id"] for x in self.steps if x.get("action") == "lift"]
        for m, (kept, left, short) in sorted(self.scope_plan().items()):
            have = self.where_set(m)
            for w in sorted(kept - have):
                self.add("I21 the scope of %s lacks %s, which the hand-over gives it" % (_q(m), _q(w)))
            if not left:
                continue
            total += short
            for w in sorted(have - kept)[:5]:
                self.add("I21 the scope of %s holds %s, which is not among the hosts the reader keeps (the targets of the "
                         "temporary measures, then the first others in order)" % (_q(m), _q(w)))
            steps = [x["id"] for x in self.changing_of(m)]
            waits = set(steps) | set(lifts)
            for i in steps + lifts:
                waits |= self.desc(i)
            rows = [r for r in _dicts(self.plan.get("incomplete")) if r.get("target") == m]
            if rows and not any(r.get("decision") == "decision:unhandled:%s" % m for r in rows):
                self.add("I21 the cut scope of %s is not held behind decision:unhandled:%s" % (_q(m), _q(m)))
            self.miss("I21", m, "scope", sorted(waits | {"hand-over@plan"}),
                      "the scope of %s is past the caps (%d hosts left out)" % (_q(m), left))
        if total:
            self.miss("I21", "scope", "scope", ["hand-over@plan"],
                      "%d hosts are left out by the cap of %d scope entries over all measures" % (total, TOTAL_WHERE_CAP))
        for s in self.steps:
            if s.get("action") != "lift":
                continue
            row = self.rows.get(s.get("subject"))
            if row is None:
                continue
            for m in self.covering(row):
                fin = _sid("verify-rollout", m)
                if not self.before(fin, s["id"]):
                    self.add("I21 %s is not after %s, and %s covers %s"
                             % (_q(s["id"]), _q(fin), _q(m), _q(row.get("target") or row.get("clear_step"))))

    # ---- I22
    def i22(self):
        self.holds()
        rows = _dicts(self.plan.get("normalize"))
        ho = self.clear_handover() if isinstance(self.clear, dict) else None
        temp = _list(ho.get("temporary")) if ho is not None else []
        nolift = ho.get("temporary_with_no_lift") if ho is not None else None
        in_temp = {f for t in temp if isinstance(t, str) for f in _forms(t)}
        lifted = {f for t in temp if isinstance(t, str) and t not in _list(nolift) for f in _forms(t)}
        lifts = {}
        for s in self.steps:
            if s.get("action") == "lift":
                lifts.setdefault(s.get("subject"), []).append(s)
        for r in rows:
            sub = r.get("subject")
            mine = lifts.get(sub, [])
            if len(mine) > 1:
                self.add("I22 the row %s has %d lift steps" % (_q(sub), len(mine)))
            if mine and r.get("clear_lifts") is True:
                self.add("I22 the row %s is lifted by CLEAR and the plan lifts it too" % _q(sub))
            if r.get("clear_lift") is not None and r.get("clear_lifts") is not True:
                self.add("I22 the row %s names a CLEAR lift step and says CLEAR does not lift it" % _q(sub))
            if ho is not None:
                x = r.get("clear_step")
                if isinstance(nolift, list):
                    want = x in lifted
                else:
                    # no list of the measures CLEAR does not lift: a lift step of CLEAR's for the target says it does
                    want = x in in_temp and bool(self.clear_lift_steps(r))
                if r.get("clear_lifts") is not want:
                    self.add("I22 clear_lifts of the row %s is not what the input says (its two lists, or, with no "
                             "temporary_with_no_lift, a lift step of CLEAR's for the target)" % _q(sub))
                lift = r.get("clear_lift")
                if lift is not None:
                    names = self.targets_of(r)
                    got = [g for g in self.clear_all().get(lift, [])
                           if g.get("target") in names or _safe(g.get("target")) in names]
                    if not got:
                        self.add("I22 clear_lift of the row %s is no step of the input with its target" % _q(sub))

    def wait_names(self, verify):
        """The `wait_for` of a CLEAR-lifted row (design 3.3): the final verifications of the covering measures; one
        `scope-unhandled@plan` where any scope was cut; at most WAIT_CAP names, where the verifications do not fit the
        overflow is one name `review-coverage@N` (N the number left out); sorted in plain string order."""
        names = sorted(verify)
        extra = ["scope-unhandled@plan"] if self.cut_decisions() else []
        room = WAIT_CAP - len(extra)
        if len(names) > room:
            names = names[:room - 1] + ["review-coverage@%d" % (len(names) - (room - 1))]
        return sorted(names + extra)

    def holds(self):
        """I22, the lift of CLEAR's: the response is asked to wait for the final verifications that cover its target.

        The targets of a row are its own, and where two different steps share its ID, the targets of all of them; a
        measure with an empty scope covers every target. A row asks too that the covering measures are named."""
        handover = self.plan.get("handover") if isinstance(self.plan.get("handover"), dict) else {}
        entries = _dicts(handover.get("clear"))
        by_step = {}
        for e in entries:
            by_step.setdefault(e.get("clear_step"), []).append(e)
        asked = False
        for r in _dicts(self.plan.get("normalize")):
            cover = self.covering(r)
            if r.get("candidates") != cover:
                self.add("I22 the candidates of the row %s are not the planned measures that cover its target (%s)"
                         % (_q(r.get("subject")), _qs(cover) or "none"))
            want = self.wait_names([_sid("verify-rollout", m) for m in cover]) if r.get("clear_lifts") is True else []
            asked = asked or bool(want)
            if want and HOLD_SENTENCE not in _text(self.dec.get(r.get("decision"), {}).get("question")):
                self.add("I22 the question of %s does not say, in the design's sentence, how long the hold may last"
                         % _q(r.get("decision")))
            mine = by_step.get(r.get("clear_step"), []) if isinstance(r.get("clear_step"), str) else []
            if not mine:
                if want:
                    self.add("I22 the hand-over has no clear entry for the row %s, which CLEAR lifts and measures cover"
                             % _q(r.get("subject")))
                continue
            for e in mine:
                if e.get("clear_lifts") is not r.get("clear_lifts") or e.get("clear_lift") != r.get("clear_lift"):
                    self.add("I22 the clear entry of the row %s does not say what its row says (clear_lifts, clear_lift)"
                             % _q(r.get("subject")))
                if e.get("wait_for") != want:
                    self.add("I22 the clear entry of the row %s does not ask the response to wait for exactly the final "
                             "verifications of the measures that cover its target (%s)"
                             % (_q(r.get("subject")), _qs(want) or "none"))
        asked = asked or any(_list(e.get("wait_for")) for e in entries)
        if asked and STOP_WAIT not in [x for x in _dicts(self.plan.get("stop"))]:
            self.add("I22 the plan asks the response to wait and has no stop condition for a lift before what wait_for "
                     "names is done")

    def scope_plan(self):
        """What the reader keeps of each measure's scope (design 1.3), computed from the input: {M: (kept, left_out)}.

        The scope of a measure is the union of the `where` of all its rows of the hand-over (each host in its own form
        or its `x-` form). Every host that is a target of a normalize row is kept; of the others the first in plain
        string order, up to WHERE_CAP for the measure and, going by ascending mitigation ID, up to what is left of
        TOTAL_WHERE_CAP once every kept target has been counted. `left_out` is the number of hosts not kept."""
        if self._scope is not None:
            return self._scope
        found = {}
        if isinstance(self.clear, dict):
            wanted = {}
            for r in _dicts(self.clear_handover().get("harden")):
                m = _mit(r.get("mitigation"))
                if m is not None and m in self.measures and isinstance(r.get("where"), list):
                    wanted.setdefault(m, set()).update(_safe(w) for w in r["where"] if isinstance(w, str))
            targets = set()
            for r in _dicts(self.plan.get("normalize")):
                targets |= self.targets_of(r)
            budget = max(0, TOTAL_WHERE_CAP - sum(len(w & targets) for w in wanted.values()))
            for m in sorted(wanted):
                keep = wanted[m] & targets
                others = sorted(wanted[m] - targets)
                room = min(max(0, WHERE_CAP - len(keep)), len(others))
                take = min(room, budget)
                budget -= take
                found[m] = (keep | set(others[:take]), len(others) - take, room - take)
        self._scope = found
        return found

    def cut_decisions(self):
        """`decision:unhandled:M` for each measure whose scope was cut, sorted."""
        return sorted("decision:unhandled:%s" % m for m, (_, left, _) in self.scope_plan().items() if left)

    # ---- I23
    def i23(self):
        checks = {}
        for x in self.steps:
            if x.get("action") == "verify-after-lift" and isinstance(x.get("subject"), str):
                checks.setdefault(x["subject"], []).append(x)
        for s in self.steps:
            if s.get("action") != "lift":
                continue
            ver = checks.get(s.get("subject"), []) if isinstance(s.get("subject"), str) else []
            if not ver:
                self.miss("I23", _text(s.get("subject")), _sid("verify-after-lift", s.get("subject")),
                          [s["id"]] + sorted(self.desc(s["id"])),
                          "%s has no verify-after-lift in the plan" % _q(s["id"]))
            elif not any(v["id"] in self.desc(s["id"]) for v in ver):
                self.add("I23 verify-after-lift@%s does not follow %s" % (_q(s.get("subject")), _q(s["id"])))

    # ---- I24
    def i24(self):
        adopts = {}
        for s in self.steps:
            if s.get("action") == "adopt" and isinstance(s.get("subject"), str):
                adopts.setdefault(s["subject"], s)
        for r in _dicts(self.plan.get("normalize")):
            sub = r.get("subject")
            rec = _sid("record-owner", sub)
            if rec in self.step:
                if r.get("decision") not in self.dec or not self.before(r["decision"], rec):
                    self.add("I24 %s is not after the decision of its row" % _q(rec))
            elif sub in adopts:
                # an adoption is recorded; a measure that is not adopted has its owner in its row and needs no record step
                self.miss("I24", _text(sub), rec, ["hand-over@plan"], "%s is not in the plan" % _q(rec))
        for s in adopts.values():
            sub = s.get("subject")
            oi = s.get("only_if")
            dec = "decision:normalize:%s" % sub
            if not (isinstance(oi, dict) and oi.get("decision") == dec and _list(oi.get("answers")) == ["make-permanent"]):
                self.add("I24 %s does not wait for the answer make-permanent, and no other, of %s" % (_q(s["id"]), _q(dec)))
            if not self.before(dec, s["id"]):
                self.add("I24 %s is not after %s" % (_q(s["id"]), _q(dec)))
            if self.before(_sid("record-owner", sub), s["id"]):
                self.add("I24 %s comes after the record of its owner" % _q(s["id"]))
            check = self.step.get(_sid("verify-adopt", sub))
            rec = _sid("record-owner", sub)
            if check is not None:
                if check.get("only_if") != oi:
                    self.add("I24 %s does not wait for the same answer as %s" % (_q(check["id"]), _q(s["id"])))
                if rec in self.step and not self.before(check["id"], rec):
                    self.add("I24 %s is not before %s" % (_q(check["id"]), _q(rec)))
        for s in self.steps:
            if s.get("action") == "verify-adopt" and s.get("subject") not in adopts:
                self.add("I24 %s verifies an adoption that the plan does not have" % _q(s["id"]))

    # ---- I25, I26
    def _clear_rows(self, key):
        h = self.clear_handover()
        return [_mit(r.get("mitigation")) for r in _dicts(h.get(key)) if _usable(r.get("mitigation"))]

    def _unusable_rows(self, key):
        """The names of the hand-over rows with no usable mitigation ID: a position, never the row's own text."""
        rows = self.clear_handover().get(key)
        if not isinstance(rows, list):
            return []
        return ["%s[%d]" % (key, i) for i, r in enumerate(rows)
                if not isinstance(r, dict) or not _usable(r.get("mitigation"))]

    def i25(self):
        listed = {r.get("mitigation") for r in _dicts(self.plan.get("if_confirmed"))}
        suspected = set(self._clear_rows("if_confirmed")) - set(self._clear_rows("harden")) \
            if isinstance(self.clear, dict) else set()
        suspected |= listed
        for s in self.steps:
            if s.get("subject") in suspected:
                self.add("I25 %s acts on %s, which is only suspected" % (_q(s["id"]), _q(s.get("subject"))))
        for m in self.measures:
            if m in suspected:
                self.add("I25 measure %s is planned and is only suspected" % _q(m))
        for m in sorted(set(self._clear_rows("if_confirmed")) - set(self._clear_rows("harden"))):
            if m not in listed:
                self.add("I25 the suspected mitigation %s is not listed under if_confirmed" % _q(m))

    def i26(self):
        planned = set(self.measures)
        np = {r.get("mitigation"): r for r in _dicts(self.plan.get("not_planned"))}
        wanted = self._clear_rows("harden") if isinstance(self.clear, dict) else []
        if isinstance(self.clear, dict):
            for key in ("harden", "if_confirmed"):
                for where in self._unusable_rows(key):
                    self.miss("I26", where, "mitigation", ["hand-over@plan"],
                              "the hand-over row %s has no usable mitigation ID and is left out" % where)
        for m in sorted(set(wanted)):
            if m not in planned and m not in np:
                self.add("I26 the mitigation %s of the hand-over is in neither measures nor not_planned" % _q(m))
        for m in sorted(planned):
            table = _table_row(self.classes, m)
            mine = self.measures[m].get("classes")
            if table is not None and sorted(map(str, _list(mine))) != sorted(map(str, table)):
                self.add("I26 the classes of %s are not those of the classes table" % _q(m))
        for m in sorted(set(planned) | set(np)):
            words = self.class_words(m)
            idle = any(c in ("people", "no-measure") for c in words)
            if m in planned and m in np:
                self.add("I26 %s is both planned and not planned" % _q(m))
            if idle and m in planned:
                self.add("I26 %s is of class people or no-measure and is planned" % _q(m))
            if (idle or m in np) and any(s.get("subject") == m and self.changing(s) for s in self.steps):
                self.add("I26 %s is not planned and has a changing step" % _q(m))
            # no skeleton given: every mitigation is unknown, the cautious reading
            if m not in (self.mitigations if self.mitigations is not None else ()):
                if m in planned:
                    self.add("I26 %s is no mitigation of the skeleton and is planned" % _q(m))
                else:
                    self.miss("I26", m, "mitigation", ["hand-over@plan"],
                              "%s is not a mitigation the plan knows and is not planned" % _q(m))

    # ---- I27
    def i27(self):
        hand = "hand-over@plan"
        if hand not in self.step:
            self.add("I27 there is no hand-over@plan")
            return
        if self.succs[hand]:
            self.add("I27 hand-over@plan has a successor")
        must = [s["id"] for s in self.steps if s.get("action") in ("verify-rollout", "record-measure", "record-owner")]
        must += [d["id"] for d in self.decs if d["id"].startswith("decision:normalize:")]
        for x in must:
            if not self.before(x, hand):
                self.add("I27 hand-over@plan is not after %s" % _q(x))

    # ---- I28
    def i28(self):
        rows = _dicts(self.plan.get("incomplete"))
        hand = "hand-over@plan"
        for r in rows:
            t, dec = r.get("target"), r.get("decision")
            want = "decision:unhandled:%s" % t
            # the reader's own rows name the decision that its lack is about, which is asked in the plan anyway
            readers = ("decision:input", "decision:scope", "decision:normalize:%s" % t)
            if dec not in self.dec or (dec != want and dec not in readers):
                self.add("I28 the incomplete row for %s has no decision %s" % (_q(t), _q(want)))
                continue
            d = self.dec[dec]
            if dec == want and _norm(d.get("default")) != "donotproceed":
                self.add("I28 the default of %s is not do not proceed" % _q(dec))
            if hand in self.step and not self.before(dec, hand):
                self.add("I28 %s is not before hand-over@plan" % _q(dec))
        for m in self.missing:
            row = [r for r in rows if r.get("target") == m.target]
            if not row:
                self.add("I28 the missing %s of %s is not listed under incomplete" % (_q(m.lacks), _q(m.target)))
                continue
            named = any(r.get("lacks") == m.lacks or _text(r.get("lacks")).startswith(m.lacks + ":")
                        or m.lacks in _list(r.get("also")) for r in row)
            if not named:
                self.add("I28 the missing %s of %s is named neither in lacks nor in also of its incomplete row"
                         % (_q(m.lacks), _q(m.target)))
            dec = row[0].get("decision")
            for w in m.waits:
                if w in self.nodes and dec in self.nodes and not self.before(dec, w):
                    self.add("I28 %s is not before %s, which waits" % (_q(dec), _q(w)))

    # ---- I29
    def i29(self):
        plan = self.plan
        ms = _dicts(plan.get("measures"))
        if ms:
            words = [m.get("status") for m in ms]
            lowest = min(words, key=lambda w: STATUSES.index(w) if w in STATUSES else -1)
            weakest = _dicts([plan.get("standing")])
            weakest = weakest[0].get("weakest") if weakest else None
            if weakest != lowest:
                self.add("I29 standing.weakest %s is not the weakest status of the measures" % _q(weakest))
            counts = {}
            for w in words:
                counts[w] = counts.get(w, 0) + 1
            if weakest is not None and isinstance(plan.get("standing"), dict) \
                    and plan["standing"].get("counts") != counts:
                self.add("I29 standing.counts is not the count of the measures' statuses")
        if not isinstance(self.clear, dict):
            inp = plan.get("input") if isinstance(plan.get("input"), dict) else {}
            if inp.get("clear_plan_sha256") is not None:
                self.add("I29 the plan names an input and none was given to the linter; its source cannot be checked")
        own = plan.get("rules_sha256")
        if not (isinstance(own, str) and _HEX64.fullmatch(own)):
            self.add("I29 rules_sha256 is not 64 lower-case hex digits")
        elif isinstance(self.rules_sha256, str) and own != self.rules_sha256:
            self.add("I29 rules_sha256 is not the hash of the rules the library holds (the one a review of the rules names)")
        if plan.get("as_of") is None and not any(d.get("what") == "no-date" for d in _dicts(plan.get("defaults"))):
            self.add("I29 the plan has no date and does not list the default no-date")
        if isinstance(self.clear, dict):
            inp = plan.get("input") if isinstance(plan.get("input"), dict) else {}
            if inp.get("as_of") != plan.get("as_of"):
                self.add("I29 input.as_of is not the date of the plan")
            theirs = self.clear.get("as_of")
            if inp.get("clear_as_of") != (theirs if isinstance(theirs, str) and _date(theirs) is not None else None):
                self.add("I29 input.clear_as_of is not the input's own date (null where it is no date from 2000 to 2999)")
            if not _hashable(self.clear):
                # the input cannot be hashed: its hash is not verified, and the plan says exactly that
                if inp.get("clear_plan_sha256") is not None or inp.get("clear_plan_hash_ok") is not False:
                    self.add("I29 the input cannot be hashed; the plan must hold no hash of it and say it is not verified")
            else:
                got = _hashes(self.clear)
                if inp.get("clear_plan_sha256") not in got:
                    self.add("I29 input.clear_plan_sha256 is not the hash of the input given")
                own = self.clear.get("sha256")
                if inp.get("clear_plan_hash_ok") is not (isinstance(own, str) and own in got):
                    self.add("I29 input.clear_plan_hash_ok is not what the input's own hash says")

    # ---- I30
    def i30(self):
        for path, key, text in _strings(self.plan):
            if key is not None and key.endswith("sha256"):
                continue
            if _has_hidden(text):
                self.add("I30 %s holds a control or format character" % _where(path))
            classes = REFUSED_IN_HOW if key == "how" else REFUSED
            hit = _danger(text, classes)
            if hit is None and key in ("do", "title", "question"):
                hit = _danger(text, ("command-shape",))
            if hit is not None:
                self.add("I30 %s holds the refused class %s" % (_where(path), _q(hit)))

    # ---- I33
    def i33(self):
        """The hand-back to CLEAR (design 3.3): present exactly where some `clear[]` row asks for a hold, minimal, and
        naming CLEAR's plan by hash and nothing else; the input of record carries no hand-back of its own."""
        handover = self.plan.get("handover") if isinstance(self.plan.get("handover"), dict) else {}
        held = sorted({e.get("clear_step") for e in _dicts(handover.get("clear")) if _list(e.get("wait_for"))
                       and isinstance(e.get("clear_step"), str)})
        back = handover.get("hardening_handback")
        if not held:
            if back is not None:
                self.add("I33 the plan has a hand-back to CLEAR and no row asks CLEAR to hold anything")
        elif not isinstance(back, dict):
            self.add("I33 a row asks CLEAR to hold its lift and the plan has no hardening_handback")
        else:
            inp = self.plan.get("input") if isinstance(self.plan.get("input"), dict) else {}
            if back.get("clear_plan_sha256") != inp.get("clear_plan_sha256"):
                self.add("I33 the hand-back names a hash of CLEAR's plan that is not input.clear_plan_sha256")
            if back.get("rows") != held:
                self.add("I33 the rows of the hand-back are not exactly the clear_step of the rows with a wait_for")
            if back.get("clear_must") != CLEAR_MUST:
                self.add("I33 the hand-back does not say what CLEAR must hold in the design's words")
            if back.get("executor_carries") != EXECUTOR_CARRIES:
                self.add("I33 the hand-back does not say what the executor carries in the design's words")
        if isinstance(self.clear, dict) and "hardening" in self.clear:
            self.add("I33 the input already carries a hardening block: it was made with a hand-back and is not the "
                     "plan of record; give the plan it was made from (hashes run one way: its hand-back, this plan, "
                     "then this input)")

    # ---- I32
    def i32(self):
        """No status above `drafted` rests on an unauthenticated record (design 8).

        A review is a claim written in a file: nothing in the plan or in the data authenticates who wrote it. The
        caller names (in `authenticated`) the subjects, `rules` or a mitigation ID, whose review it has authenticated;
        in this slice there are none, so a plan that says `reviewed` or `tested` of anything is refused."""
        claims = []
        for m in _dicts(self.plan.get("measures")):
            claims.append((m.get("mitigation"), m.get("status")))
        for s in self.steps:
            if s.get("kind") == "halt":
                claims.append((s.get("subject"), s.get("status")))
        standing = self.plan.get("standing") if isinstance(self.plan.get("standing"), dict) else {}
        claims.append(("rules", standing.get("rules")))
        claims.append(("rules", standing.get("weakest")))
        seen = set()
        for subject, word in claims:
            if word in CHECKED and subject not in self.authenticated and (subject, word) not in seen:
                seen.add((subject, word))
                self.add("I32 %s is said to be %s and no authenticated record of a person's review is given for it"
                         % (_q(subject), _q(word)))

    # ---- I31
    def pack_fields(self):
        """`how`, `window` and `approver_holder` are fields of a private pack alone (design 7): a plan with no `context`
        block holds none of them, whatever it was made from."""
        if "context" in self.plan:
            return
        for s in self.steps:
            for key in ("how", "window", "approver_holder"):
                if s.get(key) is not None:
                    self.add("I31 %s of %s is text of a private pack and the plan has no context block"
                             % (_q(key), _q(s["id"])))

    def i31(self):
        self.pack_fields()
        old = self.plain
        if not isinstance(old, dict):
            # without the plain plan nothing can be compared: a plan made from an input must come with the plan made
            # without a pack (a plan with no pack is its own plain plan), and a plan with a pack must always have one
            if isinstance(self.clear, dict) or "context" in self.plan:
                self.add("I31 no plain plan was given to compare with, so the plan cannot be shown to hold nothing back")
            return
        found = []
        _deep(old, self.plan, (), found)
        packed = isinstance(self.plan.get("context"), dict)
        shortened = self.shortened_rows(old, found) if packed else {}
        free = self.pack_free(old, found, shortened) if packed else set()
        if packed and not _real_pack(self.plan["context"]):
            free = {("context",)} & free
        for path, kind in found:
            if path == ("sha256",) or path in free:
                continue
            self.add("I31 %s is not the plain plan's (%s), and a plan may differ from it only where design 7 says a "
                     "pack adds" % (_where(path), kind))
        if packed:
            self.context_accounts(old, shortened)

    def shortened_rows(self, old, found):
        """{index: days}: the rows of normalize[] whose period is shorter than the plain plan's, as the pack's `days`
        does it (a whole number of days from 1, less than the plain period)."""
        rows, was = _list(self.plan.get("normalize")), _list(old.get("normalize"))
        out = {}
        for path, _ in found:
            if len(path) == 3 and path[0] == "normalize" and path[2] == "due_in_days" and path[1] < min(len(rows),
                                                                                                    len(was)):
                n, o = rows[path[1]], was[path[1]]
                nd, od = _dig(n, "due_in_days"), _dig(o, "due_in_days")
                if _is_int(nd) and _is_int(od) and 1 <= nd < od:
                    out[path[1]] = nd
        return out

    def pack_free(self, old, found, shortened):
        """The paths of the differences that a pack may make (design 7), each one checked for what it must be."""
        free = set()
        steps, rows = self.plan.get("steps"), _list(self.plan.get("normalize"))
        for path, kind in found:
            top = path[0] if path else None
            if path == ("context",):
                free.add(path)
            elif top == "steps" and len(path) == 3 and path[2] in ("how", "window", "approver_holder"):
                s = _list(steps)[path[1]] if isinstance(steps, list) and path[1] < len(steps) else {}
                if isinstance(s, dict) and isinstance(s.get(path[2]), str) and s[path[2]].strip() \
                        and _dig(old, *path) is None:
                    free.add(path)
            elif top == "steps" and len(path) == 3 and path[2] in ("gate", "second") and self.flagged(old, path):
                free.add(path)
            elif top in ("steps", "measures", "normalize") and len(path) == 4 and isinstance(path[3], int) \
                    and (top, path[2]) in (("steps", "classes"), ("steps", "because"), ("measures", "classes"),
                                           ("normalize", "labels_defaulted")) and kind == "added":
                if isinstance(_dig(self.plan, top, path[1], path[2], path[3]), str):
                    free.add(path)
            elif top == "normalize" and len(path) == 3 and path[1] in shortened \
                    and path[2] in ("due_in_days", "due", "period_why", "overdue"):
                free.add(path)
            elif top == "decisions" and len(path) == 3 and path[2] == "due" and path[1] < len(_list(self.plan.get(
                    "decisions"))):
                d = _list(self.plan.get("decisions"))[path[1]]
                rows_shortened = [rows[i] for i in shortened if i < len(rows)]
                if isinstance(d, dict) and any(r.get("decision") == d.get("id") for r in rows_shortened):
                    free.add(path)
        return free

    def flagged(self, old, path):
        """A step that carries a pack's `how` the screen flagged takes two people (design 7): its gate rises to
        `two-person` and its second person is added where the plain plan has none."""
        steps = _list(self.plan.get("steps"))
        s = steps[path[1]] if path[1] < len(steps) and isinstance(steps[path[1]], dict) else {}
        was = _dig(old, *path)
        used = _list(_dig(self.plan, "context", "used"))
        if s.get("action") not in CHANGING or not isinstance(s.get("how"), str) or not any(
                isinstance(u, str) and u.startswith("how of %s (flagged by the screen" % s.get("subject")) for u in used):
            return False
        if path[2] == "gate":
            return s.get("gate") == "two-person" and _GATE_RANK.get(was, 9) < 2
        return was is None and s.get("second") in ROLES

    def context_accounts(self, old, shortened):
        """R2: a `context` block holds only what a pack that the plan can name accounts for (design 7). The folder is
        not seen, so the text of a pack is never verified, but nothing is free of a line that says it was used."""
        block = self.plan["context"]
        used = block.get("used") if isinstance(block.get("used"), list) else []
        real = _real_pack(block)
        if block.get("pack_sha256") is not None and not real:
            self.add("I31 context.pack_sha256 is neither null nor 64 lower-case hex digits")
        if not real and (used or any(s.get(k) is not None for s in self.steps
                                     for k in ("how", "window", "approver_holder")) or shortened):
            # a block with no pack behind it (a folder that held nothing usable) is the plain plan with a note
            self.add("I31 context.pack_sha256 is not 64 lower-case hex digits, and the plan holds what a pack adds")
        if block.get("fit") not in ("generic", "partly-fitted", "fitted"):
            self.add("I31 context.fit is not generic, partly-fitted or fitted")
        seen = {"how": {}, "window": {}, "approver_holder": {}}
        for s in self.steps:
            for key in ("how", "window", "approver_holder"):
                if s.get(key) is None:
                    continue
                if key == "approver_holder":
                    who, line = s.get("approver"), "holder of %s" % s.get("approver")
                else:
                    who, line = s.get("subject"), "%s of %s" % (key, s.get("subject"))
                    if s.get("action") not in CHANGING or not _MIT.match(str(s.get("subject"))):
                        self.add("I31 %s of %s is on a step that is not a measure's pilot or rollout" % (key, _q(s["id"])))
                if not any(isinstance(u, str) and (u == line or u.startswith(line + " (")) for u in used):
                    self.add("I31 %s of %s has no line %s in context.used" % (key, _q(s["id"]), _q(line)))
                if seen[key].setdefault(who, s.get(key)) != s.get(key):
                    self.add("I31 %s of %s is not the text the other steps of %s carry" % (key, _q(s["id"]), _q(who)))
        if shortened:
            days = set(shortened.values())
            line = "%d period(s) shortened to %d days" % (len(shortened), min(days))
            if len(days) != 1 or line not in used:
                self.add("I31 the periods are shortened, and context.used has no line %s for them" % _q(line))
            rows, was = _list(self.plan.get("normalize")), _list(old.get("normalize"))
            for i, days in shortened.items():
                want = "%d days: shortened by the private context; was %s" % (days, was[i].get("period_why"))
                if rows[i].get("period_why") != want:
                    self.add("I31 the period_why of the row %s is not the design's line for a shortened period"
                             % _q(rows[i].get("subject")))


_CHECKS = (_Lint.i01, _Lint.i02, _Lint.i03, _Lint.i04, _Lint.i05, _Lint.i06, _Lint.i07, _Lint.i08, _Lint.i09, _Lint.i10, _Lint.i11, _Lint.i12, _Lint.i13, _Lint.i14, _Lint.i15, _Lint.i16, _Lint.i17, _Lint.i18, _Lint.i19, _Lint.i20, _Lint.i21, _Lint.i22, _Lint.i23, _Lint.i24, _Lint.i25, _Lint.i26, _Lint.i27, _Lint.i28, _Lint.i29, _Lint.i30, _Lint.i31, _Lint.i32, _Lint.i33)


def problems(plan, clear_plan=None, mitigations=None, classes=None, plain=None, statuses=None, authenticated=None,
             rules_sha256=None):
    """Every fault of a plan, one line each, each starting with its invariant's number ("I05 ...").

    `clear_plan` is the parsed input, `mitigations` the set of IDs of the skeleton, `classes` the parsed classes table,
    `plain` the plan made without a pack, `statuses` the library's status word of each mitigation, `authenticated` the subjects (`rules` or a mitigation ID) whose
    review the caller has authenticated (none by default: I32), `rules_sha256` the hash of the rules the library holds
    (I29). A fault that cannot be checked at all is itself a line: nothing is assumed.
    """
    if not isinstance(plan, dict):
        return ["I01 the plan is not an object"]
    out = []
    lint = _Lint(plan, clear_plan, mitigations, classes, plain, out, statuses, authenticated, rules_sha256)
    for check in _CHECKS:
        try:
            check(lint)
        except Exception as fault:  # a shape nobody expected is a fault, not a crash
            out.append("%s could not be checked (%s)" % (_q(check.__name__.upper()), _q(type(fault).__name__)))
    return out
