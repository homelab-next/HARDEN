"""The planner: from the hand-over of the response plan to a `harden-plan/1` (design 3 and 4).

A pure function: the same input gives the same bytes in any process. No clock, no environment, no file, no randomness;
a date is the one that was given. The order of the steps is the order rules of the rules folder applied by code, and
the plan is then checked by the linter before anything is served (serve.py). Nothing here takes an action.

Normalize (a row, a look, a decision and what follows for each temporary measure of the response) is the first half;
Halt (a change lifecycle for each mitigation the hand-over names) is the second.
"""

import re

from . import __version__, contract, gates, intake, status
from .graph import Graph
from .model import ALONE, KEEP, STATUSES, STOP
from .text import one_line, safe_subject

SCHEMA = "harden-plan/1"
LIBRARY = "harden"
INPUT_KEYS = ("clear_plan_sha256", "clear_plan_hash_ok", "clear_version", "record_id", "record_sha256",
              "record_confirmed", "attack_version", "severity", "return_to_hunt", "clear_incomplete", "as_of",
              "clear_as_of")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
HANDOVER = "hand-over@plan"
SECOND = "incident-lead"
OTHER_SECOND = "system-owner"          # where the approver is the incident lead: two people are two roles


def second_of(approver):
    """The second person of a two-person gate: the incident lead, and never the approver."""
    return OTHER_SECOND if approver == SECOND else SECOND
NOTHING = "Nothing: nothing is changed."
UNDO = "Nothing to undo: nothing is changed."
CAP = 300
WAIT_CAP = 20
# why a mitigation of class `no-measure` is listed and not planned: what the classes table says (a model's draft until a
# person has read it), never that MITRE says so, and for M1055 what MITRE says of it
NO_MEASURE = {
    "M1055": "MITRE's 'Do Not Mitigate': direct mitigation may add risk or instability, and MITRE points to detection, "
             "monitoring or response instead; the classes table (a model's draft) says this plan makes no change",
    "M1056": "MITRE's 'Pre-compromise' covers the adversary's reconnaissance before any compromise; the classes table "
             "(a model's draft) says this plan makes no change for it",
    None: "the classes table (a model's draft until a person has read it) says there is no measure to take on the "
          "defender's own systems"}
NO_COVER = "The temporary measure is lifted; no measure of this plan covers its target; nothing is verified before it."
CLEAR_MUST = ("CLEAR holds the lift of each listed step until every name in its wait_for is recorded done; a name it cannot "
              "read, or a list it cannot hold whole, still holds the lift")
EXECUTOR_CARRIES = ("The executor shows the incident lead, before the hold decision is answered, which names of wait_for are "
                    "recorded done in HARDEN's ledger; the plan carries no answer and no state")
# a decision: its kind of step, its phase, and the steps that inform it
DECISION = {"input": ("coordinate", "coordinate"), "scope": ("coordinate", "coordinate"),
            "content": ("halt", "prepare"), "irreversible": ("halt", "prepare"), "rollout": ("halt", "rollout"),
            "normalize": ("normalize", "normalize"), "unhandled": ("coordinate", "coordinate")}
ANSWERS = {"proceed": "The step or steps after it may be taken, by the gate each of them has.",
           STOP: "Nothing after it is taken."}
MEANS = {"make-permanent": "The temporary measure becomes a permanent one with an owner.",
         "replace": "A measure of this plan takes over, and then the temporary measure is lifted.",
         "lift": "The temporary measure is lifted after the measures that cover its target are verified.",
         "keep": "The temporary measure stays in force, with its owner and a new date to decide again.",
         "lifted-by-clear": "The response plan lifts it, by the step it names, and this plan does not."}
QUESTIONS = {
    "input": "Is this the response plan to harden from, whole and unaltered, and is its record confirmed?",
    "scope": "Is the response settled where the measures apply, so that nothing the attacker may still hold is hardened?",
    "content": "What exactly is done for this measure? Its content is below the minimum status, so say what is changed.",
    "irreversible": "This change cannot be undone as far as is known. May it go ahead, and who carries that?",
    "rollout": "Did the pilot hold, and may the rest of what the measure covers be changed?",
    "normalize": "Who owns this temporary measure, and what becomes of it: made permanent, replaced, lifted or kept?",
    "unhandled": "Something the plan needs is missing. Say what is to be done about it, or do not proceed.",
}
STOP_WHEN = (
    ("a verification fails", "the step after it and everything that waits for it",
     "do not go on; return the change by its rollback, and make the plan again once it is understood"),
    ("a step breaks more than its breaks said", "the measure and everything that waits for it",
     "return the change by its rollback and ask the approver of the measure"),
    ("the lock-out check fails", "the pilot of the measure and every measure whose scope overlaps it",
     "do not change anything on that path until emergency access is shown to work by another"),
    ("attacker activity is seen again", "every step that changes anything",
     "go back to the response; this plan is made again when the response says the scope is settled"),
    ("a new response plan exists for the record", "every step not yet taken",
     "make this plan again; the step IDs are stable, so a comparison shows what moved"),
)
WAIT_STOP = ("the response plan lifts a measure before what wait_for names is done", "that lift",
             "go back to the response")


def day_number(text):
    """A calendar date from YYYY-MM-DD as a day number (no clock is read, and no date library is used), or None."""
    if not (isinstance(text, str) and DATE.fullmatch(text)):
        return None
    year, month, day = int(text[:4]), int(text[5:7]), int(text[8:])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    last = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1] if 1 <= month <= 12 else 0
    if not 2000 <= year <= 2999 or not 1 <= day <= last:
        return None
    year -= month <= 2                                   # days since 0000-03-01
    era, in_era = divmod(year, 400)
    in_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    return era * 146097 + in_era * 365 + in_era // 4 - in_era // 100 + in_year


def _text(days):
    """The YYYY-MM-DD of a day number made by `day_number`."""
    era, in_era = divmod(days, 146097)
    year_of_era = (in_era - in_era // 1460 + in_era // 36524 - in_era // 146096) // 365
    in_year = in_era - (365 * year_of_era + year_of_era // 4 - year_of_era // 100)
    shifted = (5 * in_year + 2) // 153
    day = in_year - (153 * shifted + 2) // 5 + 1
    month = shifted + (3 if shifted < 10 else -9)
    year = year_of_era + era * 400 + (month <= 2)
    return f"{year:04d}-{month:02d}-{day:02d}"


def seal(document):
    """The document with its own hash: the hash of the canonical document without `sha256`."""
    body = {k: v for k, v in document.items() if k != "sha256"}
    return {**body, "sha256": contract.sha256(body)}


def line(text, cap=CAP):
    return one_line(text, cap)[0]


class _Nodes:
    """The steps and the edges of a plan under construction."""

    def __init__(self, rules, severity):
        self.rules, self.severity = rules, severity
        self.steps, self.edges, self.why = {}, [], {r["id"]: r["why"] for r in rules.order}
        self.decided = {}

    def every(self):
        """Every node: the steps and the decisions."""
        return sorted(set(self.steps) | set(self.decided))

    def rule(self, a, b, rule):
        self.edges.append((a, b, rule))

    def step(self, name, subject, *, who, status_word, title=None, lockout=False, lift=False, defaulted=False,
             withheld=False, effect=None, reversible=None, only_if=None, classes=None, text=None):
        """One step of an action of the rules folder, on a subject. The labels are the action's own unless given."""
        act = self.rules.actions[name]
        effect, reversible = effect or act.effect, reversible or act.reversible
        gate = gates.of(effect, reversible, lockout=lockout and effect != "read-only", lift=lift,
                        severity=self.severity, defaulted=defaulted, withheld=withheld)
        number = f"{name}@{subject}"
        self.steps[number] = {
            "id": number, "action": name, "subject": subject, "kind": act.kind, "phase": act.phase, "wave": 0,
            "action_effect": effect, "reversible": reversible, "gate": gate, "approver": who,
            "second": second_of(who) if gate == "two-person" else None, "after": [], "only_if": only_if,
            "title": line(title or act.title), "do": act.do, "how": None, "breaks": act.breaks,
            "rollback": act.rollback, "verify": {"text": act.verify, "assess": None}, "because": [],
            "status": status_word, "classes": list(classes if classes is not None else act.classes)}
        return number

    def decision(self, kind, subject, decider, *, default=STOP, informed_by=(), options=None, question=None, due=None):
        """A decision as a step that changes nothing, with what a person is asked and what each answer opens."""
        number = f"decision:{kind}" + (f":{subject}" if subject else "")
        self.decided[number] = {"id": number, "question": question or QUESTIONS[kind], "decider": decider,
                                "options": options, "informed_by": sorted(informed_by), "default": default,
                                "blocks": [], "due": due}
        return number


def status_of(library, mitigation):
    measure = library.measure(mitigation)
    return status.weakest(status.words_of(measure, library.records(mitigation))), measure


def _irreversible(measure, word):
    """Whether a measure is planned as one that cannot be undone. An unknown is `no` (H09): a measure below `drafted`
    has no written reversibility, and a written one that does not say `yes` or `partly` for every platform is one that
    cannot be undone on some."""
    if STATUSES.index(word) < STATUSES.index("drafted"):
        return True
    found = (measure.served or {}).get("platform")
    return not (isinstance(found, dict) and found and all(
        isinstance(p, dict) and p.get("reversible") in ("yes", "partly") for p in found.values()))


def build(handover, library, rules, *, as_of=None, min_status="drafted", mitigations=()):
    """A `harden-plan/1` without a pack. Raises ValueError for a minimum status that is not a status word."""
    if min_status not in STATUSES:
        raise ValueError(f"unknown status {str(min_status)[:30]!r}; valid: {', '.join(STATUSES)}")
    info = handover.input
    severity = info["severity"]
    today = day_number(as_of)
    clear = day_number(info.get("clear_as_of"))
    # a period starts on the earlier of the two dates: the response plan's date is the latest the measure can have been
    # applied, and a response plan dated after this plan never lengthens a period. With no plan date it starts on the
    # response plan's date, and nothing is overdue.
    start = clear if today is None else today if clear is None else min(clear, today)
    nodes = _Nodes(rules, severity)
    defaults = {d["what"]: dict(d) for d in handover.defaults}
    incomplete = {(r["target"], r["decision"], r["lacks"]) for r in handover.incomplete}
    given = "no-input" not in defaults

    # which mitigations are planned, which are only listed
    wanted = {r["mitigation"]: r for r in handover.harden}
    not_planned = {r["mitigation"]: dict(r) for r in handover.not_planned}
    suspected = {r["mitigation"] for r in handover.if_confirmed}
    named = sorted({intake.mitigation_id(m) or safe_subject(m) for m in mitigations})
    for number in sorted(set(named) - set(wanted)):
        if number in suspected:
            defaults["suspected-flag"] = {
                "what": "suspected-flag", "used": "a mitigation named by hand that the response plan names only as suspected is listed, not planned",
                "why": "a mitigation of a technique only suspected is never planned (H20)",
                "closes": "the technique confirmed in the response plan"}
        elif number in library.ids():
            measure = library.measure(number)
            wanted[number] = {"mitigation": number, "name": measure.name, "where": [], "weakness": "", "findings": [],
                              "techniques": sorted({t["id"] for t in measure.techniques})}
        else:
            not_planned[number] = {"mitigation": number, "why": "the skeleton has no such ID", "nearest": library.nearest(number)}
            incomplete.add((number, f"decision:unhandled:{number}", "the ID is not in the skeleton"))
    planned, measures = {}, {}
    for number, row in sorted(wanted.items()):
        classes, approver = rules.classes(number)
        if set(classes) & set(ALONE):
            why = (NO_MEASURE.get(number, NO_MEASURE[None]) if "no-measure" in classes
                   else "training and conduct are not a change this plan makes")
            not_planned[number] = {"mitigation": number, "why": why, "nearest": []}
            continue
        word, measure = status_of(library, number)
        planned[number] = {"row": row, "classes": classes, "approver": approver, "status": word, "measure": measure,
                           "lockout": rules.lockout_capable(number), "irreversible": _irreversible(measure, word),
                           "below": STATUSES.index(word) < STATUSES.index(min_status)}
    rows = handover.temporary
    anything = bool(planned or rows)

    # the decisions of the whole plan
    asked = given or bool(planned) or bool(incomplete)
    root = scope = None
    if asked:
        root = nodes.decision("input", None, "incident-lead", question=_input_question(info, given))
    if anything:
        scope = nodes.decision("scope", None, "incident-lead", question=_scope_question(info))
        nodes.rule(root, scope, "H01")

    # Normalize
    cut = sorted(set(handover.cut))
    scopes = {n: set(f["row"]["where"]) for n, f in planned.items()}
    normalize, waits = [], {}
    for row in rows:
        made, waits[row["subject"]] = _normalize(nodes, rules, row, planned, scopes, cut, root, scope, severity, start, today)
        normalize.append(made)
    normalize.sort(key=lambda r: (not r["overdue"], r["subject"]))

    # Halt
    for number, found in planned.items():
        found["steps"] = _lifecycle(nodes, number, found, root, scope, severity)
    _serialise(nodes, planned)
    for made in normalize:                             # H16: a lift waits for every measure that covers its target
        lift = f"lift@{made['subject']}"
        if lift in nodes.steps:
            for number in made["candidates"]:
                nodes.rule(f"verify-rollout@{number}", lift, "H16")
            for number in cut:                         # a host left out is not known: no verification holds its lift
                nodes.rule(f"decision:unhandled:{number}", lift, "H21")

    # the incomplete rows and the decisions that stand for them
    final_id = HANDOVER
    listed = []
    for target, decision, lacks in sorted(incomplete):
        stands = decision if decision == "decision:scope" and scope else _unhandled(nodes, target, root)
        listed.append({"target": target, "decision": stands, "lacks": lacks, "also": []})
        if stands == "decision:scope":
            nodes.rule(stands, final_id, "H21")
            continue
        for later in (f"adopt@{target}", f"lift@{target}", f"apply-pilot@{target}"):   # what waits on what was not understood
            if later in nodes.steps:
                nodes.rule(f"decision:unhandled:{target}", later, "H21")
        nodes.rule(stands, final_id, "H21")
    listed = sorted({(r["target"], r["decision"], r["lacks"]): r for r in listed}.values(),
                    key=lambda r: (r["target"], r["lacks"]))

    final = nodes.step("hand-over", "plan", who="incident-lead", status_word="skeleton")
    assert final == HANDOVER
    sources = {a for a, _, _ in nodes.edges}                    # edges are indexed by their source, never scanned again
    leaves = sorted(n for n in nodes.every() if n != final and n not in sources)
    for leaf in leaves:
        nodes.rule(leaf, final, "H22")

    if normalize:
        if start is not None:
            used = ("the earlier of the date of the response plan and the date of this plan" if today is not None and clear is not None
                    else "the date of the response plan, as this plan has no date" if today is None
                    else "the date of this plan, as the response plan has no date")
            defaults["due-start"] = {"what": "due-start", "used": f"the period counts from {used}",
                                     "why": "the response plan states no start for a temporary measure",
                                     "closes": "the start of each temporary measure, from the executor's record"}
        if clear is None and today is not None:
            defaults["no-clear-date"] = {"what": "no-clear-date", "used": "the period counts from the date of this plan",
                                         "why": "the response plan has no date that is a real date", "closes": "as_of in the response plan"}

    document = {
        "schema": SCHEMA, "library": LIBRARY, "version": __version__, "as_of": _text(today) if today is not None else None,
        "min_status": min_status,
        "input": {**{k: info.get(k) for k in INPUT_KEYS}, "as_of": _text(today) if today is not None else None,
                  "clear_as_of": _text(clear) if clear is not None else None},
        "content_sha256": library.content_sha256, "rules_sha256": rules.sha256, "attack_version": library.attack_version,
        "standing": _standing(library, planned),
        "defaults": [defaults[k] for k in sorted(defaults)], "incomplete": listed, "normalize": normalize,
        "measures": [_measure_row(library, number, found) for number, found in sorted(planned.items())],
        "if_confirmed": [{k: r[k] for k in ("mitigation", "name", "techniques", "where", "weakness")}
                         for r in handover.if_confirmed if r["mitigation"] not in wanted],
        "not_planned": [not_planned[k] for k in sorted(not_planned)],
        "stop": [{"when": a, "halts": b, "then": c} for a, b, c in STOP_WHEN] + (
            [{"when": WAIT_STOP[0], "halts": WAIT_STOP[1], "then": WAIT_STOP[2]}] if any(waits.values()) else []),
        "handover": _handover(planned, normalize, waits, info.get("clear_plan_sha256")),
    }
    document.update(layout(nodes))
    return seal(document)


def _input_question(info, given):
    text = QUESTIONS["input"]
    if not given:
        return "There is no response plan to read: only the measures named by hand are planned. Is that what is wanted?"
    if not info.get("clear_plan_hash_ok"):
        text += " The hash of the response plan could not be checked."
    if not info.get("record_confirmed"):
        text += " Its record has not been confirmed: confirm that too."
    return line(text, 400)


def _scope_question(info):
    text = QUESTIONS["scope"]
    if info.get("return_to_hunt"):
        text += " The response plan says the hunt is not finished."
    if info.get("clear_incomplete"):
        text += f" The response plan has {int(info['clear_incomplete'])} part(s) not finished."
    return line(text, 400)


def _unhandled(nodes, target, root):
    """The decision `decision:unhandled:<target>`: a person says what to do about what is missing."""
    number = f"decision:unhandled:{target}"
    if number not in nodes.decided:
        nodes.decision("unhandled", target, "incident-lead")
        if root is not None:
            nodes.rule(root, number, "H21")
    return number


# Normalize

def _wait_for(candidates, cut):
    """The names a CLEAR-lifted row waits for (design 3.3): verbs at targets, at most WAIT_CAP, in plain string order.
    A scope that was cut is one name for every host left out; verifications that do not fit are one name that counts the
    rest, so a hold too big holds harder and is never dropped."""
    verify = sorted(f"verify-rollout@{n}" for n in candidates)
    room = WAIT_CAP - (1 if cut else 0)
    names = verify if len(verify) <= room else verify[:room - 1] + [f"review-coverage@{len(verify) - (room - 1)}"]
    return sorted(set(names + (["scope-unhandled@plan"] if cut else [])))


QUESTION_CAP = 600
HOLD_SENTENCE = "The hold may last as long as the rollouts it waits for take."


def normalize_question(candidates, wait_for, lifts, named=True):
    """The question of `decision:normalize:X` (design 3.3). Where `wait_for` is not empty it ends with HOLD_SENTENCE.
    A question over QUESTION_CAP characters is shortened by its lists of names, never in the middle of a name: the
    list of covering measures first, then the list of names to wait for, each cut after a whole name and ended by an
    ellipsis. The sentence is never cut."""
    def made(covering, waiting):
        text = QUESTIONS["normalize"]
        text += (" Measures of this plan that cover its target: " + ", ".join(covering) + "."
                 if candidates else " No measure of this plan replaces it.")
        if lifts:
            step = "its lift (named in clear_lift)" if named else "its lift (the lift step of CLEAR)"
            text += (f" The response plan lifts it: ask the response plan to hold {step} until " + ", ".join(waiting)
                     + " are done. " + HOLD_SENTENCE if wait_for else " The response plan lifts it.")
        return text

    covering, waiting = list(candidates), list(wait_for)
    for kept in range(len(covering), -1, -1):
        covering = [*candidates[:kept], "…"] if kept < len(candidates) else list(candidates)
        if len(made(covering, waiting)) <= QUESTION_CAP:
            return made(covering, waiting)
    for kept in range(len(wait_for), -1, -1):
        waiting = [*wait_for[:kept], "…"] if kept < len(wait_for) else list(wait_for)
        if len(made(covering, waiting)) <= QUESTION_CAP:
            break
    return made(covering, waiting)


def _normalize(nodes, rules, row, planned, scopes, cut, root, scope, severity, start, today):
    """(the normalize row, what the response plan is asked to wait for if it lifts the measure)."""
    subject, target = row["subject"], row["target"]
    owner = row["approver"]
    # no step, a shared ID, an empty target or an action word the rules do not list: what it is cannot be told
    unknown = not row["target"] or not row["action"] or row["action"] not in rules.known_actions
    days, period_why = rules.shortest(severity) if unknown else rules.period(row["action"], severity)
    due = _text(start + days) if start is not None else None
    overdue = bool(due is not None and today is not None and today > start + days)
    targets = set(row["targets"])                      # a shared step ID has the targets of every step with it
    candidates = sorted(n for n, where in scopes.items() if not where or targets & where)
    decision = f"decision:normalize:{subject}"
    flags = {"defaulted": bool(row["labels_defaulted"]), "withheld": bool(row["withheld"])}
    look = nodes.step("confirm-in-force", subject, who=owner, status_word="skeleton")
    lifts = row["clear_lifts"]
    options_for = ((("lifted-by-clear", "make-permanent", "keep") if lifts else
                    ("make-permanent", "replace", "lift", "keep") if candidates else ("make-permanent", "lift", "keep")))
    adopt = nodes.step("adopt", subject, who=owner, status_word="skeleton", only_if={"decision": decision, "answers": ["make-permanent"]},
                       **flags)
    verified = nodes.step("verify-adopt", subject, who=owner, status_word="skeleton",
                          only_if={"decision": decision, "answers": ["make-permanent"]})
    done = f"record-owner@{subject}"
    unblocks = {"make-permanent": [adopt, verified, done], "replace": [f"lift@{subject}"], "lift": [f"lift@{subject}"],
                "keep": [done], "lifted-by-clear": [done]}
    wait_for = _wait_for(candidates, bool(cut)) if lifts else []
    question = normalize_question(candidates, wait_for, lifts, bool(row["clear_lift"]))
    means = {**MEANS, "lift": MEANS["lift"] if candidates else NO_COVER}
    options = [{"answer": a, "means": means[a], "unblocks": sorted(unblocks[a])} for a in options_for]
    nodes.decision("normalize", subject, owner, default=KEEP, informed_by=[look], options=options,
                   question=question, due=due)
    nodes.step("record-owner", subject, who=owner, status_word="skeleton")
    nodes.rule(root, look, "H14")
    nodes.rule(look, decision, "H13")
    nodes.rule(decision, adopt, "H19")
    nodes.rule(adopt, verified, "H10")
    nodes.rule(verified, done, "H19")
    nodes.rule(decision, done, "H19")
    if scope:
        nodes.rule(scope, adopt, "H02")
    if not lifts:
        lift = nodes.step("lift", subject, who=owner, status_word="skeleton", lift=True,
                          only_if={"decision": decision, "answers": ["lift", "replace"]}, **flags)
        after = nodes.step("verify-after-lift", subject, who=owner, status_word="skeleton")
        nodes.rule(decision, lift, "H15")
        nodes.rule(decision, lift, "H17")             # this plan lifts it only because the response plan does not
        nodes.rule(lift, after, "H18")
        nodes.rule(after, done, "H19")
        if scope:
            nodes.rule(scope, lift, "H02")
    return {"subject": subject, "clear_step": row["clear_step"], "action": row["action"], "target": target,
            "title": row["title"], "state": "assumed-in-force", "owner": owner,
            "due": due, "due_start": _text(start) if start is not None else None, "due_in_days": days,
            "period_why": period_why, "overdue": overdue, "clear_lifts": lifts,
            "clear_lift": row["clear_lift"], "decision": decision, "candidates": candidates, "breaks": row["breaks"],
            "rollback": row["rollback"], "labels_defaulted": list(row["labels_defaulted"])}, wait_for


# Halt

def _lifecycle(nodes, number, found, root, scope, severity):
    who, word, lock = found["approver"], found["status"], found["lockout"]
    name = found["measure"].name
    irreversible = found["irreversible"]

    def step(action, **more):
        title = f"{nodes.rules.actions[action].title}: {name}"
        return nodes.step(action, number, who=who, status_word=word, title=title, lockout=lock, **more)

    inventory, baseline, notice = step("inventory"), step("record-baseline"), step("notify-affected")
    check = step("lockout-check") if lock else None
    pilot = step("apply-pilot", reversible="no" if irreversible else None)
    verify_pilot = step("verify-pilot")
    test = None if irreversible else step("test-rollback")
    ask = nodes.decision("rollout", number, who, informed_by=[verify_pilot])
    rollout = step("apply-rollout", reversible="no" if irreversible else None)
    final = step("verify-rollout")
    record = step("record-measure")
    made = [inventory, baseline, notice, pilot, verify_pilot, rollout, final, record]
    made += [s for s in (check, test) if s]
    nodes.rule(inventory, pilot, "H04")
    nodes.rule(baseline, pilot, "H05")
    nodes.rule(notice, pilot, "H06")
    if check:
        nodes.rule(check, pilot, "H07")
    if found["below"]:
        content = nodes.decision("content", number, who, informed_by=[inventory])
        nodes.rule(root, content, "H03")
        nodes.rule(content, pilot, "H03")
    if irreversible:
        sure = nodes.decision("irreversible", number, who, informed_by=[baseline])
        nodes.rule(root, sure, "H09")
        nodes.rule(sure, pilot, "H09")
    if scope:
        nodes.rule(scope, pilot, "H02")
    nodes.rule(pilot, verify_pilot, "H10")
    if test:
        nodes.rule(verify_pilot, test, "H09")
        nodes.rule(test, ask, "H09")
    else:
        nodes.rule(verify_pilot, ask, "H08")
    nodes.rule(verify_pilot, rollout, "H08")
    nodes.rule(ask, rollout, "H08")
    nodes.rule(rollout, final, "H10")
    nodes.rule(final, record, "H12")
    return sorted(set(made))


def _serialise(nodes, planned):
    """H11: of two lock-out measures whose scopes overlap, the later by ID waits for the earlier's final verification,
    and so do its baseline, its lock-out check and its notice, so each describes the state the earlier left. A measure
    with no scope listed overlaps every other."""
    locked = sorted(n for n, f in planned.items() if f["lockout"])
    names = set(nodes.every())
    for i, earlier in enumerate(locked):
        for later in locked[i + 1:]:
            a, b = set(planned[earlier]["row"]["where"]), set(planned[later]["row"]["where"])
            if not a or not b or a & b:
                for step in ("apply-pilot", "record-baseline", "lockout-check", "notify-affected"):
                    if f"{step}@{later}" in names:
                        nodes.rule(f"verify-rollout@{earlier}", f"{step}@{later}", "H11")


# the layout: edges reduced, waves, the order of the steps

def layout(nodes):
    """{steps, decisions, edges} from the steps and the rule edges: an edge that another path already implies is not
    written, and the rule stays on the step under `because`."""
    pairs = {}
    for a, b, rule in nodes.edges:
        pairs.setdefault((a, b), set()).add(rule)
    order = Graph()
    for number in nodes.every():
        order.add(number)
    for (a, b), found in sorted(pairs.items()):
        order.edge(a, b, "rule", min(found), "")
    waves = order.waves()                                 # raises Cycle naming the rules
    names = nodes.every()
    before = {n: set() for n in names}
    for a, b in pairs:
        before[b].add(a)
    reach, bit = {}, {n: 1 << i for i, n in enumerate(names)}
    for n in sorted(names, key=lambda n: waves[n]):
        reach[n] = 0
        for a in before[n]:
            reach[n] |= reach[a] | bit[a]
    kept = []
    for (a, b), found in sorted(pairs.items()):
        implied = any(p != a and reach[p] & bit[a] for p in before[b])
        if not implied:
            kept.append((a, b, found))
    why = nodes.why
    edges, after = [], {n: [] for n in names}
    for a, b, found in kept:
        rule = min(found)
        kind = "decision" if a.startswith("decision:") else ("lifecycle" if _subject(a) == _subject(b) else "rule")
        edges.append({"from": a, "to": b, "kind": kind, "rule": rule, "why": why[rule]})
        after[b].append(a)
    because = {n: set() for n in names}
    for (a, b), found in pairs.items():
        because[b] |= found
    steps = []
    for number, step in nodes.steps.items():
        steps.append({**step, "wave": waves[number], "after": sorted(after[number]), "because": sorted(because[number])})
    phases = ("coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover")
    steps.sort(key=lambda s: (s["wave"], phases.index(s["phase"]), s["id"]))
    decided = nodes.decided
    successors = {n: [] for n in names}
    for a, b, _ in kept:
        successors[a].append(b)
    for found in successors.values():
        found.sort()
    asked = {}
    for number, found in nodes.steps.items():
        if found["only_if"]:
            asked.setdefault(found["only_if"]["decision"], []).append(number)
    decisions = []
    for number in sorted(decided):
        d = dict(decided[number])
        d["blocks"] = successors[number] if d["default"] == STOP else sorted(asked.get(number, ()))
        if d["options"] is None:
            d["options"] = [{"answer": "proceed", "means": ANSWERS["proceed"], "unblocks": successors[number]},
                            {"answer": STOP, "means": ANSWERS[STOP], "unblocks": []}]
        decisions.append(d)
    edges.sort(key=lambda e: (e["from"], e["to"]))
    return {"steps": steps, "decisions": decisions, "edges": edges}


def _subject(number):
    return None if number.startswith("decision:") else number.split("@", 1)[-1]


def _standing(library, planned):
    words = {n: f["status"] for n, f in planned.items()}
    counts = {}
    for word in words.values():
        counts[word] = counts.get(word, 0) + 1
    return {"weakest": status.weakest(words), "counts": dict(sorted(counts.items())), "rules": status.of_rules(library)}


def _measure_row(library, number, found):
    row = found["row"]
    return {"mitigation": number, "name": row["name"], "classes": list(found["classes"]), "status": found["status"],
            "techniques": list(row["techniques"]), "where": list(row["where"]), "weakness": row["weakness"],
            "findings": list(row["findings"]), "steps": found["steps"],
            "ref": {"library": LIBRARY, "id": number, "item_sha256": found["measure"].sha256}}


def _handover(planned, normalize, waits, clear_sha):
    held = sorted(r["clear_step"] for r in normalize if waits[r["subject"]])
    handback = {"hardening_handback": {"clear_plan_sha256": clear_sha, "rows": held, "clear_must": CLEAR_MUST,
                                       "executor_carries": EXECUTOR_CARRIES}} if held else {}
    return {"assess": [{"claim": "The measure holds on everything in its scope, and what it was to stop is stopped.",
                        "subject": n, "after_step": f"verify-rollout@{n}"} for n in sorted(planned)],
            "clear": [{"clear_step": r["clear_step"], "clear_lifts": r["clear_lifts"], "clear_lift": r["clear_lift"],
                      "wait_for": waits[r["subject"]]} for r in sorted(normalize, key=lambda r: r["subject"])],
            "hunt": [], **handback}
