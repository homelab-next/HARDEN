"""Plans built by hand for the linter's tests, written from the design alone: they use nothing of the package.

WHOLE: two measures (a lock-out measure that can be undone, and one that cannot) and three temporary measures (one
lifted by CLEAR, two not). INCOMPLETE: the same, with the inventory of the second measure missing and said so.
EMPTY: nothing but the hand-over. SUSPECTED: no measure, one temporary measure.
The matching hand-written input is CLEAR_PLAN, and the tables are MITIGATIONS and CLASSES.
"""

import copy
import hashlib
import json

AS_OF = "2026-12-06"
# the stop condition beside any wait_for, as the design spells it (4)
STOP_WAIT = {"when": "the response plan lifts a measure before what wait_for names is done", "halts": "that lift",
             "then": "go back to the response"}
LIFT_NO_COVER = "no measure of this plan covers its target; nothing is verified before it"
# the two fixed sentences of the hand-back to CLEAR (design 3.3)
CLEAR_MUST = ("CLEAR holds the lift of each listed step until every name in its wait_for is recorded done; a name it "
              "cannot read, or a list it cannot hold whole, still holds the lift")
EXECUTOR_CARRIES = ("The executor shows the incident lead, before the hold decision is answered, which names of "
                    "wait_for are recorded done in HARDEN's ledger; the plan carries no answer and no state")
# the sentence the question of a held lift must hold (design 3.3)
HOLD_SENTENCE = "The hold may last as long as the rollouts it waits for take."
WAIT_CAP = 20


def wait_names(verify, cut=False):
    """The `wait_for` of a CLEAR-lifted row, written out from the design (3.3): the final verifications of the covering
    measures, one `scope-unhandled@plan` where a scope was cut, at most WAIT_CAP names, the overflow one name."""
    names = sorted(verify)
    extra = ["scope-unhandled@plan"] if cut else []
    room = WAIT_CAP - len(extra)
    if len(names) > room:
        names = names[:room - 1] + ["review-coverage@%d" % (len(names) - (room - 1))]
    return sorted(names + extra)


def sync_handback(plan):
    """Sets `handover.hardening_handback` as the design says: present exactly where some clear[] row has a wait_for."""
    ho = plan["handover"]
    rows = sorted(e["clear_step"] for e in ho["clear"] if e["wait_for"])
    if rows:
        ho["hardening_handback"] = {"clear_plan_sha256": plan["input"]["clear_plan_sha256"], "rows": rows,
                                    "clear_must": CLEAR_MUST, "executor_carries": EXECUTOR_CARRIES}
    else:
        ho.pop("hardening_handback", None)
    return plan


X1 = "isolate-host@device:fs-02"
X2 = "disable-account@user:adm.kline"
X3 = "restrict-resource@network:dmz"
M1, M2 = "M1032", "M1021"
MITIGATIONS = frozenset({"M1032", "M1021", "M1017", "M1058"})
# a row of the table is an object with its classes and its status; the status is never read (design 2.4)
CLASSES = {m: {"classes": c, "status": "reviewed"} for m, c in
           (("M1032", ["auth-path"]), ("M1021", ["network-path"]), ("M1017", ["people"]), ("M1058", ["maintenance"]))}


def canon(doc):
    body = {k: v for k, v in doc.items() if k != "sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


def seal(plan):
    plan["sha256"] = canon(plan)
    return plan


CLEAR_PLAN = seal({
    "schema": "clear-plan/1", "library": "clear", "version": "0.1.0", "record_id": "rec-1",
    "record_confirmed": True, "attack_version": "20.1", "as_of": AS_OF, "incomplete": [], "return_to_hunt": False,
    "declaration": {"severity": "MODERATE"}, "standing": {"weakest": "drafted"},
    "steps": [
        {"id": X1, "action": "isolate-host", "target": "device:fs-02", "title": "Isolate the file server",
         "action_effect": "changes", "reversible": "yes", "approver": "incident-lead", "gate": "approve"},
        {"id": "lift-isolation@device:fs-02", "action": "lift-isolation", "target": "device:fs-02",
         "title": "Lift the isolation", "action_effect": "changes", "reversible": "yes",
         "approver": "incident-lead", "gate": "two-person"},
        {"id": X2, "action": "disable-account", "target": "user:adm.kline", "title": "Disable the account",
         "action_effect": "changes", "reversible": "yes", "approver": "identity-admin", "gate": "approve"},
        {"id": X3, "action": "restrict-resource", "target": "network:dmz", "title": "Block the egress",
         "action_effect": "changes", "reversible": "yes", "approver": "network-admin", "gate": "approve"},
    ],
    "handover": {
        "harden": [{"mitigation": M1, "name": "Multi-factor Authentication", "techniques": ["T1021.001"],
                    "where": ["user:adm.kline", "device:fs-02"], "weakness": "No second factor.", "findings": []},
                   {"mitigation": M2, "name": "Network Segmentation", "techniques": ["T1021.002"],
                    "where": ["network:dmz"], "weakness": "Flat network.", "findings": []},
                   {"mitigation": "M1017", "name": "User Training", "techniques": ["T1566"], "where": [],
                    "weakness": "None.", "findings": []}],
        "if_confirmed": [{"mitigation": "M1058", "name": "Restore", "techniques": ["T1486"], "where": [],
                          "weakness": "Maybe."}],
        "temporary": [X1, X2, X3], "temporary_with_no_lift": [X2, X3],
    },
})


def _wave_all(nodes, preds):
    wave = {}

    def of(n):
        if n not in wave:
            wave[n] = 0
            wave[n] = max([of(p) + 1 for p in preds[n]], default=0)
        return wave[n]
    for n in nodes:
        of(n)
    return wave


def _step(action, subject, after, *, effect="read-only", rev="yes", gate="none", approver="identity-admin",
          second=None, only_if=None, kind="halt", phase="prepare", status="skeleton", classes=(), rollback="",
          breaks="Nothing.", verify="A person checks it."):
    return {"id": "%s@%s" % (action, subject), "action": action, "subject": subject, "kind": kind, "phase": phase,
            "wave": 0, "action_effect": effect, "reversible": rev, "gate": gate, "approver": approver,
            "second": second, "after": list(after), "only_if": only_if, "title": "%s %s" % (action, subject),
            "do": "Do the step as the decision said", "how": None, "breaks": breaks, "rollback": rollback,
            "verify": {"text": verify, "assess": None}, "because": [], "status": status, "classes": list(classes)}


def _decision(ident, decider, question, options, informed_by=(), default="do not proceed", blocks=()):
    return {"id": ident, "question": question, "decider": decider,
            "options": [{"answer": a, "means": "means " + a, "unblocks": []} for a in options],
            "informed_by": list(informed_by), "default": default, "blocks": list(blocks), "due": None}


def _lifecycle(m, approver, reversible, after_measure=(), skip_inventory=False, unhandled=False, prep_after=()):
    """The steps and decisions of a lock-out measure `m`; `after_measure` are steps its pilot waits for and `prep_after`
    the steps its baseline (and so its lock-out check and notice) wait for: an earlier overlapping measure's final check."""
    st, de = [], []
    hold = ["decision:unhandled:" + m] if unhandled else []
    two = dict(gate="two-person", second="incident-lead", approver=approver)
    inv_after = ["decision:input"]
    base = [] if skip_inventory else ["inventory@" + m]
    if not skip_inventory:
        st.append(_step("inventory", m, inv_after, approver=approver, classes=("inventory",)))
    st.append(_step("record-baseline", m, ["decision:input"] + list(prep_after), approver=approver,
                    classes=("baseline",)))
    st.append(_step("lockout-check", m, base + ["record-baseline@" + m], approver=approver, phase="prepare",
                    classes=("lockout-check",)))
    st.append(_step("notify-affected", m, base + ["record-baseline@" + m], approver=approver, classes=("notice",)))
    de.append(_decision("decision:content:" + m, approver, "What exactly is done for " + m + "?",
                        ["proceed"], informed_by=base + ["record-baseline@" + m]))
    pilot_after = ["decision:content:" + m, "decision:scope", "notify-affected@" + m, "lockout-check@" + m] \
        + list(after_measure) + hold
    if reversible == "no":
        de.append(_decision("decision:irreversible:" + m, approver, "Is it accepted that " + m + " cannot be undone?",
                            ["proceed"], informed_by=["record-baseline@" + m]))
        pilot_after.append("decision:irreversible:" + m)
    st.append(_step("apply-pilot", m, pilot_after, effect="changes", rev=reversible, phase="pilot",
                    classes=("change", "pilot"), rollback="Undo the pilot group" if reversible != "no" else "",
                    breaks="The pilot group signs in differently.", **two))
    st.append(_step("verify-pilot", m, ["apply-pilot@" + m], phase="pilot", approver=approver, classes=("verify",)))
    roll_in = ["verify-pilot@" + m]
    if reversible != "no":
        st.append(_step("test-rollback", m, ["verify-pilot@" + m], effect="changes", rev="yes", phase="pilot",
                        classes=("change", "rollback-test"), rollback="Redo the change", **two))
        roll_in.append("test-rollback@" + m)
    de.append(_decision("decision:rollout:" + m, approver, "Roll " + m + " out to everyone?", ["proceed"],
                        informed_by=roll_in))
    st.append(_step("apply-rollout", m, ["decision:rollout:" + m], effect="changes", rev=reversible, phase="rollout",
                    classes=("change", "rollout"), rollback="Undo for everyone" if reversible != "no" else "",
                    breaks="Everyone signs in differently.", **two))
    st.append(_step("verify-rollout", m, ["apply-rollout@" + m], phase="verify", approver=approver,
                    classes=("verify", "final")))
    st.append(_step("record-measure", m, ["verify-rollout@" + m], phase="record", approver=approver,
                    classes=("record",)))
    return st, de


def _temporary(x, owner, target, covering, clear_lifts):
    """The steps and decisions of the temporary measure `x`; `covering` are verify-rollout steps its lift waits for."""
    st, de = [], []
    dec = "decision:normalize:" + x
    st.append(_step("confirm-in-force", x, ["decision:input"], kind="normalize", phase="normalize", approver=owner,
                    classes=("look",)))
    options = ["lifted-by-clear", "make-permanent", "keep"] if clear_lifts else ["make-permanent", "replace", "lift",
                                                                                 "keep"]
    de.append(_decision(dec, owner, "What becomes of " + x + "?" + (" " + HOLD_SENTENCE if clear_lifts else ""), options, informed_by=["confirm-in-force@" + x],
                        default="keep", blocks=["adopt@" + x]))
    for o in de[0]["options"]:
        if o["answer"] == "lift":
            o["means"] = ("lifted after the measures that cover its target are verified" if covering else LIFT_NO_COVER)
    st.append(_step("adopt", x, [dec, "decision:scope"], kind="normalize", phase="normalize", effect="changes",
                    rev="yes", gate="approve", approver=owner, classes=("change", "adopt"),
                    only_if={"decision": dec, "answers": ["make-permanent"]}, rollback="Remove the owner record"))
    if not clear_lifts:
        st.append(_step("lift", x, [dec, "decision:scope"] + list(covering), kind="normalize", phase="normalize",
                        effect="changes", rev="yes", gate="two-person", second="incident-lead", approver=owner,
                        classes=("change", "lift"), only_if={"decision": dec, "answers": ["lift", "replace"]},
                        rollback="Put the measure back"))
        st.append(_step("verify-after-lift", x, ["lift@" + x], kind="normalize", phase="verify", approver=owner,
                        classes=("verify",)))
    st.append(_step("verify-adopt", x, ["adopt@" + x], kind="normalize", phase="verify", approver=owner,
                    classes=("verify",), only_if={"decision": dec, "answers": ["make-permanent"]}))
    st.append(_step("record-owner", x, [dec, "verify-adopt@" + x], kind="normalize", phase="record", approver=owner,
                    classes=("record",)))
    return st, de


def _row(x, owner, target, action, clear_lifts, clear_lift, days, candidates=()):
    return {"subject": x, "clear_step": x, "action": action, "target": target, "title": "Held measure " + x,
            "state": "assumed-in-force", "owner": owner, "due": plus(days), "due_start": AS_OF, "due_in_days": days,
            "period_why": "%d days: the rules' period for %s" % (days, action), "overdue": False,
            "clear_lifts": clear_lifts, "clear_lift": clear_lift, "decision": "decision:normalize:" + x,
            "candidates": list(candidates), "breaks": "Whatever it held back.", "rollback": "Put it back.", "labels_defaulted": []}


def plus(days):
    """The date `days` after AS_OF, for the two periods used here, written out."""
    return {3: "2026-12-09", 7: "2026-12-13", 14: "2026-12-20"}[days]


def _measure(m, name, classes, where, steps, status="skeleton"):
    return {"mitigation": m, "name": name, "classes": classes, "status": status, "techniques": ["T1021.001"],
            "where": where, "weakness": "A weakness the response found.", "findings": [], "steps": steps,
            "ref": {"library": "harden", "id": m, "item_sha256": "a" * 64}}


def finish(steps, decisions, **top):
    """Adds waves and edges, seals, and returns the plan."""
    after = {s["id"]: set(s["after"]) for s in steps}
    nodes = list(after) + [d["id"] for d in decisions]
    preds = dict(after)
    edges = []
    for d in decisions:
        preds[d["id"]] = {i for i in d["informed_by"]}
    for n, ps in preds.items():
        for p in sorted(ps):
            edges.append({"from": p, "to": n, "kind": "decision" if "decision:" in p + n else "lifecycle",
                          "rule": None, "why": "H00 order"})
    wave = _wave_all(nodes, preds)
    for s in steps:
        s["wave"] = wave[s["id"]]
    plan = {"edges": edges, "steps": steps, "decisions": decisions}
    plan.update(top)
    # a decision is due when the row that names it is (design 3.4)
    due = {r["decision"]: r["due"] for r in plan.get("normalize", [])}
    for d in decisions:
        d["due"] = due.get(d["id"])
    return seal(plan)


def _base_top(measures, normalize, incomplete=(), clear_incomplete=0):
    top = {
        "schema": "harden-plan/1", "library": "harden", "version": "0.1.0", "as_of": AS_OF, "min_status": "drafted",
        "input": {"clear_plan_sha256": CLEAR_PLAN["sha256"], "clear_plan_hash_ok": True, "clear_version": "0.1.0",
                  "record_id": "rec-1", "record_sha256": "b" * 64, "record_confirmed": True,
                  "attack_version": "20.1", "severity": "MODERATE", "return_to_hunt": False,
                  "clear_incomplete": clear_incomplete, "as_of": AS_OF, "clear_as_of": AS_OF},
        "content_sha256": "c" * 64, "rules_sha256": "d" * 64, "attack_version": "20.1",
        "standing": {"weakest": "skeleton" if any(m["status"] == "skeleton" for m in measures) else "drafted",
                     "counts": {w: sum(m["status"] == w for m in measures) for w in ("skeleton", "drafted")
                                if any(m["status"] == w for m in measures)}, "rules": "drafted"},
        "defaults": [], "incomplete": list(incomplete), "normalize": normalize, "measures": measures,
        "if_confirmed": [{"mitigation": "M1058", "name": "Restore", "techniques": ["T1486"], "where": [],
                          "weakness": "Maybe."}],
        "not_planned": [{"mitigation": "M1017", "why": "class people", "nearest": []}],
        "stop": [{"when": "a verification fails", "halts": "the change", "then": "a person decides"},
                 dict(STOP_WAIT)],
        "handover": {"assess": [{"claim": "the measure is in place", "subject": M1, "after_step": "verify-rollout@" + M1}],
                     "clear": [{"clear_step": X1, "clear_lifts": True, "clear_lift": "lift-isolation@device:fs-02",
                                "wait_for": ["verify-rollout@" + M2, "verify-rollout@" + M1]},
                               {"clear_step": X2, "clear_lifts": False, "clear_lift": None, "wait_for": []},
                               {"clear_step": X3, "clear_lifts": False, "clear_lift": None, "wait_for": []}],
                     "hunt": []},
    }
    return sync_handback(top)


def whole(incomplete=False):
    steps, decs = [], []
    decs.append(_decision("decision:input", "incident-lead", "Is this the CLEAR plan, of a confirmed record?",
                          ["proceed"]))
    decs.append(_decision("decision:scope", "incident-lead", "Is the response's scope settled?", ["proceed"]))
    decs[1]["informed_by"] = ["decision:input"]
    s1, d1 = _lifecycle(M1, "identity-admin", "yes")
    s2, d2 = _lifecycle(M2, "network-admin", "no", after_measure=["verify-rollout@" + M1],
                        prep_after=["verify-rollout@" + M1],
                        skip_inventory=incomplete, unhandled=incomplete)
    for st in s1:
        st["status"] = "drafted"  # M1's content is drafted and says it can be undone; M2's is a skeleton
    steps += s1 + s2
    decs += d1 + d2
    cover = {X1: [], X2: ["verify-rollout@" + M1], X3: ["verify-rollout@" + M2]}
    for x, owner, target, lifts in ((X1, "system-owner", "device:fs-02", True),
                                    (X2, "identity-admin", "user:adm.kline", False),
                                    (X3, "network-admin", "network:dmz", False)):
        s, d = _temporary(x, owner, target, cover[x], lifts)
        steps += s
        decs += d
    if incomplete:
        decs.append(_decision("decision:unhandled:" + M2, "incident-lead", "M1021 lacks an inventory: proceed?",
                              ["proceed"], informed_by=["decision:input"]))
    must = [s["id"] for s in steps if s["action"] in ("verify-rollout", "record-measure", "record-owner")]
    must += [d["id"] for d in decs if d["id"].startswith("decision:normalize:")]
    if incomplete:
        must.append("decision:unhandled:" + M2)
    steps.append(_step("hand-over", "plan", must, kind="coordinate", phase="handover", approver="incident-lead",
                       classes=("handover",)))
    for s in steps:
        s["classes"] = list(s["classes"])
    norm = [_row(X1, "system-owner", "device:fs-02", "isolate-host", True, "lift-isolation@device:fs-02", 7,
                 [M2, M1]),
            _row(X2, "identity-admin", "user:adm.kline", "disable-account", False, None, 14, [M1]),
            _row(X3, "network-admin", "network:dmz", "restrict-resource", False, None, 14, [M2])]
    measures = [_measure(M1, "Multi-factor Authentication", ["auth-path"], ["user:adm.kline", "device:fs-02"],
                         [s["id"] for s in s1], status="drafted"),
                _measure(M2, "Network Segmentation", ["network-path"], ["network:dmz", "device:fs-02"],
                         [s["id"] for s in s2])]
    rows = [{"target": M2, "decision": "decision:unhandled:" + M2, "lacks": "inventory@" + M2,
             "also": []}] if incomplete else []
    return finish(steps, decs, **_base_top(measures, norm, rows))


WHOLE = whole()
INCOMPLETE = whole(incomplete=True)


def _empty(with_temporary):
    steps = []
    decs = [_decision("decision:input", "incident-lead", "Is this the plan's input?", ["proceed"]),
            _decision("decision:scope", "incident-lead", "Is the scope settled?", ["proceed"])]
    decs[1]["informed_by"] = ["decision:input"]
    must = []
    norm = []
    if with_temporary:
        s, d = _temporary(X2, "identity-admin", "user:adm.kline", [], False)
        steps += s
        decs += d
        must = ["record-owner@" + X2, "decision:normalize:" + X2]
        norm = [_row(X2, "identity-admin", "user:adm.kline", "disable-account", False, None, 14)]
    steps.append(_step("hand-over", "plan", must or ["decision:input"], kind="coordinate", phase="handover",
                       approver="incident-lead", classes=("handover",)))
    top = _base_top([], norm)
    top["not_planned"], top["if_confirmed"] = [], []
    top["standing"] = {"weakest": "skeleton", "counts": {}, "rules": "drafted"}
    top["handover"] = {"assess": [], "clear": [], "hunt": []}
    return finish(steps, decs, **top)


EMPTY = _empty(False)
EMPTY["input"].update(clear_as_of=None, clear_plan_sha256=None, clear_plan_hash_ok=False, clear_version=None, record_id=None,
                      record_sha256=None, attack_version=None, record_confirmed=False)
seal(EMPTY)
SUSPECTED = _empty(True)
SUSPECTED_CLEAR = seal({
    "schema": "clear-plan/1", "library": "clear", "version": "0.1.0", "record_id": "rec-2", "record_confirmed": True,
    "attack_version": "20.1", "as_of": AS_OF, "incomplete": [], "return_to_hunt": False,
    "declaration": {"severity": "LOW"}, "standing": {"weakest": "drafted"},
    "steps": [{"id": X2, "action": "disable-account", "target": "user:adm.kline", "title": "Disable the account",
               "action_effect": "changes", "reversible": "yes", "approver": "identity-admin", "gate": "approve"}],
    "handover": {"harden": [], "if_confirmed": [], "temporary": [X2], "temporary_with_no_lift": [X2]}})
SUSPECTED["input"]["clear_plan_sha256"] = SUSPECTED_CLEAR["sha256"]
SUSPECTED["input"]["severity"] = "LOW"
seal(SUSPECTED)


def mutated(base, change, reseal=True):
    """A deep copy of `base` with `change(plan)` applied, sealed again unless the break is the seal."""
    plan = copy.deepcopy(base)
    named = plan["input"].get("clear_plan_sha256")
    change(plan)
    back = plan.get("handover", {}).get("hardening_handback") if isinstance(plan.get("handover"), dict) else None
    if isinstance(back, dict) and back.get("clear_plan_sha256") == named \
            and plan["input"].get("clear_plan_sha256") != named:
        back["clear_plan_sha256"] = plan["input"]["clear_plan_sha256"]  # the hand-back follows the input it names
    sync_due(plan)
    return seal(plan) if reseal else plan


def sync_due(plan):
    """A decision is due when the row that names it is (design 3.4): a test that changes a row's date changes it too."""
    due = {r.get("decision"): r.get("due") for r in plan.get("normalize", []) if isinstance(r, dict)}
    for d in plan.get("decisions", []):
        if isinstance(d, dict) and d.get("id") in due:
            d["due"] = due[d["id"]]


def recandidate(plan):
    """Sets each row's candidates to the planned measures that cover its target (an empty scope covers all)."""
    for r in plan["normalize"]:
        r["candidates"] = sorted(m["mitigation"] for m in plan["measures"]
                                 if not m["where"] or r["target"] in m["where"])


def rewave(plan):
    """Gives every step the wave its predecessors say, after edges were added by a test."""
    preds = {s["id"]: set() for s in plan["steps"]}
    preds.update({d["id"]: set() for d in plan["decisions"]})
    for e in plan["edges"]:
        if e["to"] in preds and e["from"] in preds:
            preds[e["to"]].add(e["from"])
    wave = _wave_all(list(preds), preds)
    for s in plan["steps"]:
        s["wave"] = wave[s["id"]]


def scaled(temporaries, measures=0, hosts=0, filler=0):
    """WHOLE with `temporaries` more held measures (none lifted by CLEAR, none covered), `measures` more lock-out
    measures that chain behind M1 and share `hosts` hosts, and `filler` more steps of the input. Returns (plan, clear)."""
    plan = copy.deepcopy(WHOLE)
    clear = copy.deepcopy(CLEAR_PLAN)
    steps, decs, norm, extra = plan["steps"], plan["decisions"], plan["normalize"], []
    hand = next(s for s in steps if s["action"] == "hand-over")
    must = []
    for i in range(temporaries):
        x, target = "restrict-resource@network:t%d" % i, "network:t%d" % i
        s, d = _temporary(x, "network-admin", target, [], False)
        steps += s
        decs += d
        norm.append(_row(x, "network-admin", target, "restrict-resource", False, None, 14))
        clear["steps"].append({"id": x, "action": "restrict-resource", "target": target, "title": "Block it",
                               "action_effect": "changes", "reversible": "yes", "approver": "network-admin",
                               "gate": "approve"})
        clear["handover"]["temporary"].append(x)
        clear["handover"]["temporary_with_no_lift"].append(x)
        must += ["record-owner@" + x, "decision:normalize:" + x]
    pool = ["device:p%d" % i for i in range(hosts)]
    prev = M1
    for i in range(measures):
        m = "M%d" % (2001 + i)
        s, d = _lifecycle(m, "identity-admin", "no", after_measure=["verify-rollout@" + prev],
                          prep_after=["verify-rollout@" + prev])
        steps += s
        decs += d
        plan["measures"].append(_measure(m, "Extra " + m, ["auth-path"], list(pool), [x["id"] for x in s]))
        clear["handover"]["harden"].append({"mitigation": m, "name": "Extra", "techniques": ["T1021.001"],
                                            "where": list(pool), "weakness": "A weakness.", "findings": []})
        must += ["verify-rollout@" + m, "record-measure@" + m]
        prev = m
    for i in range(filler):
        clear["steps"].append({"id": "note@%d" % i, "action": "note", "target": "device:n%d" % i, "title": "Note"})
    hand["after"] = sorted(set(hand["after"]) | set(must))
    plan["edges"] = []
    for st in steps:
        for a in st["after"]:
            plan["edges"].append({"from": a, "to": st["id"], "kind": "lifecycle", "rule": None, "why": "H00 order"})
    for d in decs:
        for a in d["informed_by"]:
            plan["edges"].append({"from": a, "to": d["id"], "kind": "decision", "rule": None, "why": "H00 order"})
    seal(clear)
    plan["input"]["clear_plan_sha256"] = clear["sha256"]
    sync_handback(plan)
    plan["standing"] = {"weakest": "skeleton", "counts": {"skeleton": len(plan["measures"]) - 1, "drafted": 1},
                        "rules": "drafted"}
    sync_due(plan)
    rewave(plan)
    return seal(plan), clear


def scaled_tables(measures):
    """The mitigation IDs and classes table for `scaled(..., measures=n)`."""
    ids = set(MITIGATIONS) | {"M%d" % (2001 + i) for i in range(measures)}
    classes = dict(CLASSES)
    classes.update({"M%d" % (2001 + i): {"classes": ["auth-path"], "status": "reviewed"} for i in range(measures)})
    return ids, classes
