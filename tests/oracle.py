"""A third statement of the order properties of a hardening plan, written from design.md alone.

It reads a served plan (the parsed `harden-plan/1`) and the parsed input it was made from, and says in its own words
where the plan breaks one of the rules H01 to H24. It imports only the standard library, nothing of the package and
nothing of the linter: the point is that a fault shared by the planner and the linter is not shared with this file.

The order is read by reachability over the plan's own links: a step's `after[]`, and for a decision (which has no
`after[]`) the `edges[]` that end in it and its `informed_by[]`.

    objections(plan, clear_plan) -> list of str      empty where the plan keeps every rule it checks
"""
import datetime
import json
import re

EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
STATUS_ORDER = ("skeleton", "external", "rejected", "drafted", "reviewed", "tested")
CLEAR_LIFT_ACTIONS = ("lift-isolation", "enable-account", "lift-restriction")
PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")
MITIGATION = re.compile(r"[ \t]*[Mm][0-9]{4}[ \t]*")
ROLE = re.compile(r"[a-z]+(-[a-z]+)*")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
STOP_ROW = {"when": "the response plan lifts a measure before what wait_for names is done", "halts": "that lift",
            "then": "go back to the response"}
RULE_OF = {"inventory": "H04", "record-baseline": "H05", "notify-affected": "H06", "lockout-check": "H07",
           "apply-pilot": "H08", "verify-pilot": "H08", "apply-rollout": "H08", "verify-rollout": "H10",
           "record-measure": "H12"}
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")


def _mitigation(value):
    """`m1032 ` is M1032; anything else is not an ID."""
    if isinstance(value, str) and MITIGATION.fullmatch(value):
        return value.strip(" \t").upper()
    return None


def _date(value):
    if isinstance(value, str) and DATE.fullmatch(value):
        try:
            d = datetime.date.fromisoformat(value)
        except ValueError:
            return None
        if 2000 <= d.year <= 2999:
            return d
    return None


def _list(value):
    return value if isinstance(value, list) else []


def _dicts(value):
    return [x for x in _list(value) if isinstance(x, dict)]


class _Graph:
    """Nodes are step ids and decision ids; `before(a, b)` is true when a is an ancestor of b."""

    def __init__(self, plan, said):
        self.preds = {}
        steps = _dicts(plan.get("steps"))
        decisions = _dicts(plan.get("decisions"))
        for s in steps:
            if isinstance(s.get("id"), str):
                self.preds.setdefault(s["id"], set()).update(x for x in _list(s.get("after")) if isinstance(x, str))
        for d in decisions:
            if isinstance(d.get("id"), str):
                self.preds.setdefault(d["id"], set()).update(
                    x for x in _list(d.get("informed_by")) if isinstance(x, str))
        for e in _dicts(plan.get("edges")):
            if isinstance(e.get("from"), str) and isinstance(e.get("to"), str):
                self.preds.setdefault(e["to"], set()).add(e["from"])
        for node in list(self.preds):
            for p in self.preds[node]:
                self.preds.setdefault(p, set())
        order = {n: i for i, n in enumerate(sorted(self.preds))}
        self.bit = order
        self.anc = {}
        self.cyclic = False
        left = {n: len(p) for n, p in self.preds.items()}
        succ = {}
        for n, ps in self.preds.items():
            for p in ps:
                succ.setdefault(p, []).append(n)
        ready = [n for n, c in left.items() if c == 0]
        seen = 0
        for n in ready:
            self.anc[n] = 0
        while ready:
            n = ready.pop()
            seen += 1
            mine = self.anc[n] | (1 << self.bit[n])
            for m in succ.get(n, ()):
                self.anc[m] = self.anc.get(m, 0) | mine
                left[m] -= 1
                if left[m] == 0:
                    ready.append(m)
        if seen != len(self.preds):
            self.cyclic = True
            said("order: the plan's links make a cycle")
            for n in self.preds:
                self.anc.setdefault(n, 0)

    def has(self, node):
        return node in self.preds

    def before(self, a, b):
        return a in self.bit and b in self.anc and bool(self.anc[b] >> self.bit[a] & 1)

    def after_all(self, node):
        """Every node that has `node` among its ancestors."""
        if node not in self.bit:
            return []
        mask = 1 << self.bit[node]
        return [n for n, a in self.anc.items() if a & mask]


def _severity_of_input(clear_plan):
    declaration = clear_plan.get("declaration") if isinstance(clear_plan, dict) else None
    word = declaration.get("severity") if isinstance(declaration, dict) else None
    if not isinstance(clear_plan, dict) or "declaration" not in clear_plan or (
            isinstance(declaration, dict) and "severity" not in declaration):
        return "LOW"
    if isinstance(word, str) and word in SEVERITIES:
        return word
    if isinstance(word, str) and word.upper() in SEVERITIES:
        return None
    return "CRITICAL"


def objections(plan, clear_plan):
    """Every place where `plan` breaks a rule, each line starting with the rule's number."""
    said = []

    def say(text):
        said.append(text)

    if not isinstance(plan, dict):
        return ["shape: the plan is not an object"]
    clear_plan = clear_plan if isinstance(clear_plan, dict) else {}
    handover = clear_plan.get("handover") if isinstance(clear_plan.get("handover"), dict) else {}

    steps = _dicts(plan.get("steps"))
    by_id = {}
    for s in steps:
        if isinstance(s.get("id"), str):
            if s["id"] in by_id:
                say("shape: two steps have the id %r" % s["id"][:60])
            by_id[s["id"]] = s
    decisions = {d["id"]: d for d in _dicts(plan.get("decisions")) if isinstance(d.get("id"), str)}
    graph = _Graph(plan, say)

    def known(node):
        return node in by_id or node in decisions

    def changing(s):
        return s.get("action_effect") != "read-only"

    # vocabularies
    for s in steps:
        if s.get("action_effect") not in EFFECTS:
            say("H15: step %s has the effect word %r" % (s.get("id"), s.get("action_effect")))
        if s.get("reversible") not in REVERSIBLE:
            say("H09: step %s has the reversible word %r" % (s.get("id"), s.get("reversible")))
        if s.get("gate") not in GATES:
            say("H23: step %s has the gate word %r" % (s.get("id"), s.get("gate")))
        if changing(s) and s.get("gate") == "none":
            say("H23: the changing step %s has no gate" % s.get("id"))
        if s.get("action_effect") == "changes" and s.get("reversible") in ("partly", "no") and s.get("gate") != "two-person":
            say("H09: the step %s cannot be fully undone and does not take two people" % s.get("id"))
        if s.get("action_effect") == "destructive" and s.get("gate") != "two-person":
            say("H09: the destructive step %s does not take two people" % s.get("id"))
        if s.get("gate") == "two-person" and not (isinstance(s.get("second"), str) and s["second"]):
            say("H23: the step %s takes two people and names no second" % s.get("id"))
        for p in _list(s.get("after")):
            if not known(p):
                say("order: step %s waits for %r, which is not in the plan" % (s.get("id"), p))
        after = set(x for x in _list(s.get("after")) if isinstance(x, str))
        via_edges = {e.get("from") for e in _dicts(plan.get("edges")) if e.get("to") == s.get("id")}
        if after != via_edges:
            say("order: the after[] and the edges[] of %s do not say the same" % s.get("id"))
    waves = {s["id"]: s.get("wave") for s in steps if isinstance(s.get("id"), str)}
    for s in steps:
        for p in _list(s.get("after")):
            if p in waves and isinstance(waves[p], int) and isinstance(s.get("wave"), int) and waves[p] >= s["wave"]:
                say("order: %s is not in a later wave than %s" % (s.get("id"), p))

    # H01 and H02
    if not known("decision:input"):
        say("H01: there is no decision:input")
    for s in steps:
        if changing(s):
            if not graph.before("decision:input", s["id"]):
                say("H01: the changing step %s has no decision:input before it" % s["id"])
            if not graph.before("decision:scope", s["id"]):
                say("H02: the changing step %s has no decision:scope before it" % s["id"])
    for node in decisions:
        if node != "decision:input" and not graph.before("decision:input", node):
            say("H01: %s can be answered before decision:input" % node)
    for node, d in decisions.items():
        if not isinstance(d.get("default"), str) or not d["default"]:
            say("H15: %s has no default" % node)
        elif (node.startswith("decision:normalize:") and not d["default"].lower().startswith("keep")) or (
                not node.startswith("decision:normalize:") and d["default"] != "do not proceed"):
            say("H15: the default of %s is %r" % (node, d["default"]))

    severity_plan = (plan.get("input") or {}).get("severity") if isinstance(plan.get("input"), dict) else None
    severity_in = _severity_of_input(clear_plan)
    # H23: severity only adds
    if severity_in in ("HIGH", "CRITICAL") and severity_plan not in ("HIGH", "CRITICAL"):
        say("H23: the input says %s and the plan says %r" % (severity_in, severity_plan))
    if severity_in is None and severity_plan not in ("HIGH", "CRITICAL", "MODERATE", "LOW"):
        say("H23: the plan's severity %r is no word" % (severity_plan,))
    if severity_plan not in SEVERITIES:
        say("H23: the plan's severity %r is not a known word" % (severity_plan,))
    if severity_plan in ("HIGH", "CRITICAL"):
        for s in steps:
            if changing(s) and s.get("gate") != "two-person":
                say("H23: severity %s and the changing step %s does not take two people" % (severity_plan, s["id"]))

    # the measures
    measures = _dicts(plan.get("measures"))
    min_status = plan.get("min_status")
    planned = {}
    for m in measures:
        if isinstance(m.get("mitigation"), str):
            planned[m["mitigation"]] = m
    stray_subject = {}
    for s in steps:
        if s.get("kind") == "halt":
            stray_subject.setdefault(s.get("subject"), []).append(s)
    for m in planned:
        if m not in stray_subject:
            say("H21: the measure %s is listed and has no step" % m)
    for sub in stray_subject:
        if sub not in planned:
            say("H21: steps of %r stand for a measure that is not listed" % (sub,))

    def below(status, floor):
        if status not in STATUS_ORDER or floor not in STATUS_ORDER:
            return True
        return STATUS_ORDER.index(status) < STATUS_ORDER.index(floor)

    verified_final = {}
    for mid, m in planned.items():
        get = lambda a, mid=mid: by_id.get("%s@%s" % (a, mid))
        need = ["inventory", "record-baseline", "lockout-check", "notify-affected", "apply-pilot", "verify-pilot",
                "apply-rollout", "verify-rollout", "record-measure"]
        for a in need:
            if get(a) is None:
                say("%s: the measure %s has no %s" % (RULE_OF[a], mid, a))
        for a in ("decision:rollout:%s" % mid,):
            if not known(a):
                say("H08: the measure %s has no %s" % (mid, a))
        own = [s for s in stray_subject.get(mid, []) if changing(s)]
        for s in own:
            sid = s["id"]
            if not graph.before("inventory@%s" % mid, sid):
                say("H04: %s changes before inventory@%s" % (sid, mid))
            if not graph.before("record-baseline@%s" % mid, sid):
                say("H05: %s changes before record-baseline@%s" % (sid, mid))
            if s.get("gate") != "two-person":
                say("H07: %s is a change of a lock-out measure and does not take two people" % sid)
            if below(m.get("status"), min_status) and not graph.before("decision:content:%s" % mid, sid):
                say("H03: %s rests on content below %s and decision:content:%s is not before it" % (sid, min_status, mid))
            has_verify = [d for d in graph.after_all(sid) if d in by_id and by_id[d].get("subject") == mid
                          and str(by_id[d].get("action", "")).startswith("verify")]
            if not has_verify:
                say("H10: %s is never verified afterwards" % sid)
        if get("notify-affected") and get("apply-pilot") and not graph.before("notify-affected@%s" % mid, "apply-pilot@%s" % mid):
            say("H06: notify-affected@%s is not before the pilot" % mid)
        if get("apply-pilot") and not graph.before("lockout-check@%s" % mid, "apply-pilot@%s" % mid):
            say("H07: lockout-check@%s is not before the pilot" % mid)
        if get("apply-rollout"):
            for need_before in ("apply-pilot@%s", "verify-pilot@%s", "decision:rollout:%s"):
                if not graph.before(need_before % mid, "apply-rollout@%s" % mid):
                    say("H08: %s is not before apply-rollout@%s" % (need_before % mid, mid))
        if get("verify-pilot") and get("apply-pilot") and not graph.before("apply-pilot@%s" % mid, "verify-pilot@%s" % mid):
            say("H10: verify-pilot@%s does not come after the pilot" % mid)
        if get("verify-rollout") and get("apply-rollout") and not graph.before("apply-rollout@%s" % mid, "verify-rollout@%s" % mid):
            say("H10: verify-rollout@%s does not come after the rollout" % mid)
        if get("record-measure") and not graph.before("verify-rollout@%s" % mid, "record-measure@%s" % mid):
            say("H12: record-measure@%s is not after the final verification" % mid)
        # H09
        test = get("test-rollback")
        irreversible = "decision:irreversible:%s" % mid
        if below(m.get("status"), "drafted"):
            if test is not None:
                say("H09: %s has a rollback test though its content is below drafted" % mid)
            if not graph.before(irreversible, "apply-pilot@%s" % mid):
                say("H09: %s is below drafted and decision:irreversible is not before its pilot" % mid)
            for a in ("apply-pilot", "apply-rollout"):
                if get(a) and get(a).get("reversible") != "no":
                    say("H09: %s@%s says %r, and unknown is no" % (a, mid, get(a).get("reversible")))
        else:
            if get("apply-rollout") and not (test and graph.before(test["id"], "apply-rollout@%s" % mid)) \
                    and not graph.before(irreversible, "apply-pilot@%s" % mid):
                say("H09: %s has neither a rollback test before the rollout nor an irreversible decision" % mid)
    # H11
    ordered = sorted(planned)
    for i, a in enumerate(ordered):
        for b in ordered[i + 1:]:
            wa, wb = _list(planned[a].get("where")), _list(planned[b].get("where"))
            if not wa or not wb or set(map(str, wa)) & set(map(str, wb)):
                for first in ("apply-pilot", "record-baseline", "lockout-check", "notify-affected"):
                    if "%s@%s" % (first, b) in by_id and not graph.before("verify-rollout@%s" % a, "%s@%s" % (first, b)):
                        say("H11: %s@%s does not wait for the final verification of %s, and their scopes overlap" % (first, b, a))

    # the input's side
    harden_ids, confirmed_ids = [], []
    for kind, bucket in (("harden", harden_ids), ("if_confirmed", confirmed_ids)):
        for row in _list(handover.get(kind)):
            mid = _mitigation(row.get("mitigation")) if isinstance(row, dict) else None
            if mid:
                bucket.append(mid)
    not_planned = {n["mitigation"] for n in _dicts(plan.get("not_planned")) if isinstance(n.get("mitigation"), str)}
    for mid in set(harden_ids):
        if mid not in planned and mid not in not_planned:
            say("H21: %s is named by the hand-over and is neither planned nor listed under not_planned" % mid)
        if mid in planned and mid in not_planned:
            say("H21: %s is both planned and not planned" % mid)
    for mid in not_planned:
        if mid in stray_subject:
            say("H21: %s is not planned and has steps" % mid)
    suspected_only = set(confirmed_ids) - set(harden_ids)
    listed_suspected = {n.get("mitigation") for n in _dicts(plan.get("if_confirmed"))}
    for mid in suspected_only:
        if mid in planned or mid in stray_subject:
            say("H20: %s is only suspected and is planned" % mid)
        if mid not in listed_suspected and mid not in not_planned:
            say("H20: %s is only suspected and is not listed" % mid)
    for mid in planned:
        if mid in not_planned:
            say("H21: %s planned and not planned" % mid)

    # the temporary measures
    temporary_raw = _list(handover.get("temporary"))
    plain_ids = []
    for t in temporary_raw:
        if isinstance(t, str) and PLAIN.fullmatch(t) and t not in plain_ids:
            plain_ids.append(t)
    rows = _dicts(plan.get("normalize"))
    row_of = {}
    for r in rows:
        row_of.setdefault(r.get("clear_step"), []).append(r)
    cap = 1000
    for x, rs in row_of.items():
        if len(rs) > 1:
            say("H13: %r has %d rows" % (x, len(rs)))
    incomplete = _dicts(plan.get("incomplete"))
    if len(temporary_raw) <= cap:
        for t in plain_ids:
            if t not in row_of:
                say("H13: the temporary measure %s has no row" % t)
    else:
        if not any(i.get("target") == "temporary" for i in incomplete):
            say("H13: more than %d temporary measures and the plan says nothing of the cut" % cap)
    if len(rows) > cap:
        say("H13: %d normalize rows is past the cap of %d" % (len(rows), cap))

    steps_of_input = {}
    for st in _dicts(clear_plan.get("steps")):
        if isinstance(st.get("id"), str):
            steps_of_input.setdefault(st["id"], []).append(st)
    no_lift = handover.get("temporary_with_no_lift")
    max_days = {"isolate-host": 7, "block-endpoint": 7}
    plan_date = _date(plan.get("as_of"))
    clear_date = _date(clear_plan.get("as_of"))
    due_dates = []
    waits_expected = {}
    covering_of = {}
    for r in rows:
        x = r.get("clear_step")
        sub = r.get("subject")
        if not known(r.get("decision")):
            say("H13: the row of %r names a decision that does not exist" % x)
        owner = r.get("owner")
        if not (isinstance(owner, str) and ROLE.fullmatch(owner)):
            say("H13: the owner of %r is %r, which is no role" % (x, owner))
        days = r.get("due_in_days")
        distinct = {json.dumps(st, sort_keys=True) for st in steps_of_input.get(x, [])}
        if not (isinstance(days, int) and not isinstance(days, bool) and days >= 1):
            say("H13: the period of %r is %r" % (x, days))
        else:
            period = max_days.get(r.get("action"), 14)
            if len(distinct) != 1 or not r.get("target") or not r.get("action"):
                period = 7                                  # a row whose step cannot be told is the shortest (F4)
            ceiling = period if severity_plan not in ("HIGH", "CRITICAL") else max(1, period // 2)
            if days > ceiling:
                say("H23: the period of %r is %d days, over %d" % (x, days, ceiling))
            if len(distinct) != 1 and days != ceiling:
                say("H13: the period of %r (no step or a shared one) is %d days, not the shortest %d" % (x, days, ceiling))
        if not (isinstance(r.get("period_why"), str) and r["period_why"]):
            say("H13: the row of %r does not say why its period is what it is" % x)
        dec = r.get("decision")
        confirm = "confirm-in-force@%s" % sub
        if not (confirm in by_id and graph.before(confirm, dec)):
            say("H13: %s has no confirm-in-force before it" % dec)
        # H14
        if known(dec):
            allowed = {"decision:input", confirm}
            allowed_masks = 0
            for a in allowed:
                if a in graph.bit:
                    allowed_masks |= graph.anc.get(a, 0) | (1 << graph.bit[a])
            extra = graph.anc.get(dec, 0) & ~allowed_masks
            if extra:
                names = [n for n, b in graph.bit.items() if extra >> b & 1]
                say("H14: %s waits for %s as well" % (dec, ",".join(sorted(names))[:120]))
        # the date arithmetic
        if plan_date is None:
            if r.get("overdue") is not False or r.get("due_start") != (clear_date.isoformat() if clear_date else None):
                say("H13: no plan date and the row of %r is overdue or does not start on the response plan's date" % x)
            if clear_date is None and r.get("due") is not None:
                say("H13: no date at all and the row of %r has a due date" % x)
        elif True:
            start = plan_date if clear_date is None else min(plan_date, clear_date)
            if isinstance(days, int) and not isinstance(days, bool) and days >= 1:
                try:
                    due = start + datetime.timedelta(days=days)
                except OverflowError:
                    due = None
                if due is not None and (r.get("due_start"), r.get("due"), r.get("overdue")) != (
                        start.isoformat(), due.isoformat(), plan_date > due):
                    say("H13: the dates of %r are %r, expected %s %s %s" % (
                        x, (r.get("due_start"), r.get("due"), r.get("overdue")), start, due, plan_date > due))
        due_dates.append(r)
        # H17, H15, H16, H18, H19
        lifts = [s for s in steps if s.get("action") == "lift" and s.get("subject") == sub]
        lift_id = "lift@%s" % sub
        targets = set()
        if isinstance(x, str) and x in steps_of_input:
            for st in steps_of_input[x]:
                if isinstance(st.get("target"), str) and PLAIN.fullmatch(st["target"]):
                    targets.add(st["target"])
        covering = []
        for mid, m in planned.items():
            where = _list(m.get("where"))
            if not where or targets & set(w for w in where if isinstance(w, str)):
                covering.append(mid)
        covering = sorted(covering)
        # a target in an odd form is read by the planner in a form this file does not compute: only the plain ones are checked
        reliable = bool(steps_of_input.get(x)) and all(
            isinstance(st.get("target"), str) and PLAIN.fullmatch(st["target"]) for st in steps_of_input[x])
        if reliable and r.get("candidates") != covering:
            say("H16: the candidates of %r are %r, expected %r" % (x, r.get("candidates"), covering))
        if len(lifts) > 1:
            say("H17: %r has more than one lift" % x)
        expected_clear = None
        if isinstance(x, str) and PLAIN.fullmatch(x) and x in [t for t in temporary_raw if isinstance(t, str)]:
            if isinstance(no_lift, list):
                expected_clear = x not in [t for t in no_lift if isinstance(t, str)]
            else:
                tg = {st.get("target") for st in steps_of_input.get(x, [])}
                expected_clear = any(st.get("action") in CLEAR_LIFT_ACTIONS and st.get("target") in tg
                                     for st in _dicts(clear_plan.get("steps")))
        if expected_clear is not None and r.get("clear_lifts") is not expected_clear:
            say("H17: clear_lifts of %r is %r and the input says %r" % (x, r.get("clear_lifts"), expected_clear))
        if r.get("clear_lifts") is True:
            if lifts:
                say("H17: CLEAR lifts %r and the plan lifts it too" % x)
            if reliable:
                covering_of[x] = covering
        for s in lifts:
            sid = s["id"]
            if s.get("gate") != "two-person" or s.get("action_effect") == "read-only":
                say("H15: the lift %s is not a two-person change" % sid)
            only = s.get("only_if")
            if not (isinstance(only, dict) and only.get("decision") == dec and
                    set(_list(only.get("answers"))) <= {"lift", "replace"} and _list(only.get("answers"))):
                say("H15: the lift %s is not offered only on lift or replace" % sid)
            if not graph.before(dec, sid):
                say("H15: the lift %s does not wait for its decision" % sid)
            for mid in covering:
                if not graph.before("verify-rollout@%s" % mid, sid):
                    say("H16: %s is lifted before the final verification of %s, which covers its target" % (sid, mid))
            if not any(graph.before(sid, n) and by_id[n].get("action") == "verify-after-lift" and
                       by_id[n].get("subject") == sub for n in by_id):
                say("H18: %s has no verify-after-lift after it" % sid)
        adopt = by_id.get("adopt@%s" % sub)
        verify_adopt = by_id.get("verify-adopt@%s" % sub)
        owner_step = by_id.get("record-owner@%s" % sub)
        if adopt is not None:
            want = {"decision": dec, "answers": ["make-permanent"]}
            if verify_adopt is None:
                say("H19: adopt@%s is not verified" % sub)
            elif not graph.before(adopt["id"], verify_adopt["id"]):
                say("H10: verify-adopt@%s is not after adopt" % sub)
            if owner_step is None:
                say("H19: adopt@%s has no record-owner" % sub)
            elif verify_adopt is not None and not graph.before(verify_adopt["id"], owner_step["id"]):
                say("H19: record-owner@%s is not after verify-adopt" % sub)
            for st in (adopt, verify_adopt):
                if st is not None and st.get("only_if") != want:
                    say("H19: %s has the only_if %r" % (st["id"], st.get("only_if")))
            if not graph.before(dec, adopt["id"]):
                say("H15: adopt@%s does not wait for its decision" % sub)
        elif verify_adopt is not None:
            say("H19: verify-adopt@%s with no adopt" % sub)
        if owner_step is not None and not graph.before(dec, owner_step["id"]):
            say("H19: record-owner@%s is not after its decision" % sub)
    # overdue first
    seen_not_overdue = False
    for r in rows:
        if r.get("overdue") is True and seen_not_overdue:
            say("H13: an overdue row is not first")
        if r.get("overdue") is not True:
            seen_not_overdue = True

    # incomplete rows and the decisions they stand for
    cut = []
    for i in incomplete:
        dec = i.get("decision")
        if isinstance(dec, str) and dec.startswith("decision:unhandled:"):
            if not known(dec):
                say("H21: %s is said in incomplete[] and does not exist" % dec)
            elif decisions[dec].get("default") != "do not proceed":
                say("H21: the default of %s is not do-not-proceed" % dec)
            if known("hand-over@plan") and not graph.before(dec, "hand-over@plan"):
                say("H22: %s is not before the hand-over" % dec)
            if not graph.before("decision:input", dec):
                say("H01: %s is not after decision:input" % dec)
        lacks = i.get("lacks")
        if isinstance(lacks, str) and lacks.startswith("scope:") and isinstance(i.get("target"), str) \
                and i["target"] in planned:
            cut.append(i["target"])
    for mid in cut:
        dec = "decision:unhandled:%s" % mid
        for s in steps:
            if (s.get("subject") == mid and changing(s)) or s.get("action") == "lift":
                if not graph.before(dec, s["id"]):
                    say("H16: scope of %s was cut and %s does not wait for %s" % (mid, s["id"], dec))
    for mid, m in planned.items():
        if len(_list(m.get("where"))) > 5000 + len(rows) + 5:
            say("H21: the scope of %s has %d hosts, past the cap" % (mid, len(_list(m.get("where")))))

    # H16/H17: what CLEAR is asked to wait for
    clear_rows = {c.get("clear_step"): c for c in _dicts((plan.get("handover") or {}).get("clear"))}
    any_wait = False
    for x, covering in covering_of.items():
        entry = clear_rows.get(x)
        names = sorted("verify-rollout@%s" % m for m in covering)
        room = 20 - (1 if cut else 0)
        if len(names) > room:
            names = names[:room - 1] + ["review-coverage@%d" % (len(names) - (room - 1))]
        want = sorted(names + (["scope-unhandled@plan"] if cut else []))
        if entry is None:
            say("H17: %r is lifted by CLEAR and has no handover.clear entry" % x)
            continue
        if entry.get("wait_for") != want:
            say("H16: the wait_for of %r is %r, expected %r" % (x, entry.get("wait_for"), want))
    for c in clear_rows.values():
        if _list(c.get("wait_for")):
            any_wait = True
    if any_wait and STOP_ROW not in _dicts(plan.get("stop")):
        say("H16: a wait_for is not empty and the stop condition is missing")
    handback = (plan.get("handover") or {}).get("hardening_handback")
    if any_wait != (handback is not None):
        say("H16: the hand-back section stands only where a wait_for is not empty")
    if not any_wait and STOP_ROW in _dicts(plan.get("stop")):
        say("H16: the stop condition stands with no wait_for")

    # H22
    hand = "hand-over@plan"
    if hand not in by_id:
        say("H22: there is no hand-over step")
    else:
        for n in by_id:
            if hand in _list(by_id[n].get("after")):
                say("H22: %s follows the hand-over" % n)
        must = [n for n in by_id if n.startswith(("verify-rollout@", "record-measure@", "record-owner@"))]
        must += [d for d in decisions if d.startswith("decision:normalize:")]
        for n in must:
            if not graph.before(n, hand):
                say("H22: %s is not before the hand-over" % n)
        if not graph.before("decision:input", hand):
            say("H22: decision:input is not before the hand-over")
    return said
