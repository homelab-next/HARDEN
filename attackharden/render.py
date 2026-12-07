"""A plan as Markdown, and as the JSON that is printed. Pure; both hold the same content.

Everything shown from another document is data and is shown as such: one line, no mark-up of its own. An incomplete plan
begins with the list of what is missing, in both forms.
"""

import json

from . import contract

CAP = 300


def _t(value):
    """A text as data in a line of Markdown: no back tick, and nothing that looks like a heading or a list."""
    return " ".join(str(value).replace("`", "'").split())[:CAP * 2]


def _list(values):
    return ", ".join(f"`{_t(v)}`" for v in values) or "none"


def document(plan):
    """The plan as the JSON that is printed: the list of what is missing first where there is one, then the rest in
    order of key. The hash is of the canonical document, so the order of keys here changes nothing."""
    first = {"incomplete": plan["incomplete"]} if plan["incomplete"] else {}
    return {**first, **{k: plan[k] for k in sorted(plan)}}


def dumps(plan):
    return json.dumps(document(plan), indent=1, ensure_ascii=False) + "\n"


def markdown(plan):
    out = []
    if plan["incomplete"]:
        out += ["# INCOMPLETE PLAN", "",
                "This plan is not whole. Each item below is missing something, and the decision named stands before what "
                "waits for it, and before the hand-over. Nothing that waits is to be taken until a person has answered.", ""]
        out += [f"- `{_t(r['target'])}`: {_t(r['lacks'])} (decide at `{_t(r['decision'])}`)" for r in plan["incomplete"]]
        out.append("")
    weakest = plan["standing"]["weakest"]
    out += ["# Hardening plan", "",
            f"Rests on measure content at `{weakest}` at its weakest; rules `{plan['standing']['rules']}`. "
            "A person passes every gate; this plan takes no action and never says a route is closed.", ""]
    info = plan["input"]
    out += [f"- as of: `{plan['as_of']}`; minimum status of content: `{plan['min_status']}`",
            f"- response plan: `{_t(info['clear_plan_sha256'] or 'none')}`; hash checked: {info['clear_plan_hash_ok']}; "
            f"record confirmed: {info['record_confirmed']}; severity `{_t(info['severity'])}`", ""]
    if plan["defaults"]:
        out += ["## Defaults used", ""]
        out += [f"- `{_t(d['what'])}`: {_t(d['used'])} ({_t(d['why'])})" for d in plan["defaults"]]
        out.append("")
    if plan["normalize"]:
        out += ["## Temporary measures", ""]
        for r in plan["normalize"]:
            due = f"due `{r['due']}`" if r["due"] else f"due {r['due_in_days']} days after the plan is dated"
            late = " OVERDUE" if r["overdue"] else ""
            lift = (f"the response lifts it (`{_t(r['clear_lift'])}`)" if r["clear_lift"]
                    else "the response lifts it" if r["clear_lifts"] else "nothing lifts it but this plan")
            out.append(f"- `{_t(r['subject'])}`: owner `{r['owner']}`, {due}{late}; {lift}; decision `{_t(r['decision'])}`; "
                       f"default: keep in force. Candidates to replace it: {_list(r['candidates'])}")
            out.append(f"  - title (data): {_t(r['title'])}; breaks (data): {_t(r['breaks'])}")
        out.append("")
    if plan["measures"]:
        out += ["## Measures", ""]
        out += [f"- `{m['mitigation']}` {_t(m['name'])}: status `{m['status']}`, classes {_list(m['classes'])}, "
                f"scope {_list(m['where'])}" for m in plan["measures"]]
        out.append("")
    if plan["if_confirmed"]:
        out += ["## Listed, not planned: only suspected", ""]
        out += [f"- `{r['mitigation']}` {_t(r['name'])}" for r in plan["if_confirmed"]]
        out.append("")
    if plan["not_planned"]:
        out += ["## Not planned", ""]
        out += [f"- `{_t(r['mitigation'])}`: {_t(r['why'])}" + (f" (nearest: {_list(r['nearest'])})" if r["nearest"] else "")
                for r in plan["not_planned"]]
        out.append("")
    out += ["## Decisions", ""]
    for d in plan["decisions"]:
        out.append(f"- `{_t(d['id'])}` ({d['decider']}): {_t(d['question'])} Default: {_t(d['default'])}.")
    out += ["", "## Steps, in order of wave", ""]
    for s in plan["steps"]:
        after = f"; after {_list(s['after'])}" if s["after"] else ""
        only = f"; only if `{_t(s['only_if']['decision'])}` is answered {_list(s['only_if']['answers'])}" if s["only_if"] else ""
        second = f" and `{s['second']}`" if s["second"] else ""
        out.append(f"- wave {s['wave']}: `{_t(s['id'])}` {_t(s['title'])} ({s['action_effect']}, reversible {s['reversible']}); "
                   f"gate `{s['gate']}`: `{s['approver']}`{second}{after}{only}")
    out += ["", "## Stop when", ""]
    out += [f"- {_t(c['when'])}: halts {_t(c['halts'])}; then {_t(c['then'])}" for c in plan["stop"]]
    out += ["", f"Plan `{plan['sha256']}`", ""]
    return "\n".join(out)
