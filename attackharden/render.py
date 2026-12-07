"""A plan as Markdown, and as the JSON that is printed. Pure; both hold the same content.

Everything shown from another document is data and is shown as such: one line, no mark-up of its own. An incomplete plan
begins with the list of what is missing, in both forms.
"""

import json

from . import contract

CAP = 300
READER = ("text-cut", "not-a-text", "hashed-id")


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


def _c(value):
    """A data value as a code span: nothing in it is read as mark-up."""
    return f"`{_t(value)}`"


def markdown(plan):
    out = []
    if plan["incomplete"]:
        out += ["# INCOMPLETE PLAN", "",
                "This plan is not whole. Each item below is missing something, and the decision named stands before what "
                "waits for it, and before the hand-over. Nothing that waits is to be taken until a person has answered.", ""]
        out += [f"- {_c(r['target'])}: {_c(r['lacks'])}" + (f"; also {_list(r['also'])}" if r.get("also") else "")
                + f" (decide at {_c(r['decision'])})" for r in plan["incomplete"]]
        out.append("")
    weakest = plan["standing"]["weakest"]
    out += ["# Hardening plan", "",
            f"Rests on measure content at {_c(weakest)} at its weakest; rules {_c(plan['standing']['rules'])}. "
            "A person passes every gate; this plan takes no action and never says a route is closed.", ""]
    info = plan["input"]
    dated = _c(plan["as_of"]) if plan["as_of"] else "none (this plan has no date: nothing can be overdue)"
    out += [f"- as of: {dated}; response plan dated: {_c(info['clear_as_of'])}; "
            f"minimum status of content: {_c(plan['min_status'])}",
            f"- response plan: {_c(info['clear_plan_sha256'] or 'none')}; hash checked: {info['clear_plan_hash_ok']}; "
            f"record confirmed: {info['record_confirmed']}; severity {_c(info['severity'])}", ""]
    changed = [d for d in plan["defaults"] if d["what"] in READER]
    if changed:
        out += ["## What the reader changed", "",
                "Each is a text or an ID of the response plan that was cut, was no text, or is shown as a hash.", ""]
        out += [f"- {_c(d['what'])}: {_c(d['used'])} ({_c(d['why'])})" for d in changed]
        out.append("")
    if len(changed) < len(plan["defaults"]):
        out += ["## Defaults used", ""]
        out += [f"- {_c(d['what'])}: {_c(d['used'])} ({_c(d['why'])})" for d in plan["defaults"] if d["what"] not in READER]
        out.append("")
    if plan["normalize"]:
        waits = {c["clear_step"]: c["wait_for"] for c in plan["handover"]["clear"]}
        out += ["## Temporary measures", ""]
        for r in plan["normalize"]:
            due = (f"due {_c(r['due'])} (from {_c(r['due_start'])}; {_c(r['period_why'])})" if r["due"]
                   else f"due {r['due_in_days']} days after the plan is dated ({_c(r['period_why'])})")
            late = " OVERDUE" if r["overdue"] else ""
            if r["clear_lift"]:
                lift = f"the response lifts it ({_c(r['clear_lift'])})"
            elif r["clear_lifts"]:
                lift = "the response lifts it, and the response plan names no lift step"
            else:
                lift = "nothing lifts it but this plan"
            if r["clear_lifts"] and waits.get(r["subject"]):
                lift += f"; ask the response plan to hold its lift until {_list(waits[r['subject']])} are done"
            offered = bool(r["candidates"]) and not r["clear_lifts"]       # `replace` is an option only then
            cover = (f"Candidates to replace it: {_list(r['candidates'])}" if offered
                     else f"Covering measures: {_list(r['candidates'])}")
            said = [f"labels not stated (defaulted): {_list(r['labels_defaulted'])}"] if r["labels_defaulted"] else []
            held = [k for k in ("title", "breaks", "rollback") if str(r[k]).startswith("[withheld:")]
            said += [f"withheld: {_list(held)}"] if held else []
            out.append(f"- {_c(r['subject'])}: owner `{r['owner']}`, {due}{late}; {lift}; decision {_c(r['decision'])}; "
                       f"default: keep in force. {cover}" + "".join(f"; {x}" for x in said))
            out.append(f"  - title (data): {_c(r['title'])}; breaks (data): {_c(r['breaks'])}; rollback (data): {_c(r['rollback'])}")
        out.append("")
    back = plan["handover"].get("hardening_handback")
    if back:
        out += ["## Handing back to the response plan", "",
                f"- the response plan is asked to hold the lift of {_list(back['rows'])}",
                f"- {_c(back['clear_must'])}", f"- {_c(back['executor_carries'])}", ""]
    if plan["measures"]:
        out += ["## Measures", ""]
        out += [f"- `{m['mitigation']}` {_c(m['name'])}: status `{m['status']}`, classes {_list(m['classes'])}, "
                f"scope {_list(m['where'])}" for m in plan["measures"]]
        out.append("")
    if plan["if_confirmed"]:
        out += ["## Listed, not planned: only suspected", ""]
        out += [f"- `{r['mitigation']}` {_c(r['name'])}" for r in plan["if_confirmed"]]
        out.append("")
    if plan["not_planned"]:
        out += ["## Not planned", ""]
        out += [f"- {_c(r['mitigation'])}: {_c(r['why'])}" + (f" (nearest: {_list(r['nearest'])})" if r["nearest"] else "")
                for r in plan["not_planned"]]
        out.append("")
    out += ["## Decisions", ""]
    for d in plan["decisions"]:
        out.append(f"- {_c(d['id'])} ({d['decider']}): {_c(d['question'])} Default: {_c(d['default'])}.")
        for o in d["options"]:
            out.append(f"  - {_c(o['answer'])}: {_c(o['means'])} Directly after: {_list(o['unblocks'])}")
    out += ["", "## Steps, in order of wave", ""]
    for s in plan["steps"]:
        after = f"; after {_list(s['after'])}" if s["after"] else ""
        only = f"; only if {_c(s['only_if']['decision'])} is answered {_list(s['only_if']['answers'])}" if s["only_if"] else ""
        second = f" and `{s['second']}`" if s["second"] else ""
        out.append(f"- wave {s['wave']}: {_c(s['id'])} {_c(s['title'])} ({s['action_effect']}, reversible {s['reversible']}); "
                   f"gate `{s['gate']}`: `{s['approver']}`{second}{after}{only}")
        out.append(f"  - do: {_c(s['do'])}")
        for key in ("how", "window", "approver_holder"):
            if s.get(key):
                out.append(f"  - {key.replace('_', ' ')} (from your private folder, data): {_c(s[key])}")
        if s["action_effect"] != "read-only":
            out += [f"  - breaks: {_c(s['breaks'])}", f"  - rollback: {_c(s['rollback'])}",
                    f"  - verify: {_c(s['verify']['text'])}"]
    block = plan.get("context")
    if block:
        out += ["", "## Private context", "",
                f"The plan was made with a private folder: {_c(block['fit'])} fit; pack {_c(block['pack_sha256'] or 'none')}. "
                "What it gave is shown as data beside the steps; it only adds caution."]
        for key, title in (("used", "Used"), ("refused", "Refused (left out, and the plan is made without it)"),
                           ("notes", "Notes"), ("defaults", "Defaults"), ("unused", "Not read")):
            if block.get(key):
                out += ["", f"{title}:"] + [f"- {_c(x)}" for x in block[key]]
    out += ["", "## Stop when", ""]
    out += [f"- {_c(c['when'])}: halts {_c(c['halts'])}; then {_c(c['then'])}" for c in plan["stop"]]
    out += ["", f"Plan `{plan['sha256']}`", ""]
    return "\n".join(out)
