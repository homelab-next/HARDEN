"""What HARDEN emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked.
"""

from . import __version__, contract, model

# weakest first: (word, tier, what it means); the words are status.py's
STATUS = (
    ("skeleton", "none", "MITRE's text only: nothing is written for the platform"),
    ("external", "none", "the classes table (a model's draft until a person has read it) says there is no measure to take"),
    ("rejected", "none", "a written measure fails its checks, and MITRE's text is served in its place"),
    ("drafted", "draft", "written and passes its checks; a model's draft that no person has read, the highest word in this slice"),
    ("reviewed", "checked", "a person other than the author passed this version and the caller authenticated the record; "
                            "none can be in this slice, and nothing has tested it"),
    ("tested", "proven", "a recorded test found the measure holding; not reachable yet: ASSESS exists, but nothing here reads its hand-back"),
)
TITLES = {"summary": "Summary", "mitre": "MITRE's text", "techniques": "Techniques it mitigates",
          "measure": "The measure", "prereq": "Before it", "breaks": "What it breaks", "rollback": "Rollback",
          "verify": "Verification", "residual": "What remains", "d3fend": "D3FEND references",
          "csf": "CSF references", "sources": "Sources"}
PER_PLATFORM = ("measure", "prereq", "breaks", "rollback", "verify", "residual")

# what HARDEN reads of a response plan (design 1.1); nothing else is read, and no unknown key is passed on
CLEAR_READS = ("schema", "library", "version", "sha256", "record_id", "record_sha256", "record_confirmed", "attack_version",
               "as_of", "incomplete", "return_to_hunt", "declaration.severity", "standing.weakest", "handover.harden",
               "handover.if_confirmed", "handover.temporary", "handover.temporary_with_no_lift",
               "steps[].id", "steps[].action", "steps[].target", "steps[].title", "steps[].action_effect",
               "steps[].reversible", "steps[].approver", "steps[].gate", "steps[].breaks", "steps[].rollback",
               "steps[].verify", "steps[].after")
PLAN_EXAMPLE = "attackharden/data/scenarios/hunt-outcome-only"

# design 7: what each part of the private folder gives, counts as, and is without
CONTEXT = {
    "flag": "--context", "variable": "FAMILY_PRIVATE_DIR", "folder": "harden",
    "reads": ["harden/binding.toml"],
    "capabilities": [
        {"read": "measure.<ID>.how, .window", "gives": "shown on the measure's changing steps as how and window",
         "counts": "as written, screened: a command is allowed, a fetch-and-run, hidden text or an instruction is "
                   "withheld, and text that weakens a defence puts two people on the step",
         "without": "how is null"},
        {"read": "protected.target", "gives": "a measure whose scope holds the target is a lock-out measure (H07)",
         "counts": "as written", "without": "no target is protected"},
        {"read": "role.<role>.holder", "gives": "approver_holder beside the role", "counts": "as written, screened",
         "without": "the role's title"},
        {"read": "normalize.days", "gives": "a period, used only where shorter than the rules'",
         "counts": "as written; a longer period is refused", "without": "the rules' period"},
        {"read": "context.toml, acceptances.toml, proposals/", "gives": "nothing in this slice: listed under "
         "context.unused with 'read from H2'", "counts": "not read", "without": "nothing"},
    ],
    "relaxing_keys": ["gate", "status", "action_effect", "reversible", "skip", "default"],
    "block": ["pack_sha256", "fit", "used", "defaults", "refused", "unused", "notes"],
    "fits": ["generic", "partly-fitted", "fitted"],
    "rule": "a pack only adds caution (H24); a key that would relax anything refuses that item; without a folder the "
            "output is byte for byte what it is with none; no tool takes a folder: the server's environment names it",
}

SCHEMAS = {
    "library-catalogue/1": {"private": False, "maps": ["items[].status"],
                            "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    # "private" here is of the schema; each answer says its own
    contract.ANSWER: {"private": False, "hash": None, "maps": ["trust.status", "data.items[].status"]},
    # a hardening plan names the response plan's targets, so it is private; its hash is of the document without it
    "harden-plan/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]}, "maps": ["standing.counts"]},
    # read, never written; its own hash is checked and a plan that does not match is planned as 'hash not verified'
    "clear-plan/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]}, "reads": list(CLEAR_READS),
                     "emitted": False},
}

COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "example": ["describe", "--json"]},
    {"name": "catalogue", "emits": "library-catalogue/1", "arguments": ["date"], "example": ["catalogue", "--json"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "platform"],
     "example": ["get", "M1032", "--section", "mitre", "--json"], "unknown": ["get", "M9999", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["technique", "platform", "status", "kind"],
     "example": ["list", "--technique", "T1021.001", "--json"]},
    {"name": "gaps", "emits": contract.ANSWER, "arguments": [], "example": ["gaps", "--json"]},
    {"name": "hash", "emits": contract.ANSWER, "arguments": ["id"], "example": ["hash", "M1032", "--json"],
     "unknown": ["hash", "M9999", "--json"]},
    {"name": "check", "emits": contract.ANSWER, "arguments": [], "example": ["check", "--json"]},
    # the examples below are run from the repository's folder, over a response plan that ships with the package
    {"name": "plan", "emits": "harden-plan/1",
     "arguments": ["from", "mitigation", "as-of", "min-status", "format", "context"],
     "example": ["plan", "--from", f"{PLAN_EXAMPLE}/clear-plan.json", "--as-of", "2026-12-06", "--json"]},
    {"name": "lint", "emits": contract.ANSWER, "arguments": ["plan", "from", "as-of", "min-status"],
     "example": ["lint", f"{PLAN_EXAMPLE}/harden-plan.json", "--from", f"{PLAN_EXAMPLE}/clear-plan.json",
                 "--as-of", "2026-12-06", "--json"]},
    {"name": "handover", "emits": contract.ANSWER, "arguments": ["plan", "to"],
     "example": ["handover", f"{PLAN_EXAMPLE}/harden-plan.json", "--to", "clear", "--json"]},
    {"name": "scenarios", "emits": contract.ANSWER, "arguments": [], "example": ["scenarios", "--json"]},
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("describe", "find", "gaps", "get", "hash", "lint", "list", "plan")


def document():
    return {
        "schema": contract.DESCRIBE, "contract": contract.CONTRACT, "library": contract.TOKEN,
        "version": __version__, "title": "Hardening measures by MITRE ATT&CK mitigation ID",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{contract.TOKEN}_{command}", "command": command} for command in TOOLS],
        "vocab": {
            "status": [{"word": word, "tier": tier, "means": means} for word, tier, means in STATUS],
            "status_scope": "platform",
            "sections": [{"name": name, "title": TITLES[name], "per_platform": name in PER_PLATFORM}
                         for name in model.SECTIONS],
            "kinds": ["measure"],
            "action_effect": list(model.EFFECTS),
            "reversible": list(model.REVERSIBLE),
            "gates": list(model.GATES),
            "roles": list(model.ROLES),
            "classes": list(model.CLASSES),
            "phases": list(model.PHASES),
            "answers": list(model.ANSWERS),
        },
        "context": CONTEXT,
        "private_inputs": ["--data", "--from", "--context", "FAMILY_PRIVATE_DIR"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, with something left out"},
        "limits": {"text": 60_000, "list": 200},
    }
