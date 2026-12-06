"""What HARDEN emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked.
"""

from . import __version__, contract, model

# weakest first: (word, tier, what it means); the words are status.py's
STATUS = (
    ("skeleton", "none", "MITRE's text only: nothing is written for the platform"),
    ("external", "none", "MITRE says there is nothing to do on the defender's own systems"),
    ("rejected", "none", "a written measure fails its checks, and MITRE's text is served in its place"),
    ("drafted", "draft", "written and sound; no review of this version by a person other than its author has passed"),
    ("reviewed", "checked", "a person other than the author passed this version; nothing has tested it"),
    ("tested", "proven", "a recorded test found the measure holding; not reachable before ASSESS exists"),
)
TITLES = {"summary": "Summary", "mitre": "MITRE's text", "techniques": "Techniques it mitigates",
          "measure": "The measure", "prereq": "Before it", "breaks": "What it breaks", "rollback": "Rollback",
          "verify": "Verification", "residual": "What remains", "d3fend": "D3FEND references",
          "csf": "CSF references", "sources": "Sources"}
PER_PLATFORM = ("measure", "prereq", "breaks", "rollback", "verify", "residual")

SCHEMAS = {
    "library-catalogue/1": {"private": False, "maps": ["items[].status"],
                            "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    # "private" here is of the schema; each answer says its own
    contract.ANSWER: {"private": False, "hash": None, "maps": ["trust.status", "data.items[].status"]},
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
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("describe", "find", "gaps", "get", "list")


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
        },
        "private_inputs": ["--data"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, with something left out"},
        "limits": {"text": 60_000, "list": 200},
    }
