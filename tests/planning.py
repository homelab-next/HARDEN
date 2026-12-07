"""What the planner's tests share: the real hand-over of the response plan, the library and the rules, and a way to ask
about a plan's order from its edges alone."""
import copy
import json

from attackharden import contract, danger, intake, plan, rules
from attackharden.graph import Graph
from attackharden.library import DATA, Library

from .support import REPO

RAW = (REPO / "tests" / "fixtures" / "clear" / "phished-workstation.json").read_bytes()
LIBRARY, RULES, SCREEN = Library(DATA), rules.load(DATA), danger.load(DATA)


def fresh():
    return json.loads(RAW)


def sealed(document):
    document.pop("sha256", None)
    document["sha256"] = contract.sha256(document)
    return document


def handover(document=None, as_of=None):
    return intake.read(fresh() if document is None else document, LIBRARY, RULES, SCREEN, as_of=as_of)


def build(document=None, *, as_of=None, read_as_of=None, **kw):
    """The plan of a response plan (the real one by default)."""
    return plan.build(handover(document, read_as_of or as_of), LIBRARY, RULES, as_of=as_of, **kw)


def nothing(**kw):
    return plan.build(handover(None) if False else intake.read(None, LIBRARY, RULES, SCREEN), LIBRARY, RULES, **kw)


def graph(document):
    g = Graph()
    for step in document["steps"]:
        g.add(step["id"])
    for d in document["decisions"]:
        g.add(d["id"])
    for e in document["edges"]:
        g.edge(e["from"], e["to"], e["kind"], e["rule"], e["why"])
    return g


def step(document, number):
    return next(s for s in document["steps"] if s["id"] == number)


def decision(document, number):
    return next(d for d in document["decisions"] if d["id"] == number)


def ids(document):
    return {s["id"] for s in document["steps"]} | {d["id"] for d in document["decisions"]}


def copy_of(value):
    return copy.deepcopy(value)


def written(reversible="yes", mitigation="M1032", technique="T1021.001"):
    """A library and the rules over a copy of the data folder in which `mitigation` has a written, sound measure for
    every platform it lists (status `drafted`). Removed at the end of the process."""
    import shutil
    from .support import tmp
    data = tmp() / "data"
    shutil.copytree(DATA, data)
    skeleton = json.loads((DATA / "attack" / f"{mitigation}.json").read_text(encoding="utf-8"))
    parts = ['author = "person:a"', 'summary = "Require a second proof of identity at sign-in."',
             'classes = ["auth-path"]', 'effect = "changes"', "", "[[stops]]", f'technique = "{technique}"',
             'part = "Use of a stolen password alone."', ""]
    for name in skeleton["platforms"]:
        parts += [f'[platform."{name.lower()}"]', 'measure = "Require a second proof of identity at sign-in."',
                  'prereq = "A list of the accounts."', 'breaks = "Accounts that cannot give a second proof."',
                  f'reversible = "{reversible}"']
        if reversible != "no":
            parts.append('rollback = "Return the sign-in requirement to what the baseline recorded."')
        parts += ['verify = "A sign-in with one proof is refused on a pilot account."',
                  'residual = "Accounts not on the list still sign in as before."', ""]
    parts += ["[[source]]", 'name = "An invented public guide"', 'licence = "CC0-1.0"', ""]
    (data / "measures").mkdir(exist_ok=True)
    (data / "measures" / f"{mitigation}.toml").write_text("\n".join(parts), encoding="utf-8")
    return Library(data), rules.load(data)


def with_harden(rows, document=None):
    """The response plan with its `harden` rows replaced by (mitigation, [where]) pairs, sealed."""
    document = fresh() if document is None else document
    document["handover"]["harden"] = [{"mitigation": m, "name": "x", "techniques": ["T1021.001"], "where": list(w),
                                       "weakness": "a weakness", "findings": []} for m, w in rows]
    return sealed(document)


def problems(found, clear=None, library=None, plain=None):
    """The lines of the linter over a plan, given what it is to be checked against: the input, the skeleton's IDs and
    the classes table of the library the plan was made over. A plan made from an input is held against the plain plan
    (I31): the plan itself, where none is given (a plan made with no pack is its own plain plan)."""
    import tomllib
    from attackharden import lint
    library = library or LIBRARY
    return lint.problems(found, clear_plan=clear, mitigations=set(library.ids()),
                         plain=found if plain is None and clear is not None else plain,
                         classes=tomllib.loads(library.rules["classes.toml"].decode("utf-8")))
