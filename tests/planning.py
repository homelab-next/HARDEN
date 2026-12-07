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
