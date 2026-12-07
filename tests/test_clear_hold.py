"""The round trip with CLEAR (design 3.3, 14 item 11): where CLEAR sits beside this repository, its own reader of a
hardening plan is run on every shipped scenario, a cut scope and a plan with more than twenty covering measures, and every
CLEAR-lifted row with a wait_for is read and held. Skipped where CLEAR is not beside."""
import importlib
import json
import sys
import unittest

from attackharden import scenarios, serve

from .planning import LIBRARY, RULES, SCREEN, fresh, sealed
from .support import REPO, tmp

CLEAR = REPO.parent / "CLEAR"


def reader():
    if not (CLEAR / "attackclear" / "hardening.py").is_file():
        raise unittest.SkipTest("CLEAR is not beside this repository")
    if str(CLEAR) not in sys.path:
        sys.path.insert(0, str(CLEAR))
    try:
        return importlib.import_module("attackclear.hardening")
    except Exception:
        raise unittest.SkipTest("CLEAR's reader cannot be imported here") from None


def held(made):
    """What CLEAR's reader makes of a plan: its rows, by the step they hold."""
    path = tmp() / "harden-plan.json"
    path.write_text(json.dumps(made), encoding="utf-8")
    rows, notes, *_ = reader().read(str(path))
    return {(r["lift"] or r["target"]): r for r in rows}, notes


def asked(made):
    return {c["clear_step"]: c for c in made["handover"]["clear"] if c["clear_lifts"] and c["wait_for"]}


class Hold(unittest.TestCase):
    def assert_held(self, made, label):
        rows, notes = held(made)
        want = asked(made)
        for step, entry in want.items():
            found = [r for r in rows.values() if step.partition("@")[2] in (r["target"], "") or r["lift"] == entry["clear_lift"]]
            self.assertTrue(found, (label, step, notes))
            self.assertEqual(found[0]["dropped"], 0, (label, step, notes))
            self.assertEqual(found[0]["wait_for"], entry["wait_for"], (label, step))
        self.assertEqual(len(rows), len(want), (label, notes))

    def test_every_shipped_scenario(self):
        for name in scenarios.names(LIBRARY):
            raw, expect = scenarios.load(LIBRARY, name)
            made = serve.build(raw, LIBRARY, RULES, SCREEN, as_of=expect.get("as_of"))[0]
            self.assert_held(made, name)

    def test_a_cut_scope(self):
        document = fresh()
        document["handover"]["harden"] = [{**document["handover"]["harden"][0],
                                            "where": [f"device:h{i:05d}" for i in range(5100)]}]
        made, _, code = serve.build(json.dumps(sealed(document)).encode(), LIBRARY, RULES, SCREEN, as_of="2026-03-10")
        self.assertEqual(code, 3)
        self.assertTrue(asked(made))
        self.assert_held(made, "cut")

    def test_more_than_twenty_covering_measures(self):
        document = fresh()
        document["handover"]["harden"] += [{"mitigation": n, "where": []} for n in LIBRARY.ids()
                                           if n not in {r["mitigation"] for r in document["handover"]["harden"]}]
        made, _, _ = serve.build(json.dumps(sealed(document)).encode(), LIBRARY, RULES, SCREEN, as_of="2026-03-10")
        want = asked(made)
        self.assertTrue(want)
        self.assertTrue(any(len(c["wait_for"]) == 20 for c in want.values()))
        self.assertTrue(all(len(c["wait_for"]) <= 20 for c in made["handover"]["clear"]))
        self.assert_held(made, "many")


if __name__ == "__main__":
    unittest.main()
