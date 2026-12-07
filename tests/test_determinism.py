"""The same input gives the same bytes: in fresh processes under other hash seeds, time zones, locales, working folders
and homes; and for any order of the lists of the input."""
import json
import random
import unittest

from attackharden import contract

from .planning import fresh, sealed
from .support import REPO, run, tmp
from .test_serve import serving

FIXTURE = str(REPO / "tests" / "fixtures" / "clear" / "phished-workstation.json")
ARGS = ("plan", "--from", FIXTURE, "--as-of", "2026-03-10")


class Processes(unittest.TestCase):
    def test_the_same_bytes_from_fresh_processes_under_other_surroundings(self):
        elsewhere = tmp()
        settings = [{"PYTHONHASHSEED": "0"}, {"PYTHONHASHSEED": "1"}, {"PYTHONHASHSEED": "random", "TZ": "Pacific/Kiritimati"},
                    {"PYTHONHASHSEED": "random", "LC_ALL": "tr_TR.UTF-8", "LANG": "tr_TR.UTF-8"},
                    {"PYTHONHASHSEED": "random", "HOME": str(elsewhere), "TZ": "America/St_Johns"}]
        for form in ("--json", "--format=md"):
            seen = set()
            for env in settings:
                code, out, err = run(*ARGS, form, env=env, cwd=elsewhere)
                self.assertEqual((code, err), (0, ""), env)
                seen.add(out)
            self.assertEqual(len(seen), 1, form)

    def test_an_incomplete_plan_too(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999"})
        path = tmp() / "i.json"
        path.write_text(json.dumps(sealed(document)), encoding="utf-8")
        seen = {run("plan", "--from", str(path), "--json", env={"PYTHONHASHSEED": seed})[1:2] for seed in ("0", "1", "7")}
        self.assertEqual(len(seen), 1)


def same(found):
    """A plan with what depends on the bytes of the input's order, and not on the input's content, left out."""
    return contract.canonical({**found, "sha256": "", "input": {**found["input"], "clear_plan_sha256": ""}})


class Shuffles(unittest.TestCase):
    def test_any_order_of_any_list_gives_the_same_plan(self):
        want = same(serving(fresh())[0])
        for seed in range(3):
            rng = random.Random(seed)
            document = fresh()

            def mix(value):
                if isinstance(value, list):
                    for inner in value:
                        mix(inner)
                    rng.shuffle(value)
                elif isinstance(value, dict):
                    for inner in value.values():
                        mix(inner)
            mix(document)
            self.assertEqual(same(serving(sealed(document))[0]), want, seed)

    def test_the_same_for_an_incomplete_input(self):
        def made(seed):
            document = fresh()
            document["handover"]["harden"].append({"mitigation": "M9999"})
            document["handover"]["temporary"].append("ghost@device:zz")
            random.Random(seed).shuffle(document["handover"]["temporary"])
            random.Random(seed).shuffle(document["handover"]["harden"])
            return same(serving(sealed(document))[0])
        self.assertEqual(len({made(seed) for seed in range(4)}), 1)
