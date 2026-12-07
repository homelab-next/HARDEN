"""describe: what the library emits, from no data folder."""
import json
import unittest

from attackharden import describe, model, status

from .support import make_data, run


def said():
    return json.loads(run("describe", "--json")[1])


class Describe(unittest.TestCase):
    def test_every_status_word_has_a_tier_and_a_meaning_weakest_first(self):
        words = said()["vocab"]["status"]
        self.assertEqual([w["word"] for w in words], list(model.STATUSES))
        self.assertTrue(all(w["tier"] in ("none", "draft", "checked", "proven") and w["means"] for w in words))
        self.assertEqual({w["word"]: w["tier"] for w in words}, {w: status.tier(w) for w in model.STATUSES})

    def test_the_vocabularies(self):
        vocab = said()["vocab"]
        self.assertEqual(vocab["gates"], ["none", "approve", "two-person"])
        self.assertEqual(vocab["action_effect"], ["read-only", "changes", "destructive"])
        self.assertEqual(vocab["kinds"], ["measure"])
        self.assertEqual([s["name"] for s in vocab["sections"]], list(model.SECTIONS))

    def test_every_command_has_an_example_that_runs_and_an_unknown_one(self):
        for command in said()["commands"]:
            with self.subTest(command=command["name"]):
                self.assertEqual(run(*command["example"])[0], 0)
                if "id" in command["arguments"]:
                    code, out, _ = run(*command["unknown"])
                    self.assertEqual((code, json.loads(out)["ok"]), (2, False))

    def test_it_reads_no_data_folder(self):
        data = make_data()
        moved = run("describe", "--json", "--data", str(data / "nothing-here"))
        self.assertEqual(moved[1], run("describe", "--json")[1])
        self.assertEqual(describe.document(), said())

    def test_the_tools_are_the_ones_the_server_serves(self):
        self.assertEqual([t["name"] for t in said()["tools"]],
                         ["harden_describe", "harden_find", "harden_gaps", "harden_get", "harden_hash", "harden_lint", "harden_list",
                          "harden_plan"])


if __name__ == "__main__":
    unittest.main()
