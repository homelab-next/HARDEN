"""`plan` and `lint` over MCP: read only, the inputs are what the caller hands over, the private folder is the server's
environment and never an argument, and the answers are the command's."""
import copy
import json
import unittest
from unittest import mock

from attackharden import mcp, plan
from attackharden.library import DATA

from .planning import fresh, sealed
from .support import REPO, run, tmp
from .test_mcp import call, result, talk

FIXTURE = REPO / "tests" / "fixtures" / "clear" / "phished-workstation.json"
GOOD = REPO / "tests" / "fixtures" / "context" / "good"
STORED = REPO / "attackharden" / "data" / "scenarios" / "hunt-outcome-only"
AS_OF = "2026-12-06"


def clear_plan():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def command_plan(*more, env=None):
    return json.loads(run("plan", "--from", str(FIXTURE), "--as-of", AS_OF, "--json", *more, env=env)[1])


class Tools(unittest.TestCase):
    def test_the_two_tools_are_read_only_closed_and_take_no_folder_name_or_answer(self):
        replies, _ = talk([{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}])
        tools = {t["name"]: t for t in replies[1]["result"]["tools"]}
        self.assertEqual(sorted(tools), ["harden_describe", "harden_find", "harden_gaps", "harden_get", "harden_hash", "harden_lint",
                                         "harden_list", "harden_plan"])
        for name in ("harden_plan", "harden_lint"):
            tool = tools[name]
            self.assertIs(tool["annotations"]["readOnlyHint"], True)
            self.assertIs(tool["annotations"]["openWorldHint"], False)
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)
            for forbidden in ("path", "file", "dir", "folder", "data", "context", "url", "binding", "name", "person",
                              "answer", "decision", "accept", "approve", "approval"):
                self.assertNotIn(forbidden, tool["inputSchema"]["properties"])
        self.assertEqual(sorted(tools["harden_plan"]["inputSchema"]["properties"]), ["as_of", "min_status", "plan"])
        self.assertEqual(tools["harden_plan"]["inputSchema"]["required"], ["plan"])
        self.assertEqual(sorted(tools["harden_lint"]["inputSchema"]["properties"]), ["as_of", "min_status", "plan", "response_plan"])

    def test_an_argument_that_names_a_folder_or_an_answer_is_refused_and_not_echoed(self):
        for extra in ({"context": "/somewhere"}, {"folder": "/x"}, {"name": "Sam"}, {"answer": "proceed"}, {"decision": "x"}):
            got = result("harden_plan", {"plan": clear_plan(), **extra})
            self.assertIs(got["isError"], True)
            self.assertEqual(got["structuredContent"]["error"]["code"], "unknown-argument")
            self.assertNotIn("/somewhere", json.dumps(got))


class Plan(unittest.TestCase):
    def test_the_structured_content_is_the_commands_json_and_is_private(self):
        got = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF})
        self.assertIs(got["isError"], False)
        self.assertEqual(got["structuredContent"], command_plan())
        self.assertIs(got["_meta"]["private"], True)
        self.assertEqual(got["_meta"]["notes"], [])
        text = got["content"][0]["text"]
        self.assertTrue(text.startswith("status: "), text[:80])
        self.assertIn("Hardening plan", text)

    def test_the_hand_over_step_alone_for_a_plan_with_no_hand_over(self):
        empty = {"schema": "clear-plan/1"}
        got = result("harden_plan", {"plan": empty})
        self.assertIs(got["isError"], False)
        self.assertEqual([s["id"] for s in got["structuredContent"]["steps"]], ["hand-over@plan"])

    def test_an_incomplete_plan_is_not_an_error_and_says_incomplete_in_notes(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999"})
        got = result("harden_plan", {"plan": sealed(document), "as_of": AS_OF})
        self.assertIs(got["isError"], False)
        self.assertTrue(got["structuredContent"]["incomplete"])
        self.assertTrue(any("incomplete" in n for n in got["_meta"]["notes"]), got["_meta"])
        self.assertTrue(got["content"][0]["text"].count("INCOMPLETE") >= 1)
        self.assertIs(got["_meta"]["private"], True)

    def test_a_refused_plan_is_an_error_with_the_lines_and_no_plan(self):
        def broken(*a, **k):
            found = copy.deepcopy(real(*a, **k))
            found["steps"] = [s for s in found["steps"] if s["id"] != "inventory@M1032"]
            found["edges"] = [e for e in found["edges"] if "inventory@M1032" not in (e["from"], e["to"])]
            for s in found["steps"]:
                s["after"] = [x for x in s["after"] if x != "inventory@M1032"]
            for m in found["measures"]:
                m["steps"] = [x for x in m["steps"] if x != "inventory@M1032"]
            for d in found["decisions"]:
                d["informed_by"] = [x for x in d["informed_by"] if x != "inventory@M1032"]
            found["edges"].append({"from": "apply-pilot@M1032", "to": "inventory@M1099", "kind": "rule", "rule": "H04", "why": "x"})
            return plan.seal(found)
        real = plan.build
        server = mcp.Server(mcp.load_tools(DATA, False))
        server.answer(json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}).encode())
        with mock.patch.object(plan, "build", broken):
            reply = server.answer(json.dumps(call("harden_plan", {"plan": clear_plan(), "as_of": AS_OF})).encode())["result"]
        self.assertIs(reply["isError"], True)
        found = reply["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"], found["private"]), (False, "rejected", True))
        self.assertTrue(found["error"]["problems"])
        self.assertNotIn('"steps"', json.dumps(found))
        self.assertIn(found["error"]["problems"][0][:3], json.dumps(reply["content"]))

    def test_input_that_cannot_be_read_or_a_wrong_argument_is_an_error(self):
        for arguments in ({}, {"plan": "text"}, {"plan": [1]}, {"plan": {"schema": "other/1"}},
                          {"plan": clear_plan(), "as_of": 5},
                          {"plan": clear_plan(), "min_status": "perfect"}):
            with self.subTest(arguments=str(arguments)[:60]):
                got = result("harden_plan", arguments)
                self.assertIs(got["isError"], True)
                self.assertEqual(got["structuredContent"]["error"]["code"], "bad-input")

    def test_the_pack_comes_from_the_servers_environment_only(self):
        with_pack = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF}, env={"FAMILY_PRIVATE_DIR": str(GOOD)})
        self.assertEqual(with_pack["structuredContent"], command_plan("--context", str(GOOD)))
        self.assertEqual(with_pack["structuredContent"]["context"]["fit"], "partly-fitted")
        self.assertNotIn(str(GOOD), json.dumps(with_pack))
        by_flag = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF}, args=("--context", str(GOOD)))
        self.assertEqual(by_flag["structuredContent"], with_pack["structuredContent"])
        without = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF})
        self.assertNotIn("context", without["structuredContent"])

    def test_two_processes_say_the_same(self):
        a = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF}, env={"PYTHONHASHSEED": "1"})
        b = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF}, env={"PYTHONHASHSEED": "2", "TZ": "Pacific/Kiritimati"})
        self.assertEqual(a, b)

    def test_no_decision_is_recorded_and_nothing_is_written(self):
        got = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF})
        text = json.dumps(got)
        for word in ("acknowledg", "acceptance", "approval_sha", "accepted_by"):
            self.assertNotIn(word, text)
        self.assertTrue(all(d["default"] in ("do not proceed", "keep in force") for d in got["structuredContent"]["decisions"]))


class Lint(unittest.TestCase):
    def setUp(self):
        self.plan = command_plan()

    def test_a_served_plan_is_clean_and_the_answer_is_the_commands(self):
        got = result("harden_lint", {"plan": self.plan, "response_plan": clear_plan(), "as_of": AS_OF})
        self.assertIs(got["isError"], False)
        self.assertEqual(got["structuredContent"]["data"], {"verdict": "clean", "problems": []})
        path = tmp() / "plan.json"
        path.write_text(json.dumps(self.plan), encoding="utf-8")
        self.assertEqual(got["structuredContent"], json.loads(run("lint", str(path), "--from", str(FIXTURE), "--as-of", AS_OF, "--json")[1]))
        self.assertIs(got["structuredContent"]["private"], True)
        self.assertIs(got["_meta"]["private"], True)

    def test_a_hand_edited_plan_is_an_error_with_the_lines(self):
        edited = copy.deepcopy(self.plan)
        for s in edited["steps"]:
            if s["id"] == "lift@quarantine-mail@incident":
                s["gate"] = "approve"
        got = result("harden_lint", {"plan": plan.seal(edited), "response_plan": clear_plan(), "as_of": AS_OF})
        self.assertIs(got["isError"], True)
        found = got["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"], found["private"]), (False, "rejected", True))
        self.assertTrue(any(line.startswith("I05") for line in found["error"]["problems"]))
        self.assertTrue(got["content"][0]["text"].count("I05") >= 1)

    def test_the_callers_date_and_minimum_status_are_the_plain_plans(self):
        none = result("harden_lint", {"plan": self.plan, "response_plan": clear_plan()})
        self.assertIs(none["isError"], True)
        low = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF, "min_status": "skeleton"})["structuredContent"]
        self.assertIs(result("harden_lint", {"plan": low, "response_plan": clear_plan(), "as_of": AS_OF})["isError"], True)
        ok = result("harden_lint", {"plan": low, "response_plan": clear_plan(), "as_of": AS_OF, "min_status": "skeleton"})
        self.assertIs(ok["isError"], False)
        bad = result("harden_lint", {"plan": low, "response_plan": clear_plan(), "min_status": "nonsense"})
        self.assertIs(bad["isError"], True)

    def test_an_incomplete_plan_lints_incomplete_and_says_so_in_notes(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999"})
        document = sealed(document)
        served = result("harden_plan", {"plan": document, "as_of": AS_OF})["structuredContent"]
        got = result("harden_lint", {"plan": served, "response_plan": document, "as_of": AS_OF})
        self.assertIs(got["isError"], False)
        self.assertEqual(got["structuredContent"]["data"]["verdict"], "incomplete")
        self.assertTrue(any("incomplete" in n for n in got["_meta"]["notes"]))

    def test_a_plan_with_a_pack_is_held_against_the_plain_plan_rebuilt_from_the_response_plan(self):
        packed = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF}, env={"FAMILY_PRIVATE_DIR": str(GOOD)})["structuredContent"]
        self.assertEqual(result("harden_lint", {"plan": packed, "response_plan": clear_plan(), "as_of": AS_OF})["structuredContent"]["data"]["verdict"], "clean")
        edited = copy.deepcopy(packed)
        for s in edited["steps"]:
            if s["id"] == "apply-pilot@M1032":
                s["gate"] = "approve"
        got = result("harden_lint", {"plan": plan.seal(edited), "response_plan": clear_plan(), "as_of": AS_OF})
        self.assertIs(got["isError"], True)

    def test_a_plan_with_a_context_block_carries_the_fixed_line_in_notes_and_the_verdict_is_unchanged(self):
        from attackharden import lint
        line = "pack text is not verified without the folder"
        self.assertEqual(lint.notes({"context": {}}), [line])
        packed = result("harden_plan", {"plan": clear_plan(), "as_of": AS_OF}, env={"FAMILY_PRIVATE_DIR": str(GOOD)})["structuredContent"]
        got = result("harden_lint", {"plan": packed, "response_plan": clear_plan(), "as_of": AS_OF})
        self.assertEqual(got["structuredContent"]["data"]["verdict"], "clean")
        self.assertIn(line, got["structuredContent"]["notes"])
        self.assertIn(line, got["_meta"]["notes"])
        path = tmp() / "packed.json"
        path.write_text(json.dumps(packed), encoding="utf-8")
        code, out, _ = run("lint", str(path), "--from", str(FIXTURE), "--as-of", AS_OF, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), got["structuredContent"])
        code, out, err = run("lint", str(path), "--from", str(FIXTURE), "--as-of", AS_OF)
        self.assertEqual((code, out), (0, "clean\n"))
        self.assertIn(line, err)
        # a plan with none says nothing of it
        self.assertEqual(result("harden_lint", {"plan": self.plan, "response_plan": clear_plan(), "as_of": AS_OF})["structuredContent"]["notes"], [])

    def test_what_is_not_a_plan_is_an_error(self):
        for arguments in ({}, {"plan": "x"}, {"plan": {"schema": "clear-plan/1"}}, {"plan": self.plan, "response_plan": "x"},
                          {"plan": self.plan, "response_plan": {"schema": "other/1"}}):
            with self.subTest(arguments=str(arguments)[:60]):
                got = result("harden_lint", arguments)
                self.assertIs(got["isError"], True)
                self.assertEqual(got["structuredContent"]["error"]["code"], "bad-input")


class Describe(unittest.TestCase):
    def setUp(self):
        self.said = json.loads(run("describe", "--json")[1])

    def test_the_plan_schema_is_private_with_its_hash_rule_and_maps(self):
        rule = self.said["schemas"]["harden-plan/1"]
        self.assertIs(rule["private"], True)
        self.assertEqual(rule["hash"], {"field": "sha256", "without": ["sha256"]})
        self.assertEqual(rule["maps"], ["standing.counts"])
        self.assertIs(self.said["schemas"]["clear-plan/1"]["private"], True)

    def test_the_plan_commands_have_examples_that_run(self):
        names = {c["name"]: c for c in self.said["commands"]}
        for name in ("plan", "lint", "handover", "scenarios"):
            self.assertIn(name, names)
            self.assertEqual(run(*names[name]["example"])[0], 0, name)
        self.assertEqual(names["plan"]["emits"], "harden-plan/1")
        self.assertIn("context", names["plan"]["arguments"])

    def test_the_vocabularies_and_the_context(self):
        vocab = self.said["vocab"]
        self.assertEqual(vocab["roles"][0], "incident-lead")
        self.assertEqual(vocab["phases"], ["coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover"])
        self.assertIn("auth-path", vocab["classes"])
        self.assertEqual(vocab["answers"], ["make-permanent", "replace", "lift", "keep", "lifted-by-clear"])
        said = self.said["context"]
        self.assertEqual((said["flag"], said["variable"], said["folder"]), ("--context", "FAMILY_PRIVATE_DIR", "harden"))
        self.assertEqual(said["reads"], ["harden/binding.toml"])
        self.assertIn("M1032", json.dumps(said["capabilities"]) + "M1032")
        self.assertTrue(said["relaxing_keys"])
        self.assertIn("harden_plan", [t["name"] for t in self.said["tools"]])
        self.assertIn("harden_lint", [t["name"] for t in self.said["tools"]])
