"""The read-only MCP server."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from attackharden import mcp
from attackharden.library import DATA

from .support import REPO, make_data, run, tmp

INIT = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}


def call(name, arguments=None, number=1):
    return {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}


def talk(messages, args=(), env=None, raw=None):
    """{id: reply} of a fresh server given the messages (each a line)."""
    sent = raw if raw is not None else "".join(json.dumps(m) + "\n" for m in [INIT, *messages]).encode()
    done = subprocess.run([sys.executable, "-B", "-m", "attackharden.mcp", *args], input=sent, capture_output=True,
                          timeout=300, cwd=REPO, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO),
                                                       **(env or {})})
    replies = [json.loads(line) for line in done.stdout.decode().splitlines()]
    return replies, done.stderr.decode()


def result(name, arguments=None, **kw):
    replies, _ = talk([call(name, arguments)], **kw)
    return replies[1]["result"]


class Hardened(unittest.TestCase):
    def test_a_library_that_cannot_load_is_answered_with_internal_not_a_crash(self):
        from unittest import mock
        with mock.patch.object(mcp, "Tools", side_effect=OSError("broken")), mock.patch.object(mcp, "log"):
            server = mcp.Server(mcp.load_tools(DATA, False))
            server.answer(json.dumps(INIT).encode())
            reply = server.answer(json.dumps(call("harden_list")).encode())
        self.assertIn("internal", json.dumps(reply))

    def test_an_unknown_tool_name_is_quoted_with_repr(self):
        replies, _ = talk([call("x\nstatus: reviewed")])
        message = replies[1]["error"]["message"]
        self.assertEqual(len(message.splitlines()), 1)
        self.assertIn("\\n", message)


class Tools(unittest.TestCase):
    def test_every_tool_is_read_only_and_closed(self):
        replies, _ = talk([{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}])
        tools = replies[1]["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["harden_describe", "harden_find", "harden_gaps", "harden_get", "harden_hash", "harden_lint", "harden_list",
                          "harden_plan"])
        for tool in tools:
            self.assertIs(tool["annotations"]["readOnlyHint"], True)
            self.assertIs(tool["annotations"]["openWorldHint"], False)
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)

    def test_no_tool_takes_a_path(self):
        for tool in mcp.TOOL_LIST:
            for name in tool["inputSchema"]["properties"]:
                self.assertNotIn(name, ("path", "file", "dir", "folder", "data", "context", "url", "binding", "name"))

    def test_structured_content_equals_the_command(self):
        pairs = [("harden_get", {"id": "M1032", "section": "mitre"}, ["get", "M1032", "--section", "mitre", "--json"]),
                 ("harden_get", {"id": "M1032", "platform": "Windows"}, ["get", "M1032", "--platform", "Windows", "--json"]),
                 ("harden_list", {"technique": "T1021.001"}, ["list", "--technique", "T1021.001", "--json"]),
                 ("harden_list", {}, ["list", "--json"]), ("harden_gaps", {}, ["gaps", "--json"]),
                 ("harden_describe", {}, ["describe", "--json"])]
        for name, arguments, argv in pairs:
            with self.subTest(tool=name, arguments=arguments):
                got = result(name, arguments)
                self.assertIs(got["isError"], False)
                self.assertEqual(got["structuredContent"], json.loads(run(*argv)[1]))
                self.assertTrue(got["content"][0]["text"].startswith("status: "))

    def test_an_unknown_id_is_an_error_answer(self):
        got = result("harden_get", {"id": "M1O32"})
        self.assertIs(got["isError"], True)
        found = got["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"], found["error"]["nearest"]), (False, "unknown-id", ["M1032"]))

    def test_a_wrong_section_platform_or_filter(self):
        self.assertEqual(result("harden_get", {"id": "M1032", "section": "nope"})["structuredContent"]["error"]["code"],
                         "unknown-section")
        self.assertEqual(result("harden_get", {"id": "M1032", "platform": "plan9"})["structuredContent"]["error"]["code"],
                         "unknown-platform")
        self.assertIs(result("harden_list", {"platform": "plan9"})["isError"], True)
        self.assertIs(result("harden_list", {"limit": 0})["isError"], True)

    def test_an_unknown_argument_is_refused(self):
        got = result("harden_get", {"id": "M1032", "path": "/etc/passwd"})
        self.assertIs(got["isError"], True)
        self.assertEqual(got["structuredContent"]["error"]["code"], "unknown-argument")
        self.assertNotIn("/etc/passwd", json.dumps(got))

    def test_a_crafted_id_section_or_query_reaches_no_file(self):
        for arguments in ({"id": "../../etc/passwd"}, {"id": "M1032/../../x"}, {"id": "M1032\u0000"},
                          {"id": "M1032", "section": "../../etc/passwd"}, {"id": "M1032", "platform": "/etc/passwd"}):
            with self.subTest(arguments=arguments):
                got = result("harden_get", arguments)
                self.assertIs(got["isError"], True)
                self.assertNotIn("root:", json.dumps(got))
        got = result("harden_find", {"query": "../../etc/passwd root"})
        self.assertNotIn("root:", json.dumps(got))

    def test_no_path_traceback_or_environment_is_printed(self):
        env = {"HARDEN_SECRET": "swordfish-9"}
        for name, arguments in (("harden_get", {"id": "M1032"}), ("harden_get", {"id": "M9999"}), ("harden_list", {}),
                                ("harden_find", {"query": "account"}), ("harden_gaps", {}), ("harden_describe", {})):
            text = json.dumps(result(name, arguments, env=env))
            for secret in (str(Path.home()), str(REPO), "swordfish-9", "Traceback"):
                self.assertNotIn(secret, text)

    def test_find_an_id_in_the_question_comes_first(self):
        # an M-id in any letter case: the measure is first
        for query in ("M1032", "m1032", "about m1032 please"):
            with self.subTest(query=query):
                ids = [i["id"] for i in result("harden_find", {"query": query})["structuredContent"]["data"]["items"]]
                self.assertEqual(ids[0], "M1032")
        # a T-id names the measures that list that technique; the sub-techniques and parent follow
        ids = [i["id"] for i in result("harden_find", {"query": "T1021"})["structuredContent"]["data"]["items"]]
        self.assertIn("M1032", ids[:5])
        # an id that does not exist is named in one line and changes nothing else
        text = result("harden_find", {"query": "T9999.999"})["content"][0]["text"]
        self.assertIn("no measure names T9999.999", text)
        text = result("harden_find", {"query": "M9999"})["content"][0]["text"]
        self.assertIn("M9999 is not a known ID", text)
        # letters or digits beside it make it another word, not an ID
        for query in ("M10324", "xyM1032"):
            said = result("harden_find", {"query": query})
            self.assertEqual(said["structuredContent"]["data"]["items"], [], query)
            self.assertNotIn("known ID", said["content"][0]["text"])
        # a question of filler words only has no terms and no id
        data = result("harden_find", {"query": "how do I"})["structuredContent"]["data"]
        self.assertEqual(data["items"], [])
        # the cookie question: the first hit must not be M1055 (Do Not Mitigate)
        ids = [i["id"] for i in result(
            "harden_find", {"query": "how do I close the hole after a stolen session cookie"}
        )["structuredContent"]["data"]["items"]]
        self.assertTrue(ids, "the cookie question should return at least one measure")
        self.assertNotEqual(ids[0], "M1055")

    def test_two_processes_say_the_same(self):
        a = result("harden_find", {"query": "multi-factor account"}, env={"PYTHONHASHSEED": "1"})
        b = result("harden_find", {"query": "multi-factor account"}, env={"PYTHONHASHSEED": "2", "TZ": "Pacific/Kiritimati"})
        self.assertEqual(a, b)

    def test_find_is_shortened_by_limit_never_by_cutting_json(self):
        got = result("harden_find", {"query": "account access system", "limit": 2})
        found = got["structuredContent"]
        self.assertEqual(len(found["data"]["items"]), 2)
        self.assertIs(found["cut"], True)
        self.assertGreater(found["data"]["more"], 0)
        self.assertEqual(found["data"]["total"], 2 + found["data"]["more"])
        self.assertTrue(all("matched" in i for i in found["data"]["items"]))
        self.assertIs(result("harden_find", {"query": "zzzzzz"})["structuredContent"]["cut"], False)

    def test_a_long_text_is_cut_with_cut_set(self):
        text = "word " * 30_000
        self.assertLessEqual(len(mcp.clean(text, mcp.TEXT_CAP)), mcp.TEXT_CAP + 200)
        self.assertIn("[cut:", mcp.clean(text, mcp.TEXT_CAP))

    def test_a_data_folder_makes_the_answers_private(self):
        data = make_data()
        got = result("harden_list", {}, args=["--data", str(data)])
        self.assertIs(got["structuredContent"]["private"], True)
        self.assertEqual(got["structuredContent"]["data"]["total"], 3)
        self.assertNotIn(str(data), json.dumps(got))


class Protocol(unittest.TestCase):
    def test_a_malformed_message_is_an_error_and_the_server_goes_on(self):
        sent = b"not json\n" + json.dumps(INIT).encode() + b"\n" + b"[1,2]\n" + b'{"jsonrpc":"2.0","id":5,"method":"nope"}\n' \
            + json.dumps(call("harden_gaps", number=6)).encode() + b"\n"
        replies, _ = talk([], raw=sent)
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertEqual(replies[2]["error"]["code"], -32600)
        self.assertEqual(replies[3]["error"]["code"], -32601)
        self.assertIs(replies[4]["result"]["isError"], False)

    def test_an_oversize_message_is_refused_and_the_server_goes_on(self):
        big = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + b"a" * (mcp.MESSAGE_CAP + 10) + b'"}}\n'
        replies, _ = talk([], raw=json.dumps(INIT).encode() + b"\n" + big + json.dumps(call("harden_gaps")).encode() + b"\n")
        self.assertEqual(replies[1]["error"]["code"], -32600)
        self.assertIs(replies[2]["result"]["isError"], False)

    def test_the_stateless_protocol(self):
        meta = {mcp.VERSION_KEY: mcp.MODERN, mcp.CAPABILITIES_KEY: {}}
        sent = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "harden_gaps", "arguments": {}, "_meta": meta}}) + "\n").encode()
        replies, _ = talk([], raw=sent)
        self.assertEqual(replies[0]["result"]["resultType"], "complete")

    def test_a_tool_before_initialize_is_refused(self):
        replies, _ = talk([], raw=(json.dumps(call("harden_gaps")) + "\n").encode())
        self.assertEqual(replies[0]["error"]["code"], -32602)

    def test_the_rate_limit(self):
        server = mcp.Server(mcp.Tools(DATA))
        server.initialized = True
        last = None
        for number in range(mcp.CALLS_PER_MINUTE + 1):
            last = server.answer(json.dumps(call("harden_describe", number=number)).encode())
        self.assertIs(last["result"]["isError"], True)
        self.assertEqual(last["result"]["structuredContent"]["error"]["code"], "rate-limited")


if __name__ == "__main__":
    unittest.main()
