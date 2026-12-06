"""The measures as a Model Context Protocol server over stdio: read-only, standard library only.

    python3 -m attackharden.mcp [--data DIR]          (installed: hardenplan-mcp)

It speaks the stateless protocol of 2026-07-28 (server/discover; every request carries _meta) and, for clients that
open with "initialize", 2025-11-25 and 2025-06-18. Messages are JSON-RPC 2.0, one a line. stdout holds protocol only;
everything else goes to stderr. No input makes it exit; it exits when stdin closes.

No tool takes a path, a folder, a person's name or an answer: the data folder is the one the operator started the
server with. Nothing is ever written, run or fetched. Every result starts with how far the measure can be trusted, and
beside the text has structuredContent: the library-answer/1 that the command line's --json prints, or for
harden_describe the library-describe/1 document.
"""

import argparse
import json
import math
import os
import re
import sys
import time
import traceback
from collections import Counter, deque

from . import __version__, cli, contract, describe, status
from .library import DATA, Library
from .model import SECTIONS, STATUSES, UnknownId, UnknownPlatform, UnknownSection

MODERN = "2026-07-28"
# the handshake revisions, the newest first
LEGACY = ("2025-11-25", "2025-06-18")
SERVER = {"name": "harden", "version": __version__}
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"

MESSAGE_CAP = 1_000_000          # bytes of one incoming line
TEXT_CAP = 60_000                # characters of one tool answer
ERROR_CAP = 600
ID_CAP = 200
CALLS_PER_MINUTE = 600

PARSE_ERROR, INVALID_REQUEST, NO_METHOD, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022

ID_FORM = re.compile(r"M[0-9]{4}")
# words that say nothing about which measure is meant
STOPWORDS = frozenset("a an and are as at be by for from has have in into is it its of on or that the their them this "
                      "to was were which who with".split())
# a word found in the name counts most, then in a technique's name, then in MITRE's description
WEIGHTS = (5, 3, 1)


def log(text):
    print(f"hardenplan-mcp: {text}", file=sys.stderr, flush=True)


def clean(text, cap):
    """Text of the files or of a request as it may be sent: printable, and no longer than cap."""
    said = "".join(c if c.isprintable() or c in "\n\t" else " " for c in text[:cap + 1])
    if len(text) <= cap:
        return said
    note = "\n[cut: the answer is longer than the cap; ask for one section, one platform or a smaller limit]"
    return said[:cap].rsplit("\n", 1)[0] + note


def words(text):
    # a plural finds its singular
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w
            for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS]


class ToolError(Exception):
    """What a tool answers instead of a result; the message says what would be right. code: the contract's."""

    def __init__(self, said, head=None, code="bad-input", nearest=()):
        super().__init__(said)
        self.head, self.code, self.nearest = head, code, list(nearest)


class ProtocolError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.data = code, data


def text_argument(arguments, name, cap=100, required=False):
    value = arguments.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > cap:
        raise ToolError(f"{name} must be a text of 1 to {cap} characters")
    return value


def limit_argument(arguments, default, most):
    value = arguments.get("limit")
    if value is None:
        return default
    if type(value) is not int or not 1 <= value <= most:
        raise ToolError(f"limit must be a whole number from 1 to {most}")
    return value


class Tools:
    def __init__(self, data_dir, private=False):
        """private: whether the answers may hold more than the package's own data."""
        self.library, self.private = Library(data_dir), private
        self._words = None

    def line(self, number):
        measure = self.library.measure(number)
        return f"{number} {measure.name} | {cli.status_line(measure, self.library.records(number))[len('status: '):]}"

    def summary(self, numbers):
        """The first line of an answer about several measures: their status, counted per platform."""
        counts = {}
        for number in numbers:
            measure = self.library.measure(number)
            for platform, word in status.words_of(measure, self.library.records(number)).items():
                counts.setdefault(platform, Counter())[word] += 1
        if not counts:
            return "status: none (no measure is in this answer)"
        said = "; ".join(f"{p} " + ", ".join(f"{k}={n}" for k, n in sorted(c.items())) for p, c in sorted(counts.items()))
        return f"status: {said} (only a measure that is reviewed has been looked at by a second person)"

    # the tools: each gives (the text, the structured content)

    def harden_describe(self, arguments):
        said = describe.document()
        return (f"status: none (no measure is in this answer)\nharden {said['version']}, contract {said['contract']}: "
                f"{len(said['commands'])} commands, {len(said['tools'])} tools; the structured content lists its "
                "schemas and words", said)

    def measure_id(self, arguments):
        number = text_argument(arguments, "id", 40, required=True)
        if not ID_FORM.fullmatch(number) or number not in self.library.ids():
            near = self.library.nearest(number)
            raise ToolError(f"unknown mitigation {number[:40]!r}: an ID is like M1032"
                            + (f"; nearest valid ID: {near[0]}" if near else ""), code="unknown-id", nearest=near[:1])
        return number

    def harden_get(self, arguments):
        number = self.measure_id(arguments)
        section = text_argument(arguments, "section")
        if section is not None and section not in SECTIONS:
            raise ToolError(f"unknown section {section[:40]!r}; valid: {', '.join(SECTIONS)}", code="unknown-section")
        args = argparse.Namespace(id=number, section=section, platform=text_argument(arguments, "platform"))
        measure, platform, missing, body = cli.read(self.library, args)
        records = self.library.records(number)
        head = cli.status_line(measure, records, platform)
        text = body if body else f"nothing is written yet for: {', '.join(missing)}"
        # the cap is of the whole answer; the structured content is cut where the text is
        room = TEXT_CAP - len(head) - 1
        cut = len(text) > room
        said = cli.get_answer(measure, records, section, platform, clean(body, room) if cut else body, missing,
                              self.private, cut)
        return f"{head}\n{text}", said

    def harden_list(self, arguments):
        technique, platform, wanted, kind = (text_argument(arguments, name)
                                             for name in ("technique", "platform", "status", "kind"))
        limit = limit_argument(arguments, 200, 200)
        found = cli.listed(self.library, technique, platform, wanted, kind)
        shown = found[:limit]
        lines = [self.summary(shown), f"{len(found)} measures match", *(self.line(n) for n in shown)]
        if len(found) > limit:
            lines.append(f"and {len(found) - limit} more, not shown at limit {limit}")
        folded = platform.casefold() if platform else None
        return "\n".join(lines), cli.list_answer(self.library, found, folded, limit, self.private)

    def index(self):
        """{ID: (words of its name, of its techniques' names, of its description)}, made once."""
        if self._words is None:
            self._words = {}
            for number in self.library.ids():
                measure = self.library.measure(number)
                self._words[number] = tuple(frozenset(words(t)) for t in (
                    measure.name, " ".join(t["name"] for t in measure.techniques), measure.skeleton["description"]))
        return self._words

    def harden_find(self, arguments):
        query = text_argument(arguments, "query", 500, required=True)
        limit = limit_argument(arguments, 10, 50)
        terms = list(dict.fromkeys(words(query)))[:32]
        index = self.index()
        scores, matched = Counter(), {}
        for term in terms:
            hits = {}
            for number, fields in index.items():
                weight = sum(w for w, field in zip(WEIGHTS, fields) if term in field)
                if weight:
                    hits[number] = weight
            for number, weight in hits.items():
                # a word that few measures have says more
                scores[number] += weight * math.log(1 + len(index) / len(hits))
                matched.setdefault(number, []).append(term)
        ranked = sorted(scores, key=lambda n: (-scores[n], n))[:limit]
        items = [{"id": n, "title": self.library.measure(n).name,
                  "status": status.words_of(self.library.measure(n), self.library.records(n)), "matched": matched[n]}
                 for n in ranked]
        more = len(scores) - len(items)
        said = contract.answer("find", {"total": len(scores), "items": items, "more": more}, cut=more > 0,
                               private=self.private)
        if not ranked:
            return "status: none (no measure matched)\nkeyword match over names, techniques and descriptions", said
        lines = [self.summary(ranked), f"{len(scores)} measures have a word of the query; the best {len(items)}, "
                 "by keyword score:", *(f"{self.line(n)} | matched: {', '.join(matched[n])}" for n in ranked)]
        return "\n".join(lines), said

    def harden_gaps(self, arguments):
        limit = limit_argument(arguments, 200, 200)
        found = cli.unwritten(self.library)
        lines = [self.summary(found[:limit]), f"{len(found)} measures have nothing written"]
        lines += [f"{n} {self.library.measure(n).name}: {len(self.library.measure(n).techniques)} techniques"
                  for n in found[:limit]]
        if len(found) > limit:
            lines.append(f"and {len(found) - limit} more, not shown at limit {limit}")
        return "\n".join(lines), cli.gaps_answer(self.library, found, limit, self.private)


def _tool(name, description, properties, required=()):
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {"name": name, "description": description, "inputSchema": schema,
            "annotations": {"readOnlyHint": True, "openWorldHint": False}}


def _string(description, **more):
    return {"type": "string", "description": description, **more}


def _limit(default, most):
    return {"type": "integer", "minimum": 1, "maximum": most, "description": f"at most this many; {default} if absent"}


# in a fixed order, so that a client can cache the list
TOOL_LIST = [
    _tool("harden_describe", "What this library emits: its schemas, tools, status words and sections, as "
                             "library-describe/1 in the structured content.", {}),
    _tool("harden_find", "Mitigation IDs ranked by plain keyword match of free text against measure names, technique "
                         "names and MITRE descriptions. No model; synonyms are not matched.",
          {"query": _string("words to look for", maxLength=500), "limit": _limit(10, 50)}, ["query"]),
    _tool("harden_gaps", "The measures with nothing written for them, with their techniques.", {"limit": _limit(200, 200)}),
    _tool("harden_get", "One section of a measure of a MITRE ATT&CK mitigation, after its trust status per platform.",
          {"id": _string("ATT&CK mitigation ID, for example M1032"),
           "section": _string("every section that has text if absent", enum=list(SECTIONS)),
           "platform": _string("an ATT&CK platform the measure lists, for example Windows")}, ["id"]),
    _tool("harden_list", "Mitigation IDs and names that match every filter given, each with its status per platform.",
          {"technique": _string("an ATT&CK technique ID, for example T1021.001"),
           "platform": _string("for example Linux"),
           "status": _string("a trust status", enum=list(STATUSES)),
           "kind": _string("the only kind is measure", enum=["measure"]), "limit": _limit(200, 200)}),
]
ARGUMENTS = {tool["name"]: set(tool["inputSchema"]["properties"]) for tool in TOOL_LIST}


class Unavailable:
    """The tools when the library cannot be loaded: every call is answered with `internal`, and the server goes on."""
    private = True

    def __getattr__(self, name):
        def fail(arguments):
            raise RuntimeError("the library could not be loaded")
        return fail


def load_tools(data_dir, private):
    try:
        return Tools(data_dir, private)
    except Exception:
        log(traceback.format_exc())
        return Unavailable()


class Server:
    def __init__(self, tools):
        self.tools = tools
        # set by "initialize": requests without _meta are then of the handshake revisions
        self.initialized = False
        self.calls = deque()

    def answer(self, line):
        """The reply to one line, or None for what gets none."""
        try:
            message = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return _error(None, PARSE_ERROR, "the line is not JSON in UTF-8")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, INVALID_REQUEST, "one JSON-RPC 2.0 object a line; batches are not taken")
        if "method" not in message and ("result" in message or "error" in message):
            return None   # a response: this server asks nothing
        number = message.get("id")
        sound_id = (isinstance(number, str) and len(number) <= ID_CAP) or (type(number) is int and abs(number) < 2 ** 63)
        method = message.get("method")
        if not isinstance(method, str) or ("id" in message and not sound_id):
            return _error(number if sound_id else None, INVALID_REQUEST,
                          f"a request needs a method and an id: an integer or a text of at most {ID_CAP} characters")
        if "id" not in message:
            return None   # a notification is never answered
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": number, "result": self.result(method, params)}
        except ProtocolError as error:
            return _error(number, error.code, str(error), error.data)
        except Exception:  # whatever it is, the next request is still served
            log(traceback.format_exc())
            return _error(number, INTERNAL, "internal error; the server's stderr has the detail")

    def result(self, method, params):
        meta = params.get("_meta")
        if isinstance(meta, dict) and VERSION_KEY in meta:
            return self.stateless(method, params, meta)
        if method == "initialize":
            return self.initialize(params)
        if method == "ping":
            return {}
        if method in ("tools/list", "tools/call", "server/discover"):
            if method == "server/discover" or not self.initialized:
                raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {VERSION_KEY} ({MODERN}), or an "
                                                    f"initialize first ({', '.join(LEGACY)})")
            return self.tool_list(params) if method == "tools/list" else self.call(params)
        raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))

    def initialize(self, params):
        asked = params.get("protocolVersion")
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, "initialize needs params.protocolVersion")
        self.initialized = True
        return {"protocolVersion": asked if asked in LEGACY else LEGACY[0], "capabilities": {"tools": {}},
                "serverInfo": SERVER}

    def stateless(self, method, params, meta):
        asked = meta[VERSION_KEY]
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, f"_meta {VERSION_KEY} must be a text")
        if asked != MODERN:
            raise ProtocolError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                                {"supported": [MODERN, *LEGACY], "requested": asked[:40]})
        if not isinstance(meta.get(CAPABILITIES_KEY), dict):
            raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {CAPABILITIES_KEY}")
        cached = {"ttlMs": 300_000, "cacheScope": "private"}
        if method == "server/discover":
            result = {"supportedVersions": [MODERN], "capabilities": {"tools": {}}, **cached}
        elif method == "tools/list":
            result = {**self.tool_list(params), **cached}
        elif method == "tools/call":
            result = self.call(params)
        else:
            raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))
        return {"resultType": "complete", **result, "_meta": {"io.modelcontextprotocol/serverInfo": SERVER}}

    def tool_list(self, params):
        if params.get("cursor") is not None:
            raise ProtocolError(INVALID_PARAMS, "invalid cursor: the list has one page")
        return {"tools": TOOL_LIST}

    def call(self, params):
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or name not in ARGUMENTS:
            raise ProtocolError(INVALID_PARAMS, clean(f"Unknown tool: {name[:100]!r}" if isinstance(name, str) else "Unknown tool", ERROR_CAP))
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        command = name.removeprefix("harden_")
        try:
            unknown = sorted(set(arguments) - ARGUMENTS[name])
            if unknown:
                raise ToolError(f"unknown argument {unknown[0][:60]!r}; {name} takes: "
                                f"{', '.join(sorted(ARGUMENTS[name])) or 'none'}", code="unknown-argument")
            self.rate_limit()
            text, structured = getattr(self.tools, name)(arguments)
            text = clean(text, TEXT_CAP)
        except ToolError as error:
            return self.refused(command, str(error), error.head, error.code, error.nearest)
        except (ValueError, LookupError) as error:
            # the library's own words for a wrong filter, section or platform
            code = "unknown-platform" if isinstance(error, UnknownPlatform) \
                else "unknown-section" if isinstance(error, UnknownSection) \
                else "unknown-id" if isinstance(error, UnknownId) else "bad-input"
            return self.refused(command, str(error), None, code)
        except Exception:
            log(traceback.format_exc())
            return self.refused(command, "the files could not be read; the server's stderr has the detail", None,
                                "internal")
        return {"content": [{"type": "text", "text": text}], "structuredContent": structured, "isError": False}

    def refused(self, command, said, head, code, nearest=()):
        structured = contract.failure(command, code, clean(said, ERROR_CAP), nearest=nearest,
                                      private=self.tools.private)
        return {"content": [{"type": "text", "text": f"{head or 'status: none (no measure was read)'}\n"
                                                      f"{clean(said, ERROR_CAP)}"}],
                "structuredContent": structured, "isError": True}

    def rate_limit(self):
        now = time.monotonic()
        while self.calls and now - self.calls[0] > 60:
            self.calls.popleft()
        if len(self.calls) >= CALLS_PER_MINUTE:
            raise ToolError(f"more than {CALLS_PER_MINUTE} calls in a minute; this one was not run",
                            code="rate-limited")
        self.calls.append(now)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _error(number, code, message, data=None):
    error = {"code": code, "message": message, **({} if data is None else {"data": data})}
    return {"jsonrpc": "2.0", "id": number, "error": error}


def serve(server, source, sink):
    """Answer each line of source on sink until source ends."""
    while True:
        line = source.readline(MESSAGE_CAP + 1)
        if not line:
            return
        if len(line) > MESSAGE_CAP and not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):   # drop the rest of it, a piece at a time
                line = source.readline(MESSAGE_CAP)
            reply = _error(None, INVALID_REQUEST, f"the message is longer than {MESSAGE_CAP} bytes")
        elif not line.strip():
            continue
        else:
            reply = server.answer(line)
        if reply is not None:
            # ASCII escapes: no newline inside, and nothing that cannot be encoded
            sink.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
            sink.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hardenplan-mcp", description="The measures as an MCP server over stdio.")
    parser.add_argument("--data", help="a data folder other than the package's")
    args = parser.parse_args(argv)
    # the protocol keeps the real stdout; anything else that is printed goes to stderr
    sys.stdout.flush()
    sink = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    tools = load_tools(args.data or DATA, args.data is not None)
    log(f"serving {len(tools.library.ids())} measures, read-only" if isinstance(tools, Tools)
        else "the library could not be loaded: every call is answered with an error")
    try:
        serve(Server(tools), sys.stdin.buffer, sink)
        sink.close()
    except (BrokenPipeError, KeyboardInterrupt):
        pass   # the client has gone
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
