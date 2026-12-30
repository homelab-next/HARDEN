"""The measures as a Model Context Protocol server over stdio: read-only, standard library only.

    python3 -m attackharden.mcp [--data DIR]          (installed: hardenplan-mcp)

It speaks the stateless protocol of 2026-07-28 (server/discover; every request carries _meta) and, for clients that
open with "initialize", 2025-11-25 and 2025-06-18. Messages are JSON-RPC 2.0, one a line. stdout holds protocol only;
everything else goes to stderr. No input makes it exit; it exits when stdin closes.

No tool takes a path, a folder, a person's name or an answer: the data folder is the one the operator started the
server with. Nothing is ever written, run or fetched. Every result starts with how far the measure can be trusted, and
beside the text has structuredContent: the library-answer/1 that the command line's --json prints, or for
harden_describe the library-describe/1 document.
harden_hash the hash a review of a measure or of the rules names.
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

from . import __version__, cli, context, contract, danger, describe, lint, plan, render, rules, status
from . import serve as serving
from .library import DATA, Library
from .model import SECTIONS, STATUSES, BadInput, UnknownId, UnknownPlatform, UnknownSection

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
M_IN_QUERY = re.compile(r"(?<![a-z0-9])M[0-9]{4}(?![a-z0-9])", re.IGNORECASE)
T_IN_QUERY = re.compile(r"(?<![a-z0-9])T[0-9]{4}(?:\.[0-9]{3})?(?![a-z0-9])", re.IGNORECASE)
# words that say nothing about which measure is meant
STOPWORDS = frozenset(("a an and are as at be by for from has have in into is it its of on or that the their them this "
                       "to was were which who with "
                       "how do does did what when who why which where can could should would "
                       "i me my we our you your there been was were will if not no any all").split())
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

    def __init__(self, said, head=None, code="bad-input", nearest=(), problems=(), private=False, notes=()):
        super().__init__(said)
        self.notes = list(notes)
        self.head, self.code, self.nearest = head, code, list(nearest)
        self.problems, self.private = list(problems), private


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
    def __init__(self, data_dir, private=False, flag=None):
        """private: whether the answers may hold more than the package's own data. flag: the context folder the
        operator started the server with (else FAMILY_PRIVATE_DIR names it): never a tool's argument."""
        self.library, self.private, self.flag = Library(data_dir), private, flag
        self._words = None
        self._rules = self._screen = None
        self.meta = None          # what the last plan or lint call says beside its answer: {"private", "notes"}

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
        note = f"note: {cli.MITRE_NOTE}\n" if cli.says_mitre(section, body) else ""
        return f"{head}\n{note}{text}", said

    def harden_hash(self, arguments):
        """The hash a review names: of a mitigation, or of `rules` (the plan's `rules_sha256`)."""
        name = text_argument(arguments, "id", 40, required=True)
        number = name if name == "rules" else self.measure_id(arguments)
        said = cli.hash_answer(self.library, number, self.private)
        return f"status: none (no measure is in this answer)\n{number} sha256 {said['data']['sha256']}", said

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
        # an ATT&CK ID in the question comes first: an M-id names its measure, a T-id names every
        # measure that lists that technique; a sub-technique also brings its parent and vice versa
        id_lead, seen_lead, notes = [], set(), []
        by_technique = {}
        for number in index:
            for entry in self.library.measure(number).techniques:
                by_technique.setdefault(entry["id"], []).append(number)

        def _add(nums, label):
            for n in nums:
                if n in seen_lead:
                    continue
                id_lead.append(n); seen_lead.add(n)
                matched.setdefault(n, []).insert(0, label)

        m_ids = list(dict.fromkeys(m.group(0).upper() for m in M_IN_QUERY.finditer(query)))
        t_ids = list(dict.fromkeys(m.group(0).upper() for m in T_IN_QUERY.finditer(query)))
        for mid in m_ids:
            if mid in index:
                _add([mid], mid)
            else:
                notes.append(f"{mid} is not a known ID")
        for tid in t_ids:
            direct = by_technique.get(tid, [])
            kin = ([tid.split(".", 1)[0]] if "." in tid
                   else sorted(k for k in by_technique if k.startswith(tid + ".")))
            if direct or any(by_technique.get(k) for k in kin):
                _add(direct, tid)
                for k in kin:
                    _add(by_technique.get(k, []), k)
            else:  # it can be a real technique all the same: this library holds the measures only
                notes.append(f"no measure names {tid}")
        rest = [n for n in sorted(scores, key=lambda n: (-scores[n], n)) if n not in seen_lead]
        ranked = (id_lead + rest)[:limit]
        total = len(set(scores) | seen_lead)
        items = [{"id": n, "title": self.library.measure(n).name,
                  "status": status.words_of(self.library.measure(n), self.library.records(n)),
                  "matched": matched.get(n, [])}
                 for n in ranked]
        more = total - len(items)
        said = contract.answer("find", {"total": total, "items": items, "more": more}, cut=more > 0,
                               private=self.private)
        note = "; ".join(notes)
        if not ranked:
            lines = ["status: none (no measure matched)"]
            if note:
                lines.append(note)
            lines.append("keyword match over names, techniques and descriptions")
            return "\n".join(lines), said
        lines = [self.summary(ranked)]
        if note:
            lines.append(note)
        lines.append(f"{total} measures have a word of the query; the best {len(items)}, by keyword score:")
        lines += [f"{self.line(n)} | matched: {', '.join(matched.get(n, []))}" for n in ranked]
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

    # plan and lint: the caller hands over a document; nothing is read from a place the caller names

    def made(self):
        """The rules and the screen of the library, loaded once."""
        if self._rules is None:
            self._rules, self._screen = rules.load(self.library.data_dir), danger.load(self.library.data_dir)
        return self._rules, self._screen

    def pack(self, screen):
        """The pack of the folder the operator named, as it is now; None where none is named."""
        where = context.folder(self.flag, os.environ)
        return None if where is None else context.read(where, self.library, screen)

    def document_argument(self, arguments, name, schema=None, required=True):
        """A document the caller gave as an object, as the bytes the command would have read."""
        value = arguments.get(name)
        if value is None and not required:
            return None
        if not isinstance(value, dict):
            raise ToolError(f"{name} must be a {schema or 'document'} as a JSON object", private=True)
        if schema is not None and value.get("schema") != schema:
            raise ToolError(f"{name} must be a {schema} document", private=True)
        try:
            return json.dumps(value, allow_nan=False).encode("utf-8")
        except (ValueError, RecursionError):
            raise ToolError(f"{name} cannot be read as JSON", private=True) from None

    def harden_plan(self, arguments):
        raw = self.document_argument(arguments, "plan", "clear-plan/1")
        as_of, wanted = text_argument(arguments, "as_of"), text_argument(arguments, "min_status")
        if wanted is not None and wanted not in STATUSES:
            raise ToolError(f"unknown status {wanted[:30]!r}; valid: {', '.join(STATUSES)}", private=True)
        loaded, screen = self.made()
        try:
            made, lines, code = serving.build(raw, self.library, loaded, screen, as_of=as_of,
                                            min_status=wanted or "drafted", context=self.pack(screen))
        except BadInput as error:
            raise ToolError(str(error), private=True) from None
        if code == 2:
            raise ToolError(lines[0], private=True)
        if made is None:
            raise ToolError("the plan fails its checks and is not served", code="rejected", problems=lines, private=True)
        shown = json.loads(render.dumps(made))
        notes = ["incomplete: the list at the top of the plan is what is missing"] if code == 3 else []
        head = f"status: {made['standing']['weakest']} (the weakest content the plan rests on)"
        body = render.markdown(made)
        self.meta = {"private": True, "notes": notes}
        return f"{head}\n{body}", shown

    def harden_lint(self, arguments):
        document = json.loads(self.document_argument(arguments, "plan", "harden-plan/1"))
        raw = self.document_argument(arguments, "response_plan", "clear-plan/1", required=False)
        loaded, screen = self.made()
        as_of, wanted = text_argument(arguments, "as_of"), text_argument(arguments, "min_status")
        if wanted is not None and wanted not in STATUSES:
            raise ToolError(f"unknown status {wanted[:30]!r}; valid: {', '.join(STATUSES)}", private=True)
        try:
            lines, verdict, _ = serving.lint_plan(document, raw, self.library, loaded, screen, as_of=as_of,
                                                  min_status=wanted or "drafted")
        except BadInput as error:
            raise ToolError(str(error), private=True) from None
        head = "status: none (no measure is in this answer)"
        notes = lint.notes(document)
        if verdict == "refused":
            raise ToolError("the plan fails the linter", code="rejected", problems=lines, notes=notes, private=True)
        notes = (["incomplete: the plan is served with its list of what is missing"] if verdict == "incomplete" else []) + notes
        self.meta = {"private": True, "notes": notes}
        return f"{head}\n{verdict}", contract.answer("lint", {"verdict": verdict, "problems": lines}, notes=notes, private=True)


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
    _tool("harden_hash", "The hash a review names: of a mitigation ID, or of rules (the rules_sha256 every plan carries). "
                         "A review is a claim written in a file; nothing here says who wrote it.",
          {"id": _string("ATT&CK mitigation ID, for example M1032, or rules")}, ["id"]),
    _tool("harden_lint", "Check a hardening plan (harden-plan/1, as an object) with the linter, against the response plan it "
                         "was made from where that is given. Read only: nothing is recorded. The answer is private.",
          {"plan": {"type": "object", "description": "the harden-plan/1 document"},
           "response_plan": {"type": "object", "description": "the clear-plan/1 document it was made from"},
           "as_of": _string("the date the plan was made for, YYYY-MM-DD; none if absent"),
           "min_status": _string("the minimum status the plan was made with; drafted if absent", enum=list(STATUSES))},
          ["plan"]),
    _tool("harden_list", "Mitigation IDs and names that match every filter given, each with its status per platform.",
          {"technique": _string("an ATT&CK technique ID, for example T1021.001"),
           "platform": _string("for example Linux"),
           "status": _string("a trust status", enum=list(STATUSES)),
           "kind": _string("the only kind is measure", enum=["measure"]), "limit": _limit(200, 200)}),
]
TOOL_LIST.append(_tool(
    "harden_plan", "The hardening plan of a response plan (clear-plan/1, as an object): temporary measures made permanent, "
                   "replaced, lifted or kept by a named owner, and the route closed by measures, in an order a linter has "
                   "checked. Read only: it takes no action and records no decision; every gate and decision is a person's. "
                   "The answer is private. An incomplete plan is served with the list of what is missing first.",
    {"plan": {"type": "object", "description": "the clear-plan/1 document of the response"},
     "as_of": _string("the date the plan is made for, YYYY-MM-DD; none if absent"),
     "min_status": _string("hold changing steps that rest on content below this status", enum=list(STATUSES))}, ["plan"]))
TOOL_LIST.sort(key=lambda tool: tool["name"])
ARGUMENTS = {tool["name"]: set(tool["inputSchema"]["properties"]) for tool in TOOL_LIST}


class Unavailable:
    """The tools when the library cannot be loaded: every call is answered with `internal`, and the server goes on."""
    private = True

    def __getattr__(self, name):
        def fail(arguments):
            raise RuntimeError("the library could not be loaded")
        return fail


def load_tools(data_dir, private, flag=None):
    try:
        return Tools(data_dir, private, flag)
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
            self.tools.meta = None
            text, structured = getattr(self.tools, name)(arguments)
            text = clean(text, TEXT_CAP)
        except ToolError as error:
            return self.refused(command, str(error), error.head, error.code, error.nearest, error.problems, error.private,
                                error.notes)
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
        found = {"content": [{"type": "text", "text": text}], "structuredContent": structured, "isError": False}
        meta = getattr(self.tools, "meta", None)
        if meta is not None:
            found["_meta"] = meta
        return found

    def refused(self, command, said, head, code, nearest=(), problems=(), private=False, notes=()):
        structured = contract.failure(command, code, clean(said, ERROR_CAP), nearest=nearest, problems=problems,
                                      notes=notes, private=private or self.tools.private)
        lines = "\n".join(" ".join(clean(str(p), 300).split()) for p in problems[:50])      # one line for each
        return {"content": [{"type": "text", "text": f"{head or 'status: none (no measure was read)'}\n"
                                                      f"{clean(said, ERROR_CAP)}" + (f"\n{lines}" if lines else "")}],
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
    parser.add_argument("--context", help="the private folder the plan tool reads (also FAMILY_PRIVATE_DIR); never a "
                                          "tool's argument")
    args = parser.parse_args(argv)
    # the protocol keeps the real stdout; anything else that is printed goes to stderr
    sys.stdout.flush()
    sink = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    tools = load_tools(args.data or DATA, args.data is not None, args.context)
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
