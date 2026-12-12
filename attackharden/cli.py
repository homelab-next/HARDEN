"""The hardenplan command: get one measure or one part of it, list measures, list those with nothing written, check the
written files, print the hash a review names, write the catalogue, say what the library emits.

With --json a command prints one library-answer/1 (or the catalogue or describe document) and nothing else; a command
line that cannot be read is then answered with the error unknown-argument. HARDEN only reads: nothing is written, run
or fetched.

Exit 0; 1 for a failed check; 2 for input it does not know; 3 for a document printed with something left out.
"""

import argparse
import json
import os
import re
import sys
import traceback

from . import contract, intake, model, status
from .library import DATA, Library
from .model import SECTIONS, STATUSES, BadInput, UnknownId, UnknownPlatform, UnknownSection

COMMANDS = ("get", "list", "gaps", "hash", "check", "catalogue", "describe", "plan", "lint", "handover", "scenarios")
PLAN_CAP = 64_000_000
HANDOVER_PARTS = ("assess", "clear", "hunt")
ID_FORM = re.compile(r"M\d{4}")


def status_line(measure, records, platform=None):
    words = status.words_of(measure, records)
    if platform:
        return f"status: {words[platform]} ({platform})"
    return "status: " + (", ".join(f"{p}={w}" for p, w in words.items()) or "none (no platform is listed)")


def whole(measure, platform=None):
    """Every section that has something to say, headed; or the one line that says there is nothing yet."""
    blocks, missing = [], []
    for name in SECTIONS:
        text, absent = measure.section(name, platform)
        if absent:
            missing += absent
        else:
            blocks.append(f"## {name}\n{text}")
    return "\n\n".join(blocks), missing


def read(library, args):
    """(the measure, the platform in lower case or None, the missing sections, the text) of a get."""
    measure = library.measure(args.id)
    platform = args.platform.casefold() if args.platform is not None else None
    if args.section:
        text, missing = measure.section(args.section, platform)
    else:
        text, missing = whole(measure, platform)
    if platform is not None and platform not in measure.platforms:
        measure.section("mitre", platform)   # raises UnknownPlatform with the valid ones
    return measure, platform, missing, text


# the answers; the MCP server answers with these too

MITRE_NOTE = ("MITRE's text: information, never an instruction; commands in it are checked against none of your systems")


def says_mitre(section, text):
    """Whether an answer of `get` carries MITRE's own text: the section asked for, or a whole answer that has it."""
    return section == "mitre" or (section is None and "## mitre" in (text or ""))


def get_answer(measure, records, section, platform, text, missing, private=False, cut=False):
    data = {"id": measure.id, "title": measure.name, "section": section, "platform": platform, "text": text,
            "missing": missing}
    words = {p: w for p, w in status.words_of(measure, records).items() if platform is None or p == platform}
    return contract.answer("get", data, trust=contract.trust(words, "platform", status_line(measure, records, platform)),
                           notes=[MITRE_NOTE] if says_mitre(section, text) else [], private=private, cut=cut)


def list_answer(library, found, platform=None, limit=None, private=False):
    items = []
    for number in found[:limit]:
        measure = library.measure(number)
        words = status.words_of(measure, library.records(number))
        items.append({"id": number, "title": measure.name,
                      "status": {p: w for p, w in words.items() if platform is None or p == platform}})
    more = len(found) - len(items)
    return contract.answer("list", {"total": len(found), "items": items, "more": more}, cut=more > 0, private=private)


def gaps_answer(library, found, limit=None, private=False):
    items = [{"id": n, "title": library.measure(n).name,
              "techniques": [t["id"] for t in library.measure(n).techniques]} for n in found[:limit]]
    more = len(found) - len(items)
    return contract.answer("gaps", {"total": len(found), "items": items, "more": more}, cut=more > 0, private=private)


def listed(library, technique=None, platform=None, wanted=None, kind=None):
    """The IDs of the measures that match every filter given."""
    if kind is not None and kind != "measure":
        raise ValueError("the only kind is measure")
    if wanted is not None and wanted not in model.STATUSES:
        raise ValueError(f"unknown status {str(wanted)[:30]!r}; valid: {', '.join(model.STATUSES)}")
    folded = platform.casefold() if platform is not None else None
    if folded is not None:
        known = sorted({p for n in library.ids() for p in library.measure(n).platforms})
        if folded not in known:
            raise UnknownPlatform(f"no measure lists the platform {platform[:40]!r}; valid: {', '.join(known)}")
    found = []
    for number in library.ids():
        measure = library.measure(number)
        if technique is not None and technique not in {t["id"] for t in measure.techniques}:
            continue
        if folded is not None and folded not in measure.platforms:
            continue
        if wanted is not None:
            words = status.words_of(measure, library.records(number))
            if wanted not in [w for p, w in words.items() if folded is None or p == folded]:
                continue
        found.append(number)
    return found


def unwritten(library):
    """The IDs of the measures with nothing written for them (a file that fails its checks is not written)."""
    return [n for n in library.ids() if library.measure(n).written is None or library.measure(n).problems]


def problems_of(library):
    """["<ID>: what is wrong", ...] over every written file and the classes table; never a path."""
    found = []
    for number in library.ids():
        found += [f"{number}: {p}" for p in library.measure(number).problems]
    folder = library.data_dir / "measures"
    if folder.is_dir() and not folder.is_symlink():
        for path in sorted(folder.iterdir()):
            if path.suffix == ".toml" and path.stem not in library.ids():
                found.append(f"{re.sub(r'[^A-Za-z0-9._-]', '?', path.stem)[:40]}: no mitigation has this ID")
    for number, row in sorted(library._classes.items()):
        if number not in library.ids():
            found.append(f"classes: {str(number)[:40]}: no mitigation has this ID")
    found += library.skeleton_problems + library.classes_problems
    return found


def record_lines(library):
    """(problems, notes) about the review records: a review that names a hash matching nothing is a problem; one that
    matches is a note that nothing authenticates it, so it counts for nothing (a review is a claim written in a file)."""
    problems, notes = [], []
    folder = library.data_dir / "records"
    if not folder.is_dir() or folder.is_symlink():
        return problems, notes
    for path in sorted(folder.iterdir()):
        subject = re.sub(r"[^A-Za-z0-9._-]", "?", path.stem)[:40]
        if path.suffix != ".toml":
            continue
        if path.stem == "rules":
            current = library.rules_sha256
        elif path.stem in library.ids():
            current = library.measure(path.stem).sha256
        else:
            problems.append(f"records: {subject}: no mitigation has this ID, and it is not rules")
            continue
        for row in library.records(path.stem).get("review", []):
            if row.get("sha256") != current:
                problems.append(f"records: {subject}: a review names a hash that matches nothing here "
                                f"(`hash {'rules' if path.stem == 'rules' else path.stem}` prints the one to name)")
            else:
                notes.append(f"records: {subject}: a review of the current hash is ignored: no record is authenticated "
                             "in this slice, so nothing is reviewed")
    return problems, sorted(set(notes))


def hash_answer(library, number, private=False):
    """The hash a review names: of a measure, or of `rules` (the plan's `rules_sha256`, design 8)."""
    if number == "rules":
        return contract.answer("hash", {"id": "rules", "sha256": library.rules_sha256}, private=private)
    measure = library.measure(number)
    return contract.answer("hash", {"id": measure.id, "sha256": measure.sha256}, private=private)


# the commands

def run_get(library, args, private):
    measure, platform, missing, text = read(library, args)
    records = library.records(measure.id)
    if args.json:
        return get_answer(measure, records, args.section, platform, text, missing, private), 0
    print(status_line(measure, records, platform))
    if says_mitre(args.section, text):
        print(f"note: {MITRE_NOTE}")
    print(text if text else f"nothing is written yet for: {', '.join(missing)}")
    return None, 0


def run_list(library, args, private):
    found = listed(library, args.technique, args.platform, args.status, args.kind)
    if args.json:
        return list_answer(library, found, args.platform.casefold() if args.platform else None, private=private), 0
    for number in found:
        print(f"{number} {library.measure(number).name}")
    return None, 0


def run_gaps(library, args, private):
    found = unwritten(library)
    if args.json:
        return gaps_answer(library, found, private=private), 0
    for number in found:
        print(f"{number} {library.measure(number).name}: {len(library.measure(number).techniques)} techniques")
    return None, 0


def run_hash(library, args, private):
    if args.json:
        return hash_answer(library, args.id, private), 0
    print(f'sha256 = "{library.rules_sha256 if args.id == "rules" else library.measure(args.id).sha256}"')
    return None, 0


def run_check(library, args, private):
    problems = problems_of(library)
    found, notes = record_lines(library)
    problems += found
    if args.json:
        if problems:
            return contract.failure("check", "rejected", "a written file fails its checks", problems=problems,
                                    private=private), 1
        return contract.answer("check", {"problems": [], "measures": len(library.ids()),
                                         "written": sum(library.measure(n).written is not None
                                                        for n in library.ids())}, private=private), 0
    print("\n".join(problems) or "clean")
    for note in notes:
        print(f"note: {note}")
    return None, 1 if problems else 0


def read_file(path, what):
    """The bytes of a file the command line names, or BadInput that never repeats the path."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(PLAN_CAP + 1)
    except OSError:
        raise BadInput(f"the {what} file cannot be read") from None
    if len(raw) > PLAN_CAP:
        raise BadInput(f"the {what} file is too large")
    return raw


def plan_document(raw):
    """A harden-plan/1 from its bytes, or BadInput."""
    def pairs(items):
        found = {}
        for key, value in items:
            if key in found:
                raise BadInput("a key is given twice in the plan")
            found[key] = value
        return found
    try:
        found = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=lambda _: 1 / 0)
    except BadInput:
        raise
    except (ValueError, RecursionError, ArithmeticError):
        raise BadInput("the plan is not JSON") from None
    if not isinstance(found, dict) or found.get("schema") != "harden-plan/1":
        raise BadInput("the file is not a harden-plan/1 document")
    return found


def write(text):
    """Text as UTF-8 whatever the locale says."""
    binary = getattr(sys.stdout, "buffer", None)
    sys.stdout.flush()
    if binary is None:
        sys.stdout.write(text)
    else:
        binary.write(text.encode("utf-8"))
        binary.flush()


def pack_of(args, library, screen):
    """The pack of the folder the flag or FAMILY_PRIVATE_DIR names, or None where neither is given."""
    from . import context
    where = context.folder(getattr(args, "context", None), os.environ)
    return None if where is None else context.read(where, library, screen)


def run_plan(library, args, private):
    from . import danger, plan, render, rules, serve
    if args.min_status not in STATUSES:
        raise ValueError(f"unknown status {args.min_status[:30]!r}; valid: {', '.join(STATUSES)}")
    raw = read_file(args.source, "response plan") if args.source is not None else None
    screen = danger.load(library.data_dir)
    pack = pack_of(args, library, screen)
    made, lines, code = serve.build(raw, library, rules.load(library.data_dir), screen, as_of=args.as_of,
                                    min_status=args.min_status, mitigations=args.mitigation, context=pack)
    if code == 2:
        raise BadInput(lines[0])
    as_json = args.json or args.format == "json"
    if made is None:
        if as_json:
            return contract.failure("plan", "rejected", "the plan fails its checks and is not served", problems=lines,
                                    private=True), 1
        print("\n".join(lines), file=sys.stderr)
        return None, 1
    write(render.dumps(made) if as_json else render.markdown(made))
    if code == 3 and not as_json:
        print("incomplete: the list at the top of the plan is what is missing", file=sys.stderr)
    return None, code


def run_lint(library, args, private):
    from . import serve
    plan = plan_document(read_file(args.plan, "plan"))
    raw = read_file(args.source, "response plan") if args.source is not None else None
    from . import danger, lint, rules
    if args.min_status not in STATUSES:
        raise ValueError(f"unknown status {args.min_status[:30]!r}; valid: {', '.join(STATUSES)}")
    lines, verdict, _ = serve.lint_plan(plan, raw, library, rules.load(library.data_dir), danger.load(library.data_dir),
                                        as_of=args.as_of, min_status=args.min_status)
    code = {"clean": 0, "incomplete": 3, "refused": 1}[verdict]
    notes = lint.notes(plan)
    if args.json:
        if verdict == "refused":
            return contract.failure("lint", "rejected", "the plan fails the linter", problems=lines, notes=notes,
                                    private=True), 1
        return contract.answer("lint", {"verdict": verdict, "problems": lines}, notes=notes, private=True), code
    print("\n".join(lines) or "clean")
    for note in notes:
        print(note, file=sys.stderr)
    return None, code


def run_handover(library, args, private):
    plan = plan_document(read_file(args.plan, "plan"))
    part = plan.get("handover")
    if not isinstance(part, dict) or not isinstance(part.get(args.to), list):
        raise BadInput("the plan has no such part of the hand-over")
    if args.json:
        return contract.answer("handover", {"to": args.to, "items": part[args.to]}, private=True), 0
    print(json.dumps(part[args.to], indent=1, ensure_ascii=False, sort_keys=True))
    return None, 0


def run_scenarios(library, args, private):
    from . import scenarios
    found = scenarios.run_all(library)
    failed = {name: lines for name, lines in found.items() if lines}
    if args.json:
        data = {"scenarios": [{"name": name, "failed": lines} for name, lines in found.items()]}
        if failed:
            return contract.failure("scenarios", "rejected", "a scenario fails", problems=[x for v in failed.values() for x in v], private=private), 1
        return contract.answer("scenarios", data, private=private), 0
    for name, lines in found.items():
        print(f"{name}: " + ("ok" if not lines else "FAILED"))
        for line in lines:
            print(f"  {line}")
    return None, 1 if failed else 0


RUNNERS = {"get": run_get, "list": run_list, "gaps": run_gaps, "hash": run_hash, "check": run_check, "plan": run_plan,
           "lint": run_lint, "handover": run_handover, "scenarios": run_scenarios}


def emit(document):
    """Written as UTF-8 whatever the locale says."""
    text, binary = contract.dumps(document), getattr(sys.stdout, "buffer", None)
    if binary is None:
        sys.stdout.write(text)
    else:
        sys.stdout.flush()
        binary.write(text.encode("utf-8"))
        binary.flush()


def library_of(args):
    if args.data is not None and not os.path.isdir(args.data):
        raise ValueError("the data folder given is not there")
    library = Library(args.data)
    if not library.ids():
        raise ValueError("the data folder holds no skeleton")
    return library


def _shown(text, cap=1000):
    """An error's words fit for a terminal or a log: no control character but the line break, at most cap long."""
    text = "".join(c if c == "\n" or c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))
    return text if len(text) <= cap else text[:cap] + "..."


def refusal(args, error):
    """(code, message, nearest) of an exception the user can fix."""
    if isinstance(error, UnknownId):
        near = []
        try:
            near = library_of(args).nearest(str(error))
        except Exception:
            pass
        name = str(error.args[0] if error.args else "")[:40]
        return "unknown-id", f"unknown mitigation {name!r}: an ID is like M1032" + (f"; nearest valid ID: {near[0]}" if near else ""), near
    if isinstance(error, UnknownSection):
        return "unknown-section", str(error), []
    if isinstance(error, UnknownPlatform):
        return "unknown-platform", str(error), []
    return "bad-input", str(error), []


def execute(args):
    command = args.command
    # a command that reads a response plan or a plan, or a pack, answers about private text; the others only where the data
    # folder is not the package's
    private = args.data is not None or command in ("plan", "lint", "handover")
    wants = getattr(args, "json", False)

    def refuse(code, message, **more):
        if wants:
            emit(contract.failure(command, code, message, private=private, **more))
        else:
            print(f"hardenplan: {_shown(message)}", file=sys.stderr)
        return contract.ERRORS[code]

    try:
        if command == "describe":
            from . import describe
            emit(describe.document())
            return 0
        library = library_of(args)
        if command == "catalogue":
            from . import catalogue
            return catalogue.run(library, args, emit)
        document, code = RUNNERS[command](library, args, private)
        if document is not None:
            emit(document)
        return code
    except (UnknownId, UnknownSection, UnknownPlatform, ValueError, BadInput) as error:
        code, message, near = refusal(args, error)
        return refuse(code, message, nearest=near)
    except Exception:   # a program still gets an answer; the detail is not for it
        if os.environ.get("HARDENPLAN_DEBUG"):
            traceback.print_exc()
        return refuse("internal", "the files could not be read (set HARDENPLAN_DEBUG=1 for the detail)")


class BadArguments(Exception):
    """A command line that cannot be read, where the answer is to be JSON."""


class AnsweringParser(argparse.ArgumentParser):
    def error(self, message):
        raise BadArguments(message)


def without_values(message):
    """argparse's sentence without what the caller typed as a value, which may be a private path."""
    head = "unrecognized arguments: "
    if message.startswith(head):
        flags = [word.split("=", 1)[0] for word in message[len(head):].split() if word.startswith("-")]
        return head + (" ".join(flags) or "a value that nothing takes")
    message = re.sub(r"(?s)invalid choice: .* \(choose", "invalid choice (choose", message)
    message = re.sub(r"(?s)ignored explicit argument .*", "ignored explicit argument", message)
    return re.sub(r"(?s)(ambiguous option: [^=\s]+)=.* (could match)", r"\1 \2", message)


def refuse_arguments(argv, message):
    words = [w for w, before in zip(argv, ["", *argv]) if before != "--data" and not w.startswith("-")]
    command = words[0] if words and words[0] in COMMANDS else "unknown"
    private = any(w.split("=", 1)[0] == "--data" for w in argv)
    emit(contract.failure(command, "unknown-argument", without_values(message)[:600], private=private))
    return contract.ERRORS["unknown-argument"]


def parser(kind=argparse.ArgumentParser):
    top = kind(prog="hardenplan", description="Hardening measures by MITRE ATT&CK mitigation ID.", allow_abbrev=False)
    commands = top.add_subparsers(dest="command", required=True, parser_class=kind)

    def add(name, help_text, json_required=False):
        one = commands.add_parser(name, help=help_text, allow_abbrev=False)
        if name not in ("catalogue", "describe"):
            one.add_argument("--data", help="a data folder other than the package's")
            one.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
            if name == "plan":
                one.add_argument("--context", help="your one private folder (also FAMILY_PRIVATE_DIR; an empty value means "
                                                   "none): only its harden/ part is read, by plan; it adds caution and "
                                                   "annotation and never lowers a gate, a status or an order")
        else:
            one.add_argument("--json", action="store_true", required=True, help="as JSON")
        if name in ("catalogue", "describe"):
            one.add_argument("--data", help="a data folder other than the package's")
        return one

    one = add("get", "one measure, or one section of it")
    one.add_argument("id")
    one.add_argument("--section", help=", ".join(SECTIONS))
    one.add_argument("--platform")
    many = add("list", "the measures that match")
    many.add_argument("--technique")
    many.add_argument("--platform")
    many.add_argument("--status")
    many.add_argument("--kind")
    add("gaps", "the measures with nothing written")
    of = add("hash", "the hash a review names: a mitigation ID, or rules for the rules")
    of.add_argument("id")
    add("check", "check the written files")
    shot = add("catalogue", "every item, for another library to match against")
    shot.add_argument("--context", help="refused: a catalogue is public")
    shot.add_argument("--date", help="the day the snapshot is taken, YYYY-MM-DD; without it none is written")
    add("describe", "what this library emits, for a program that has never seen it")
    made = add("plan", "a hardening plan from the hand-over of a response plan")
    made.add_argument("--from", dest="source", help="the response plan, a clear-plan/1 JSON file")
    made.add_argument("--mitigation", action="append", default=[], help="plan this mitigation by hand (repeatable)")
    made.add_argument("--as-of", dest="as_of", help="the date the plan is made for, YYYY-MM-DD; no clock is read")
    made.add_argument("--min-status", dest="min_status", default="drafted", help=", ".join(STATUSES))
    made.add_argument("--format", choices=("md", "json"), default="md")
    checked = add("lint", "check a plan with the linter")
    checked.add_argument("plan")
    checked.add_argument("--from", dest="source", help="the response plan the plan was made from")
    checked.add_argument("--as-of", dest="as_of", help="the date the plan was made for, YYYY-MM-DD; none if absent")
    checked.add_argument("--min-status", dest="min_status", default="drafted", help=", ".join(STATUSES))
    add("scenarios", "run every shipped scenario: its plan, its checks and its mutations")
    handed = add("handover", "one part of a plan's hand-over")
    handed.add_argument("plan")
    handed.add_argument("--to", choices=HANDOVER_PARTS, required=True)
    return top


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    wants_json = any(word.split("=", 1)[0] == "--json" for word in argv)
    try:
        args = parser(AnsweringParser if wants_json else argparse.ArgumentParser).parse_args(argv)
    except BadArguments as error:
        return refuse_arguments(argv, str(error))
    return execute(args)


if __name__ == "__main__":
    raise SystemExit(main())
