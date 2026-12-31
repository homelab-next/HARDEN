"""A written measure and what is checked about it. A file that fails is `rejected` and is not served.

The mechanical checks cannot tell a description from an instruction: that is the review's criterion. They catch what
is plainly wrong: an unknown key, a text over its cap, a product name, a command line, a platform or a technique MITRE
does not list, a rollback that is missing.
"""

import re
import tomllib
import unicodedata
from pathlib import Path

from .model import CLASSES, EFFECTS, REVERSIBLE
from .text import fold, one_line

FILE_CAP = 100_000
KEYS = ("author", "summary", "classes", "effect", "stops", "platform", "d3fend", "csf", "source")
PLATFORM_KEYS = ("measure", "prereq", "breaks", "reversible", "rollback", "verify", "residual")
STOP_KEYS = ("technique", "part")
SOURCE_KEYS = ("name", "author", "licence", "url", "note")
CAPS = {"summary": 600, "measure": 600, "prereq": 400, "breaks": 400, "rollback": 400, "verify": 400,
        "residual": 400, "part": 300, "author": 100, "source": 200, "reference": 60}
REFERENCES = 20
STOPS = 12
SOURCES = 12
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")

# the shapes of a command line: the one list of design 6.1, written here, in rules/danger.toml (class command-shape, one row
# for each line) and in the design, in this order; a test holds the three together. None is in any shipped text.
COMMAND_SHAPES = (
    ("a switch", r"(^|\s)--?[a-z][a-z0-9-]*(\s|=|$)"),
    ("a pipe", r"\|"),
    ("a command substitution or a back tick", r"\$\(|`"),
    ("an executable path", r"(?:[a-z]:\\|/)(?:[\w.-]+[/\\])*[\w.-]+\.(exe|sh|ps1|bat|cmd|py|dll)\b"),
    ("an executable name", r"\b[\w.-]+\.(exe|ps1|bat|cmd|sh)\b"),
    ("a registry path", r"\bhk(ey_)?(lm|cu|local_machine|current_user)\\"),
    ("a registry command", r"\breg\s+(add|delete)\b"),
    ("a command word", r"\b(sudo|chmod|chown|systemctl|iptables|netsh|powershell|cmd\.exe)\b"),
)
_COMMANDS = tuple((name, re.compile(pattern)) for name, pattern in COMMAND_SHAPES)
_PLACEHOLDER = re.compile(r"\[withheld: [a-z-]+\]")


def shape_text(text):
    """The text as the command shapes are matched: NFKC, lower case, control characters other than tab and line feed
    out, each `[withheld: <class>]` placeholder a space."""
    kept = "".join(c for c in unicodedata.normalize("NFKC", text).lower()
                   if c in "\t\n" or unicodedata.category(c) != "Cc")
    return _PLACEHOLDER.sub(" ", kept)


def command_shape(text):
    """The first command shape the text holds ("a switch", "a pipe", ...), or ""."""
    said = shape_text(text)
    for name, pattern in _COMMANDS:
        if pattern.search(said):
            return name
    return ""


TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
PLATFORM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,39}")
TACTIC = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
NAME_CAP = 300


def _line(value):
    """Whether the value is a text that is already one printable line, within the cap."""
    return isinstance(value, str) and bool(value) and len(value) <= NAME_CAP and one_line(value, NAME_CAP) == (value, False)


def skeleton_problems(number, entry):
    """What makes a skeleton entry unfit to serve (one line each; [] for a sound one): a name that is not one
    printable line, an ID or a platform or a tactic that is not plainly one."""
    if not isinstance(entry, dict):
        return ["the entry is not a table"]
    out = []
    if entry.get("id") != number:
        out.append("the entry's ID is not its file's")
    if not _line(entry.get("name")):
        out.append("the name is not one printable line")
    if not isinstance(entry.get("description"), str):
        out.append("the description is not a text")
    platforms = entry.get("platforms")
    if not isinstance(platforms, list) or not all(isinstance(p, str) and PLATFORM.fullmatch(p) for p in platforms):
        out.append("a platform is not a plain word")
    techniques = entry.get("techniques")
    if not isinstance(techniques, list):
        return out + ["techniques must be a list"]
    for row in techniques:
        if not isinstance(row, dict):
            out.append("a technique is not a table")
            continue
        if not (isinstance(row.get("id"), str) and TECHNIQUE.fullmatch(row["id"])):
            out.append("a technique ID is not shaped T and four digits")
        if not _line(row.get("name")):
            out.append("a technique's name is not one printable line")
        if not isinstance(row.get("description"), str):
            out.append("a technique's description is not a text")
        for key, shape in (("platforms", PLATFORM), ("tactics", TACTIC)):
            found = row.get(key)
            if not isinstance(found, list) or not all(isinstance(x, str) and shape.fullmatch(x) for x in found):
                out.append(f"a technique's {key} holds a word that is not plain")
    return list(dict.fromkeys(out))


def load_denied(raw):
    """The denied terms of a rules file's bytes (None: the package's own)."""
    if raw is None:
        raw = (Path(__file__).resolve().parent / "data" / "rules" / "denied.toml").read_bytes()
    try:
        terms = tomllib.loads(raw.decode("utf-8")).get("terms", [])
    except (ValueError, RecursionError):
        return []
    return [t.casefold() for t in terms if isinstance(t, str) and t]


def denied_terms(text, terms):
    """The denied terms the text holds, as whole words in any case."""
    said = fold(text)
    return [t for t in terms if re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", said)]


def load(path):
    """(the parsed file, None) or (None, why not). A link is not followed."""
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, "the file is not a plain file"
        if path.stat().st_size > FILE_CAP:
            return None, "the file is too large"
        return tomllib.loads(path.read_bytes().decode("utf-8")), None
    except (ValueError, RecursionError):
        return None, "the file is not valid TOML"
    except OSError:
        return None, "the file cannot be read"


def _text(value, name, cap, terms, out, where):
    """One text: a string, one printable line, within its cap, with no command shape and no denied term."""
    if not isinstance(value, str) or not value.strip():
        out.append(f"{where}: {name} must be a text")
        return
    if any(unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in value):
        out.append(f"{where}: {name} holds a control or hidden character" if not any(c in "\r\n" for c in value)
                   else f"{where}: {name} must be one line")
        return
    if len(value) > cap:
        out.append(f"{where}: {name} is over {cap} characters")
    shape = command_shape(value)
    if shape:
        out.append(f"{where}: {name} holds a command shape ({shape})")
    for term in denied_terms(value, terms):
        out.append(f"{where}: {name} holds the denied term {term!r}")


def _unknown(table, allowed, where, out):
    for key in sorted(table, key=str):
        if key not in allowed:
            out.append(f"{where}: unknown key {str(key)[:40]!r}")


def _is_word(value, words):
    """Whether the value is one of the words. A list or a table is not; it cannot even be looked up in a set."""
    return isinstance(value, str) and value in words


def measure_problems(data, entry, denied):
    """What is wrong with a written measure of the skeleton entry, one line each; [] for a sound one."""
    if not isinstance(data, dict):
        return ["the file is not a table"]
    out = []
    _unknown(data, KEYS, "file", out)
    _text(data.get("author"), "author", CAPS["author"], [], out, "file") if "author" in data \
        else out.append("file: author is required")
    if "summary" in data:
        _text(data["summary"], "summary", CAPS["summary"], denied, out, "file")
    classes = data.get("classes", [])
    if not isinstance(classes, list) or any(not _is_word(c, CLASSES) for c in classes):
        bad = [c for c in classes if not _is_word(c, CLASSES)] if isinstance(classes, list) else []
        out.append(f"file: classes holds a word that is not a class: {', '.join(repr(str(b)[:30]) for b in bad[:3])}"
                   if bad else "file: classes must be a list of class words")
    effect = data.get("effect", "changes")
    if effect not in ("changes", "destructive"):
        out.append(f"file: effect must be changes or destructive, not {str(effect)[:30]!r}"
                   + (" (a measure is never read-only)" if effect == "read-only" else ""))
    for key in ("d3fend", "csf"):
        refs = data.get(key, [])
        if not isinstance(refs, list) or len(refs) > REFERENCES or any(
                not isinstance(r, str) or len(r) > CAPS["reference"] or not REFERENCE.fullmatch(r) for r in refs):
            out.append(f"file: {key} must be a short list of reference IDs")
    listed = {t["id"] for t in entry.get("techniques", [])}
    stops = data.get("stops", [])
    if not isinstance(stops, list) or len(stops) > STOPS:
        out.append("file: stops must be a list of at most %d tables" % STOPS)
        stops = []
    for i, row in enumerate(stops, 1):
        where = f"stops {i}"
        if not isinstance(row, dict):
            out.append(f"{where}: must be a table")
            continue
        _unknown(row, STOP_KEYS, where, out)
        if not _is_word(row.get("technique"), listed):
            out.append(f"{where}: MITRE does not list technique {str(row.get('technique'))[:30]!r} for {entry.get('id')}")
        _text(row.get("part"), "part", CAPS["part"], denied, out, where)
    platforms = data.get("platform", {})
    listed_platforms = {p.casefold() for p in entry.get("platforms", [])}
    if not isinstance(platforms, dict):
        out.append("file: platform must be tables named by platform")
        platforms = {}
    for name in sorted(platforms, key=str):
        row, where = platforms[name], f"platform {str(name)[:30]}"
        if str(name) not in listed_platforms:
            out.append(f"{where}: MITRE does not list the platform {str(name)[:30]!r} for {entry.get('id')}")
        if not isinstance(row, dict):
            out.append(f"{where}: must be a table")
            continue
        _unknown(row, PLATFORM_KEYS, where, out)
        for key in ("measure", "verify"):
            if key not in row:
                out.append(f"{where}: {key} is required")
        for key in ("measure", "prereq", "breaks", "rollback", "verify", "residual"):
            if key in row:
                _text(row[key], key, CAPS[key], denied, out, where)
        reversible = row.get("reversible")
        if not _is_word(reversible, REVERSIBLE):
            out.append(f"{where}: reversible must be one of {', '.join(REVERSIBLE)}")
        elif reversible != "no" and "rollback" not in row:
            out.append(f"{where}: rollback is required unless reversible is no")
        elif reversible == "no" and "breaks" not in row:
            out.append(f"{where}: breaks is required where reversible is no")
    sources = data.get("source", [])
    if not isinstance(sources, list) or len(sources) > SOURCES:
        out.append("file: source must be a list of at most %d tables" % SOURCES)
        sources = []
    for i, row in enumerate(sources, 1):
        where = f"source {i}"
        if not isinstance(row, dict):
            out.append(f"{where}: must be a table")
            continue
        _unknown(row, SOURCE_KEYS, where, out)
        for key, value in sorted(row.items(), key=lambda kv: str(kv[0])):
            if key in SOURCE_KEYS:
                _text(value, key, CAPS["source"], denied if key != "url" else [], out, where)
    return out
