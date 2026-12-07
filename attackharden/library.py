"""The library by mitigation ID: the generated skeleton, any written measure, and the hashes a review names.

A file that is a link is never followed, so a data folder cannot lead the reader outside itself. A written measure that
fails its checks is not served: its skeleton text is, with the reason in `problems`.
"""

import difflib
import hashlib
import json
import re
import tomllib
from pathlib import Path

from . import checks, contract
from .model import ALONE, APPROVER, CLASSES, ROLES, SECTIONS, UnknownId, UnknownPlatform, UnknownSection

DATA = Path(__file__).resolve().parent / "data"
ID = re.compile(r"M\d{4}")
# the bytes of one file read: the generated skeletons are under a tenth of it
FILE_CAP = 2_000_000
PER_PLATFORM = ("measure", "prereq", "breaks", "rollback", "verify", "residual")


def _linked(path, root):
    """Whether the path, or any folder between root (excluded) and it, is a link; a path outside root counts as one."""
    try:
        inside = path.relative_to(root)
    except ValueError:
        return True
    current = root
    for part in inside.parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _regular(path, root):
    """The file's bytes, or None where it is not a plain file or too large. A link is never followed: not the file,
    and not a folder between the data folder (root) and it."""
    try:
        if _linked(path, root) or not path.is_file() or path.stat().st_size > FILE_CAP:
            return None
        return path.read_bytes()
    except OSError:
        return None


def _folder(path, root):
    return [] if _linked(path, root) or not path.is_dir() else sorted(path.iterdir())


def rules_hash(data_dir):
    """The one hash of the rules (design 8): the SHA-256 of the canonical JSON of {path: parsed content} over every .toml
    file under `rules/` and `actions/`, the path relative to the data folder and written with `/`. A file that is not
    valid TOML counts by the hash of its bytes, so a change to it is still a change."""
    data_dir = Path(data_dir)
    found = {}
    for sub in ("rules", "actions"):
        for path in _folder(data_dir / sub, data_dir):
            raw = _regular(path, data_dir)
            if raw is None or path.suffix != ".toml":
                continue
            try:
                found[f"{sub}/{path.name}"] = tomllib.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                found[f"{sub}/{path.name}"] = {"unreadable": hashlib.sha256(raw).hexdigest()}
    return contract.sha256(found)


def _row_problems(row):
    """What is wrong with one row of the classes table: a row that is not sound reads as the lock-out pair."""
    if not isinstance(row, dict):
        return ["the row must be a table"]
    out = [f"unknown key {str(k)[:40]!r}" for k in sorted(row, key=str) if k not in ("classes", "approver", "status")]
    classes = row.get("classes")
    if not isinstance(classes, list) or not classes:
        out.append("classes must be a non-empty list")
        classes = []
    known = [c for c in classes if isinstance(c, str) and c in CLASSES]
    if len(known) != len(classes):
        out.append("a class or the approver is not a known word")
    if len(set(known)) != len(known):
        out.append("a class is listed twice")
    if any(c in ALONE for c in known) and len(known) > 1:
        out.append("no-measure and people stand alone: no other class may be listed with them")
    approver = row.get("approver")
    if approver not in ROLES:
        out.append("a class or the approver is not a known word")
    elif known and approver not in {APPROVER[c] for c in known}:
        out.append(f"the approver {approver} does not fit the class")
    if "status" in row and row["status"] != "drafted":
        out.append("status must be drafted: a status is computed from records, never typed")
    return list(dict.fromkeys(out))


class Measure:
    """One mitigation: its skeleton, what is written for it, and what is wrong with that."""

    def __init__(self, entry, written, problems, classes_row, text):
        self.skeleton = entry
        self.id = entry["id"]
        self.name = entry["name"]
        self.platforms = tuple(sorted({p.lower() for p in entry.get("platforms", [])}))
        self.techniques = entry["techniques"]
        self.written, self.problems = written, list(problems)
        self.classes_row = classes_row
        self.sha256 = contract.sha256({"skeleton": entry, "written": text, "classes": classes_row})

    @property
    def served(self):
        """What is written, where it passes its checks; else None, and the skeleton text is all there is."""
        return None if self.problems else self.written

    def _platform(self, platform):
        if platform is None:
            return None
        folded = str(platform).casefold()
        if folded not in self.platforms:
            raise UnknownPlatform(f"{self.id} does not list the platform {str(platform)[:40]!r}; valid: "
                                  f"{', '.join(self.platforms) or 'none'}")
        return folded

    def _written_platform(self, platform):
        found = (self.served or {}).get("platform", {})
        return found.get(platform) if isinstance(found, dict) else None

    def section(self, name, platform=None):
        """(the text, the sections that have none): the text is "" where there is nothing to say."""
        if name not in SECTIONS:
            raise UnknownSection(f"no section {str(name)[:40]!r}; valid: {', '.join(SECTIONS)}")
        platform = self._platform(platform)
        if name == "mitre":
            return self.skeleton["description"], []
        if name == "techniques":
            rows = [t for t in self.techniques if platform is None
                    or platform in {p.lower() for p in t.get("platforms", [])}]
            texts = [f"{t['id']} {t['name']}\n{t['description']}" for t in rows]
            return ("\n\n".join(texts), []) if texts else ("", [name])
        written = self.served
        if written is None:
            return "", [name]
        if name in PER_PLATFORM:
            if platform is not None:
                own = self._written_platform(platform) or {}
                text = own.get(name, "")
                return (text, []) if text else ("", [name])
            blocks = [f"## {p}\n{(self._written_platform(p) or {}).get(name, '')}" for p in self.platforms
                      if (self._written_platform(p) or {}).get(name)]
            return ("\n\n".join(blocks), []) if blocks else ("", [name])
        if name == "sources":
            rows = written.get("source", [])
            texts = [" ".join(f"{k}: {v}" for k, v in sorted(row.items())) for row in rows if isinstance(row, dict)]
            return ("\n".join(texts), []) if texts else ("", [name])
        value = written.get(name)
        if isinstance(value, list):
            value = "\n".join(str(v) for v in value)
        return (value, []) if isinstance(value, str) and value else ("", [name])


class Library:
    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir) if data_dir is not None else DATA
        self.skeleton_problems = []
        meta = _regular(self.data_dir / "attack" / "_meta.json", self.data_dir)
        self.meta = {}
        if meta:
            try:
                found = json.loads(meta.decode("utf-8"))
                self.meta = found if isinstance(found, dict) else {}
            except (ValueError, RecursionError):
                pass
            if not self.meta:
                self.skeleton_problems.append("attack: _meta.json cannot be read")
        self.attack_version = self.meta.get("attack_version")
        self.skeletons = {}
        for path in _folder(self.data_dir / "attack", self.data_dir):
            if re.fullmatch(r"M\d{4}\.json", path.name):
                raw = _regular(path, self.data_dir)
                if raw is None:
                    continue
                try:
                    entry = json.loads(raw.decode("utf-8"))
                except (ValueError, RecursionError):
                    self.skeleton_problems.append(f"attack: {path.stem}: the file is not valid JSON")
                    continue
                found = checks.skeleton_problems(path.stem, entry)
                if found:
                    self.skeleton_problems += [f"attack: {path.stem}: {p}" for p in found]
                else:
                    self.skeletons[path.stem] = entry
        self.rules = {}
        for path in _folder(self.data_dir / "rules", self.data_dir):
            raw = _regular(path, self.data_dir)
            if raw is not None and path.suffix == ".toml":
                self.rules[path.name] = raw
        self.rules_sha256 = rules_hash(self.data_dir)
        self._classes_author = None
        self._classes = self._read_classes()
        self.denied = checks.load_denied(self.rules.get("denied.toml"))
        self._measures = {number: self._measure(number) for number in sorted(self.skeletons)}
        self.content_sha256 = contract.sha256({"attack_version": self.attack_version,
                                               "measures": {n: m.sha256 for n, m in self._measures.items()}})

    def _read_classes(self):
        """The table's rows; what is wrong with the table is kept in `classes_problems`, one line each."""
        self.classes_problems = []
        raw = self.rules.get("classes.toml")
        try:
            table = tomllib.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, RecursionError):
            self.classes_problems.append("classes: the table is not valid TOML, so no row is read")
            return {}
        for key in sorted(table, key=str):
            if key not in ("author", "mitigation"):
                self.classes_problems.append(f"classes: unknown top-level key {str(key)[:40]!r}")
        self._classes_author = table.get("author") if isinstance(table.get("author"), str) else None
        rows = table.get("mitigation", {})
        if not isinstance(rows, dict):
            self.classes_problems.append("classes: mitigation must be a table of rows")
            return {}
        for number, row in sorted(rows.items(), key=lambda kv: str(kv[0])):
            self.classes_problems += [f"classes: {str(number)[:40]}: {p}" for p in _row_problems(row)]
        return rows

    def _measure(self, number):
        row = self._classes.get(number)
        written, problems, text = None, [], None
        raw = _regular(self.data_dir / "measures" / f"{number}.toml", self.data_dir)
        if raw is not None:
            text = raw.decode("utf-8", "replace")
            try:
                if len(raw) > checks.FILE_CAP:
                    problems.append("the file is too large")
                else:
                    written = tomllib.loads(text)
                    problems += checks.measure_problems(written, self.skeletons[number], self.denied)
            except (ValueError, RecursionError):
                problems.append("the file is not valid TOML")
        return Measure(self.skeletons[number], written, problems, row, text)

    def records(self, name):
        """The records of a measure (or "rules") as {kind: [entries]}: `[[review]]` tables, in file order. A file
        that cannot be read gives no record, which is the cautious reading."""
        raw = _regular(self.data_dir / "records" / f"{name}.toml", self.data_dir)
        try:
            table = tomllib.loads(raw.decode("utf-8")) if raw is not None else {}
        except (ValueError, RecursionError):
            return {}
        return {kind: [row for row in rows if isinstance(row, dict)] for kind, rows in table.items()
                if isinstance(rows, list)}

    def ids(self):
        return tuple(self._measures)

    def measure(self, number):
        try:
            return self._measures[number]
        except (KeyError, TypeError):
            raise UnknownId(str(number)[:40]) from None

    def nearest(self, text, n=3):
        return difflib.get_close_matches(str(text)[:40], self._measures, n=n, cutoff=0.5)
