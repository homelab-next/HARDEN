"""Generate one JSON skeleton per ATT&CK mitigation from MITRE's STIX file, given by path.

    python3 -m attackharden.build --source FILE [--out DIR] [--repin]

Nothing is downloaded: a person fetches the pinned file. The input is data only: it is parsed as JSON, never run. A
file whose SHA-256 is not the pinned one is refused, and nothing is written, unless --repin is given; that prints the
new hash, to put in PIN.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from .checks import PLATFORM, TACTIC, TECHNIQUE
from .text import one_line

# the SHA-256 of the pinned file (ATT&CK 20.1), the one HUNT pins
PIN = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
# where the file is published: a text only, never fetched by anything here
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json"
DEFAULT_OUT = Path(__file__).resolve().parent / "data" / "attack"

ID = re.compile(r"^M\d{4}$")
ID_FILE = re.compile(r"^M\d{4}\.json$")
_ADDRESS = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)")
_HOME = re.compile(r"(?<![\w<])/(home|Users)/(?=[A-Za-z_])")
_DOCUMENTATION = (("192", "0", "2"), ("198", "51", "100"), ("203", "0", "113"))


def _address(match):
    parts = match.groups()
    if any(int(p) > 255 for p in parts):
        return match.group()
    if parts[0] == "127" or parts[:3] in _DOCUMENTATION:
        return match.group()
    a, b, c, d = parts
    # a private 192.168 address loses its first dot too: the repository holds not even that prefix
    first = "[.]" if (a, b) == ("192", "168") else "."
    return f"{a}{first}{b}.{c}[.]{d}"


def defang(text):
    """MITRE's text made safe for a public repository: example addresses and home paths are broken up."""
    return _HOME.sub(r"/\1[/]", _ADDRESS.sub(_address, text))


def _name(value):
    """A name as one printable line: a line break or a hidden character in MITRE's file is not carried on."""
    return one_line(value, 300)[0]


def _word(value, shape, what):
    value = _name(value)
    if not shape.fullmatch(value):
        raise ValueError(f"not a plain {what}: {value[:40]!r}")
    return value


def _live(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def _external_id(obj):
    for ref in obj.get("external_references", []):
        if str(ref.get("source_name", "")).startswith("mitre") and ref.get("external_id"):
            return ref["external_id"]
    return None


def skeleton(bundle):
    """The skeleton of every live mitigation, keyed by mitigation ID, in ID order."""
    objects = bundle["objects"]
    by_id = {o["id"]: o for o in objects}
    patterns = {o["id"]: o for o in objects if o["type"] == "attack-pattern" and _live(o)}
    found = {}
    for rel in objects:
        if rel["type"] != "relationship" or rel.get("relationship_type") != "mitigates" or not _live(rel):
            continue
        source, target = by_id.get(rel["source_ref"]), patterns.get(rel["target_ref"])
        if source is None or target is None or source["type"] != "course-of-action" or not _live(source):
            continue
        number = _external_id(source)
        if number is None or not ID.fullmatch(number):
            raise ValueError(f"not a mitigation ID: {number!r}")
        entry = found.setdefault(number, {"id": number, "name": defang(_name(source["name"])),
                                          "description": defang(source.get("description", "")), "techniques": {}})
        technique = _word(_external_id(target), TECHNIQUE, "technique ID")
        entry["techniques"][technique] = {
            "id": technique, "name": defang(_name(target["name"])),
            "tactics": [_word(p["phase_name"], TACTIC, "tactic") for p in target.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": sorted(_word(p, PLATFORM, "platform") for p in target.get("x_mitre_platforms", [])),
            # MITRE's text for this technique; the mitigation's general text when it has none
            "description": defang(rel.get("description") or source.get("description", ""))}
    # a live mitigation no live technique names is still one the library has
    for source in objects:
        if source["type"] == "course-of-action" and _live(source):
            number = _external_id(source)
            if number is None or not ID.fullmatch(number):
                raise ValueError(f"not a mitigation ID: {number!r}")
            found.setdefault(number, {"id": number, "name": defang(_name(source["name"])),
                                      "description": defang(source.get("description", "")), "techniques": {}})
    out = {}
    for number in sorted(found):
        entry = found[number]
        techniques = [entry["techniques"][t] for t in sorted(entry["techniques"])]
        out[number] = {"id": number, "name": entry["name"], "description": entry["description"],
                       "platforms": sorted({p for t in techniques for p in t["platforms"]}),
                       "techniques": techniques}
    return out


def meta(bundle, data, skeletons):
    version = next((o.get("x_mitre_version") for o in bundle["objects"] if o["type"] == "x-mitre-collection"), None)
    copyright_line = next((o["definition"]["statement"] for o in bundle["objects"]
                           if o["type"] == "marking-definition" and "statement" in o.get("definition", {})), None)
    return {"attack_version": version, "copyright": copyright_line,
            "mitigations": len(skeletons), "pairs": sum(len(s["techniques"]) for s in skeletons.values()),
            "sha256": hashlib.sha256(data).hexdigest(), "source_url": URL}


def _dump(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8"))


def write(skeletons, meta, outdir):
    """Write one file per mitigation and _meta.json; remove the files of mitigations that are gone."""
    outdir = Path(outdir)
    for number in skeletons:
        if not ID.fullmatch(str(number)):
            raise ValueError(f"not a mitigation ID: {number!r}")
    outdir.mkdir(parents=True, exist_ok=True)
    for old in outdir.iterdir():
        if ID_FILE.match(old.name) and old.stem not in skeletons:
            old.unlink()
    for number, value in skeletons.items():
        _dump(outdir / f"{number}.json", value)
    _dump(outdir / "_meta.json", meta)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m attackharden.build", description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True, help="the STIX file, fetched by a person")
    parser.add_argument("--out", help="the folder for the skeleton files (the package's own by default)")
    parser.add_argument("--repin", action="store_true", help="accept a file that is not the pinned one, and print its hash")
    args = parser.parse_args(argv)
    try:
        data = Path(args.source).read_bytes()
    except OSError:
        print("hardenplan build: the source file cannot be read", file=sys.stderr)
        return 2
    digest = hashlib.sha256(data).hexdigest()
    if digest != PIN and not args.repin:
        print("hardenplan build: the file is not the pinned one; nothing was written (--repin accepts another)",
              file=sys.stderr)
        return 1
    try:
        bundle = json.loads(data.decode("utf-8"))
        skeletons = skeleton(bundle)
        found = meta(bundle, data, skeletons)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"hardenplan build: the file cannot be used: {type(error).__name__}", file=sys.stderr)
        return 2
    write(skeletons, found, args.out or DEFAULT_OUT)
    if args.repin and digest != PIN:
        print(f"sha256 {digest}")
    print(f"{len(skeletons)} mitigations, {found['pairs']} pairs, ATT&CK {found['attack_version']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
