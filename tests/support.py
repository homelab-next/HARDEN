"""Helpers of the tests: a /dev/shm folder removed by its exact path, and a fresh process of the command."""

import atexit
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_made = []


def _remove(path):
    shutil.rmtree(path, ignore_errors=True)


def place():
    """Where the test folders go: the folder TMPDIR names, else /dev/shm, else the default place."""
    return os.environ.get("TMPDIR") or ("/dev/shm" if os.path.isdir("/dev/shm") else None)


def tmp():
    """A new folder in place(), removed by its exact path when the test that made it ends (else at the end of the process)."""
    path = Path(tempfile.mkdtemp(dir=place()))
    _made.append(path)
    return path


def release(path):
    """Remove one folder tmp() made, by its exact path."""
    _remove(path)
    if path in _made:
        _made.remove(path)


def _listing():
    folder = os.environ.get("TMPDIR")
    return set(os.listdir(folder)) if folder and os.path.isdir(folder) else set()


def _clean_up_run(run_test):
    """TestCase.run, then the folders tmp() made in it removed; a test that leaves an entry in TMPDIR fails."""
    def run_clean(self, result=None):
        before = _listing()
        start = len(_made)
        try:
            return run_test(self, result)
        finally:
            for path in _made[start:]:
                release(path)
            left = sorted(_listing() - before)
            if left and result is not None:
                try:
                    raise AssertionError("left in TMPDIR (%s): %s" % (os.environ["TMPDIR"], ", ".join(left)))
                except AssertionError:
                    result.addFailure(self, sys.exc_info())
    return run_clean


def _on_term(signum, frame):
    for path in list(_made):
        release(path)
    sys.exit(128 + signum)


def install():
    """Make every test clean up after itself, and a process stopped by SIGTERM remove what it made."""
    if not getattr(unittest.TestCase.run, "_hardened", False):
        unittest.TestCase.run = _clean_up_run(unittest.TestCase.run)
        unittest.TestCase.run._hardened = True
        atexit.register(lambda: [release(path) for path in list(_made)])
        try:
            signal.signal(signal.SIGTERM, _on_term)
        except ValueError:
            pass


def run(*args, env=None, cwd=None, module="attackharden"):
    """(exit code, stdout, stderr) of a fresh `python3 -B -m attackharden ARGS` process."""
    base = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
    base.pop("FAMILY_PRIVATE_DIR", None)
    done = subprocess.run([sys.executable, "-B", "-m", module, *args], capture_output=True,
                          env={**base, **(env or {})}, cwd=cwd or REPO, timeout=300)
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")


def make_data(files=None, classes=None, records=None, rules=None):
    """A data folder for a test: the skeleton of the small STIX fixture, then invented files.

    files: {"measures/M1001": toml text}; classes: the text of rules/classes.toml; records: {"M1001": text}.
    """
    from attackharden import build
    import json
    data = tmp() / "data"
    bundle = json.loads((REPO / "tests" / "fixtures" / "stix-small.json").read_text(encoding="utf-8"))
    found = build.skeleton(bundle)
    build.write(found, build.meta(bundle, b"fixture", found), data / "attack")
    for name, text in (files or {}).items():
        path = data / f"{name}.toml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for folder, group in (("rules", {"classes": classes, **(rules or {})}), ("records", records or {})):
        for name, text in group.items():
            if text is not None:
                path = data / folder / f"{name}.toml"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
    return data


def skeleton_data():
    """A copy of the shipped data folder with no written measure and no review record, so every measure is a skeleton."""
    from attackharden.library import DATA
    data = tmp() / "data"
    shutil.copytree(DATA, data, ignore=shutil.ignore_patterns("measures", "records"))
    return data


class Case(unittest.TestCase):
    pass
