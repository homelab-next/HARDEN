"""Helpers of the tests: a /dev/shm folder removed by its exact path, and a fresh process of the command."""

import atexit
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_made = []


def _remove(path):
    shutil.rmtree(path, ignore_errors=True)


def tmp():
    """A new folder in /dev/shm (else the default place), removed at the end of the process by its exact path."""
    place = "/dev/shm" if os.path.isdir("/dev/shm") else None
    path = Path(tempfile.mkdtemp(dir=place))
    _made.append(path)
    atexit.register(_remove, path)
    return path


def run(*args, env=None, cwd=None, module="attackharden"):
    """(exit code, stdout, stderr) of a fresh `python3 -B -m attackharden ARGS` process."""
    base = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
    base.pop("FAMILY_PRIVATE_DIR", None)
    done = subprocess.run([sys.executable, "-B", "-m", module, *args], capture_output=True,
                          env={**base, **(env or {})}, cwd=cwd or REPO, timeout=300)
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")


class Case(unittest.TestCase):
    pass
