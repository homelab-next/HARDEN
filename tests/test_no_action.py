"""HARDEN takes no action: no module of the package, build.py included, may reach a network or start a process."""
import ast
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "attackharden"
# no module is let through
ALLOWED = ()
# the only modules of the standard library the package imports: a closed list, so a module nobody thought of (one that
# opens a socket, runs a file, imports a name it is given) is refused until a person adds it here
IMPORTS = frozenset({"argparse", "collections", "difflib", "hashlib", "json", "math", "os", "pathlib", "re", "sys",
                     "time", "tomllib", "traceback", "unicodedata"})
OS_CALLS = frozenset({"system", "popen", "startfile", "fork", "forkpty", "kill", "killpg"})
BUILTINS = frozenset({"__import__", "eval", "exec", "compile", "__builtins__", "__loader__", "__spec__"})


def _acting(name):
    """Whether os.<name> starts, replaces or signals a process."""
    return name in OS_CALLS or name.startswith(("exec", "spawn", "posix_spawn"))


def faults(path):
    """What in one Python file could act: a list of "<line>: <what>"."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    found = []
    # every name the os module is bound to, and the places where it is used as os.<something>
    os_names = {"os"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
                         if a.name == "os" and a.asname}
    bases = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(node.lineno, f"imports {a.name.split('.')[0]}") for a in node.names
                      if a.name.split(".")[0] not in IMPORTS]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            root = (node.module or "").split(".")[0]
            if root not in IMPORTS:
                found.append((node.lineno, f"imports {root}"))
            elif root == "os":
                found += [(node.lineno, f"imports os.{a.name}") for a in node.names if _acting(a.name) or a.name == "*"]
            elif root == "sys":
                found += [(node.lineno, f"imports sys.{a.name}") for a in node.names if a.name in ("modules", "*")]
        elif isinstance(node, ast.Attribute):
            base = node.value
            name = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else None
            if name in os_names and _acting(node.attr):
                found.append((node.lineno, f"uses os.{node.attr}"))
            elif name == "sys" and node.attr == "modules":
                found.append((node.lineno, "uses sys.modules"))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in BUILTINS:
                found.append((node.lineno, f"uses {node.id}"))
            elif node.id in os_names and id(node) not in bases:
                # os handed on as a value: what is done with it cannot be seen here
                found.append((node.lineno, "passes os on"))
    return [f"{line}: {what}" for line, what in sorted(found)]


def package_faults(package):
    return [f"{path.relative_to(package)}:{fault}" for path in sorted(package.rglob("*.py"))
            if not (path.parent == package and path.name in ALLOWED) for fault in faults(path)]


class NoAction(unittest.TestCase):
    def found(self, source):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
            path = Path(tmp) / "planted.py"
            path.write_text(source, encoding="utf-8")
            return faults(path)

    def test_the_package_cannot_act(self):
        self.assertTrue(list(PACKAGE.glob("*.py")))
        self.assertEqual(package_faults(PACKAGE), [])

    def test_a_planted_import_is_found(self):
        self.assertEqual(self.found("import subprocess\n"), ["1: imports subprocess"])

    def test_every_forbidden_library_and_form_of_import(self):
        for name in ("urllib", "http", "socket", "subprocess", "ssl", "ftplib", "smtplib", "asyncio", "ctypes",
                     "multiprocessing", "socketserver", "importlib"):
            for source in (f"import {name}\n", f"import {name}.part as x\n", f"from {name} import part\n",
                           f"def f():\n    from {name}.part import other\n"):
                with self.subTest(source=source):
                    self.assertTrue(self.found(source))

    def test_every_forbidden_call_on_os(self):
        for source in ("import os\nos.system('x')\n", "import os\nos.popen('x')\n", "import os\nos.execv('x', [])\n",
                       "import os\nos.spawnl(0, 'x')\n", "import os as o\no.system('x')\n",
                       "from os import system\n", "from os import execvp as run\n", "import os\nrun = os.system\n",
                       "import os\nos.posix_spawn('x', [], {})\n", "import os\nos.fork()\n",
                       "import os\ngetattr(os, 'system')\n", "__import__('socket')\n", "eval('1')\n", "exec('1')\n"):
            with self.subTest(source=source):
                self.assertTrue(self.found(source))

    def test_the_holes_of_a_deny_list_are_closed(self):
        for source in ("import logging.handlers\n", "from logging import handlers\n", "import telnetlib\n",
                       "import runpy\n", "import pkgutil\n", "import pickle\n", "compile('1', 'x', 'eval')\n",
                       "__builtins__['open']\n", "import sys\nsys.modules['os'].system('x')\n",
                       "from sys import modules\n", "import xmlrpc.client\n", "import code\n", "import imp\n",
                       "from pkgutil import resolve_name\n"):
            with self.subTest(source=source):
                self.assertTrue(self.found(source), source)

    def test_a_submodule_of_an_allowed_module_passes(self):
        self.assertEqual(self.found("import os.path\nimport collections.abc\nfrom os import path\n"), [])

    def test_harmless_code_passes(self):
        self.assertEqual(self.found("import os\nimport json, re\nfrom pathlib import Path\nos.environ.get('A')\n"
                                    "re.compile('x').search('y')\nfrom . import model\nfrom .model import same\n"), [])

    def test_every_module_is_checked_build_included(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
            package = Path(tmp)
            (package / "sub").mkdir()
            for name in ("build.py", "other.py", "sub/build.py"):
                (package / name).write_text("import socket\n", encoding="utf-8")
            self.assertEqual(package_faults(package),
                             ["build.py:1: imports socket", "other.py:1: imports socket",
                              "sub/build.py:1: imports socket"])


if __name__ == "__main__":
    unittest.main()
