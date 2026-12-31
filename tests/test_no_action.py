"""HARDEN takes no action: no module of the package, build.py included, may reach a network or start a process.

The one exception is the drafting tool, run by hand: llm.py calls a model, draft.py and run.py write what it answers.
No other module may import them, so nothing that plans, lints or serves can reach a network."""
import ast
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "attackharden"
# let through: the one module that calls a model
ALLOWED = ("llm.py",)
# the drafting tool: what only it may import
DRAFTING = ("llm", "run", "draft")
# the only modules of the standard library the package imports: a closed list, so a module nobody thought of (one that
# opens a socket, runs a file, imports a name it is given) is refused until a person adds it here
IMPORTS = frozenset({"argparse", "collections", "difflib", "errno", "hashlib", "json", "math", "os", "pathlib", "re", "stat",
                     "sys", "time", "tomllib", "traceback", "unicodedata"})
OS_CALLS = frozenset({"system", "popen", "startfile", "fork", "forkpty", "kill", "killpg"})
BUILTINS = frozenset({"__import__", "eval", "exec", "compile", "__builtins__", "__loader__", "__spec__", "breakpoint",
                      "globals", "locals", "vars"})
# an attribute that is a dunder is refused but for these: nothing else is needed, and each of the others reaches
# into what a module imported (`os.__dict__`, `json.__builtins__`, `os.__getattribute__`, `().__class__.__base__`)
DUNDERS = frozenset({"__name__", "__doc__", "__version__", "__init__", "__new__"})
# an attribute that is a module another module imported (`argparse._os.system`), or the module itself
MODULE_ALIASES = frozenset({"_os", "_sys", "os", "sys", "builtins", "_io", "io", "posix", "nt", "subprocess", "_posixsubprocess"})
# methods that write, delete or move a file; only the module that writes the skeleton (build.py) may use them
WRITERS = frozenset({"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch", "symlink_to", "hardlink_to",
                     "rmtree", "copyfile", "copy", "copytree", "move", "chmod", "lchmod", "rename", "mkfifo", "mknod"})
# the same on the os module, where the name alone (`replace`, `remove`) is also a method of a string or a list
OS_WRITERS = frozenset({"remove", "rename", "renames", "replace", "unlink", "rmdir", "removedirs", "mkdir", "makedirs",
                        "chmod", "chown", "truncate", "ftruncate", "symlink", "link", "putenv", "unsetenv", "write",
                        "setxattr", "utime", "mkfifo", "mknod", "lchmod", "lchown", "fchmod", "fchown", "chroot", "removexattr"})
ENVIRON_WRITERS = frozenset({"update", "pop", "popitem", "setdefault", "clear", "__setitem__", "__delitem__"})
WRITING = frozenset({"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"})
# the modules that write a file: the skeleton's, and the drafting tool's two
WRITER_MODULES = ("build.py", "draft.py", "run.py")
# the one module that starts threads
THREAD_MODULE = "run.py"
# the one module that opens a descriptor for writing, and only the one call that hands the protocol its own stdout
SINK_MODULE = "mcp.py"
# a method of a path that gives another path (`replace` on one of these is the move of a file, on a text it is not)
PATH_METHODS = frozenset({"resolve", "absolute", "with_name", "with_suffix", "with_stem", "joinpath", "expanduser"})


def _acting(name):
    """Whether os.<name> starts, replaces or signals a process."""
    return name in OS_CALLS or name.startswith(("exec", "spawn", "posix_spawn"))


def _mode(call, at=1):
    """The mode of an `open` call (the argument at `at`, the first for path.open): the constant text it is given, "" where
    it is given none, None where it is not a constant."""
    node = call.args[at] if len(call.args) > at else next((k.value for k in call.keywords if k.arg == "mode"), None)
    if node is None:
        return ""
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _writes(call, at=1):
    """Whether `open(...)` (or path.open) is for anything but reading."""
    mode = _mode(call, at)
    return mode is None or any(c in mode for c in "wax+")


def _is_path(node, names):
    """Whether an expression is a path: a call of `Path`, a name bound to one, a `/` of one, its parent or a method of it
    that gives another path."""
    if isinstance(node, ast.Call):
        callee = node.func
        if (isinstance(callee, ast.Name) and callee.id in ("Path", "PurePath")) or (
                isinstance(callee, ast.Attribute) and callee.attr in ("Path", "PurePath")):
            return True
        return isinstance(callee, ast.Attribute) and callee.attr in PATH_METHODS and _is_path(callee.value, names)
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_path(node.left, names) or _is_path(node.right, names)
    return isinstance(node, ast.Attribute) and node.attr in ("parent", "parents") and _is_path(node.value, names)


def _environ(node, names=("environ",)):
    return (isinstance(node, ast.Attribute) and node.attr == "environ") or (isinstance(node, ast.Name) and node.id in names)


def faults(path):
    """What in one Python file could act: a list of "<line>: <what>"."""
    path = Path(path)
    writer = path.name in WRITER_MODULES and path.parent.name == "attackharden"
    imports = IMPORTS | {"threading"} if path.name == THREAD_MODULE and path.parent.name == "attackharden" else IMPORTS
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    # every name the os module is bound to, and the places where it is used as os.<something>
    os_names = {"os"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
                         if a.name == "os" and a.asname}
    # every name os.environ is bound to by an import: `environ`, and `E` of `from os import environ as E`
    environ_names = {"environ"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 0
                                   and n.module == "os" for a in n.names if a.name == "environ" and a.asname}
    bases = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    # every name bound to a path (taken to a fixed point, so a name bound from another such name counts)
    path_names = set()
    for _ in range(3):
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and _is_path(n.value, path_names):
                path_names |= {t.id for t in n.targets if isinstance(t, ast.Name)}
            elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None and _is_path(n.value, path_names) \
                    and isinstance(n.target, ast.Name):
                path_names.add(n.target.id)
    sink = path.name == SINK_MODULE and path.parent.name == "attackharden"
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(node.lineno, f"imports {a.name.split('.')[0]}") for a in node.names
                      if a.name.split(".")[0] not in imports]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            root = (node.module or "").split(".")[0]
            if root not in imports:
                found.append((node.lineno, f"imports {root}"))
            elif root == "os":
                # a name taken from os is the same call under no `os.` prefix: refused as the attribute is
                found += [(node.lineno, f"imports os.{a.name}") for a in node.names
                          if _acting(a.name) or a.name in ("*", "fdopen") or (a.name in OS_WRITERS and not writer)]
            elif root == "sys":
                found += [(node.lineno, f"imports sys.{a.name}") for a in node.names if a.name in ("modules", "*")]
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None and _environ(node.value, environ_names):
            found.append((node.lineno, "binds os.environ to a name"))
        elif isinstance(node, ast.Call):
            callee = node.func
            if isinstance(callee, ast.Attribute) and callee.attr == "replace" and _is_path(callee.value, path_names) \
                    and not writer:
                found.append((node.lineno, "uses replace on a path, which moves a file"))
            if isinstance(callee, ast.Attribute) and callee.attr == "fdopen" and isinstance(callee.value, ast.Name) \
                    and callee.value.id in os_names and _writes(node):
                first = node.args[0] if node.args else None
                stdout = isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute) and first.func.attr == "dup" \
                    and _mode(node) == "wb"
                if not (sink and stdout):
                    found.append((node.lineno, "opens a file descriptor for writing"))
            if isinstance(callee, ast.Name) and callee.id == "open" and _writes(node) and not writer:
                found.append((node.lineno, "opens a file for writing"))
            elif isinstance(callee, ast.Attribute) and callee.attr == "open":
                base = callee.value
                if isinstance(base, ast.Name) and base.id in os_names:
                    flags = {n.attr for n in ast.walk(node.args[1]) if isinstance(n, ast.Attribute)} if len(node.args) > 1 else set()
                    if (flags & WRITING or len(node.args) < 2) and not writer:
                        found.append((node.lineno, "opens a file for writing with os.open"))
                elif _writes(node, 0) and not writer:
                    found.append((node.lineno, "opens a file for writing"))
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
            target = node.value
            if _environ(target, environ_names):
                found.append((node.lineno, "changes os.environ"))
        elif isinstance(node, ast.AugAssign):
            target = node.target
            if _environ(target, environ_names):
                found.append((node.lineno, "changes os.environ"))
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__") and node.attr not in DUNDERS:
                found.append((node.lineno, f"uses the dunder {node.attr}"))
            if node.attr in MODULE_ALIASES:
                found.append((node.lineno, f"reaches the module {node.attr} through an attribute"))
            if node.attr in WRITERS and not writer:
                found.append((node.lineno, f"uses {node.attr}, which writes or deletes a file"))
            if _environ(node.value, environ_names) and node.attr in ENVIRON_WRITERS:
                found.append((node.lineno, f"changes os.environ with {node.attr}"))
            base = node.value
            name = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else None
            if name in os_names and _acting(node.attr):
                found.append((node.lineno, f"uses os.{node.attr}"))
            elif name in os_names and node.attr in OS_WRITERS and not writer:
                found.append((node.lineno, f"uses os.{node.attr}, which writes or deletes"))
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

    def test_only_the_drafting_tool_imports_the_drafting_tool(self):
        found = []
        for path in sorted(PACKAGE.rglob("*.py")):
            if path.stem in DRAFTING:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
                    found += [f"{path.name}:{node.lineno}" for n in names if n.split(".")[-1] in DRAFTING]
        self.assertEqual(found, [])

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

    def test_the_bypasses_of_the_review_of_the_gate_are_closed(self):
        for source in ("import argparse\nargparse._os.system('x')\n", "import os\nos.__getattribute__('system')('id')\n",
                       "import os\nos.__dict__['system']('id')\n", "import json\njson.__builtins__['eval']('1')\n",
                       "import collections\ncollections.__builtins__['exec']('1')\n",
                       "().__class__.__base__.__subclasses__()\n", "import sys\nsys.__dict__['modules']\n",
                       "breakpoint()\n", "import re\nre.__loader__\n", "open('/etc/x', 'w')\n",
                       "open('/etc/x', mode='a')\n", "open('/etc/x', 'rb+')\n", "open('/etc/x', mode_name)\n",
                       "from pathlib import Path\nPath('/tmp/x').write_text('y')\n",
                       "from pathlib import Path\nPath('/tmp/x').write_bytes(b'y')\n",
                       "from pathlib import Path\nPath('/tmp/x').unlink()\n", "from pathlib import Path\nPath('/tmp/x').open('w')\n",
                       "from pathlib import Path\nPath('/tmp/x').mkdir()\n", "import os\nos.remove('/tmp/x')\n",
                       "import os\nos.rename('/tmp/x', '/tmp/y')\n", "import os\nos.replace('/tmp/x', '/tmp/y')\n",
                       "import os\nos.environ['LD_PRELOAD'] = 'x'\n", "import os\nos.environ.update({'A': 'b'})\n",
                       "import os\nos.putenv('A', 'b')\n",
                       "from os import remove\nremove('x')\n", "from os import remove as gone\n",
                       "from os import rename, replace\n", "from os import environ\nenviron['A'] = 'b'\n",
                       "from os import environ\ndel environ['A']\n", "import os\nos.environ |= {'A': 'b'}\n",
                       "from os import environ\nenviron |= {'A': 'b'}\n", "import os\nos.mkfifo('x')\n",
                       "from pathlib import Path\nPath('a').chmod(0o777)\n",
                       "from pathlib import Path\nPath('a').rename('b')\n",
                       "from pathlib import Path\nPath('a').write_text('b')\n",
                       "import os\nos.environ['A'] += 'b'\n", "import os\nos.open('/tmp/x', os.O_WRONLY | os.O_CREAT)\n",
                       "import shutil\n", "globals()['x']\n", "vars(1)\n"):
            with self.subTest(source=source):
                self.assertTrue(self.found(source), source)

    def test_the_misses_of_the_second_review_are_closed(self):
        for source in ("from pathlib import Path\nPath('a').replace('b')\n",
                       "from pathlib import Path\np = Path('a')\np.replace('b')\n",
                       "import pathlib\npathlib.Path('a').replace('b')\n",
                       "from pathlib import Path\nPath('a').resolve().replace('b')\n",
                       "from pathlib import Path\nq = Path('a') / 'b'\nq.replace('c')\n",
                       "from pathlib import Path\nPath('a').parent.replace('c')\n",
                       "import os\nE = os.environ\nE['A'] = 'b'\n", "import os\nE: dict = os.environ\n",
                       "from os import environ\nE = environ\n", "import os\nE = F = os.environ\n",
                       "import os\nos.fdopen(1, 'w')\n", "import os\nos.fdopen(1, mode='wb')\n",
                       "import os\nos.fdopen(1, 'a')\n", "import os\nos.fdopen(1, mode_name)\n",
                       "import os as o\no.fdopen(1, 'w')\n", "from os import fdopen\n"):
            with self.subTest(source=source):
                self.assertTrue(self.found(source), source)

    def test_an_alias_made_with_as_is_followed(self):
        for source in ("from os import environ as E\nE['A'] = 'b'\n", "from os import environ as E\nE.update({'A': 'b'})\n",
                       "from os import environ as E\ndel E['A']\n", "from os import environ as E\nE |= {'A': 'b'}\n",
                       "from os import environ as E\nE.pop('A')\n", "from os import environ as E\nF = E\n",
                       "from os import remove as r\n", "from os import system as s\n", "from os import putenv as p\n",
                       "from os import fdopen as f\n", "from os import execv as e\n", "import os as o\no.system('x')\n",
                       "import os as o\no.environ['A'] = 'b'\n", "import os as o\no.remove('x')\n"):
            with self.subTest(source=source):
                self.assertTrue(self.found(source), source)
        self.assertEqual(self.found("from os import environ as E\nE.get('A')\nfor k in E:\n    pass\n"), [])

    def test_a_string_replace_and_a_read_through_a_path_still_pass(self):
        self.assertEqual(self.found("from pathlib import Path\nx = Path('a').read_text().replace('a', 'b')\n"
                                    "p = Path('a')\ny = p.name.replace('a', 'b')\nz = str(p).replace('a', 'b')\n"
                                    "import os\nos.fdopen(1, 'r')\nos.fdopen(1)\nfor key in os.environ:\n    pass\n"), [])

    def test_the_one_stdout_sink_of_the_server_may_be_opened_for_writing_by_name(self):
        site = "import os, sys\nsink = os.fdopen(os.dup(sys.stdout.fileno()), 'wb')\n"
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
            package = Path(tmp) / "attackharden"
            package.mkdir()
            (package / "mcp.py").write_text(site, encoding="utf-8")
            (package / "other.py").write_text(site, encoding="utf-8")
            self.assertEqual(package_faults(package), ["other.py:2: opens a file descriptor for writing"])
            (package / "other.py").write_text("", encoding="utf-8")
            (package / "mcp.py").write_text("import os\nos.fdopen(1, 'wb')\n", encoding="utf-8")
            self.assertEqual(package_faults(package), ["mcp.py:2: opens a file descriptor for writing"])

    def test_a_name_taken_from_os_for_reading_still_passes(self):
        self.assertEqual(self.found("from os import environ, path, getcwd, fspath\nenviron.get('A')\n"), [])

    def test_reading_and_string_methods_still_pass(self):
        self.assertEqual(self.found("import os\nopen('a')\nopen('a', 'rb')\nopen('a', mode='r')\nx = 'a'.replace('a', 'b')\n"
                                    "y = [1]\ny.remove(1)\nos.open('a', os.O_RDONLY | os.O_NOFOLLOW)\nz = type(1).__name__\n"), [])

    def test_the_one_module_that_writes_the_skeleton_may_write(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
            package = Path(tmp) / "attackharden"
            package.mkdir()
            (package / "build.py").write_text("from pathlib import Path\nPath('x').write_bytes(b'')\nPath('x').unlink()\n"
                                              "open('x', 'w')\n", encoding="utf-8")
            (package / "other.py").write_text("from pathlib import Path\nPath('x').write_bytes(b'')\n", encoding="utf-8")
            self.assertEqual(package_faults(package), ["other.py:2: uses write_bytes, which writes or deletes a file"])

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
