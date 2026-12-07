"""The oracle and the generator share nothing with the package: their imports are the standard library's, and they
name no module of the package or of the linter."""
import ast
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORACLE_MAY_IMPORT = {"datetime", "json", "re"}
GENERATOR_MAY_IMPORT = {"copy", "hashlib", "json", "random", "pathlib"}
BANNED_CALLS = {"eval", "exec", "getattr", "__import__", "compile", "open"}


def imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found, calls = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(("." * node.level) + (node.module or "").split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.add(node.func.id)
    return found, calls


class OracleIndependent(unittest.TestCase):
    def test_oracle_imports_only_the_standard_library_it_needs(self):
        found, calls = imports(HERE / "oracle.py")
        self.assertLessEqual(found, ORACLE_MAY_IMPORT)
        self.assertFalse(calls & BANNED_CALLS)

    def test_oracle_names_nothing_of_the_package(self):
        text = (HERE / "oracle.py").read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.strip().startswith("#"))
        for word in ("attackharden", "import lint", "from lint", "import plan", "import graph", "import gates",
                     "import serve", "import intake", "import rules", "from tests", "import tests"):
            self.assertNotIn(word, code)

    def test_generator_imports_nothing_of_the_package(self):
        found, calls = imports(HERE / "randomhandover.py")
        self.assertLessEqual(found, GENERATOR_MAY_IMPORT)
        self.assertFalse(calls & {"eval", "exec", "getattr", "__import__"})
        self.assertNotIn("attackharden", (HERE / "randomhandover.py").read_text(encoding="utf-8").replace(
            "attackharden/data", ""))


if __name__ == "__main__":
    unittest.main()
