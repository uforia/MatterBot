"""Feed modules do not put the modules dir on the import path (#274).

That directory holds some 200 module directories, modules/socket among them.
On sys.path, each is importable by name for the rest of the process.
"""

import ast
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULES = ROOT / "modules"


def _load_feedutils(path):
    spec = importlib.util.spec_from_file_location("feedutils_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def path_changes_outside_the_fallback(source):
    """Lines that touch sys.path, other than in an `except` handler.

    The one sanctioned place is the fallback for running a feed directly:
    `try: import feedutils / except ImportError: sys.path.append(...)`. Under
    matterfeed that handler never runs, because feedutils is already loaded.
    """
    found = []

    def walk(node, in_handler):
        for child in ast.iter_child_nodes(node):
            handled = in_handler or isinstance(child, ast.ExceptHandler)
            if isinstance(child, ast.Attribute) and ast.unparse(child) == "sys.path" and not handled:
                found.append(child.lineno)
            walk(child, handled)

    walk(ast.parse(source), False)
    return found


class ScanTests(unittest.TestCase):
    def test_a_path_change_in_the_body_is_found(self):
        source = "import sys\ndef f():\n    if x not in sys.path:\n        sys.path.append(x)\n"
        self.assertEqual(path_changes_outside_the_fallback(source), [3, 4])

    def test_the_run_directly_fallback_is_not(self):
        source = "import sys\ntry:\n    import feedutils\nexcept ImportError:\n    sys.path.append('..')\n    import feedutils\n"
        self.assertEqual(path_changes_outside_the_fallback(source), [])


class FeedModuleTests(unittest.TestCase):
    def test_no_feed_changes_the_import_path_when_it_runs(self):
        offenders = {}
        feeds = sorted(MODULES.glob("*/feed.py"))
        self.assertGreater(len(feeds), 200)
        for feed in feeds:
            found = path_changes_outside_the_fallback(feed.read_text(encoding="utf-8"))
            if found:
                offenders[feed.parent.name] = found
        self.assertEqual(offenders, {}, "read another module's defaults with feedutils.module_default()")


class ModuleDefaultTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        (self.dir / "feedutils.py").write_text((MODULES / "feedutils.py").read_text())
        (self.dir / "other").mkdir()
        self.defaults = self.dir / "other" / "defaults.py"
        self.defaults.write_text("THRESHOLD = 7.0\n")
        self.feedutils = _load_feedutils(self.dir / "feedutils.py")

    def test_it_reads_the_value_from_the_other_modules_defaults(self):
        self.assertEqual(self.feedutils.module_default("other", "THRESHOLD"), 7.0)

    def test_it_leaves_the_import_path_alone(self):
        before = list(sys.path)
        self.feedutils.module_default("other", "THRESHOLD")
        self.assertEqual(sys.path, before)
        self.assertNotIn("other", sys.modules)

    def test_the_file_is_read_once(self):
        self.feedutils.module_default("other", "THRESHOLD")
        self.defaults.write_text("THRESHOLD = 1.0\n")
        self.assertEqual(self.feedutils.module_default("other", "THRESHOLD"), 7.0)

    def test_a_missing_module_or_name_is_an_error_not_a_default(self):
        with self.assertRaises((ImportError, OSError)):
            self.feedutils.module_default("absent", "THRESHOLD")
        with self.assertRaises(AttributeError):
            self.feedutils.module_default("other", "ABSENT")

    def test_the_real_opencve_threshold_is_a_number(self):
        real = _load_feedutils(MODULES / "feedutils.py")
        self.assertIsInstance(real.module_default("opencve", "ADVISORYTHRESHOLD"), (int, float))


if __name__ == "__main__":
    unittest.main()
