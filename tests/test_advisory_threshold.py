"""The advisory feeds' CVSS threshold, with and without modules/opencve.

Six feeds post an advisory only when its score reaches opencve's
ADVISORYTHRESHOLD. The README's way to switch a feed off is to move its
directory away, and OpenCVE needs an instance of your own, so modules/opencve
is often gone. With it gone, three feeds failed on every run:

    Error   : sonicwall module call failed: [Errno 2] No such file or directory:
              '.../modules/opencve/defaults.py'

feedutils.advisory_threshold() now falls back to a value of its own when that
file is missing.
"""

import importlib.util
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULES = ROOT / "modules"
FEEDS = ("fortinet", "siemens", "sonicwall", "sploitus", "veeam", "zerodayinitiative")


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _ModulesDir:
    """A modules dir holding a copy of feedutils.py and, if asked, an opencve/defaults.py."""

    def __init__(self, test, opencve_defaults=None):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        (self.path / "feedutils.py").write_text((MODULES / "feedutils.py").read_text(encoding="utf-8"), encoding="utf-8")
        if opencve_defaults is not None:
            (self.path / "opencve").mkdir()
            (self.path / "opencve" / "defaults.py").write_text(opencve_defaults, encoding="utf-8")
        self.feedutils = _load(self.path / "feedutils.py", "feedutils_under_test")


class AdvisoryThresholdTests(unittest.TestCase):
    def test_without_opencve_it_is_feedutils_own(self):
        feedutils = _ModulesDir(self).feedutils
        self.assertEqual(feedutils.advisory_threshold(), feedutils.ADVISORYTHRESHOLD)

    def test_with_opencve_its_value_wins(self):
        feedutils = _ModulesDir(self, "ADVISORYTHRESHOLD = 9.1\n").feedutils
        self.assertEqual(feedutils.advisory_threshold(), 9.1)

    def test_an_opencve_defaults_that_is_there_but_wrong_still_raises(self):
        with self.assertRaises(AttributeError):
            _ModulesDir(self, "THRESHOLD = 6.0\n").feedutils.advisory_threshold()
        with self.assertRaises(SyntaxError):
            _ModulesDir(self, "ADVISORYTHRESHOLD = \n").feedutils.advisory_threshold()

    def test_the_fallback_is_opencves_shipped_value(self):
        feedutils = _load(MODULES / "feedutils.py", "feedutils_real")
        shipped = _load(MODULES / "opencve" / "defaults.py", "opencve_defaults_real").ADVISORYTHRESHOLD
        self.assertEqual(feedutils.ADVISORYTHRESHOLD, shipped)
        self.assertEqual(feedutils.advisory_threshold(), shipped)


class AdvisoryFeedTests(unittest.TestCase):
    def _feed_without_opencve(self, name):
        """The feed's module, loaded against a modules dir that has no opencve."""
        fake = {
            "feedutils": _ModulesDir(self).feedutils,
            "bs4": types.SimpleNamespace(BeautifulSoup=None),
            "requests": types.SimpleNamespace(Session=None, exceptions=types.SimpleNamespace(RequestException=Exception)),
        }
        kept = {key: sys.modules.get(key) for key in fake}
        sys.modules.update(fake)
        try:
            return _load(MODULES / name / "feed.py", f"{name}_feed_under_test")
        finally:
            for key, value in kept.items():
                if value is None:
                    del sys.modules[key]
                else:
                    sys.modules[key] = value

    def test_every_advisory_feed_has_a_threshold_without_opencve(self):
        for name in FEEDS:
            with self.subTest(feed=name):
                feed = self._feed_without_opencve(name)
                self.assertEqual(feed.importScore(), feed.feedutils.ADVISORYTHRESHOLD)

    def test_no_feed_reads_opencves_defaults_any_other_way(self):
        direct = re.compile(r"module_default\(\s*['\"]opencve['\"]|opencve\.defaults")
        offenders = sorted(feed.parent.name for feed in MODULES.glob("*/feed.py")
                           if feed.parent.name != "opencve" and direct.search(feed.read_text(encoding="utf-8")))
        self.assertEqual(offenders, [], "use feedutils.advisory_threshold()")


if __name__ == "__main__":
    unittest.main()
