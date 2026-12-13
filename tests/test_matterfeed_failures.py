"""Tests for how matterfeed counts a module run (issue #270).

A module whose sources all failed used to be counted as a successful run: the
errors were logged at INFO as "Partial", `callModule` returned an empty list,
and `runModules` printed "16/16 modules ran successfully" while the module had
posted nothing for days. The same was true of a module that raised outright.

matterfeed.py imports pebble, configargparse and mattermostdriver at module
level; none are needed for this logic and none exist under the stdlib-only CI
runner, so they are stubbed before the import.
"""

import logging
import sys
import tempfile
import textwrap
import types
import unittest
from concurrent.futures import CancelledError, TimeoutError
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_STUBBED = ("pebble", "configargparse", "mattermostdriver")
_saved = {name: sys.modules.get(name) for name in _STUBBED}
for _name in _STUBBED:
    sys.modules[_name] = types.ModuleType(_name)
sys.modules["mattermostdriver"].Driver = object
# Other test files put modules/ at the front of sys.path, where modules/socket
# shadows the stdlib socket that matterfeed's own imports need. Import it with
# modules/ off the path, as it is when matterfeed starts for real.
_path = list(sys.path)
sys.path[:] = [str(ROOT)] + [p for p in _path if Path(p).resolve() != ROOT / "modules"]
try:
    import matterfeed
finally:
    sys.path[:] = _path
    for _name, _module in _saved.items():
        if _module is None:
            del sys.modules[_name]
        else:
            sys.modules[_name] = _module


FAILING_SOURCES = """
    import feedutils
    def query(settings=None):
        return feedutils.result([], [("http://a/feed", "HTTP 403"), ("http://b/feed", "HTTP 404")])
"""
PARTIAL = """
    import feedutils
    def query(settings=None):
        return feedutils.result([["news", "kept"]], [("http://b/feed", "HTTP 404")])
"""
HEALTHY = """
    def query(settings=None):
        return [["news", "one"]]
"""
QUIET = """
    def query(settings=None):
        return []
"""
RAISES_MULTILINE = """
    def query(settings=None):
        raise RuntimeError("boom\\r\\nComplete : forged module ...")
"""
RAISES = """
    import feedutils
    def query(settings=None):
        raise feedutils.FeedFetchError("HTTP 403")
"""


class RecordingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


class FakeFuture:
    def __init__(self, value=None, raises=None):
        self._value, self._raises = value, raises

    def result(self):
        if self._raises is not None:
            raise self._raises
        return self._value

    def done(self):
        return True

    def cancel(self):
        raise AssertionError("a finished future must not be cancelled")


class MatterfeedTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.modules_dir = self.tmp / "modules"
        self.modules_dir.mkdir()
        # The modules under test import the real feedutils.
        (self.modules_dir / "feedutils.py").write_text((ROOT / "modules" / "feedutils.py").read_text())

        self.handler = RecordingHandler()
        log = logging.Logger("matterfeed-test")
        log.addHandler(self.handler)

        self.manager = object.__new__(matterfeed.MattermostManager)
        self.manager.log = log
        self.manager.modules = {}
        self.manager.feedmap = {"MODULES": {}}
        self.posted = []
        self.manager.handleMsg = lambda channel, module_name, content, uploads=None: self.posted.append(content)

        self._patch("options", types.SimpleNamespace(debug=False))
        self._patch("module_path", str(self.modules_dir))
        saved_path, saved_feedutils = list(sys.path), sys.modules.pop("feedutils", None)

        def restore():
            sys.path[:] = saved_path
            sys.modules.pop("feedutils", None)
            if saved_feedutils is not None:
                sys.modules["feedutils"] = saved_feedutils

        self.addCleanup(restore)

    def _patch(self, name, value):
        missing = object()
        saved = getattr(matterfeed, name, missing)
        setattr(matterfeed, name, value)
        self.addCleanup(lambda: delattr(matterfeed, name) if saved is missing else setattr(matterfeed, name, saved))

    def add_module(self, name, source):
        (self.modules_dir / name).mkdir()
        (self.modules_dir / name / "feed.py").write_text(textwrap.dedent(source))
        self.manager.modules[name] = {"cache": str(self.tmp / f"{name}.cache")}
        self.manager.feedmap["MODULES"][name] = {"SETTINGS": {}, "CHANNELS": []}
        return name

    def logged(self, level):
        return [r.getMessage() for r in self.handler.records if r.levelno == level]


SHIMMED = """
    try:
        import feedutils
    except ImportError:
        import os
        import sys
        sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        import feedutils
    def query(settings=None):
        return feedutils.result([["news", "one"]], [])
"""


class ImportPathTests(MatterfeedTestCase):
    """callModule must not leave the modules dir on sys.path (#274)."""

    def on_path(self):
        return [p for p in sys.path if Path(p).resolve() == self.modules_dir.resolve()]

    def test_calling_a_module_leaves_the_modules_dir_off_the_import_path(self):
        self.assertEqual([], self.on_path())
        for name, source in (("plain", HEALTHY), ("uses", PARTIAL), ("shimmed", SHIMMED)):
            with self.subTest(module=name):
                self.assertTrue(self.manager.callModule(self.add_module(name, source), {}))
                self.assertEqual([], self.on_path())

    def test_a_module_can_still_import_feedutils(self):
        self.assertEqual([["news", "kept"]], self.manager.callModule(self.add_module("uses", PARTIAL), {}))
        self.assertEqual([["news", "one"]], self.manager.callModule(self.add_module("shimmed", SHIMMED), {}))

    def test_feedutils_is_loaded_once_from_the_modules_dir(self):
        self.manager.callModule(self.add_module("one", PARTIAL), {})
        first = sys.modules["feedutils"]
        self.assertEqual(Path(first.__file__).resolve(), (self.modules_dir / "feedutils.py").resolve())
        self.manager.callModule(self.add_module("two", PARTIAL), {})
        self.assertIs(sys.modules["feedutils"], first)

    def test_a_missing_feedutils_fails_the_module_and_not_the_runner(self):
        (self.modules_dir / "feedutils.py").unlink()
        self.assertIsNone(self.manager.callModule(self.add_module("plain", HEALTHY), {}))
        self.assertNotIn("feedutils", sys.modules)


class CallModuleTests(MatterfeedTestCase):
    def call(self, source):
        return self.manager.callModule(self.add_module("mod", source), {})

    def test_all_sources_failed_is_a_failure_not_an_empty_result(self):
        self.assertIsNone(self.call(FAILING_SOURCES))

    def test_all_sources_failed_is_logged_as_an_error_per_source(self):
        self.call(FAILING_SOURCES)
        errors = self.logged(logging.ERROR)
        self.assertEqual(2, len(errors))
        self.assertIn("http://a/feed: HTTP 403", errors[0])
        self.assertIn("http://b/feed: HTTP 404", errors[1])

    def test_all_sources_failed_is_not_called_partial(self):
        self.call(FAILING_SOURCES)
        self.assertFalse([r.getMessage() for r in self.handler.records if "Partial" in r.getMessage()])

    def test_a_partial_failure_keeps_its_posts(self):
        self.assertEqual([["news", "kept"]], self.call(PARTIAL))

    def test_a_partial_failure_is_logged_as_a_warning(self):
        self.call(PARTIAL)
        self.assertEqual([], self.logged(logging.ERROR))
        warnings = self.logged(logging.WARNING)
        self.assertEqual(1, len(warnings))
        self.assertIn("Partial", warnings[0])
        self.assertIn("http://b/feed: HTTP 404", warnings[0])

    def test_a_healthy_module_logs_nothing_above_info(self):
        self.assertEqual([["news", "one"]], self.call(HEALTHY))
        self.assertEqual([], self.logged(logging.WARNING) + self.logged(logging.ERROR))

    def test_a_quiet_feed_is_an_empty_result_not_a_failure(self):
        self.assertEqual([], self.call(QUIET))
        self.assertEqual([], self.logged(logging.WARNING) + self.logged(logging.ERROR))

    def test_a_module_that_raises_is_a_failure(self):
        self.assertIsNone(self.call(RAISES))
        self.assertIn("HTTP 403", self.logged(logging.ERROR)[0])


    def test_a_raised_message_cannot_forge_a_log_line(self):
        self.call(RAISES_MULTILINE)
        self.assertEqual(["Error   : mod module call failed: boom  Complete : forged module ..."],
                         self.logged(logging.ERROR))


class RunModuleTests(MatterfeedTestCase):
    def run_module(self, source):
        return self.manager.runModule(self.add_module("mod", source))

    def test_a_healthy_module_reports_success(self):
        self.assertIs(True, self.run_module(HEALTHY))

    def test_a_quiet_feed_reports_success(self):
        self.assertIs(True, self.run_module(QUIET))

    def test_a_partial_failure_reports_success(self):
        self.assertIs(True, self.run_module(PARTIAL))

    def test_all_sources_failed_reports_failure(self):
        self.assertIs(False, self.run_module(FAILING_SOURCES))

    def test_a_module_that_raises_reports_failure(self):
        self.assertIs(False, self.run_module(RAISES))

    def test_a_failure_while_posting_reports_failure(self):
        name = self.add_module("mod", HEALTHY)
        del self.manager.feedmap["MODULES"][name]["CHANNELS"]  # KeyError inside the post loop
        self.assertIs(False, self.manager.runModule(name))
        self.assertTrue(self.logged(logging.ERROR))


class CollectResultTests(MatterfeedTestCase):
    def test_a_worker_that_reported_success_counts_as_success(self):
        self.assertIs(True, self.manager.collectResult("mod", FakeFuture(True)))

    def test_a_worker_that_reported_failure_counts_as_failed(self):
        self.assertIs(False, self.manager.collectResult("mod", FakeFuture(False)))
        self.assertFalse([m for m in self.logged(logging.INFO) if "Complete" in m])

    def test_a_timeout_counts_as_failed(self):
        self.assertIs(False, self.manager.collectResult("mod", FakeFuture(raises=TimeoutError())))

    def test_a_cancelled_worker_counts_as_failed(self):
        self.assertIs(False, self.manager.collectResult("mod", FakeFuture(raises=CancelledError())))

    def test_a_crashed_worker_counts_as_failed(self):
        self.assertIs(False, self.manager.collectResult("mod", FakeFuture(raises=RuntimeError("boom"))))


class FailureNoticeTests(unittest.TestCase):
    def setUp(self):
        self.streaks, self.alerted = {}, set()

    def cycle(self, succeeded=(), failed=(), after=3):
        return matterfeed.failure_notice(self.streaks, self.alerted, list(succeeded), list(failed), after)

    def test_a_module_is_named_once_when_it_has_failed_often_enough(self):
        self.assertEqual("", self.cycle(failed=["a"]))
        self.assertEqual("", self.cycle(failed=["a"]))
        self.assertEqual("Feed modules that failed 3 cycles in a row: `a`. The matterfeed log says why.",
                         self.cycle(failed=["a"]))
        self.assertEqual("", self.cycle(failed=["a"]))
        self.assertEqual("", self.cycle(failed=["a"]))

    def test_a_success_in_between_starts_the_count_again(self):
        self.cycle(failed=["a"])
        self.cycle(failed=["a"])
        self.assertEqual("", self.cycle(succeeded=["a"]))
        self.assertEqual("", self.cycle(failed=["a"]))
        self.assertEqual({"a": 1}, self.streaks)

    def test_a_module_that_works_again_is_named_once(self):
        for _ in range(3):
            self.cycle(failed=["a"])
        self.assertEqual("Feed modules that work again: `a`.", self.cycle(succeeded=["a"]))
        self.assertEqual("", self.cycle(succeeded=["a"]))
        self.assertEqual(({}, set()), (self.streaks, self.alerted))

    def test_one_message_names_every_module_in_order(self):
        for _ in range(3):
            self.cycle(failed=["c"])            # the channel knows about c
        for _ in range(2):
            self.cycle(succeeded=["ok"], failed=["b", "a", "c"])
        self.assertEqual("Feed modules that failed 3 cycles in a row: `a`, `b`. The matterfeed log says why.\n"
                         "Feed modules that work again: `c`.",
                         self.cycle(succeeded=["ok", "c"], failed=["b", "a"]))

    def test_a_module_that_did_not_run_keeps_its_count(self):
        self.cycle(failed=["a"])
        self.cycle()
        self.assertEqual({"a": 1}, self.streaks)

    def test_a_setting_that_is_no_number_falls_back(self):
        for after in (None, "soon", 0, -2):
            self.streaks, self.alerted = {}, set()
            notices = [self.cycle(failed=["a"], after=after) for _ in range(matterfeed.DEFAULT_ALERT_AFTER)]
            self.assertTrue(any(notices), after)


class ReportFailuresTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.said = []
        self.manager.channels = {"admin": "id-admin"}
        self.manager.modules = {"a": {}, "b": {}}
        self.manager.createPost = lambda channel, text, uploads=[]: self.said.append((channel, text))

    def configure(self, **alerts):
        self._patch("options", types.SimpleNamespace(debug=False, Modules={"alerts": alerts} if alerts else {}))

    def test_without_the_setting_nothing_is_said(self):
        self.configure()
        for _ in range(10):
            self.manager.reportFailures([], ["a"])
        self.assertEqual([], self.said)

    def test_the_channel_is_told_once_and_told_when_it_works_again(self):
        self.configure(channel="admin", after=2)
        self.manager.reportFailures(["b"], ["a"])
        self.manager.reportFailures(["b"], ["a", "<feed run>"])
        self.manager.reportFailures(["b"], ["a"])
        self.manager.reportFailures(["a", "b"], [])
        self.assertEqual([("id-admin", "Feed modules that failed 2 cycles in a row: `a`. The matterfeed log says why."),
                          ("id-admin", "Feed modules that work again: `a`.")], self.said)

    def test_a_channel_the_bot_is_not_in_is_an_error_in_the_log(self):
        self.configure(channel="elsewhere", after=1)
        self.manager.reportFailures([], ["a"])
        self.assertEqual([], self.said)
        self.assertIn("the bot is not in the 'elsewhere' channel", self.logged(logging.ERROR)[0])

    def test_a_post_that_fails_does_not_stop_the_loop(self):
        self.configure(channel="admin", after=1)

        def refuse(channel, text, uploads=[]):
            raise ConnectionError("down")
        self.manager.createPost = refuse
        self.manager.reportFailures([], ["a"])
        self.assertEqual(["Alerts   : could not report failing modules: ConnectionError: down"], self.logged(logging.ERROR))


class SummaryTests(MatterfeedTestCase):
    def test_a_clean_run_names_no_modules(self):
        self.assertEqual(
            "Finished : 3/3 modules ran successfully, sleeping 60 seconds ...",
            matterfeed.run_summary(3, [], 60),
        )

    def test_failed_modules_are_named(self):
        self.assertEqual(
            "Finished : 14/16 modules ran successfully, failed: certeu, fortinet, sleeping 60 seconds ...",
            matterfeed.run_summary(14, ["fortinet", "certeu"], 60),
        )


if __name__ == "__main__":
    unittest.main()
