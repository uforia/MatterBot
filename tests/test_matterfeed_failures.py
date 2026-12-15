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
import os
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


class SettingsFollowDiskTests(MatterfeedTestCase):
    """A module is called with the settings that are on disk, not with those of the day it was first seen."""

    def setUp(self):
        super().setUp()
        self.feedmap_file = self.tmp / "feedmap.json"
        self._patch("options", types.SimpleNamespace(debug=False, Modules={"feedmap": str(self.feedmap_file)}))
        self.name = self.add_module("blog", HEALTHY)
        self.folder = self.modules_dir / self.name
        (self.folder / "defaults.py").write_text(
            'NAME = "Blog"\nCHANNELS = ("news",)\nTOPICS = ("CTI",)\nURL = "https://blog.example/feed/"\nENTRIES = 10\n')
        self.manager.feedmap = {
            "MODULES": {"blog": {"NAME": "Blog", "CHANNELS": ["news", "soc"], "TOPICS": ["CTI"], "ADMIN_ONLY": False,
                                 "SETTINGS": {"NAME": "Blog", "CHANNELS": ["news"], "TOPICS": ["CTI"],
                                              "URL": "https://old.example/rss.xml", "ENTRIES": 10}}},
            "TOPICS": {"CTI": ["blog"]}}

    def stored(self):
        return self.manager.feedmap["MODULES"]["blog"]["SETTINGS"]

    def test_an_address_changed_in_defaults_reaches_an_install_that_knew_the_module(self):
        self.manager.findModules()
        self.assertEqual(self.stored()["URL"], "https://blog.example/feed/")
        self.assertIn("Fixing   : Module 'blog' settings follow defaults.py again: URL ...", self.logged(logging.INFO))

    def test_the_log_names_the_setting_and_not_its_value(self):
        self.manager.findModules()
        self.assertNotIn("old.example", " ".join(self.logged(logging.INFO)))
        self.assertNotIn("blog.example", " ".join(self.logged(logging.INFO)))

    def test_a_settings_file_written_later_is_followed(self):
        (self.folder / "settings.py").write_text(
            'NAME = "Blog"\nCHANNELS = ("news",)\nTOPICS = ("CTI",)\nURL = "https://mirror.example/feed/"\nENTRIES = 3\n')
        self.manager.findModules()
        self.assertEqual((self.stored()["URL"], self.stored()["ENTRIES"]), ("https://mirror.example/feed/", 3))
        self.assertIn("Fixing   : Module 'blog' settings follow settings.py again: ENTRIES, URL ...", self.logged(logging.INFO))

    def test_a_new_setting_is_added_and_one_that_is_gone_is_dropped(self):
        self.stored()["OLD"] = 1
        (self.folder / "defaults.py").write_text(
            'NAME = "Blog"\nCHANNELS = ("news",)\nTOPICS = ("CTI",)\nURL = "https://old.example/rss.xml"\nENTRIES = 10\nDETAILURL = "https://blog.example/"\n')
        self.manager.findModules()
        self.assertEqual(self.stored()["DETAILURL"], "https://blog.example/")
        self.assertNotIn("OLD", self.stored())

    def test_settings_that_are_the_same_say_nothing(self):
        self.stored()["URL"] = "https://blog.example/feed/"
        self.manager.findModules()
        self.assertEqual([line for line in self.logged(logging.INFO) if "settings follow" in line], [])

    def test_the_channels_people_subscribed_stay(self):
        self.manager.findModules()
        self.assertEqual(self.manager.feedmap["MODULES"]["blog"]["CHANNELS"], ["news", "soc"])
        self.assertFalse(self.manager.feedmap["MODULES"]["blog"]["ADMIN_ONLY"])

    def test_the_module_is_called_with_the_address_on_disk(self):
        import json
        self.manager.findModules()
        self.assertEqual(json.loads(self.feedmap_file.read_text())["MODULES"]["blog"]["SETTINGS"]["URL"],
                         "https://blog.example/feed/")

    def test_what_differs(self):
        changes = matterfeed.settings_changes
        self.assertEqual(changes({"A": 1, "B": [1, 2], "C": "x"}, {"A": 1, "B": (1, 2), "C": "x"}), [])
        self.assertEqual(changes({"A": 1, "GONE": 2}, {"A": 2, "NEW": 3}), ["A", "GONE", "NEW"])


class RetiredModuleTests(MatterfeedTestCase):
    """A module that was removed from disk must not stay in the feedmap as a feed to subscribe to."""

    def setUp(self):
        super().setUp()
        self.feedmap_file = self.tmp / "feedmap.json"
        self._patch("options", types.SimpleNamespace(debug=False, Modules={"feedmap": str(self.feedmap_file)}))
        name = self.add_module("kept", HEALTHY)
        (self.modules_dir / name / "defaults.py").write_text('NAME = "Kept"\nCHANNELS = ("news",)\nTOPICS = ("CTI",)\n')
        self.manager.feedmap = {
            "MODULES": {"kept": {"NAME": "Kept", "CHANNELS": ["news"], "TOPICS": ["CTI"], "SETTINGS": {}},
                        "gone": {"NAME": "Gone", "CHANNELS": ["news", "soc"], "TOPICS": ["CTI"], "SETTINGS": {}}},
            "TOPICS": {"CTI": ["gone", "kept"]}}

    def test_it_leaves_the_modules_and_the_topics(self):
        self.assertEqual(["kept"], sorted(self.manager.findModules()))
        self.assertEqual(["kept"], sorted(self.manager.feedmap["MODULES"]))
        self.assertEqual({"CTI": ["kept"]}, self.manager.feedmap["TOPICS"])
        self.assertIn("Fixing   : Module 'gone' no longer exists, removing it from the feedmap ...", self.logged(logging.INFO))

    def test_the_file_is_written_without_it(self):
        import json
        self.manager.findModules()
        self.assertEqual(["kept"], sorted(json.loads(self.feedmap_file.read_text())["MODULES"]))

    def test_a_module_that_exists_keeps_its_channels(self):
        self.manager.feedmap["MODULES"]["kept"]["CHANNELS"] = ["news", "soc"]
        self.manager.findModules()
        self.assertEqual(["news", "soc"], self.manager.feedmap["MODULES"]["kept"]["CHANNELS"])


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


FEED = """
    def query(settings=None):
        return %r
"""


class UnsentPostTests(MatterfeedTestCase):
    """A post Mattermost did not take is tried again; it used to be recorded as sent and lost."""

    def setUp(self):
        super().setUp()
        self.name = self.add_module("mod", FEED % [["news", "seed"]])
        self.assertIs(True, self.manager.runModule(self.name))  # the first run posts nothing
        self.runs = 0
        self.down = set()   # the posts Mattermost refuses
        self.manager.handleMsg = self.send

    def send(self, channel, module_name, content, uploads=None):
        if content in self.down:
            return False
        self.posted.append(content)
        return True

    def serve(self, *posts):
        feed = self.modules_dir / self.name / "feed.py"
        feed.write_text(textwrap.dedent(FEED % [["news", p] for p in posts]))
        # Python reuses the compiled feed.py when its size and time are unchanged.
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        return self.manager.runModule(self.name)

    def test_a_post_that_was_not_sent_is_sent_on_the_next_run(self):
        self.down = {"one"}
        self.assertIs(False, self.serve("one"))
        self.assertEqual([], self.posted)
        self.down = set()
        self.assertIs(True, self.serve("one"))
        self.assertEqual(["one"], self.posted)

    def test_the_posts_that_were_sent_are_not_sent_again(self):
        self.down = {"two"}
        self.assertIs(False, self.serve("one", "two", "three"))
        self.assertEqual(["one", "three"], self.posted)
        self.down = set()
        self.assertIs(True, self.serve("one", "two", "three"))
        self.assertEqual(["one", "three", "two"], self.posted)

    def test_the_log_says_how_many_were_not_sent(self):
        self.down = {"one", "two"}
        self.serve("one", "two")
        self.assertEqual(["Error    : mod could not send 2 post(s); not recorded, so the next cycle tries again ..."],
                         self.logged(logging.ERROR))

    def test_a_sender_that_returns_nothing_counts_as_sent(self):
        # What handleMsg returned before it reported failure.
        self.manager.handleMsg = lambda channel, module_name, content, uploads=None: self.posted.append(content)
        self.assertIs(True, self.serve("one"))
        self.assertIs(True, self.serve("one"))
        self.assertEqual(["one"], self.posted)


class FakeDriver:
    def __init__(self, fail=None):
        self.sent, self.fail = [], fail
        self.options = []
        self.posts = self
        self.files = self

    def upload_file(self, channel_id, files):
        return {"file_infos": [{"id": f"file-{len(self.options)}"}]}

    def create_post(self, options):
        if self.fail is not None:
            raise self.fail
        self.sent.append((options["channel_id"], options["message"]))
        self.options.append(options)


class HandleMsgTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        del self.manager.handleMsg     # the real one
        self._patch("options", types.SimpleNamespace(debug=False, Matterbot={"msglength": 40}))
        self.manager.channels = {"news": "id-news"}

    def test_a_post_is_sent_to_the_channels_id(self):
        self.manager.mmDriver = FakeDriver()
        self.assertIs(True, self.manager.handleMsg("news", "mod", "hello"))
        self.assertEqual([("id-news", "hello")], self.manager.mmDriver.sent)

    def test_a_post_mattermost_refuses_is_reported_and_logged_on_one_line(self):
        self.manager.mmDriver = FakeDriver(fail=ConnectionError("refused\r\nPosting  : forged"))
        self.assertIs(False, self.manager.handleMsg("news", "mod", "hello"))
        self.assertEqual(["Error   : Cannot post mod message to news: ConnectionError: refused  Posting  : forged"],
                         self.logged(logging.ERROR))

    def test_a_channel_the_bot_is_not_in_is_logged_and_not_tried_again(self):
        self.manager.mmDriver = FakeDriver()
        self.assertIs(True, self.manager.handleMsg("elsewhere", "mod", "hello"))
        self.assertEqual([], self.manager.mmDriver.sent)
        self.assertEqual(["Error   : Cannot handle mod message: the bot is not in the 'elsewhere' channel"],
                         self.logged(logging.ERROR))

    def test_a_module_can_turn_link_previews_off_for_every_part_of_its_post(self):
        self.manager.mmDriver = FakeDriver()
        self.manager.feedmap = {"MODULES": {"mod": {"SETTINGS": {"LINK_PREVIEWS": False}}}}
        self.assertIs(True, self.manager.handleMsg("news", "mod", "\n".join(f"line {i} of the post" for i in range(6))))
        self.assertGreater(len(self.manager.mmDriver.options), 1)
        self.assertTrue(all(options["props"] == {"remove_link_preview": "true"}
                            for options in self.manager.mmDriver.options))

    def test_a_post_with_a_file_has_no_preview_either(self):
        self.manager.mmDriver = FakeDriver()
        self.manager.feedmap = {"MODULES": {"mod": {"SETTINGS": {"LINK_PREVIEWS": False}}}}
        uploads = {"uploads": [{"filename": "a.txt", "bytes": "text"}]}
        self.assertIs(True, self.manager.handleMsg("news", "mod", "hello", uploads))
        self.assertEqual(self.manager.mmDriver.options, [{"channel_id": "id-news", "message": "hello",
                                                          "file_ids": ["file-0"],
                                                          "props": {"remove_link_preview": "true"}}])

    def test_link_previews_stay_on_unless_a_module_turns_them_off(self):
        for feedmap in ({"MODULES": {"mod": {"SETTINGS": {"LINK_PREVIEWS": True}}}},
                        {"MODULES": {"mod": {"SETTINGS": {}}}},
                        {"MODULES": {"other": {"SETTINGS": {"LINK_PREVIEWS": False}}}},
                        {"MODULES": {}}, {}):
            self.manager.mmDriver = FakeDriver()
            self.manager.feedmap = feedmap
            self.assertIs(True, self.manager.handleMsg("news", "mod", "hello"))
            self.assertNotIn("props", self.manager.mmDriver.options[0], feedmap)

    def test_a_long_post_is_sent_whole_in_several_posts(self):
        self.manager.mmDriver = FakeDriver()
        lines = [f"line {i} of the post" for i in range(6)]
        self.assertIs(True, self.manager.handleMsg("news", "mod", "\n".join(lines)))
        sent = [message for _, message in self.manager.mmDriver.sent]
        self.assertEqual(lines, "\n".join(sent).split("\n"))
        self.assertTrue(all(len(message) <= 40 for message in sent))


class SplitMessageTests(unittest.TestCase):
    def test_a_post_within_the_limit_is_left_alone(self):
        self.assertEqual(["a\n\nb"], matterfeed.split_message("a\n\nb", 10))

    def test_no_line_is_lost(self):
        # The loop this replaced dropped the line that did not fit at every cut: 10 lines in, 8 out.
        lines = [f"line {i:02d} " + "x" * 30 for i in range(10)]
        blocks = matterfeed.split_message("\n".join(lines), 120)
        self.assertEqual(lines, "\n".join(blocks).split("\n"))
        self.assertEqual([3, 3, 3, 1], [len(block.split("\n")) for block in blocks])
        self.assertTrue(all(len(block) <= 120 for block in blocks))

    def test_a_line_longer_than_the_limit_is_cut_and_kept(self):
        blocks = matterfeed.split_message("head\n" + "y" * 250 + "\ntail", 100)
        self.assertEqual(["head", "y" * 100, "y" * 100, "y" * 50 + "\ntail"], blocks)

    def test_a_block_is_never_empty(self):
        for text in ("a" * 10 + "\n\n\n\n\n\n" + "b" * 10, "\n" * 30):
            for block in matterfeed.split_message(text, 12):
                self.assertTrue(block.strip())

    def test_a_line_of_exactly_the_limit_fits_one_post(self):
        self.assertEqual(["a" * 10, "b" * 10], matterfeed.split_message("a" * 10 + "\n" + "b" * 10, 10))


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


if __name__ == "__main__":
    unittest.main()
