"""Tests for feedutils.parse / feedutils.fetch_failure (issue #267).

`feedparser.parse()` never raises when the fetch itself fails. A 403, a 404, a
refused connection or a DNS failure all come back as an ordinary result object
with `entries == []`, which every feed module then reads as "no news today".
`feedutils.parse()` is the same call, except that a fetch that failed raises
`FeedFetchError`, so the failure reaches the module's error list (or, in a
module without one, the main loop).

The fake results below reproduce what feedparser 6.0.14 returned for each case
against a local HTTP server; the comment on each one is the case it was
measured from. feedparser itself is not importable under the stdlib-only CI
runner, so `parse()` is exercised against a stand-in module.
"""

import ast
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

MODULES = Path(__file__).resolve().parent.parent / "modules"
# Appended, not inserted: modules/ holds a `socket` feed that must never shadow the stdlib.
sys.path.append(str(MODULES))

import feedutils


class FakeFeed(dict):
    """Stands in for feedparser.FeedParserDict: a dict with attribute access."""

    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)


ENTRY = FakeFeed(title="a", link="http://x/a")


def fake(entries=(), **fields):
    return FakeFeed(entries=list(entries), **fields)


class FetchFailureTests(unittest.TestCase):
    def test_a_feed_with_entries_is_not_a_failure(self):
        # 200, application/rss+xml, one item.
        self.assertIsNone(feedutils.fetch_failure(fake([ENTRY], status=200, bozo=False, version="rss20")))

    def test_an_empty_but_real_feed_is_not_a_failure(self):
        # 200, a well-formed channel with no items: a quiet day, not an outage.
        self.assertIsNone(feedutils.fetch_failure(fake(status=200, bozo=False, version="rss20")))

    def test_an_empty_real_feed_with_a_benign_parser_warning_is_not_a_failure(self):
        # feedparser sets bozo for harmless things too (a declared encoding
        # that does not match the bytes). A recognised feed stays a feed.
        feed = fake(status=200, bozo=True, version="rss20", bozo_exception=ValueError("encoding override"))
        self.assertIsNone(feedutils.fetch_failure(feed))

    def test_http_403_is_reported_by_its_status(self):
        # 403 with an HTML block page. feedparser's own bozo_exception here is
        # "text/html is not an XML media type", which hides the real cause.
        feed = fake(status=403, bozo=True, version="", bozo_exception=ValueError("text/html is not an XML media type"))
        self.assertEqual("HTTP 403", feedutils.fetch_failure(feed))

    def test_http_500_is_reported_by_its_status(self):
        feed = fake(status=500, bozo=1, version="", bozo_exception=ValueError("syntax error"))
        self.assertEqual("HTTP 500", feedutils.fetch_failure(feed))

    def test_connection_failure_is_reported_by_its_exception(self):
        # Refused connection / DNS failure: no status at all, version None.
        feed = fake(bozo=True, version=None, bozo_exception=OSError("Connection refused"))
        self.assertEqual("OSError: Connection refused", feedutils.fetch_failure(feed))

    def test_a_200_html_page_is_a_failure(self):
        # 200 text/html: a bot-challenge or login page served in place of the feed.
        feed = fake(status=200, bozo=True, version="", bozo_exception=ValueError("text/html is not an XML media type"))
        self.assertEqual("ValueError: text/html is not an XML media type", feedutils.fetch_failure(feed))

    def test_a_200_empty_body_is_a_failure(self):
        # 200 with a zero-length body: bozo is False, so only the missing
        # format tells it apart from an empty feed.
        self.assertEqual("response is not a feed", feedutils.fetch_failure(fake(status=200, bozo=False, version=None)))

    def test_a_parsed_byte_string_without_a_version_key_is_a_failure(self):
        # feedparser.parse(b'') carries neither status nor version.
        self.assertEqual("response is not a feed", feedutils.fetch_failure(fake(bozo=False)))

    def test_an_error_status_that_still_carries_entries_keeps_them(self):
        # 403 whose body is a valid feed. Reporting a failure must never cost
        # the posts that did arrive.
        self.assertIsNone(feedutils.fetch_failure(fake([ENTRY], status=403, bozo=False, version="rss20")))

    def test_a_redirect_status_is_not_a_failure(self):
        self.assertIsNone(feedutils.fetch_failure(fake([ENTRY], status=302, bozo=False, version="rss20")))

    def test_line_breaks_from_the_server_cannot_forge_log_lines(self):
        # A folded Content-Type header reaches feedparser's exception text
        # verbatim, and the reason is written to the log.
        cause = ValueError("text/plain\r\n Complete : forged module ...\x1b[2K\u2028 is not an XML media type")
        reason = feedutils.fetch_failure(fake(status=200, bozo=True, version="", bozo_exception=cause))
        self.assertEqual("ValueError: text/plain  Complete : forged module ... [2K  is not an XML media type", reason)

    def test_a_long_exception_message_is_capped(self):
        feed = fake(bozo=True, version=None, bozo_exception=OSError("x" * 5000))
        self.assertLessEqual(len(feedutils.fetch_failure(feed)), 300)


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.returns = fake([ENTRY], status=200, bozo=False, version="rss20")
        stand_in = types.ModuleType("feedparser")

        def parse(source, **kwargs):
            self.calls.append((source, kwargs))
            return self.returns

        stand_in.parse = parse
        self._saved = sys.modules.get("feedparser")
        sys.modules["feedparser"] = stand_in

    def tearDown(self):
        if self._saved is None:
            del sys.modules["feedparser"]
        else:
            sys.modules["feedparser"] = self._saved

    def test_a_good_fetch_returns_the_feedparser_result_untouched(self):
        self.assertIs(self.returns, feedutils.parse("http://x/feed", agent="MatterBot"))

    def test_arguments_are_passed_straight_through(self):
        feedutils.parse("http://x/feed", agent="MatterBot")
        self.assertEqual([("http://x/feed", {"agent": "MatterBot"})], self.calls)

    def test_a_failed_fetch_raises_with_the_reason(self):
        self.returns = fake(status=403, bozo=True, version="")
        with self.assertRaises(feedutils.FeedFetchError) as caught:
            feedutils.parse("http://x/feed")
        self.assertEqual("HTTP 403", str(caught.exception))

    def test_the_reason_does_not_repeat_the_url(self):
        # Feed URLs can carry tokens; the module already names its own source.
        self.returns = fake(status=404, bozo=True, version="")
        with self.assertRaises(feedutils.FeedFetchError) as caught:
            feedutils.parse("http://x/feed?token=SECRET")
        self.assertNotIn("SECRET", str(caught.exception))

    def test_the_error_is_caught_by_a_modules_generic_handler(self):
        # Migrated modules wrap each source in `except Exception as e:
        # errors.append((URL, str(e)))`. That handler has to see this.
        self.assertTrue(issubclass(feedutils.FeedFetchError, Exception))


class NoDirectFeedparserCallTests(unittest.TestCase):
    """A module that calls feedparser.parse() directly is silent when its feed is down."""

    def test_every_feed_module_fetches_through_feedutils(self):
        offenders = []
        for feed_py in sorted(MODULES.glob("*/feed.py")):
            tree = ast.parse(feed_py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                target = node.func.value
                if node.func.attr == "parse" and isinstance(target, ast.Name) and target.id == "feedparser":
                    offenders.append(f"{feed_py.parent.name}/feed.py:{node.lineno}")
        self.assertEqual(
            [], offenders,
            "call feedutils.parse() instead of feedparser.parse(): feedparser does not "
            "raise when the fetch fails, so a dead feed reads as an empty one (#267)",
        )

    def test_a_loop_fetch_handler_catches_more_than_the_fetch_error(self):
        # feedparser lets some network errors out raw (a connection closed
        # without a response). A handler that names only FeedFetchError would
        # let those abort the module and discard the other sources' posts.
        offenders = []
        for feed_py in sorted(MODULES.glob("*/feed.py")):
            for node in ast.walk(ast.parse(feed_py.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ExceptHandler) and node.type is not None \
                        and "FeedFetchError" in ast.unparse(node.type):
                    offenders.append(f"{feed_py.parent.name}/feed.py:{node.lineno}")
        self.assertEqual([], offenders, "catch Exception around a per-source fetch, not only FeedFetchError")

    def test_a_fetch_inside_a_loop_reports_its_failure_per_source(self):
        # feedutils.parse() raises. In a module that walks several sources, an
        # uncaught raise on one of them throws away the posts already collected
        # from the others, so each fetch in a loop needs its own handler.
        offenders = []
        for feed_py in sorted(MODULES.glob("*/feed.py")):
            tree = ast.parse(feed_py.read_text(encoding="utf-8"))
            parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                target = node.func.value
                if node.func.attr != "parse" or not isinstance(target, ast.Name) or target.id != "feedutils":
                    continue
                in_loop = guarded = False
                child, current = node, parents.get(node)
                while current is not None and not in_loop:
                    if isinstance(current, ast.Try) and child in current.body:
                        guarded = True
                    in_loop = isinstance(current, (ast.For, ast.While))
                    child, current = current, parents.get(current)
                if in_loop and not guarded:
                    offenders.append(f"{feed_py.parent.name}/feed.py:{node.lineno}")
        self.assertEqual(
            [], offenders,
            "wrap the fetch in try/except feedutils.FeedFetchError and append to the "
            "module's errors list, so one dead source cannot discard the others' posts",
        )


STANDALONE_IMPORT = """try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils
"""


class StandaloneRunTests(unittest.TestCase):
    """`python feed.py` from a module's own directory must still get past its imports."""

    def test_every_module_imports_feedutils_with_the_standalone_fallback(self):
        offenders = [
            f"{feed_py.parent.name}/feed.py"
            for feed_py in sorted(MODULES.glob("*/feed.py"))
            if "feedutils" in (source := feed_py.read_text(encoding="utf-8")) and STANDALONE_IMPORT not in source
        ]
        self.assertEqual([], offenders, "import feedutils through the try/except ImportError fallback")

    def test_the_fallback_finds_feedutils_when_a_module_is_run_directly(self):
        with tempfile.TemporaryDirectory() as tmp:
            module_dir = Path(tmp) / "modules" / "example"
            module_dir.mkdir(parents=True)
            (module_dir.parent / "feedutils.py").write_text("MARKER = 'found'\n")
            (module_dir / "feed.py").write_text(STANDALONE_IMPORT + "print(feedutils.MARKER)\n")
            # -I: no PYTHONPATH and no cwd on the path, so only the fallback can find it.
            run = subprocess.run([sys.executable, "-I", "feed.py"], cwd=module_dir, capture_output=True, text=True)
        self.assertEqual((0, "found"), (run.returncode, run.stdout.strip()), run.stderr)


if __name__ == "__main__":
    unittest.main()
