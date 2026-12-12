"""Regression tests for the fortinet feed's CVSS filter (issues #268, #269, #275).

When `settings.FILTER` is on, `query()` only builds `content` for an entry that
passes the CVSS threshold. An entry that does *not* pass used to fall straight
through to the description/append block, where `content` still held the
**previous** entry's title and link -- so the previous post was emitted a
second time with the new entry's description glued on, and on the very first
entry of a feed `content` was unbound entirely (NameError).

With the filter on, only a score that was found and is below the threshold
drops an entry (#269). An entry whose page has no score is posted unless
`POST_UNSCORED` is off, and an entry whose page could not be fetched is held
back and reported as an error -- it used to be posted, as if it had passed.
The threshold is read once per run, not once per entry (#275).

The module needs bs4/feedparser/requests, none of which are available to the
dependency-free `python -m unittest` CI runner, so they are stubbed here. The
stubs only need to satisfy the import and the two call sites the tests reach.
"""

import importlib.util
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FEED_PY = REPO_ROOT / "modules" / "fortinet" / "feed.py"


def _install_stub(name, **attrs):
    """Register a stand-in third-party module so feed.py can be imported."""
    if name in sys.modules:
        return sys.modules[name]
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    sys.modules[name] = mod
    return mod


def _load_fortinet():
    _install_stub("bs4", BeautifulSoup=lambda *a, **kw: None)
    _install_stub(
        "requests",
        Session=lambda *a, **kw: None,
        exceptions=types.SimpleNamespace(RequestException=Exception),
    )
    # feed.py imports its sibling `feedutils` (a real module, not stubbed), so
    # modules/ must be importable. Add it here rather than relying on an earlier
    # test in the discovery order having put it on the path -- this test must run
    # in isolation too.
    modules_dir = str(FEED_PY.parent.parent)
    if modules_dir not in sys.path:
        sys.path.insert(0, modules_dir)
    spec = importlib.util.spec_from_file_location("fortinet_feed_under_test", FEED_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Entry:
    """Minimal stand-in for a feedparser entry."""

    def __init__(self, title, link):
        self.title = title
        self.link = link
        self.description = ""  # empty => the bs4 description branch is skipped


class _Feed:
    def __init__(self, entries):
        self.entries = entries


class _FortinetCase(unittest.TestCase):
    """The module loaded with a threshold of 7.0, and query() run over given entries."""

    def setUp(self):
        self.fortinet = _load_fortinet()
        self.addCleanup(sys.modules.pop, "fortinet_feed_under_test", None)

        # Threshold is a constant for the run; stub it so the test needs no
        # opencve module on the path.
        self.fortinet.importScore = lambda: 7.0

        self.settings = {
            "NAME": "Fortinet",
            "URLS": ["https://example.invalid/feed"],
            "CHANNELS": ["news"],
            "ENTRIES": 3,
            "FILTER": True,
        }

    def _run_full(self, entries, scores):
        """Run query() over `entries`. Returns (posts, errors).

        checkPage() answers scores[link]: the list of scores on the page, or,
        when that is an exception, the page cannot be fetched.

        fortinet is a multi-source module, so query() returns a FeedResult
        (posts + per-source errors), not a bare list. Unwrap it via the same
        split_result() the main loop uses.
        """
        # The fetch goes through feedutils.parse(), which is shared with every
        # other test in the run: put the real one back afterwards.
        feedutils = self.fortinet.feedutils
        self.addCleanup(setattr, feedutils, "parse", feedutils.parse)
        feedutils.parse = lambda *a, **kw: _Feed(entries)

        def check_page(link):
            if isinstance(scores[link], Exception):
                raise scores[link]
            return scores[link]
        self.fortinet.checkPage = check_page
        return self.fortinet.feedutils.split_result(self.fortinet.query(dict(self.settings)))

    def _run(self, entries, scores):
        """The posts of _run_full()."""
        return self._run_full(entries, scores)[0]


class FortinetFilterTests(_FortinetCase):

    def test_below_threshold_entry_is_not_posted(self):
        entries = [_Entry("Low severity", "https://example.invalid/low")]
        items = self._run(entries, {"https://example.invalid/low": ["3.1"]})
        self.assertEqual([], items)

    def test_below_threshold_entry_does_not_duplicate_the_previous_post(self):
        # The core of #268: a passing entry followed by a failing one must not
        # cause the passing entry to be posted twice.
        entries = [
            _Entry("Critical bug", "https://example.invalid/high"),
            _Entry("Cosmetic bug", "https://example.invalid/low"),
        ]
        items = self._run(
            entries,
            {
                "https://example.invalid/high": ["9.8"],
                "https://example.invalid/low": ["3.1"],
            },
        )
        self.assertEqual(1, len(items), f"expected only the high-CVSS entry, got {items}")
        channel, content = items[0]
        self.assertEqual("news", channel)
        self.assertIn("Critical bug", content)
        self.assertIn("9.8", content)
        self.assertNotIn("Cosmetic bug", content)

    def test_first_entry_below_threshold_does_not_raise(self):
        # Previously an unbound-local NameError, because `content` was never
        # assigned on the very first iteration.
        entries = [
            _Entry("Cosmetic bug", "https://example.invalid/low"),
            _Entry("Critical bug", "https://example.invalid/high"),
        ]
        items = self._run(
            entries,
            {
                "https://example.invalid/low": ["3.1"],
                "https://example.invalid/high": ["9.8"],
            },
        )
        self.assertEqual(1, len(items))
        self.assertIn("Critical bug", items[0][1])

    def test_above_threshold_entry_is_posted_with_its_score(self):
        entries = [_Entry("Critical bug", "https://example.invalid/high")]
        items = self._run(entries, {"https://example.invalid/high": ["9.8"]})
        self.assertEqual(1, len(items))
        self.assertIn("Fortinet: [Critical bug - CVSS: `9.8`]", items[0][1])
        self.assertIn("https://example.invalid/high", items[0][1])


class UnscoredAndUnreachableTests(_FortinetCase):
    """#269: what the filter does when it has no score to judge."""

    LOW, HIGH, BLOG, DOWN = (f"https://example.invalid/{name}" for name in ("low", "high", "blog", "down"))

    def test_an_entry_without_a_score_is_posted_without_one(self):
        items = self._run([_Entry("Blog post", self.BLOG)], {self.BLOG: []})
        self.assertEqual([["news", f"Fortinet: [Blog post]({self.BLOG})"]], items)

    def test_an_entry_without_a_score_is_dropped_when_the_operator_says_so(self):
        self.settings["POST_UNSCORED"] = False
        entries = [_Entry("Blog post", self.BLOG), _Entry("Critical bug", self.HIGH)]
        items, errors = self._run_full(entries, {self.BLOG: [], self.HIGH: ["9.8"]})
        self.assertEqual(1, len(items))
        self.assertIn("Critical bug", items[0][1])
        self.assertEqual([], errors)

    def test_a_score_that_is_not_a_number_counts_as_no_score(self):
        # float("N/A") used to raise, which cost every remaining entry of the feed.
        entries = [_Entry("Odd page", self.BLOG), _Entry("Critical bug", self.HIGH)]
        items, errors = self._run_full(entries, {self.BLOG: ["N/A", "", "42"], self.HIGH: ["9.8"]})
        self.assertEqual(2, len(items))
        self.assertNotIn("CVSS", items[0][1])
        self.assertEqual([], errors)

    def test_an_unreachable_page_is_an_error_and_not_a_post(self):
        entries = [_Entry("Unknown severity", self.DOWN), _Entry("Critical bug", self.HIGH)]
        items, errors = self._run_full(entries, {self.DOWN: Exception("503 Server Error"), self.HIGH: ["9.8"]})
        self.assertEqual(1, len(items), "the entries after the unreachable one are still judged")
        self.assertIn("Critical bug", items[0][1])
        self.assertEqual(1, len(errors))
        source, message = errors[0]
        self.assertEqual(self.DOWN, source)
        self.assertIn("503 Server Error", message)
        self.assertIn("held back", message)

    def test_the_highest_score_on_the_page_decides(self):
        items = self._run([_Entry("Several CVEs", self.HIGH)], {self.HIGH: ["3.1", "9.8", "5.0"]})
        self.assertIn("CVSS: `9.8`", items[0][1])
        self.assertEqual([], self._run([_Entry("Several CVEs", self.LOW)], {self.LOW: ["3.1", "5.0"]}))

    def test_a_score_of_zero_is_a_score(self):
        self.fortinet.importScore = lambda: 0.0
        items = self._run([_Entry("Informational", self.LOW)], {self.LOW: ["0.0"]})
        self.assertIn("CVSS: `0.0`", items[0][1])

    def test_without_the_filter_no_page_is_fetched(self):
        self.settings["FILTER"] = False
        self.fortinet.importScore = lambda: self.fail("the threshold is not needed")
        items = self._run([_Entry("Anything", self.DOWN)], {self.DOWN: Exception("must not be fetched")})
        self.assertEqual([["news", f"Fortinet: [Anything]({self.DOWN})"]], items)


class RunCostTests(_FortinetCase):
    """#275: what a run costs."""

    def test_the_threshold_is_read_once_per_run(self):
        calls = []
        self.fortinet.importScore = lambda: calls.append(1) or 7.0
        self.settings["URLS"] = ["https://example.invalid/a", "https://example.invalid/b"]
        links = [f"https://example.invalid/{n}" for n in range(3)]
        self._run([_Entry(f"Entry {n}", link) for n, link in enumerate(links)], {link: ["9.8"] for link in links})
        self.assertEqual(1, len(calls))

    def test_only_the_first_entries_are_fetched(self):
        fetched = []
        links = [f"https://example.invalid/{n}" for n in range(5)]
        scores = {link: ["9.8"] for link in links}
        feedutils = self.fortinet.feedutils
        self.addCleanup(setattr, feedutils, "parse", feedutils.parse)
        feedutils.parse = lambda *a, **kw: _Feed([_Entry(f"Entry {n}", link) for n, link in enumerate(links)])
        self.fortinet.checkPage = lambda link: fetched.append(link) or scores[link]
        items, _ = feedutils.split_result(self.fortinet.query(dict(self.settings)))
        self.assertEqual(sorted(links[:3]), sorted(fetched))
        self.assertEqual(3, len(items))


class _Cell:
    def __init__(self, text):
        self.text = text


class _Row:
    def __init__(self, *cells):
        self.cells = [_Cell(text) for text in cells]

    def find_all(self, name):
        return self.cells


class _Page:
    """Stand-in for the parsed advisory page: what each selector matches."""

    def __init__(self, rows=(), anchors=()):
        self.matches = {'table.outbreak-alert-table tr': list(rows),
                        'td a[href^=" https://nvd.nist.gov/"]': [_Cell(text) for text in anchors]}

    def select(self, selector):
        return self.matches[selector]


class _Session:
    def __init__(self, error=None):
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, link, headers=None, timeout=None):
        if self.error:
            raise self.error
        assert timeout, "a page fetch without a timeout can hold the whole run"
        return types.SimpleNamespace(content=b"", raise_for_status=lambda: None)


class CheckPageTests(unittest.TestCase):
    def setUp(self):
        self.fortinet = _load_fortinet()
        self.addCleanup(sys.modules.pop, "fortinet_feed_under_test", None)

    def _check(self, page, error=None):
        self.fortinet.requests = types.SimpleNamespace(
            Session=lambda: _Session(error), exceptions=types.SimpleNamespace(RequestException=Exception))
        self.fortinet.bs4 = types.SimpleNamespace(BeautifulSoup=lambda *a, **kw: page)
        return self.fortinet.checkPage("https://example.invalid/page")

    def test_the_outbreak_table_and_the_nvd_links_are_both_read(self):
        page = _Page(rows=[_Row("", "Released", "2026-01-01"), _Row("", "CVSS Rating", " 9.8 "), _Row("short")],
                     anchors=[" 7.5 "])
        self.assertEqual(["9.8", "7.5"], self._check(page))

    def test_a_page_without_a_score_is_an_empty_list(self):
        self.assertEqual([], self._check(_Page()))

    def test_a_page_that_cannot_be_fetched_raises(self):
        with self.assertRaises(Exception) as caught:
            self._check(_Page(), error=Exception("connection refused"))
        self.assertIn("connection refused", str(caught.exception))

    def test_the_highest_readable_score_is_picked(self):
        self.assertEqual(9.8, self.fortinet.highestScore(["3.1", "9.8", "N/A", "11", "-1", None]))
        self.assertIsNone(self.fortinet.highestScore(["N/A", ""]))
        self.assertIsNone(self.fortinet.highestScore([]))
        self.assertEqual(0.0, self.fortinet.highestScore(["0.0"]))


if __name__ == "__main__":
    unittest.main()
