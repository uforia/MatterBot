"""The feed modules that post the new rows of a source, run against a canned source.

ncscnl, opencve, phishingcatcher, ransomleak and variot each keep which rows they
posted before in a feedutils.Seen file (tests/test_feed_seen.py). What an
operator sees of that: the first run on a new file posts no row, a run
without news posts nothing, and a new row is posted once.

The libraries the modules import are not installed where the tests run, so
each module is loaded with stand-ins and a source that answers from a dict.
"""

import datetime
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULES = ROOT / 'modules'


class Response:
    def __init__(self, status_code=200, body=''):
        self.status_code = status_code
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.content = self.text.encode('utf-8')

    def json(self):
        return json.loads(self.text)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Source:
    """A stand-in for `requests`: answers from `pages` ({address: body}) and notes what was asked."""

    def __init__(self):
        self.pages = {}
        self.asked = []
        self.headers = []
        self.exceptions = types.SimpleNamespace(TooManyRedirects=type('TooManyRedirects', (Exception,), {}),
                                                Timeout=type('Timeout', (Exception,), {}))

    def get(self, url=None, **kwargs):
        self.asked.append(url)
        self.headers.append(dict(kwargs.get('headers') or {}))
        # An address with a query (variot asks for a time window) is answered by its page without one.
        page = url if url in self.pages else url.split('?')[0]
        if page not in self.pages:
            return Response(404)
        return Response(200, self.pages[page])

    def Session(self):
        return types.SimpleNamespace(get=self.get, headers={}, auth=None)


class Soup:
    """As much of BeautifulSoup as ransomleak's index page needs: the links."""

    def __init__(self, text, *args, **kwargs):
        self._links = re.findall(r'href="([^"]+)"', text)

    def find_all(self, name):
        return [{'href': link} for link in self._links] if name == 'a' else []


def _load_by_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Feed:
    """A feed module, loaded with stand-ins, and its settings: defaults.py with `overrides` on top."""

    def __init__(self, test, name, **overrides):
        self.source = Source()
        self.feedutils = _load_by_path(f'feedutils_for_{name}_rows', MODULES / 'feedutils.py')
        fake = {
            'requests': self.source,
            'feedutils': self.feedutils,
            'bs4': types.SimpleNamespace(BeautifulSoup=Soup),
            'yaml': types.SimpleNamespace(safe_load=json.loads,
                                          scanner=types.SimpleNamespace(ScannerError=type('ScannerError', (Exception,), {}))),
        }
        kept = {key: sys.modules.get(key) for key in fake}
        sys.modules.update(fake)
        try:
            self.module = _load_by_path(f'{name}_feed_rows_under_test', MODULES / name / 'feed.py')
            defaults = _load_by_path(f'{name}_defaults_rows_under_test', MODULES / name / 'defaults.py')
        finally:
            for key, value in kept.items():
                if value is None:
                    del sys.modules[key]
                else:
                    sys.modules[key] = value
        workdir = tempfile.mkdtemp(prefix='mbrows-')
        test.addCleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
        self.settings = {k: v for k, v in vars(defaults).items() if not k.startswith('__')}
        self.settings.update(overrides)
        # An absolute HISTORY keeps the file out of the checkout (feedutils.seen_path).
        self.settings['HISTORY'] = os.path.join(workdir, 'history.cache')
        self.seen_file = os.path.join(workdir, 'history.seen')

    def run(self):
        """One run of the module: its posts, as [channel, text] lists."""
        return [list(post) for post in self.module.query(dict(self.settings))]


class OpencveTests(unittest.TestCase):
    BASE = 'https://opencve.example'

    def setUp(self):
        self.feed = Feed(self, 'opencve', URL=self.BASE, API='/api', TOKEN='token', ENTRIES=10, LOOKBACK=12,
                         THRESHOLD=7.0, NOCVSS=False, PRODUCTFILTER=[], AUTOADVISORY=False, CHANNELS=('vuln',),
                         PUBLICDESCURL=False)
        self.today = datetime.datetime.now().strftime('%Y-%m-%dT00:00:00Z')

    def serve(self, *cves):
        """`cves` are (id, updated_at) pairs; each one scores 9.8."""
        self.feed.source.pages = {f'{self.BASE}/api/cve': {'results': [
            {'cve_id': cve, 'created_at': self.today, 'updated_at': updated, 'description': f'A flaw in {cve}.'}
            for cve, updated in cves]}}
        for cve, _ in cves:
            self.feed.source.pages[f'{self.BASE}/api/cve/{cve}'] = {
                'metrics': {'cvssV3_1': {'data': {'score': 9.8, 'vector': 'CVSS:3.1/AV:N'}}}}

    def test_the_first_run_posts_nothing_and_a_new_cve_is_posted_once(self):
        self.serve(('CVE-2026-0001', 'a'))
        self.assertEqual(self.feed.run(), [])
        self.assertTrue(os.path.exists(self.feed.seen_file))
        self.assertEqual(self.feed.run(), [])

        self.serve(('CVE-2026-0001', 'a'), ('CVE-2026-0002', 'a'))
        posts = self.feed.run()
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][0], 'vuln')
        self.assertIn('CVE-2026-0002', posts[0][1])
        self.assertNotIn('CVE-2026-0001', posts[0][1])
        self.assertEqual(self.feed.run(), [])

    def test_a_cve_that_was_updated_is_posted_again(self):
        self.serve(('CVE-2026-0001', 'a'))
        self.feed.run()
        self.serve(('CVE-2026-0001', 'b'))
        self.assertEqual(len(self.feed.run()), 1)
        self.assertEqual(self.feed.run(), [])

    def test_the_first_run_does_not_ask_for_the_details_of_what_it_will_not_post(self):
        self.serve(('CVE-2026-0001', 'a'))
        self.feed.run()
        self.assertEqual(self.feed.source.asked, [f'{self.BASE}/api/cve'])


class PhishingcatcherTests(unittest.TestCase):
    LOG = 'https://catcher.example/suspicious.log'

    def setUp(self):
        self.feed = Feed(self, 'phishingcatcher', SUSLOG=self.LOG, AUTH={'username': '', 'password': ''},
                         DOMAINS=('paypal',), THRESHOLD=80, CHANNELS=('phishing',))

    def serve(self, *lines):
        self.feed.source.pages = {self.LOG: '\n'.join(lines)}

    def test_the_first_run_posts_nothing_and_a_new_domain_is_posted_once(self):
        self.serve('paypal-login.example.com (score=95)')
        self.assertEqual(self.feed.run(), [])
        self.assertEqual(self.feed.run(), [])

        self.serve('paypal-login.example.com (score=95)', 'paypal-secure.example.net (score=99)')
        posts = self.feed.run()
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][0], 'phishing')
        self.assertIn('paypal-secure[.]example.net', posts[0][1])
        self.assertNotIn('paypal-login', posts[0][1])
        self.assertEqual(self.feed.run(), [])

    def test_a_domain_under_the_threshold_is_not_posted_and_not_looked_at_again(self):
        self.serve('paypal-login.example.com (score=95)')
        self.feed.run()
        self.serve('paypal-login.example.com (score=95)', 'paypal-meh.example.org (score=10)')
        self.assertEqual(self.feed.run(), [])
        self.assertEqual(self.feed.run(), [])


class RansomleakTests(unittest.TestCase):
    BASE = 'https://leaks.example/'

    def setUp(self):
        self.feed = Feed(self, 'ransomleak', URL=self.BASE, AUTH={'username': 'user', 'password': 'pass'},
                         RENAMES={}, ENTRIES=20, CHANNELS=('leaks',), NAME='Ransomleak')

    def serve(self, *companies):
        self.feed.source.pages = {
            self.BASE: '<a href="acme.json">acme</a> <a href="readme.txt">readme</a>',
            self.BASE + 'acme.json': [
                {'group': 'acme', 'company': company, 'domain': '', 'published': f'2026-12-{day:02d}',
                 'released': '', 'size': ''} for day, company in enumerate(companies, start=1)],
        }

    def test_the_first_run_posts_nothing_and_a_new_victim_is_posted_once(self):
        self.serve('First Victim Ltd')
        self.assertEqual(self.feed.run(), [])
        self.assertEqual(self.feed.run(), [])

        self.serve('First Victim Ltd', 'Second Victim GmbH')
        posts = self.feed.run()
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][0], 'leaks')
        self.assertIn('Second Victim GmbH', posts[0][1])
        self.assertNotIn('First Victim Ltd', posts[0][1])
        self.assertEqual(self.feed.run(), [])


class NcscnlTests(unittest.TestCase):
    """Here the rows are the advisories the module asks other commands about; the entries themselves
    are posted every run and matterfeed's own history stops the repeats."""

    def setUp(self):
        self.feed = Feed(self, 'ncscnl', AUTOADVISORY=True, ADVISORYCHANS={'advisories': ['@qualys sw']},
                         ENTRIES=30, CHANNELS=('newsfeed',))

    def serve(self, *titles):
        entries = [types.SimpleNamespace(title=title, link=f'https://advisories.example/{i}', get=lambda *a: '')
                   for i, title in enumerate(titles)]
        self.feed.feedutils.parse = lambda *args, **kwargs: types.SimpleNamespace(entries=entries)

    def lookups(self):
        return [post for post in self.feed.run() if post[0] == 'advisories']

    def test_the_first_run_asks_about_nothing_and_a_new_advisory_is_asked_about_once(self):
        first = 'NCSC-2026-0401 [1.00] [H/H] Kwetsbaarheid verholpen in Acme Gateway'
        second = 'NCSC-2026-0402 [1.00] [H/H] Kwetsbaarheden verholpen in Initech Server'
        self.serve(first)
        self.assertEqual(self.lookups(), [])
        self.assertEqual(self.lookups(), [])

        self.serve(second, first)
        lookups = self.lookups()
        self.assertIn(['advisories', '@qualys sw Initech Server'], lookups)
        self.assertFalse([post for post in lookups if 'Acme Gateway' in post[1]])
        self.assertEqual(self.lookups(), [])

    def test_the_entries_themselves_are_posted_on_every_run(self):
        self.serve('NCSC-2026-0401 [1.00] [H/H] Kwetsbaarheid verholpen in Acme Gateway')
        for _ in range(2):
            self.assertEqual([post[0] for post in self.feed.run()], ['newsfeed'])


class VariotTests(unittest.TestCase):
    """variot built a list and then called .add() on it, so every new entry raised and was caught:
    the module posted nothing."""

    URL = 'https://variot.example/api/vulns/'

    def setUp(self):
        self.feed = Feed(self, 'variot', URL=self.URL, ENTRIES=30, CHANNELS=('vulnerabilities',))

    def serve(self, *entries):
        """`entries` are (id, last_update_date) pairs, in the shape the VARIoT API answers."""
        self.feed.source.pages = {self.URL: {'count': len(entries), 'next': None, 'previous': None, 'results': [
            {'id': var, 'last_update_date': updated, 'cve': 'CVE-2026-1000',
             'description': {'data': f'A flaw described by {var}.'},
             'cvss': {'data': [{'cvssV2': [], 'cvssV3': [{'baseScore': 9.8}], 'severity': [{'value': 'HIGH'}]}]}}
            for var, updated in entries]}}

    def test_the_first_run_posts_nothing_and_a_new_entry_is_posted_once(self):
        self.serve(('VAR-202612-0001', '2026-12-18T10:00:00Z'))
        self.assertEqual(self.feed.run(), [])
        self.assertEqual(self.feed.run(), [])

        self.serve(('VAR-202612-0002', '2026-12-18T11:00:00Z'), ('VAR-202612-0001', '2026-12-18T10:00:00Z'))
        posts = self.feed.run()
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][0], 'vulnerabilities')
        self.assertIn('[VAR-202612-0002](https://www.variotdbs.pl/vuln/VAR-202612-0002/)', posts[0][1])
        self.assertIn('CVSSv3: `9.8`', posts[0][1])
        self.assertEqual(self.feed.run(), [])

    def test_the_key_is_sent_when_one_is_set(self):
        self.serve()
        self.feed.run()
        self.assertNotIn('Authorization', self.feed.source.headers[-1])  # the placeholder from defaults.py
        self.feed.settings['KEY'] = 'Token abc'
        self.feed.run()
        self.assertEqual(self.feed.source.headers[-1]['Authorization'], 'Token abc')

    def test_a_failed_fetch_posts_nothing(self):
        self.feed.source.pages = {}
        self.assertEqual(self.feed.run(), [])


class NoShelveTests(unittest.TestCase):
    def test_the_modules_that_moved_do_not_open_a_shelve(self):
        for name in ('ncscnl', 'opencve', 'phishingcatcher', 'ransomleak', 'variot'):
            with self.subTest(module=name):
                source = (MODULES / name / 'feed.py').read_text()
                self.assertNotIn('shelve', source)
                self.assertIn('feedutils.Seen(feedutils.seen_path(__file__, settings.HISTORY))', source)


if __name__ == '__main__':
    unittest.main()
