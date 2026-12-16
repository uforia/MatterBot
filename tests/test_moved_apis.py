"""loldrivers, phishstats and openmeasures against the answers their services give since they changed."""

import importlib
import json
import logging
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

HOSTILE = '`ZQ1` @all [p](https://evil.example/p) ZQ2|ZQ3\nZQ4'
SHA256 = '090d409f86430e078694e621ad0bd5e458d32aa727f0eb99bda3961577df8d49'

# One entry of https://www.loldrivers.io/api/drivers.json as it is since the index dropped
# 'Detection' (recorded 2026-12-12; the description is cut, the sample keeps its SHA256 only
# and its MD5 and SHA1 here are placeholders).
DRIVER = {
    'Id': '00561455-9da1-4f0c-8564-e4c99b716a74', 'Verified': 'TRUE', 'Author': 'Michael Haag',
    'Created': '2024-09-10', 'MitreID': 'T1068', 'Category': 'malicious',
    'Commands': {'Command': 'sc.exe create driver_c3d48ddd.sys binPath=C:\\windows\\temp\\driver_c3d48ddd.sys '
                            'type=kernel && sc.exe start driver_c3d48ddd.sys',
                 'Description': 'Poortry variant.', 'Usecase': 'Elevate privileges', 'Privileges': 'kernel',
                 'OperatingSystem': 'Windows 10'},
    'Resources': ['https://news.sophos.com/en-us/2024/08/27/burnt-cigar-2/'],
    'Tags': ['driver_c3d48ddd.sys'],
    'KnownVulnerableSamples': [{'Filename': '', 'MD5': 'c3d48ddd6ba25a5f4a7aa8e0b3b1e4d1',
                                'SHA1': 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'SHA256': SHA256}],
}

# Two answers in the shape of https://api.openmeasures.io/content, cut to the fields the module reads
# (recorded 2026-12-12 for the term "ransomware"); the posts and accounts are made up. Every site names its own date and text field.
TELEGRAM = {'created_key': 'date', 'content_key': 'message',
            'hits': {'total': {'value': 6529, 'relation': 'eq'}, 'hits': [
                {'_source': {'date': 1781168949, 'message': 'A post about ransomware.',
                             'url': 'example.org/channel/588439'}},
                {'_source': {'date': 1781168923, 'message': 'second post', 'url': 'example.org/other/1'}},
                {'_source': {'date': 1781168900, 'message': 'third post', 'url': 'example.org/other/2'}},
            ]}}
GAB = {'created_key': 'createdat', 'content_key': 'content',
       'hits': {'total': {'value': 91, 'relation': 'eq'}, 'hits': [
           {'_source': {'createdat': '2026-06-09T20:52:21.929+00:00', 'content': 'A post on Gab about ransomware.',
                        'url': 'https://example.com/user/posts/116722128776616340'}},
       ]}}
NO_POSTS = {'created_key': 'cdate', 'content_key': 'txt', 'hits': {'total': {'value': 0, 'relation': 'eq'}, 'hits': []}}
# What the API answers to the list of sites the module used to send in one request.
NOT_A_SITE = {'detail': [{'type': 'enum', 'loc': ['query', 'site'], 'input': 'telegram,bitchute,gab,gettr'}]}


class FakeResponse(object):
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ModuleTests(unittest.TestCase):
    """Imports commands.<MODULE>.command against a fake `requests` whose get() is self.get."""
    MODULE = None

    def setUp(self):
        self.sent = []
        real = sys.modules.get('requests')
        fake = types.ModuleType('requests')
        fake.RequestException = OSError
        fake.exceptions = types.SimpleNamespace(RequestException=OSError, Timeout=TimeoutError)

        def get(url, **kwargs):
            self.sent.append((url, kwargs))
            return self.get(url, **kwargs)
        fake.get = get
        sys.modules['requests'] = fake
        name = f'commands.{self.MODULE}.command'
        sys.modules.pop(name, None)
        self.command = importlib.import_module(name)

        def restore():
            sys.modules.pop(name, None)
            if real is not None:
                sys.modules['requests'] = real
            else:
                del sys.modules['requests']
        self.addCleanup(restore)
        # Some failures below are provoked: keep their log lines out of the test output.
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def _text(self, *params):
        from matterbot_structured import to_legacy
        result = self.command.process(self.command.settings.BINDS[0], 'soc', 'alice', list(params), [], None)
        return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


class LoldriversTests(ModuleTests):
    MODULE = 'loldrivers'

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.cache = Path(self.dir.name) / 'loldrivers.json'
        self.command.settings.CACHE = str(self.cache)
        self.get = lambda url, **kwargs: self.fail('the cache is there: nothing to download')

    def _cached(self, *drivers):
        self.cache.write_text(json.dumps(list(drivers)))

    def test_an_entry_without_detection_is_shown(self):
        self._cached(DRIVER)
        text = self._text(SHA256)
        self.assertIn(f'| LOLDrivers | **SHA256**: `{SHA256}` :white_check_mark: |', text)
        self.assertIn('| **Category** | `malicious` |', text)
        self.assertIn('| **MitreID** | `T1068` |', text)
        self.assertNotIn('lookup failed', text)

    def test_an_entry_with_detection_still_lists_its_rules(self):
        rule = 'https://example.com/rules/driver.yar'
        self._cached(dict(DRIVER, Detection=[{'type': 'yara_signature', 'value': rule}]))
        self.get = lambda url, **kwargs: FakeResponse({})
        self.assertIn('| **Detection** | `driver.yar`', self._text(SHA256))
        self.assertEqual([url for url, _ in self.sent], [rule])

    def test_an_entry_without_verified_or_extra_hashes_is_shown(self):
        self._cached({key: value for key, value in DRIVER.items() if key != 'Verified'})
        text = self._text(SHA256)
        self.assertIn(f'| LOLDrivers | **SHA256**: `{SHA256}`  |', text)
        self.assertNotIn('Authentihash', text)
        self.assertNotIn('lookup failed', text)

    def test_an_entry_missing_any_one_field_is_shown(self):
        for field in ('Category', 'Commands', 'MitreID', 'Resources'):
            with self.subTest(field=field):
                self._cached({key: value for key, value in DRIVER.items() if key != field})
                text = self._text(SHA256)
                self.assertIn('| LOLDrivers |', text)
                self.assertNotIn(f'**{field}**', text)


class PhishstatsTests(ModuleTests):
    MODULE = 'phishstats'
    HIT = {'date': '2026-06-28T05:29:29.000Z', 'url': 'https://payme-paypal.com/login', 'score': 10,
           'title': 'Anmelden | PayPal Deutschland', 'countrycode': None, 'host': 'payme-paypal.com'}

    def test_the_request_goes_to_the_address_that_answers_with_the_wildcard_it_takes(self):
        self.get = lambda url, **kwargs: FakeResponse([self.HIT])
        text = self._text('paypal.com')
        (url, kwargs), = self.sent
        self.assertEqual(url, 'https://api.phishstats.info/api/phishing')
        self.assertEqual(kwargs['params']['_where'], '(host,like,~paypal.com~)')
        self.assertFalse(kwargs['allow_redirects'])
        self.assertIn('PhishStats reports for host names containing `paypal.com`, newest first:', text)
        self.assertIn('`hxxps://payme-paypal[.]com/login`', text)

    def test_the_redirect_of_the_old_address_is_reported_and_not_followed(self):
        self.get = lambda url, **kwargs: FakeResponse({}, 301)
        self.assertEqual(self._text('paypal.com'), 'PhishStats returned HTTP 301 for `paypal.com`.')
        self.assertEqual(len(self.sent), 1)


class OpenmeasuresTests(ModuleTests):
    MODULE = 'openmeasures'

    def setUp(self):
        super().setUp()
        self.answers = {'telegram': TELEGRAM, 'gab': GAB}
        self.get = lambda url, **kwargs: FakeResponse(self.answers.get(kwargs['params']['site'], NO_POSTS))

    def test_every_site_is_asked_on_its_own_at_the_address_that_answers(self):
        self._text('ransomware')
        self.assertEqual({url for url, _ in self.sent}, {'https://api.openmeasures.io/content'})
        # The sites are asked at once, so the requests come in any order.
        sites = ('telegram', 'gab', 'gettr', 'bitchute_video')
        self.assertEqual(sorted((kwargs['params'] for _, kwargs in self.sent), key=lambda params: sites.index(params['site'])), [
            {'term': 'ransomware', 'site': site, 'limit': 2, 'sortdesc': 'true'} for site in sites])
        self.assertTrue(all(kwargs['allow_redirects'] is False for _, kwargs in self.sent))
        # A request gives up when the lookup stops waiting for it.
        self.assertTrue(all(kwargs['timeout'] == (10, 20) for _, kwargs in self.sent))
        self.assertTrue(all('X-API-KEY' not in kwargs['headers'] for _, kwargs in self.sent))

    def test_the_default_sites_are_names_the_api_takes(self):
        sites = self.command.settings.DEFAULT_SITES.split(',')
        self.assertEqual(self.command._normalize_sites(self.command.settings.DEFAULT_SITES), sites)
        self.assertEqual(self.command._normalize_sites('telegram, bitchute ,GAB,telegram,nosuch'), ['telegram', 'gab'])

    def test_a_post_is_read_with_the_field_names_its_site_gives(self):
        text = self._text('ransomware')
        self.assertIn('Results for `ransomware` on `telegram`, `gab`, `gettr`, `bitchute_video`:', text)
        self.assertIn('_3 of the 6620 posts found are shown._', text)
        self.assertIn('- **Site**: `telegram`\n- **Date**: `2026-06-11 09:09 UTC`\n- **Post**: `A post about ransomware.`\n'
                      '- **URL**: `example[.]org/channel/588439`', text)
        self.assertIn('- **Site**: `gab`\n- **Date**: `2026-06-09 20:52 UTC`\n- **Post**: `A post on Gab about ransomware.`\n'
                      '- **URL**: `hxxps://example[.]com/user/posts/116722128776616340`', text)
        self.assertNotIn('third post', text)

    def test_without_a_key_the_reply_says_how_old_the_posts_are(self):
        note = '_Without a key, Open Measures only serves posts older than about six months._'
        self.assertTrue(self._text('ransomware').endswith('\n\n' + note))
        self.answers = {}
        self.assertEqual(self._text('ransomware'), 'Open Measures: no results for `ransomware` '
                         'on `telegram`, `gab`, `gettr`, `bitchute_video`.\n\n' + note)
        self.command.settings.APIURL['openmeasures']['key'] = 'paid'
        self.assertNotIn(note, self._text('ransomware'))
        self.assertEqual(self.sent[-1][1]['headers']['X-API-KEY'], 'paid')

    def test_an_answer_that_is_not_a_search_result_gets_a_reply(self):
        # Every site answers the same; a site that fails costs only its own posts, so each is asked.
        unreadable = 'an answer the module cannot read'
        for payload, status, why, asked in (
                (NOT_A_SITE, 422, 'HTTP 422', 4),
                (NOT_A_SITE, 200, unreadable, 4),
                ([], 200, unreadable, 4),
                (ValueError('Expecting value'), 200, unreadable, 4)):
            with self.subTest(why=why, payload=payload):
                self.sent = []
                self.get = lambda url, **kwargs: FakeResponse(payload, status)
                self.assertEqual(self._text('ransomware'), 'Open Measures: no answer for `ransomware`. ' + '; '.join(
                    f'{site}: {why}' for site in ('telegram', 'gab', 'gettr', 'bitchute_video')) + '.')
                self.assertEqual(len(self.sent), asked)
        self.sent = []
        self.get = lambda url, **kwargs: FakeResponse({}, 429)
        self.assertEqual(self._text('ransomware'), 'Open Measures: rate-limited (HTTP 429). Free tier is ~39 req/day per source IP.')
        self.assertEqual(len(self.sent), 4)

    def test_a_request_that_raises_gets_a_reply_without_the_exception_text(self):
        def get(url, **kwargs):
            raise OSError('GET https://api.openmeasures.io/content?key=SECRET refused')
        self.get = get
        text = self._text('ransomware')
        self.assertTrue(text.startswith('Open Measures: no answer for `ransomware`. telegram: the request failed (see the bot log);'))
        self.assertNotIn('SECRET', text)

    def test_text_from_a_post_cannot_leave_its_code_span(self):
        for field in ('message', 'url', 'date'):
            with self.subTest(field=field):
                post = dict(TELEGRAM['hits']['hits'][0]['_source'], **{field: HOSTILE})
                self.answers = {'telegram': dict(TELEGRAM, hits={'total': {'value': 1}, 'hits': [{'_source': post}]})}
                text = self._text('ransomware')
                self.assertIn('ZQ1', text)
                for line in text.split('\n'):
                    outside = ''.join(line.split('`')[0::2])
                    self.assertNotIn('@all', outside)
                    self.assertNotIn('evil.example', outside)
                    self.assertFalse(line.startswith('ZQ4'))


if __name__ == '__main__':
    unittest.main()
