"""openmeasures searches fringe platforms through Open Measures, a request per site, all at once, and shows the posts as a card."""

import copy
import importlib
import sys
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

URL = 'https://api.openmeasures.io/content'
FREE_TIER = '_Without a key, Open Measures only serves posts older than about six months._'


def _answer(created_key, content_key, sources, total=None):
    """An answer in the shape Open Measures gave on 2026-12-16; the posts are made up."""
    return {'created_key': created_key, 'content_key': content_key, 'took': 62, 'timed_out': False,
            'hits': {'total': {'value': len(sources) if total is None else total, 'relation': 'eq'}, 'max_score': None,
                     'hits': [{'_index': 'telegram', '_id': str(n), '_source': source} for n, source in enumerate(sources)]}}


# Telegram gives the date in seconds since 1970 and the address without a scheme; Gab an ISO date and a full URL.
TELEGRAM = _answer('date', 'message', [
    {'date': 1776459316, 'message': 'A first   post\nabout the example.', 'url': 'example.org/channel/1007900'},
    {'date': 1775463420, 'message': 'A second post.', 'url': 'example.org/channel/995387'}], total=20)
GAB = _answer('createdat', 'content', [
    {'createdat': '2026-02-20T12:53:25.809+00:00', 'content': 'A post on Gab.', 'url': 'https://example.com/user/posts/1'}])
EMPTY = _answer('cdate', 'txt', [])
SITES = ('telegram', 'gab', 'gettr', 'bitchute_video')


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return copy.deepcopy(self._payload)


def _run(params, answers=None, settings=None):
    """process() with each site answering (status, payload) from `answers`, by default 200 and an empty answer.

    A payload that is a function is called first, in the request's thread, and its return value is the payload.
    Returns (the result, its text, the requests made as (url, params, headers)).
    """
    answers = answers or {}
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.openmeasures.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, params=None, headers=None, **kwargs):
            asked.append((url, dict(params or {}), dict(headers or {})))
            status, payload = answers.get(params['site'], (200, EMPTY))
            if callable(payload):
                payload = payload()
            if payload == 'raise':
                raise command.requests.RequestException('refused')
            return _Answer(status, payload)

        command.requests.get = get
        result = command.process('@openmeasures', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _posts(result):
    return [{field['name']: field['value'] for field in record['fields']} for record in result['responses'][0]['records']]


class RequestTests(unittest.TestCase):
    def test_a_request_per_site_with_the_results_shared_between_them(self):
        _, _, asked = _run(['mattermost'])
        self.assertEqual([url for url, _, _ in asked], [URL] * 4)
        self.assertEqual(sorted((params for _, params, _ in asked), key=lambda params: SITES.index(params['site'])),
                         [{'term': 'mattermost', 'site': site, 'limit': 2, 'sortdesc': 'true'} for site in SITES])
        self.assertNotIn('X-API-KEY', asked[0][2])

    def test_the_sites_are_the_ones_the_api_knows_each_once(self):
        _, text, asked = _run(['x'], settings={'DEFAULT_SITES': 'Gab, nosuchsite, gab,telegram'})
        self.assertEqual(sorted(params['site'] for _, params, _ in asked), ['gab', 'telegram'])
        self.assertTrue(text.startswith('Open Measures: no results for `x` on `gab`, `telegram`.'))
        _, _, asked = _run(['x'], settings={'DEFAULT_SITES': 'nosuchsite'})
        self.assertEqual([params['site'] for _, params, _ in asked], ['telegram'])

    def test_a_key_goes_in_its_header_and_drops_the_free_tier_note(self):
        settings = {'APIURL': {'openmeasures': {'url': 'https://api.openmeasures.io/', 'key': 'om-test-key'}}}
        _, text, asked = _run(['x'], {'telegram': (200, TELEGRAM)}, settings=settings)
        self.assertEqual(asked[0][2]['X-API-KEY'], 'om-test-key')
        self.assertNotIn(FREE_TIER, text)

    def test_no_value_or_a_rejected_one_sends_nothing(self):
        for params, reply in (([], 'Usage: `@openmeasures <search term>`.'),
                              (['a\x07b'], 'Open Measures: query rejected (1-200 printable chars).'),
                              (['x' * 201], 'Open Measures: query rejected (1-200 printable chars).')):
            with self.subTest(params=params):
                _, text, asked = _run(params)
                self.assertEqual((text, asked), (reply, []))


class AnswerTests(unittest.TestCase):
    def test_the_posts_of_each_site_in_the_order_asked(self):
        result, text, _ = _run(['mattermost'], {'telegram': (200, TELEGRAM), 'gab': (200, GAB)})
        self.assertTrue(text.startswith('**Open Measures**\n\nResults for `mattermost` on `telegram`, `gab`, `gettr`, '
                                        '`bitchute_video`:'))
        self.assertEqual(_posts(result), [
            {'Site': 'telegram', 'Date': '2026-04-17 20:55 UTC', 'Post': 'A first post about the example.',
             'URL': 'example.org/channel/1007900'},
            {'Site': 'telegram', 'Date': '2026-04-06 08:17 UTC', 'Post': 'A second post.', 'URL': 'example.org/channel/995387'},
            {'Site': 'gab', 'Date': '2026-02-20 12:53 UTC', 'Post': 'A post on Gab.', 'URL': 'https://example.com/user/posts/1'}])
        self.assertIn('_3 of the 21 posts found are shown._', text)
        self.assertTrue(text.endswith(FREE_TIER))

    def test_an_address_is_defanged_with_or_without_a_scheme(self):
        _, text, _ = _run(['x'], {'telegram': (200, TELEGRAM), 'gab': (200, GAB)})
        self.assertIn('- **URL**: `example[.]org/channel/1007900`', text)
        self.assertIn('- **URL**: `hxxps://example[.]com/user/posts/1`', text)

    def test_a_date_with_a_time_zone_is_shown_in_utc_and_one_without_as_sent(self):
        answer = _answer('createdat', 'content', [{'createdat': '2026-02-20T14:53:25+02:00'},
                                                  {'createdat': '2026-02-20T12:53:25Z'}, {'createdat': '2026-02-20T12:53:25'}])
        dates = [post['Date'] for post in _posts(_run(['x'], {'gab': (200, answer)}, settings={'DEFAULT_SITES': 'gab'})[0])]
        self.assertEqual(dates, ['2026-02-20 12:53 UTC', '2026-02-20 12:53 UTC', '2026-02-20 12:53'])

    def test_a_post_is_one_line_of_at_most_300_characters(self):
        answer = _answer('date', 'message', [{'date': 1776459316, 'message': 'word\n' * 100}])
        post = _posts(_run(['x'], {'telegram': (200, answer)})[0])[0]['Post']
        self.assertEqual(len(post), 300)
        self.assertTrue(post.startswith('word word') and post.endswith('…'))

    def test_a_post_without_date_text_or_address(self):
        answer = _answer('date', 'message', [{'date': 'yesterday'}, {'date': True, 'url': 7}])
        posts = _run(['x'], {'telegram': (200, answer)})[0]
        self.assertEqual([(p['Date'], p['Post'], p['URL']) for p in _posts(posts)], [('yesterday', '-', '-'), ('-', '-', '-')])

    def test_no_posts(self):
        _, text, _ = _run(['mattermost'])
        self.assertEqual(text, 'Open Measures: no results for `mattermost` on `telegram`, `gab`, `gettr`, `bitchute_video`.'
                               f'\n\n{FREE_TIER}')


class FailureTests(unittest.TestCase):
    def test_a_site_that_fails_costs_only_its_own_posts(self):
        answers = {'telegram': (200, TELEGRAM), 'gab': (500, GAB), 'gettr': (200, ValueError('not JSON')),
                   'bitchute_video': (200, 'raise')}
        result, text, asked = _run(['mattermost'], answers)
        self.assertEqual(len(asked), 4)
        self.assertTrue(text.startswith('**Open Measures**\n\nResults for `mattermost` on `telegram`:'))
        self.assertEqual(len(_posts(result)), 2)
        for note in ('_No answer from `gab`: HTTP 500._', '_No answer from `gettr`: an answer the module cannot read._',
                     '_No answer from `bitchute_video`: the request failed (see the bot log)._'):
            self.assertIn(note, text)

    def test_an_answer_of_another_shape_is_a_failed_site(self):
        for payload in ({}, [], {'hits': {'hits': None}}, {'hits': []}):
            with self.subTest(payload=payload):
                _, text, _ = _run(['x'], {'telegram': (200, TELEGRAM), 'gab': (200, payload)})
                self.assertIn('_No answer from `gab`: an answer the module cannot read._', text)

    def test_rate_limited(self):
        limited = 'Open Measures: rate-limited (HTTP 429). Free tier is ~39 req/day per source IP.'
        _, text, asked = _run(['x'], {site: (429, {}) for site in SITES})
        self.assertEqual((text, len(asked)), (limited, 4))
        # A site that failed in another way is no answer either.
        _, text, _ = _run(['x'], {'telegram': (500, {}), 'gab': (429, {}), 'gettr': (429, {}), 'bitchute_video': (429, {})})
        self.assertEqual(text, limited)
        # With an answer from another site, a rate-limited site is a note.
        _, text, _ = _run(['x'], {'telegram': (200, TELEGRAM), 'gab': (429, {}), 'gettr': (429, {})})
        for site in ('gab', 'gettr'):
            self.assertIn(f'_No answer from `{site}`: rate-limited (HTTP 429)._', text)
        self.assertNotIn('`bitchute_video`: rate-limited', text)

    def test_a_refused_key(self):
        for status in (401, 403):
            with self.subTest(status=status):
                _, text, asked = _run(['x'], {'telegram': (200, TELEGRAM), 'gab': (status, {})})
                self.assertEqual(text, 'Open Measures: authentication failed — clear `key` for free tier or set a valid paid key.')

    def test_no_site_answers(self):
        _, text, _ = _run(['a`b'], {site: (500, {}) for site in SITES})
        self.assertEqual(text, 'Open Measures: no answer for `ab`. telegram: HTTP 500; gab: HTTP 500; gettr: HTTP 500; '
                               'bitchute_video: HTTP 500.')


class DeadlineTests(unittest.TestCase):
    def setUp(self):
        self.release = threading.Event()
        self.addCleanup(self.release.set)

    def _slow(self, payload):
        """A payload sent only when the test ends."""
        def later():
            self.release.wait(10)
            return payload
        return later

    def test_the_sites_are_asked_at_once(self):
        # Each request waits until all four are in flight: asked one after another, none gets past the barrier.
        barrier = threading.Barrier(len(SITES), timeout=5)

        def together():
            barrier.wait()
            return TELEGRAM
        result, _, asked = _run(['x'], {site: (200, together) for site in SITES})
        self.assertEqual((len(asked), [post['Site'] for post in _posts(result)]),
                         (4, [site for site in SITES for _ in range(2)]))

    def test_a_slow_site_costs_only_its_own_posts(self):
        started = time.monotonic()
        result, text, asked = _run(['mattermost'], {'telegram': (200, self._slow(TELEGRAM)), 'gab': (200, GAB)},
                                   settings={'DEADLINE': 0.5})
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(len(asked), 4)
        self.assertTrue(text.startswith('**Open Measures**\n\nResults for `mattermost` on `gab`, `gettr`, `bitchute_video`:'))
        self.assertEqual([post['Site'] for post in _posts(result)], ['gab'])
        self.assertIn('_No answer from `telegram`: timed out after 0.5 seconds._', text)

    def test_no_site_answers_in_time(self):
        started = time.monotonic()
        _, text, _ = _run(['x'], {site: (200, self._slow(TELEGRAM)) for site in SITES}, settings={'DEADLINE': 0.2})
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(text, 'Open Measures: no answer for `x`. ' + '; '.join(
            f'{site}: timed out after 0.2 seconds' for site in SITES) + '.')


if __name__ == '__main__':
    unittest.main()
