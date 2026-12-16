"""fourplebs searches the 4plebs archive for text and shows only what it has checked."""

import copy
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_command_input_handling import _Isolated  # noqa: E402

# The recorded answer: boards=pol, text=mattermost, start=2021-06-09, end=2021-06-11 (HTTP 200, 2026-12-12).
FOUND = json.loads((Path(__file__).resolve().parent / 'fixtures' / 'commands' / 'fourplebs.json').read_text())['answer']
# As the live API answered a search without results on 2026-12-12: HTTP 200.
NO_RESULTS = {"error": "No results found."}
# As the 4plebs API documentation shows the rate limit answer: HTTP 429 with Retry-After.
RATE_LIMITED = {"error": "Search limit exceeded. Please wait 5 seconds before attempting again."}
URL = 'https://archive.4plebs.org/_/api/chan/search/'
FAILED = 'Failed 4plebs search'
FIRST_ROW = ('| `2021-06-10 00:48` | `>>325299469 >>325299469 consider mattermost. It is very nice, highly functional '
             'and secure. Gonna need wise management to keep the glowies and psychos at bay,` | '
             '[325300288](https://archive.4plebs.org/pol/thread/325267251/#325300288) |')


def _found(*changes):
    """FOUND with each (post index, field, value) applied."""
    answer = copy.deepcopy(FOUND)
    for index, field, value in changes:
        answer['0']['posts'][index][field] = value
    return answer


class _Search(_Isolated):
    """_Isolated for fourplebs that also keeps each request's keyword arguments and can add response headers."""

    def __init__(self, headers=None):
        super().__init__('fourplebs')
        self.headers, self.kwargs = dict(headers or {}), []

    def __enter__(self):
        super().__enter__()
        request = self.wire.request

        def recording(method, url, headers=None, **kwargs):
            self.kwargs.append(kwargs)
            response = request(method, url, headers=headers, **kwargs)
            response.headers.update(self.headers)
            return response
        self.wire.request = recording
        return self


def _run(params, payload=FOUND, status=200, headers=None, settings=None):
    """(reply text, URLs requested, query parameters sent, request keyword arguments)."""
    with _Search(headers) as search:
        for name, value in (settings or {}).items():
            setattr(search.command.settings, name, value)
        search.wire.payload, search.wire.status = payload, status
        text, urls = search.run(*params)
        return text, urls, [json.loads(call['params']) for call in search.wire.calls], search.kwargs


def _row(text, marker):
    return next(line for line in text.splitlines() if marker in line)


class RequestTests(unittest.TestCase):
    def test_the_text_goes_whole_into_the_query_string_with_the_configured_boards(self):
        _, urls, params, kwargs = _run(['mattermost', '"self', 'hosted"'])
        self.assertEqual(urls, [URL])
        self.assertEqual(params, [{'boards': 'pol', 'text': 'mattermost "self hosted"', 'order': 'desc'}])
        self.assertEqual(kwargs[0]['timeout'], (10, 30))
        self.assertIs(kwargs[0]['allow_redirects'], False)

    def test_only_well_formed_board_names_are_searched(self):
        params = _run(['x'], settings={'BOARDS': ['pol', 'x', 'POL', 'a/b', 'pol&text=y', '', 7]})[2]
        self.assertEqual(params[0]['boards'], 'pol.x')
        for boards in (['../a'], [], 'pol', None):
            with self.subTest(boards=boards):
                text, urls, _, _ = _run(['x'], settings={'BOARDS': boards})
                self.assertEqual(urls, [])
                self.assertIn('No 4plebs boards to search', text)

    def test_no_text_or_too_long_a_text_sends_nothing(self):
        for params in ([], ['   '], ['x' * 201]):
            with self.subTest(params=params):
                text, urls, _, _ = _run(params)
                self.assertEqual(urls, [])
                self.assertTrue(text.strip())
        self.assertEqual(_run(['x' * 200])[1], [URL])

    def test_it_takes_free_text_and_is_not_offered_to_the_ai(self):
        with _Search() as search:
            self.assertIsNone(getattr(search.command.process, 'accepts', None))
            self.assertFalse(getattr(search.command.process, 'aitool', False))
            self.assertEqual(search.command.settings.BINDS, ['@4plebs'])


class AnswerTests(unittest.TestCase):
    def test_a_post_is_shown_with_its_date_an_excerpt_and_a_link(self):
        text = _run(['mattermost'])[0]
        lines = text.splitlines()
        self.assertEqual(lines[:3], ['**4plebs**', '', 'Archive search of 4chan /pol/ for `mattermost`:'])
        self.assertIn('_Posts found: 2, the newest 2 shown._', lines)
        self.assertIn(FIRST_ROW, lines)
        self.assertTrue(_row(text, 'Rocketchat').endswith(
            ' | [325280635](https://archive.4plebs.org/pol/thread/325233991/#325280635) |'))

    def test_names_tripcodes_emails_and_media_are_never_shown(self):
        answer = _found((0, 'name', 'NAMEZQ'), (0, 'trip', '!!TRIPZQ'), (0, 'email', 'EMAILZQ'),
                        (0, 'poster_hash', 'HASHZQ'), (0, 'title', 'TITLEZQ'))
        answer['0']['posts'][0]['media'].update(media_link='https://evil.example/m.png', media_filename='FILEZQ.png',
                                                thumb_link='https://evil.example/t.jpg')
        text = _run(['mattermost'], answer)[0]
        for hidden in ('NAMEZQ', 'TRIPZQ', 'EMAILZQ', 'HASHZQ', 'TITLEZQ', 'FILEZQ', 'evil.example', '4pcdn'):
            self.assertNotIn(hidden, text)

    def test_at_most_limit_posts_are_shown_in_the_order_the_api_sorted_them(self):
        answer = copy.deepcopy(FOUND)
        answer['0']['posts'] = [dict(FOUND['0']['posts'][1], num=n) for n in range(100, 108)]
        answer['meta']['total_found'] = 8
        text = _run(['mattermost'], answer)[0]
        rows = [line for line in text.splitlines() if '/thread/' in line]
        self.assertEqual(len(rows), 5)
        self.assertTrue(rows[0].endswith('#100) |'), rows[0])
        self.assertIn('Posts found: 8, the newest 5 shown.', text)

    def test_a_long_post_is_cut_to_an_excerpt_around_the_search_term(self):
        comment = 'a' * 500 + ' the Mattermost leak ' + 'b' * 500
        excerpt = _row(_run(['mattermost'], _found((1, 'comment', comment)))[0], '#325280635').split(' | ')[1].strip('`')
        self.assertEqual(len(excerpt), 160 + 2)
        self.assertTrue(excerpt.startswith('…') and excerpt.endswith('…'), excerpt)
        self.assertIn('the Mattermost leak', excerpt)

    def test_a_post_without_text_or_date_shows_a_dash(self):
        for field, value in (('comment', None), ('comment', ' ``\n` '), ('timestamp', 'yesterday'),
                             ('timestamp', 10 ** 19)):
            with self.subTest(field=field, value=value):
                row = _row(_run(['mattermost'], _found((0, field, value)))[0], '#325300288')
                self.assertIn('| `-` |', row)


class FailureTests(unittest.TestCase):
    def test_no_posts_is_said_only_for_the_apis_own_no_results_answer(self):
        for status in (200, 500):
            with self.subTest(status=status):
                text = _run(['qwzx'], NO_RESULTS, status)[0]
                self.assertEqual(text, 'No posts in the 4plebs archive of 4chan /pol/ contain: `qwzx`')
        for payload in ({}, [], {'0': {}}, {'0': {'posts': None}}, {'0': {'posts': []}}, {'0': {'posts': ['x', 3]}},
                        {'error': 'Something else.'}, {'error': 'No results found.', 'code': 1}, RATE_LIMITED):
            with self.subTest(payload=payload):
                text = _run(['qwzx'], payload)[0]
                self.assertIn(FAILED, text)
                self.assertNotIn('No posts', text)

    def test_an_error_status_is_a_failed_lookup_even_with_posts(self):
        for status in (500, 403, 404, 422, 302):
            with self.subTest(status=status):
                text = _run(['mattermost'], FOUND, status)[0]
                self.assertIn(FAILED, text)
                self.assertNotIn('/thread/', text)

    def test_an_error_status_with_a_body_that_is_not_json_is_a_failed_lookup(self):
        for status in (403, 502):
            with self.subTest(status=status):
                self.assertIn(FAILED, _run(['mattermost'], ValueError('Expecting value'), status)[0])

    def test_the_rate_limit_answer_says_when_to_try_again(self):
        self.assertIn('limit reached', _run(['x'], RATE_LIMITED, 429)[0])
        self.assertIn('try again in 5 seconds', _run(['x'], RATE_LIMITED, 429, headers={'Retry-After': '5'})[0])
        for value in ('soon @all', '-1', '٥'):
            with self.subTest(value=value):
                text = _run(['x'], RATE_LIMITED, 429, headers={'Retry-After': value})[0]
                self.assertIn('try again later', text)
                self.assertNotIn('@all', text)

    def test_an_exception_gives_a_fixed_reply_and_goes_to_the_log(self):
        for exc, payload in ((RuntimeError('GET https://api.example/?k=EXCTEXT'), FOUND),
                             (None, ValueError('Expecting value EXCTEXT'))):
            with self.subTest(exc=exc, payload=payload), _Search() as search:
                search.wire.raise_exc, search.wire.payload = exc, payload
                with mock.patch.object(search.command, 'log') as log:
                    text, _ = search.run('mattermost')
                self.assertEqual(text, 'The 4plebs search failed; see the bot log for details.')
                log.exception.assert_called_once()


class HostileAnswerTests(unittest.TestCase):
    """Whoever controls the archive's answer controls this text: it must stay inside its code span."""

    def test_post_text_cannot_leave_its_code_span(self):
        hostile = 'x` @all [p](https://evil.example/p) | y\nz w\r\n> q'
        text = _run(['mattermost'], _found((0, 'comment', hostile)))[0]
        self.assertIn('| `2021-06-10 00:48` | `x @all [p](https://evil.example/p) / y z w > q` | '
                      '[325300288](https://archive.4plebs.org/pol/thread/325267251/#325300288) |', text.splitlines())

    def test_a_link_needs_a_configured_board_and_ascii_post_numbers(self):
        for field, value in (('board', {'name': 'Random', 'shortname': 'b'}), ('board', {'shortname': 'pol/../x'}),
                             ('board', 'pol'), ('num', '325300288\n'), ('num', '٣٢٥'),
                             ('num', '1 [a](https://evil.example)'), ('thread_num', True), ('thread_num', -5),
                             ('thread_num', None)):
            with self.subTest(field=field, value=value):
                text = _run(['mattermost'], _found((0, field, value)))[0]
                self.assertTrue(_row(text, 'consider mattermost').endswith('| `-` |'))
                self.assertNotIn('evil.example', text)

    def test_numbers_sent_as_strings_and_ghost_posts_get_a_link(self):
        text = _run(['mattermost'], _found((0, 'num', '325300288'), (0, 'thread_num', '325267251')))[0]
        self.assertIn(FIRST_ROW, text.splitlines())
        text = _run(['mattermost'], _found((0, 'subnum', 1)))[0]
        self.assertTrue(_row(text, 'consider mattermost').endswith('/pol/thread/325267251/#325300288_1) |'))


if __name__ == '__main__':
    unittest.main()
