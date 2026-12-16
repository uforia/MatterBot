"""docspell shows its search results as a table with their documents attached, and its uploads as a table."""

import importlib
import json
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

BASE = 'https://docspell.example.com/api/v1'
LOGIN = {'token': 't0ken', 'validMs': 300000}

class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return json.loads(json.dumps(self._payload))

    @property
    def content(self):
        return self._payload if isinstance(self._payload, bytes) else json.dumps(self._payload).encode()


def _text(result):
    return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `') or line.startswith('| [')]


def _item(name, date, ident='att1', pages=3, lines=('the **evil** twin',)):
    return {'name': name, 'date': date, 'attachments': [{'id': ident, 'pageCount': pages}] if ident else [],
            'highlighting': [{'name': 'content', 'lines': list(lines)}]}


def _run(params, routes, files=(), conn=None):
    """process() with each request answered by the first route whose key is in its URL: (result, text, requests)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.docspell.command')
        command.settings.APIURL['docspell'].update(url=BASE, username='collective/bot', password='p')
        asked = []

        def answer(method, url, kwargs):
            asked.append((method, url, kwargs))
            return next((_Answer(*reply) for part, reply in routes.items() if part in url), _Answer(404, {}))

        command.requests.get = lambda url=None, **kwargs: answer('GET', url, kwargs)
        command.requests.post = lambda url=None, **kwargs: answer('POST', url, kwargs)
        result = command.process('@ds', 'soc', 'alice', list(params), list(files), conn)
        return result, _text(result), asked


def _search(groups):
    return {'/open/auth/login': (200, LOGIN), '/sec/item/search': (200, {'groups': groups}),
            '/sec/attachment/': (200, b'%PDF-1.7 document')}


class SearchTests(unittest.TestCase):
    def test_the_results_newest_first_with_their_documents(self):
        groups = [{'name': '2025-11', 'items': [_item('Old report', 1762000000000, 'att1')]},
                  {'name': '2025-12', 'items': [_item('New report', 1764590400000, 'att2', 12)]}]
        result, text, asked = _run(['evil'], _search(groups))
        self.assertIn('Docspell search results for `evil`, with their documents attached:', text)
        self.assertEqual(_rows(text), [
            '| `2025/12/01` | `New report` | `12` | `... the` **`evil`** `twin ...` |',
            '| `2025/11/01` | `Old report` | `3` | `... the` **`evil`** `twin ...` |'])
        self.assertEqual(result['uploads'], [{'filename': 'New report', 'bytes': b'%PDF-1.7 document'},
                                             {'filename': 'Old report', 'bytes': b'%PDF-1.7 document'}])
        self.assertEqual([url for _, url, _ in asked if '/sec/attachment/' in url],
                         [BASE + '/sec/attachment/att2', BASE + '/sec/attachment/att1'])

    def test_the_terms_are_encoded_into_the_query(self):
        # An & would start another parameter and a # would end the URL.
        _, _, asked = _run(['a&b', '#c'], _search([]))
        search = next(url for _, url, _ in asked if '/sec/item/search' in url)
        self.assertEqual(search, BASE + '/sec/item/search?q=content%3A%22a%5C%26b%5C%20%23c%22&withDetails=True')

    def test_more_results_than_shown(self):
        groups = [{'name': 'Results', 'items': [_item(f'doc {n}', 1764590400000 + n, None) for n in range(12)]}]
        result, text, _ = _run(['evil'], _search(groups))
        self.assertEqual(len(_rows(text)), 10)
        self.assertIn('_The first 10 of 12 results; refine the search for the rest._', text)
        self.assertNotIn('uploads', result)

    def test_only_a_document_docspell_sends_is_attached(self):
        routes = _search([{'name': 'Results', 'items': [_item('a', 1764590400000, 'att1'), _item('b', 1764590400001, '../x')]}])
        routes['/sec/attachment/'] = (403, {'message': 'denied'})
        result, _, asked = _run(['evil'], routes)
        self.assertNotIn('uploads', result)
        self.assertEqual([url for _, url, _ in asked if '/sec/attachment/' in url], [BASE + '/sec/attachment/att1'])

    def test_document_text_stays_in_its_code_spans(self):
        line = 'x` @all [p](https://evil.example) | **evil** `y'
        text = _run(['evil'], _search([{'name': 'Results', 'items': [_item('a`b|c', 1764590400000, None, lines=(line,))]}]))[1]
        self.assertEqual(_rows(text), ['| `2025/12/01` | `ab¦c` | `-` | `... x @all [p](https://evil.example)` **`evil`** `y ...` |'])

    def test_every_failed_search_gets_a_reply(self):
        for routes, expected in (
                ({'/open/auth/login': (401, {})}, 'An error occurred acquiring a Docspell auth token. Check your settings and try again.'),
                ({'/open/auth/login': (200, LOGIN), '/sec/item/search': (500, ValueError('x'))},
                 'Docspell answered HTTP 500 to the search for `evil`.'),
                ({'/open/auth/login': (200, LOGIN), '/sec/item/search': (200, {'groups': 'x'})},
                 'Docspell sent no search results for `evil`.'),
                (_search([]), 'Docspell found nothing for `evil`.'),
                (_search([{'name': 'Results', 'items': []}]), 'Docspell found nothing for `evil`.')):
            with self.subTest(expected=expected):
                self.assertEqual(_run(['evil'], routes)[1], expected)
        self.assertEqual(_run(['search'], _search([]))[1], 'Give `@ds search` something to search for.')


class UploadTests(unittest.TestCase):
    def test_each_upload_is_a_row(self):
        conn = types.SimpleNamespace(files=types.SimpleNamespace(get_file=lambda ident: types.SimpleNamespace(content=b'x')))
        files = [{'id': 'f1', 'name': 'report`|.pdf', 'mime_type': 'application/pdf', 'size': 10}]
        routes = {'/open/auth/login': (200, LOGIN), '/sec/upload/item': (200, {'success': True})}
        result, text, asked = _run(['upload'], routes, files, conn)
        self.assertIn('\n| :white_check_mark: | `report¦.pdf` | `10` | `application/pdf` |', text)
        self.assertEqual([url for method, url, _ in asked if method == 'POST'], [BASE + '/open/auth/login', BASE + '/sec/upload/item'])
        self.assertEqual(_run(['upload'], routes)[1], 'You need to include at least one (1) attachment to be uploaded to the collective.')


if __name__ == '__main__':
    unittest.main()
