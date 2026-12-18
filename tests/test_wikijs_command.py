"""wikijs searches Wiki.js's Azure AI Search index and lists the pages that hold every word asked.

The pages are shaped as Wiki.js's Azure search module indexes them
(server/modules/search/azure/engine.js): id, locale, path (without the
locale), title, description and content. The `azuresearch` fake of
tests/test_command_render.py stands in for the Azure SDK.
"""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402
from test_command_render import FAKES  # noqa: E402

CONFIGURED = {'WIKIURL': 'https://wiki.example.org/', 'APIENDPOINT': 'https://search.example.net', 'INDEX': 'wiki',
              'APIKEY': 'probe-key'}


def _page(title='Phishing', path='security/phishing', locale='en', description='Phishing playbook',
          content='How we handle a phishing report.'):
    return {'id': 'b1946ac9', 'locale': locale, 'path': path, 'title': title, 'description': description,
            'content': content}


def _run(params, pages=(), settings=CONFIGURED, raises=None):
    """process(params) with the index finding `pages`. Returns (reply text, the reply, [search kwargs])."""
    asked = []
    wire = types.SimpleNamespace(payload=list(pages))
    with harness._isolated(REPO_ROOT), FAKES['azuresearch'](wire):
        command = importlib.import_module('commands.wikijs.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        client = command.SearchClient

        class Client(client):
            def search(self, search_text=None, **kwargs):
                asked.append(dict(kwargs, search_text=search_text))
                if raises:
                    raise raises
                return super().search(search_text=search_text, **kwargs)
        command.SearchClient = Client
        reply = command.process('@wiki', 'debug', 'alice', list(params), [], None)
    return '\n'.join(m['text'] for m in to_legacy(reply)['messages']), reply, asked


class WikijsTest(unittest.TestCase):

    def test_pages_are_a_table_with_links(self):
        text, reply, asked = _run(['phishing'], [_page(), _page('Mail', 'it/mail', 'pt-br', 'Mail setup', 'Phishing filters')])
        self.assertEqual(asked, [{'search_text': 'phishing', 'search_mode': 'all',
                                  'select': ['locale', 'path', 'title', 'description', 'content'], 'top': 50}])
        self.assertEqual(reply['source'], 'Wiki.js')
        section = reply['responses'][0]
        self.assertEqual(section['render'], 'table')
        self.assertEqual(section['preamble'], 'Wiki.js pages holding every word of `phishing` (2):')
        self.assertEqual(section['records'][0]['fields'], [
            {'name': 'Page', 'value': '[`Phishing`](https://wiki.example.org/en/security/phishing)',
             'stixtype': 'x-mb:markdown'},
            {'name': 'Description', 'value': 'Phishing playbook'}])
        self.assertIn('[`Mail`](https://wiki.example.org/pt-br/it/mail)', text)

    def test_every_word_in_any_case_and_refanged(self):
        pages = [_page(content='Block Example.com at the proxy.'), _page('Other', content='example.com only')]
        text, reply, asked = _run(['example[.]com', 'PROXY'], pages)
        self.assertEqual(asked[0]['search_text'], 'example.com PROXY')
        self.assertEqual(len(reply['responses'][0]['records']), 1)
        self.assertIn('every word of `example.com PROXY` (1)', text)

    def test_a_word_in_the_title_or_description_counts(self):
        _, reply, _ = _run(['playbook'], [_page(content='')])
        self.assertEqual(len(reply['responses'][0]['records']), 1)

    def test_a_page_without_fields(self):
        text, reply, _ = _run(['phishing'], [{'title': 'Phishing', 'content': None, 'path': None}])
        self.assertEqual(reply['responses'][0]['records'][0]['fields'], [
            {'name': 'Page', 'value': 'Phishing'}, {'name': 'Description', 'value': ''}])

    def test_no_link_for_what_is_no_page_path(self):
        for path in ('../admin', 'a//b', '/root', 'x.html', 'a b', 'javascript:alert(1)', ''):
            _, reply, _ = _run(['phishing'], [_page(path=path)])
            self.assertEqual(reply['responses'][0]['records'][0]['fields'][0], {'name': 'Page', 'value': 'Phishing'},
                             path)

    def test_a_locale_that_is_none_is_left_out(self):
        text, _, _ = _run(['phishing'], [_page(locale='en/../x'), _page('Two', locale=None)])
        self.assertIn('(https://wiki.example.org/security/phishing)', text)
        self.assertNotIn('/x/', text)

    def test_a_title_stays_in_its_link_text(self):
        text, reply, _ = _run(['phishing'], [_page(title='a`](https://evil.example)|\n@all')])
        value = reply['responses'][0]['records'][0]['fields'][0]['value']
        self.assertEqual(value, '[`a ](https://evil.example) @all`](https://wiki.example.org/en/security/phishing)')

    def test_at_most_max_rows(self):
        pages = [_page('P%d' % i, 'p/%d' % i) for i in range(30)]
        text, reply, _ = _run(['phishing'], pages, settings=dict(CONFIGURED, MAX_ROWS=20))
        self.assertEqual(len(reply['responses'][0]['records']), 20)
        self.assertIn('(20 of 30)', text)

    def test_no_pages(self):
        text, _, _ = _run(['nothing`here'], [_page()])
        self.assertEqual(text, 'Wiki.js search for `nothing here` returned no results.')

    def test_placeholders_are_refused(self):
        for name in ('APIENDPOINT', 'INDEX', 'APIKEY', 'WIKIURL'):
            text, _, asked = _run(['phishing'], [_page()], settings=dict(CONFIGURED, **{name: '<placeholder>'}))
            self.assertEqual(text, f'Wiki.js search is not configured. Set `{name}` in `settings.py`.')
            self.assertEqual(asked, [])

    def test_a_failed_search_is_logged_not_shown(self):
        text, _, _ = _run(['phishing'], raises=RuntimeError('secret detail'))
        self.assertEqual(text, 'The Wiki.js search failed; see the bot log for details.')

    def test_nothing_asked_gets_the_usage(self):
        text, _, asked = _run([])
        self.assertIn('Please give the words to search the wiki for', text)
        self.assertEqual(asked, [])


if __name__ == '__main__':
    unittest.main()
