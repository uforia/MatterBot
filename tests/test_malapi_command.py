"""malapi reads the API's page on malapi.io: the site has no JSON to ask for."""

import html as markup
import importlib
import re
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from matterbot_structured import to_legacy  # noqa: E402

# https://malapi.io/winapi/CreateRemoteThread as served on 2026-12-13.
PAGE = (REPO_ROOT / 'tests' / 'fixtures' / 'malapi' / 'CreateRemoteThread.html').read_text()
# The texts and link addresses of the page that reach the reply. Not reached, as meant: the breadcrumb's
# "APIs" and the page's own links and actions; a link's text when the fact is only that link (its address
# is shown); the address beside "mr.d0x" (the text is shown).
REACHED = [
    '/ Kernel32.dll',
    '2026-12-02',
    '@mrd0x',
    'CreateRemoteThread',
    'CreateRemoteThread is used to create a t',
    'Injection',
    'Most recent update',
    'Original contributor',
    'Reference',
    'Sample',
    'https://github.com/vxunderground/Malware',
    'https://learn.microsoft.com/en-us/window',
    'mr.d0x',
]


class FakeResponse(object):
    def __init__(self, text, status_code=200):
        self.text, self.status_code = text, status_code


def _text(html, status_code=200, api='CreateRemoteThread'):
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')

    def get(url, headers=None, **kwargs):
        sent.append((url, dict(headers or {})))
        return FakeResponse(html, status_code)
    fake.get, fake.RequestException = get, Exception
    fake.utils = types.SimpleNamespace(quote=lambda value, safe='': value)
    sys.modules['requests'] = fake
    sys.modules.pop('commands.malapi.command', None)
    try:
        command = importlib.import_module('commands.malapi.command')
        result = command.process('@malapi', 'soc', 'alice', [api], [], None)
        return '\n'.join(m['text'] for m in to_legacy(result)['messages']), sent
    finally:
        sys.modules.pop('commands.malapi.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


class PageTests(unittest.TestCase):
    def test_the_recorded_page_gives_a_complete_record(self):
        text, sent = _text(PAGE)
        self.assertEqual(sent[0][0], 'https://malapi.io/winapi/CreateRemoteThread')
        self.assertEqual(sent[0][1]['Accept'], 'text/html')
        self.assertTrue(text.startswith('**MalAPI**\n\nMalAPI record for `CreateRemoteThread`:'))
        for row in ('| **API** | `CreateRemoteThread` |', '| **Library** | `Kernel32.dll` |',
                    '| **Techniques** | `Injection` |',
                    '| **Description** | `CreateRemoteThread is used to create a thread that runs in the virtual address space of '
                    'another process. Classic DLL injection and shellcode injection use it to start the injected code in the target.` |',
                    '| **MalAPI** | [CreateRemoteThread on MalAPI](https://malapi.io/winapi/CreateRemoteThread) |',
                    '| **Reference** | `https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/'
                    'nf-processthreadsapi-createremotethread` |',
                    '| **Original contributor** | `mr.d0x @mrd0x` |', '| **Most recent update** | `2026-12-02` |'):
            self.assertIn(row, text)
        self.assertNotIn('Suggest an edit', text)

    def test_several_techniques(self):
        page = PAGE.replace('<span class="tag">Injection</span>',
                            '<span class="tag">Injection</span> <span class="tag">Evasion</span>')
        self.assertIn('| **Techniques** | `Injection, Evasion` |', _text(page)[0])

    def test_past_the_limit_how_many_more_there_are(self):
        tags = ''.join(f'<span class="tag">T{n}</span> ' for n in range(14))
        text = _text(PAGE.replace('<span class="tag">Injection</span>', tags))[0]
        self.assertIn('| **Techniques** | `' + ', '.join(f'T{n}' for n in range(12)) + ' and 2 more` |', text)

    def test_a_long_description_is_trimmed(self):
        text = _text(PAGE.replace('Classic DLL injection', 'x' * 700))[0]
        row = next(line for line in text.split('\n') if line.startswith('| **Description**'))
        self.assertTrue(row.endswith('xxx…` |'))
        self.assertEqual(len(row), len('| **Description** | `` |') + 600)

    def test_a_label_that_is_not_words_is_data(self):
        text = _text(PAGE.replace('<dt>Most recent update</dt>', '<dt>Updated (UTC)</dt>'))[0]
        self.assertIn('| **Other** | `Updated (UTC): 2026-12-02` |', text)
        self.assertNotIn('**Updated', text)

    def test_text_from_the_page_stays_in_its_cell(self):
        page = PAGE.replace('Kernel32.dll', 'K` @all [x](https://evil.example/) |y').replace(
            'href="https://learn.microsoft.com', 'href="javascript:alert(1)//')
        text, _ = _text(page)
        library = next(line for line in text.split('\n') if line.startswith('| **Library**'))
        self.assertEqual((library.count('|'), library.count('`')), (3, 2))
        # A link that is no web address is shown as its text, not as an address.
        self.assertIn('| **Reference** | `Microsoft documentation` |', text)

    def test_no_text_of_the_page_leaves_its_place(self):
        # What tests/test_command_render.py does with an API's JSON (#430), here with the page: each of its
        # texts in turn, and each link address, holds R1's hostile text and then #430's.
        from test_command_output_safety import HOSTILE
        from test_command_render import MARKDOWN, breakouts
        ordinary = _text(PAGE)[0]
        inside = range(PAGE.index('<main'), PAGE.index('</main>'))
        spots = [(m.start(1), m.end(1), '') for m in re.finditer(r'>([^<]*[^<\s][^<]*)<', PAGE) if m.start(1) in inside]
        spots += [(m.start(1), m.end(1), 'https://x.example/') for m in re.finditer(r'href="([^"]*)"', PAGE) if m.start(1) in inside]
        reached = set()
        for start, end, prefix in spots:
            for payload in (HOSTILE, MARKDOWN):
                with self.subTest(text=PAGE[start:end].strip()[:40], payload=payload[:3]):
                    text = _text(PAGE[:start] + markup.escape(prefix + payload) + PAGE[end:])[0]
                    self.assertEqual([], breakouts(text, ordinary))
                    if 'zq' in text.lower():
                        reached.add(PAGE[start:end].strip()[:40])
        self.assertEqual(REACHED, sorted(reached))

    def test_a_page_laid_out_differently_says_so(self):
        for html in ('', '<html><body><h1>Elsewhere</h1></body></html>', '{"library": "Kernel32.dll"}'):
            with self.subTest(html=html):
                self.assertIn('is not laid out as this module expects', _text(html)[0])

    def test_a_value_that_is_no_api_name_stays_in_its_code_span(self):
        text, sent = _text(PAGE, api='a`b @here|x')
        self.assertEqual(sent, [])
        self.assertEqual(text, 'MalAPI: `ab @here/x` is not a valid Windows API identifier.')

    def test_an_api_the_site_does_not_have(self):
        self.assertEqual(_text('<main><h1>Not found</h1></main>', 404, 'NoSuchApi')[0],
                         'MalAPI: `NoSuchApi` is not tracked on malapi.io.')


if __name__ == '__main__':
    unittest.main()
