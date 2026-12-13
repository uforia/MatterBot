"""malapi reads the API's page on malapi.io: the site has no JSON to ask for."""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

# https://malapi.io/winapi/CreateRemoteThread as served on 2026-12-13.
PAGE = (REPO_ROOT / 'tests' / 'fixtures' / 'malapi' / 'CreateRemoteThread.html').read_text()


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
        return command.process('@malapi', 'soc', 'alice', [api], [], None)['messages'][0]['text'], sent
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
        self.assertIn('MalAPI record for `CreateRemoteThread`:', text)
        self.assertIn('> `CreateRemoteThread is used to create a thread that runs in the virtual address space', text)
        for row in ('| **API** | `CreateRemoteThread` |', '| **Library** | `Kernel32.dll` |',
                    '| **Techniques** | `Injection` |',
                    '| **Reference** | `https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/'
                    'nf-processthreadsapi-createremotethread` |',
                    '| **Original contributor** | `mr.d0x @mrd0x` |', '| **Most recent update** | `2026-12-02` |'):
            self.assertIn(row, text)
        self.assertNotIn('Suggest an edit', text)

    def test_several_techniques(self):
        page = PAGE.replace('<span class="tag">Injection</span>',
                            '<span class="tag">Injection</span> <span class="tag">Evasion</span>')
        self.assertIn('| **Techniques** | `Injection, Evasion` |', _text(page)[0])

    def test_text_from_the_page_stays_in_its_cell(self):
        page = PAGE.replace('Kernel32.dll', 'K` @all [x](https://evil.example/) |y').replace(
            'href="https://learn.microsoft.com', 'href="javascript:alert(1)//')
        text, _ = _text(page)
        library = next(line for line in text.split('\n') if line.startswith('| **Library**'))
        self.assertEqual((library.count('|'), library.count('`')), (3, 2))
        # A link that is no web address is shown as its text, not as an address.
        self.assertIn('| **Reference** | `Microsoft documentation` |', text)

    def test_a_page_laid_out_differently_says_so(self):
        for html in ('', '<html><body><h1>Elsewhere</h1></body></html>', '{"library": "Kernel32.dll"}'):
            with self.subTest(html=html):
                self.assertIn('is not laid out as this module expects', _text(html)[0])

    def test_an_api_the_site_does_not_have(self):
        self.assertEqual(_text('<main><h1>Not found</h1></main>', 404, 'NoSuchApi')[0],
                         'MalAPI: `NoSuchApi` is not tracked on malapi.io.')


if __name__ == '__main__':
    unittest.main()
