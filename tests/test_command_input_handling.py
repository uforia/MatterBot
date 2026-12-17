"""What a user types reaches an API as data, and a module does not need its API to be up to load."""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


class _Isolated:
    """harness._isolated(), plus the loaded command module and a place for stand-in libraries."""

    def __init__(self, module, stand_ins=()):
        self.module, self.stand_ins = module, dict(stand_ins)

    def __enter__(self):
        self._saved = {name: sys.modules.get(name) for name in self.stand_ins}
        self._context = harness._isolated(REPO_ROOT)
        self.wire = self._context.__enter__()
        sys.modules.update(self.stand_ins)
        self.wire.calls, self.wire.status, self.wire.payload, self.wire.raise_exc = [], 200, {}, None
        self.command = importlib.import_module(f'commands.{self.module}.command')
        harness._set_keys(self.command.settings)
        return self

    def __exit__(self, *exc):
        for name, module in self._saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        return self._context.__exit__(*exc)

    def run(self, *params):
        self.wire.calls = []
        out = self.command.process(f'@{self.module}', 'soc', 'alice', list(params), [], None)
        out = to_legacy(out)
        messages = (out.get('messages') or []) if isinstance(out, dict) else []
        return '\n'.join(str(m.get('text', '')) for m in messages), [call['url'] for call in self.wire.calls]


class DnsdumpsterTests(unittest.TestCase):
    def test_a_domain_is_looked_up_as_before(self):
        with _Isolated('dnsdumpster') as module:
            self.assertEqual(module.run('example.com')[1], ['https://api.dnsdumpster.com/domain/example.com'])

    def test_the_input_cannot_add_path_segments_or_a_query(self):
        with _Isolated('dnsdumpster') as module:
            for typed in ('../account', 'example.com/../../x', 'example.com?key=1', 'example.com#x'):
                with self.subTest(typed=typed):
                    text, urls = module.run(typed)
                    # Either it is no domain, and nothing is asked, or it is looked up as one path segment.
                    self.assertTrue(urls or text.endswith('is not a domain.'), text)
                    for url in urls:
                        rest = url[len('https://api.dnsdumpster.com/domain/'):]
                        self.assertTrue(url.startswith('https://api.dnsdumpster.com/domain/'))
                        self.assertFalse(set('/?#') & set(rest), rest)

    def test_redirects_are_not_followed(self):
        source = (REPO_ROOT / 'commands' / 'dnsdumpster' / 'command.py').read_text()
        self.assertIn('allow_redirects=False', source)


class IplocationTests(unittest.TestCase):
    def test_an_address_is_looked_up_as_before(self):
        with _Isolated('iplocation') as module:
            self.assertEqual(module.run('8.8.8.8')[1], ['https://api.iplocation.net/?ip=8.8.8.8'])
            self.assertEqual(module.run('2001:4860:4860::8888')[1], ['https://api.iplocation.net/?ip=2001:4860:4860::8888'])

    def test_text_after_an_ipv6_address_cannot_add_a_parameter(self):
        with _Isolated('iplocation') as module:
            for typed in ('2001:4860:4860::8888&format=xml', '2001:4860:4860::8888#x'):
                with self.subTest(typed=typed):
                    for url in module.run(typed)[1]:
                        self.assertFalse(set('&#') & set(url.split('?ip=', 1)[1]), url)


class CyberthreatTests(unittest.TestCase):
    ACTORS = {'results': [{'name': 'evilcorp', 'description': 'A hosting provider.'}]}

    def isolated(self):
        tldextract = types.ModuleType('tldextract')
        tldextract.TLDExtract = lambda **options: (lambda value: types.SimpleNamespace(top_domain_under_public_suffix=''))
        return _Isolated('cyberthreat', {'tldextract': tldextract})

    def test_loading_the_module_sends_no_request(self):
        with self.isolated() as module:
            self.assertEqual(module.wire.calls, [])

    def test_the_actor_list_is_fetched_on_first_use_and_then_kept(self):
        with self.isolated() as module:
            module.wire.payload = self.ACTORS
            text, urls = module.run('evilcorp')
            self.assertEqual(urls, ['https://cyberthreat.nl/api/v2/actors'])
            self.assertIn('A hosting provider.', text)
            self.assertEqual(module.run('evilcorp')[1], [])

    def test_a_failed_fetch_is_tried_again_and_does_not_stop_a_lookup(self):
        with self.isolated() as module:
            module.wire.status = 404
            _, urls = module.run('8.8.8.8')
            self.assertEqual(len(urls), 2, 'the actor list, then the address')
            self.assertIn('/addresses/8.8.8.8', urls[1])
            module.wire.status, module.wire.payload = 200, self.ACTORS
            self.assertIn('A hosting provider.', module.run('evilcorp')[0])


if __name__ == '__main__':
    unittest.main()
