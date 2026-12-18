"""A module with the placeholder from defaults.py as its key says it is not configured, and sends nothing (#401)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

CASES = {
    'dnsdumpster': (['example.org'], 'DNSDumpster is not configured. Set `key` in `settings.py` (https://dnsdumpster.com/).'),
    'malwarebazaar': (['d41d8cd98f00b204e9800998ecf8427e'], 'MalwareBazaar is not configured. Set `key` in `settings.py`.'),
    'urlhaus': (['d41d8cd98f00b204e9800998ecf8427e'], 'URLhaus is not configured. Set `key` in `settings.py`.'),
    'malshare': (['d41d8cd98f00b204e9800998ecf8427e'], 'MalShare is not configured. Set `key` in `settings.py` (free registration at https://malshare.com/).'),
    'grayhat': (['confidential', 'pdf'], 'GrayHatWarfare is not configured. Set `key` in `settings.py` (https://grayhatwarfare.com/).'),
    'cyberthreat': (['192.0.2.1'], 'cyberthreat.nl is not configured. Set `apikey` in `settings.py` (https://cyberthreat.nl/).'),
    'threatfox': (['192.0.2.1'], 'ThreatFox is not configured. Set `key` in `settings.py`.'),
    'bssc': (['example.com'], 'Broadcom Symantec Security Cloud is not configured. Set `key` in `settings.py`.'),
    'opencve': (['cve', 'CVE-2021-44228'], 'OpenCVE is not configured. Set `url`, `token` in `settings.py`.'),
    'misp': (['192.0.2.1'], 'MISP is not configured. Set `APIKEY` in `settings.py`.'),
}


class CannotImport(Exception):
    """The module needs a library that is not installed here (cyberthreat: tldextract)."""


def _run(module, params, configured):
    with harness._isolated(REPO_ROOT) as wire:
        if not configured:
            # A checkout with its own settings.py for the module has a real key; None makes
            # the loader's import of it fail, so the placeholder from defaults.py is what loads.
            sys.modules[f'commands.{module}.settings'] = None
        try:
            command = importlib.import_module(f'commands.{module}.command')
        except ImportError as error:
            raise CannotImport(str(error))
        if configured:
            harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, {}, None
        out = command.process('@' + module, 'soc', 'alice', list(params), [], None)
        return '\n'.join(str(m.get('text', '')) for m in (out or {}).get('messages') or []), list(wire.calls)


class NotConfiguredTests(unittest.TestCase):
    def test_with_the_placeholder_it_says_so_and_sends_nothing(self):
        for module, (params, expected) in CASES.items():
            with self.subTest(module=module):
                try:
                    text, calls = _run(module, params, configured=False)
                except CannotImport as error:
                    self.skipTest(f'{module}: {error}')
                self.assertEqual(text, expected)
                self.assertEqual(calls, [])

    def test_with_a_key_it_makes_its_request(self):
        for module, (params, expected) in CASES.items():
            with self.subTest(module=module):
                try:
                    text, calls = _run(module, params, configured=True)
                except CannotImport as error:
                    self.skipTest(f'{module}: {error}')
                self.assertNotIn('is not configured', text)
                self.assertTrue(calls)

    def test_the_check_comes_before_the_lookup_starts(self):
        # Read from the source, so it also holds for the modules that cannot be imported here.
        # In each, everything that asks the API is inside the first `try:` of process().
        for module, (_, expected) in CASES.items():
            with self.subTest(module=module):
                source = (REPO_ROOT / 'commands' / module / 'command.py').read_text()
                body = source[source.index('def process('):]
                self.assertIn('is not configured. Set `', body)
                self.assertLess(body.index('is not configured. Set `'), body.index('try:'))

    def test_opencve_names_only_what_is_missing(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.opencve.command')
            command.settings.APIURL['opencve'].update(url='https://opencve.example/api', username='analyst')
            out = command.process('@opencve', 'soc', 'alice', ['cve', 'CVE-2021-44228'], [], None)
            self.assertEqual(out['messages'][0]['text'], 'OpenCVE is not configured. Set `password` in `settings.py`.')
            self.assertEqual(wire.calls, [])


if __name__ == '__main__':
    unittest.main()
