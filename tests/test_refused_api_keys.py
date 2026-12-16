"""hybridanalysis and leakix say that a key was refused; they read the refusal as a result (#401)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
# The two refusals quoted in the issue.
HA_REFUSED = {'message': 'Your API key is incompatible with API v2. Please regenerate it and try again.'}
LEAKIX_REFUSED = 'Invalid API key'


def _run(module, query, status, payload, keys=True):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module(f'commands.{module}.command')
        if keys:
            harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@' + module, 'soc', 'alice', [query], [], None)
        result = to_legacy(result) if 'responses' in result else result
        return '\n'.join(m['text'] for m in result['messages']), list(wire.calls)


class HybridAnalysisTests(unittest.TestCase):
    def test_a_refused_key_is_said_once_with_the_apis_message(self):
        text, calls = _run('hybridanalysis', SHA256, 403, HA_REFUSED)
        self.assertEqual(text, 'Hybrid-Analysis refused the API key (HTTP 403): '
                               '`Your API key is incompatible with API v2. Please regenerate it and try again.`')
        self.assertEqual(len(calls), 1)

    def test_an_error_object_with_status_200_is_not_a_result(self):
        text, _ = _run('hybridanalysis', SHA256, 200, HA_REFUSED)
        self.assertEqual(text, 'Hybrid-Analysis did not answer the hash search with a result.')

    def test_a_rate_limit_and_a_server_error(self):
        self.assertIn('rate-limiting this key (HTTP 429)', _run('hybridanalysis', SHA256, 429, {})[0])
        self.assertEqual(_run('hybridanalysis', SHA256, 500, ValueError('html'))[0],
                         'Hybrid-Analysis did not answer the lookup (HTTP 500).')

    def test_a_hash_that_is_known_shows_its_reports(self):
        report = {'id': 'abc123', 'environment_description': 'Windows 10 64 bit', 'state': 'SUCCESS', 'verdict': 'malicious'}
        text, _ = _run('hybridanalysis', SHA256, 200, {'sha256s': [SHA256], 'reports': [report]})
        self.assertIn('Hybrid-Analysis on the SHA256 `%s`:' % SHA256, text)
        self.assertIn('| `Windows 10 64 bit` | `SUCCESS` | `malicious` | `abc123` |', text)

    def test_without_a_key_it_says_it_is_not_configured(self):
        text, calls = _run('hybridanalysis', SHA256, 200, [], keys=False)
        self.assertEqual(text, 'Hybrid-Analysis is not configured. Set `key` in `settings.py` (https://www.hybrid-analysis.com/).')
        self.assertEqual(calls, [])


class LeakixTests(unittest.TestCase):
    def test_a_refused_key_on_a_domain(self):
        text, calls = _run('leakix', 'example.org', 401, LEAKIX_REFUSED)
        self.assertEqual(text, 'LeakIX refused the API key (HTTP 401): `Invalid API key`')
        self.assertEqual(len(calls), 1)

    def test_a_refused_key_on_an_address(self):
        self.assertEqual(_run('leakix', '192.0.2.1', 401, LEAKIX_REFUSED)[0],
                         'LeakIX refused the API key (HTTP 401): `Invalid API key`')

    def test_a_string_with_status_200_is_not_a_list_of_subdomains(self):
        text, _ = _run('leakix', 'example.org', 200, LEAKIX_REFUSED)
        self.assertEqual(text, '')

    def test_nothing_known_stays_silent(self):
        self.assertEqual(_run('leakix', 'example.org', 404, ValueError('x'))[0], '')

    def test_subdomains_read_as_before(self):
        text, _ = _run('leakix', 'example.org', 200, [{'subdomain': 'a.example.org', 'distinct_ips': 2, 'last_seen': '2026-12-01'}])
        self.assertIn('| **Result** `1` | `a.example.org` |`2` |`2026-12-01` |', text)

    def test_without_a_key_it_says_it_is_not_configured(self):
        text, calls = _run('leakix', 'example.org', 200, [], keys=False)
        self.assertEqual(text, 'LeakIX is not configured. Set `key` in `settings.py` (https://leakix.net/).')
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
