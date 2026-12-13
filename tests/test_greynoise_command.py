"""greynoise says what GreyNoise answered; a retired address and `ping` posted nothing or failed (#392)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# GreyNoise's answers as quoted in the issue and as api.greynoise.io gave them on 2026-12-13.
RETIRED = {'message': 'This v2 endpoint has been deprecated. Please migrate to a supported replacement endpoint.'}
PONG = {'address': '203.0.113.9', 'message': 'pong', 'offering': 'community', 'plan': 'Community'}
NOT_SEEN = {'ip': '8.8.8.8', 'noise': False, 'riot': False, 'message': 'IP not observed scanning the internet.'}


def _run(params, status, payload, keys=True):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.greynoise.command')
        if keys:
            harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@greynoise', 'soc', 'alice', list(params), [], None)
        return '\n'.join(m['text'] for m in result['messages']), list(wire.calls)


class StatusTests(unittest.TestCase):
    def test_a_retired_address_is_said_with_greynoises_message(self):
        for sub in ('ipquick', 'riot', 'ipcontext'):
            with self.subTest(sub=sub):
                text, calls = _run([sub, '8.8.8.8'], 410, RETIRED)
                self.assertEqual(text, f'GreyNoise has retired the address the `{sub}` lookup uses (HTTP 410): '
                                       '`This v2 endpoint has been deprecated. Please migrate to a supported replacement endpoint.`')
                self.assertEqual(len(calls), 1)

    def test_a_refused_key_a_rate_limit_and_a_server_error(self):
        self.assertEqual(_run(['8.8.8.8'], 401, {'message': 'unauthorized'})[0],
                         'GreyNoise refused the `community` lookup for this API key (HTTP 401): `unauthorized`')
        self.assertEqual(_run(['similarity', '8.8.8.8'], 403, {'message': 'Forbidden'})[0],
                         'GreyNoise refused the `similarity` lookup for this API key (HTTP 403): `Forbidden`')
        self.assertEqual(_run(['8.8.8.8'], 429, {})[0], 'GreyNoise is rate-limiting this API key (HTTP 429).')
        self.assertEqual(_run(['8.8.8.8'], 502, ValueError('html'))[0], 'GreyNoise did not answer the `community` lookup (HTTP 502).')

    def test_an_address_greynoise_has_not_seen_is_an_answer(self):
        text, _ = _run(['8.8.8.8'], 404, NOT_SEEN)
        self.assertIn('| **Context** | `IP not observed scanning the internet.` |', text)

    def test_gnql_says_it_is_not_built(self):
        text, calls = _run(['gnql', 'last_seen:1d'], 200, {})
        self.assertEqual(text, 'GreyNoise `gnql` lookups are not implemented in this module.')
        self.assertEqual(calls, [])


class PingTests(unittest.TestCase):
    def test_ping_shows_the_offering_and_the_plan(self):
        text, _ = _run(['ping'], 200, PONG)
        self.assertIn('| **Offering** | `community` |', text)
        self.assertIn('| **Plan** | `Community` |', text)
        self.assertNotIn('Expiration', text)
        self.assertNotIn('failed', text)

    def test_an_older_answer_with_an_expiration_still_shows_it(self):
        text, _ = _run(['ping'], 200, {'message': 'pong', 'offering': 'enterprise', 'expiration': '2027-01-01'})
        self.assertIn('| **Expiration** | `2027-01-01` |', text)


class KeyTests(unittest.TestCase):
    def test_without_a_key_it_says_it_is_not_configured(self):
        text, calls = _run(['8.8.8.8'], 200, NOT_SEEN, keys=False)
        self.assertIn('GreyNoise is not configured. Set `key` in `settings.py`', text)
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
