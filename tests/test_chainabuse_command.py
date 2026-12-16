"""chainabuse reads ChainAbuse's reports answer and shows it as a card with a table of the newest reports."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return json.loads(json.dumps(self._payload))


def _run(module, params, status=200, answer=None):
    """(the result, its text, the requests: (url, params, headers))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module(f'commands.{module}.command')
        command.settings.APIURL[module]['key'] = 'k3y'
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs.get('params'), kwargs.get('headers')))
            return _Answer(status, answer)

        command.requests.get = get
        result = command.process(f'@{module}', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `') or line.startswith('| **')]

ADDR = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'


def _report(n, **fields):
    report = {'id': f'r{n}', 'trusted': n == 1, 'scamCategory': 'PHISHING', 'createdAt': f'2025-12-0{n}T10:00:00.000Z',
              'description': f'Report {n}', 'addresses': [{'chain': 'BTC', 'address': ADDR, 'domain': None}]}
    report.update(fields)
    return report


class CardTests(unittest.TestCase):
    def test_the_documented_answer(self):
        # On main, the module read `results`: for this answer it showed the count and a link, nothing else.
        answer = {'count': 3, 'reports': [_report(1), _report(2, scamCategory='RUG_PULL',
                                                             addresses=[{'chain': 'ETH', 'address': ADDR}]), _report(3)]}
        result, text, asked = _run('chainabuse', [ADDR], answer=answer)
        [(url, params, _)] = asked
        self.assertEqual(url, 'https://api.chainabuse.com/v0/reports')
        self.assertEqual(params, {'address': ADDR, 'perPage': 5, 'orderByField': 'CREATED_AT', 'orderByDirection': 'DESC'})
        self.assertIn(f'ChainAbuse reports for `{ADDR}`:', text)
        self.assertEqual(_rows(text)[:3], ['| **Reports** | `3` |', '| **Categories** | `PHISHING (2), RUG_PULL (1)` |',
                                           '| **Chains** | `BTC, ETH` |'])
        self.assertIn('| `PHISHING` | `2025-12-01T10:00:00.000Z` | `yes` | `Report 1` |', text)
        self.assertIn('| `RUG_PULL` | `2025-12-02T10:00:00.000Z` | `no` | `Report 2` |', text)
        self.assertEqual(result['responses'][0]['tone'], 'danger')

    def test_more_reports_than_shown(self):
        answer = {'count': 40, 'reports': [_report(n % 9 + 1) for n in range(7)]}
        text = _run('chainabuse', [ADDR], answer=answer)[1]
        self.assertIn(f'ChainAbuse reports for `{ADDR}` (the newest of them):', text)
        self.assertIn('| **Reports** | `40` |', text)
        self.assertIn('Recent reports (5 of 40)', text)

    def test_a_description_stays_in_its_cell(self):
        text = _run('chainabuse', [ADDR], answer={'count': 1, 'reports': [_report(1, description='a`b|c\n@all [x](https://evil.example)')]})[1]
        self.assertIn('| `ab¦c @all [x](https://evil.example)` |', text)

    def test_no_reports(self):
        self.assertEqual(_run('chainabuse', [ADDR], answer={'count': 0, 'reports': []})[1], f'ChainAbuse: no reports found for `{ADDR}`.')

    def test_an_answer_without_reports(self):
        self.assertEqual(_run('chainabuse', [ADDR], answer={'count': 2})[1], f'ChainAbuse: unrecognised response shape for `{ADDR}`.')


if __name__ == '__main__':
    unittest.main()
