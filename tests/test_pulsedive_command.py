"""pulsedive shows an indicator as a card, its dates named for what they are, and its threats and feeds as tables."""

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

# Pulsedive's answer for example.com on 2026-12-16, without a key, cut down to the fields the module reads
# and to three of its eight threats.
RECORDED = {"iid": 156731, "indicator": "example.com", "type": "domain", "risk": "none", "risk_recommended": "none",
            "manualrisk": 0, "stamp_added": "2017-10-27 03:00:01", "stamp_seen": "2026-12-16 07:20:49",
            "stamp_updated": "2026-12-16 07:20:49",
            "riskfactors": [{"rfid": 71, "description": "common resource or infrastructure", "risk": "none"},
                            {"rfid": 74, "description": "SPF record present", "risk": "none"},
                            {"rfid": 58, "description": "top 100k domain", "risk": "none"},
                            {"rfid": 57, "description": "top 10k domain", "risk": "none"}],
            "threats": [{"tid": 235, "name": "Adposhel", "category": "general", "risk": "unknown", "stamp_linked": "2020-04-14 07:25:56"},
                        {"tid": 68, "name": "Dridex", "category": "malware", "risk": "high", "stamp_linked": "2018-06-26 03:15:44"},
                        {"tid": 164, "name": "Emotet", "category": "malware", "risk": "high", "stamp_linked": "2018-08-06 02:05:27"}],
            "feeds": []}


class CardTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        result, text, asked = _run('pulsedive', ['example.com'], answer=RECORDED)
        self.assertEqual(asked[0][:2], ('https://pulsedive.com/api/indicator.php', {'indicator': 'example.com', 'pretty': '1', 'key': 'k3y'}))
        self.assertEqual(_rows(text)[:7], [
            '| **Type** | `domain` |', '| **Risk** | `none` |',
            # On main, `stamp_seen` (the last sighting) was shown as "First seen".
            '| **Added** | `2017-10-27 03:00:01` |', '| **Last seen** | `2026-12-16 07:20:49` |',
            '| **Last updated** | `2026-12-16 07:20:49` |',
            '| **Risk factors** | `common resource or infrastructure, SPF record present, top 100k domain, top 10k domain` |',
            '| **Reference** | [PulseDive indicator 156731](https://pulsedive.com/indicator/?iid=156731) |'])
        self.assertIn('| `Dridex` | `malware` | `high` |', text)
        self.assertNotIn('Feeds', text)
        self.assertNotIn('tone', result['responses'][0])

    def test_the_tone_follows_the_risk(self):
        for risk, tone in (('critical', 'danger'), ('high', 'danger'), ('medium', 'warning'), ('low', None)):
            with self.subTest(risk=risk):
                result = _run('pulsedive', ['example.com'], answer=dict(RECORDED, risk_recommended=risk))[0]
                self.assertEqual(result['responses'][0].get('tone'), tone)

    def test_a_long_list_of_threats_stops_at_the_limit(self):
        threats = [{'name': f't{n}', 'category': 'malware', 'risk': 'high'} for n in range(15)]
        text = _run('pulsedive', ['example.com'], answer=dict(RECORDED, threats=threats))[1]
        self.assertIn('Threats (12 of 15)', text)
        self.assertIn('_…3 more threat(s) not shown._', text)

    def test_an_unknown_indicator(self):
        self.assertEqual(_run('pulsedive', ['example.com'], 404, {'error': 'Indicator not found.'})[1], 'PulseDive: no record for `example.com`.')
        self.assertEqual(_run('pulsedive', ['example.com'], 200, {'error': 'Indicator not found.'})[1],
                         'PulseDive: `example.com` not found in the dataset (`Indicator not found.`).')

    def test_a_url_is_echoed_in_its_code_span(self):
        # On main, a backtick in the URL ended the code span, and the mention after it was live.
        text = _run('pulsedive', ['https://example.com/a`b@all'], answer=RECORDED)[1]
        self.assertIn('PulseDive lookup for `https://example.com/ab@all`:', text)
        self.assertEqual(_run('pulsedive', ['https://example.com/a`b@all'], 404, {})[1], 'PulseDive: no record for `https://example.com/ab@all`.')

    def test_an_ipv6_zone_is_not_looked_up(self):
        self.assertEqual(_run('pulsedive', ['fe80::1%a`b@all'], answer=RECORDED)[0:3:2], ({'messages': []}, []))


if __name__ == '__main__':
    unittest.main()
