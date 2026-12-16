"""tweetfeed searches the feed for a value or tag and shows the matches as a table."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


def _entry(value, date='2026-12-01 00:00:00', tags=('#phishing',), kind='domain', tweet='https://x.com/researcher/status/1'):
    return {'date': date, 'user': 'researcher', 'type': kind, 'value': value, 'tags': list(tags) if tags is not None else None, 'tweet': tweet}


FEED = [_entry('login.example.com'), _entry('192.0.2.7', kind='ip', tags=('#CobaltStrike',), date='2026-12-03 10:00:00'),
        _entry('https://example.net/gate.php', kind='url', date='2026-12-02 00:00:00')]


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


def _run(params, answer=(200, FEED), url=None):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.tweetfeed.command')
        if url:
            command.settings.APIURL['tweetfeed']['url'] = url
        asked = []

        def get(target, **kwargs):
            asked.append(target)
            return _Answer(*answer)

        command.requests.get = get
        result = command.process('@tweetfeed', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(message['text'] for message in to_legacy(result)['messages']), asked


class SearchTests(unittest.TestCase):
    def test_a_value_and_a_tag(self):
        result, text, asked = _run(['example'])
        self.assertEqual(asked, ['https://api.tweetfeed.live/v1/week'])
        self.assertIn('TweetFeed IOCs of the last 7 days matching `example`:', text)
        self.assertIn('| `2026-12-02 00:00:00` | `researcher` | `url` | `hxxps://example[.]net/gate.php` | `#phishing` | '
                      '[Link](https://x.com/researcher/status/1) |', text)
        # Newest first.
        values = [record['fields'][3]['value'] for record in result['responses'][0]['records']]
        self.assertEqual(values, ['https://example.net/gate.php', 'login.example.com'])
        # Typed so the renderer defangs them.
        self.assertEqual([record['fields'][3]['stixtype'] for record in result['responses'][0]['records']], ['url', 'domain-name'])
        self.assertIn('`192[.]0.2.7`', _run(['cobaltstrike'])[1])

    def test_a_defanged_value(self):
        self.assertIn('`login[.]example.com`', _run(['login[.]example[.]com'])[1])

    def test_more_than_the_limit(self):
        feed = [_entry(f'{n}.example.com', date=f'2026-12-01 00:00:{n:02d}') for n in range(25)] + [_entry('192.0.2.1', kind='ip')] * 50
        result, text, _ = _run(['example'], (200, feed))
        self.assertEqual(len(result['responses'][0]['records']), 20)
        self.assertIn('_The newest 20 of 25 are shown; all 25 are in the attached JSON._', text)
        # On main the whole feed was attached, every entry of the week.
        attached = json.loads(result['uploads'][0]['bytes'])
        self.assertEqual(len(attached), 25)
        self.assertTrue(result['uploads'][0]['filename'].startswith('tweetfeed-'))

    def test_api_text_stays_data(self):
        feed = [_entry('a.example.com', tags=None, tweet='javascript:alert(1)'), _entry('b.example.com', tags=['#x`y'])]
        result, text, _ = _run(['example'], (200, feed))
        rows = {record['fields'][3]['value']: record['fields'] for record in result['responses'][0]['records']}
        self.assertEqual(rows['a.example.com'][4]['value'], '-')
        self.assertEqual(rows['a.example.com'][5], {'name': 'Tweet', 'value': 'javascript:alert(1)'})
        self.assertEqual(rows['b.example.com'][4]['value'], '#x`y')

    def test_the_period_is_the_configured_one(self):
        text = _run(['example'], url='https://api.tweetfeed.live/v1/month')[1]
        self.assertIn('TweetFeed IOCs of the last 30 days matching', text)


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for answer, expected in (
                # On main, an empty feed failed the lookup.
                ((200, []), 'TweetFeed has no IOC of the last 7 days matching `example`.'),
                ((200, FEED[:1]), 'TweetFeed has no IOC of the last 7 days matching `nothing-here`.'),
                ((500, {}), 'TweetFeed answered HTTP 500 to the search for `example`.'),
                ((200, {'error': 'x'}), 'TweetFeed sent no list of IOCs for the search for `example`.')):
            with self.subTest(answer=answer):
                value = 'nothing-here' if 'nothing-here' in expected else 'example'
                self.assertEqual(_run([value], answer)[1], expected)

    def test_too_short(self):
        # On main this gave no reply at all.
        result, text, asked = _run(['abc'])
        self.assertEqual(asked, [])
        self.assertIn('at least four characters', text)


if __name__ == '__main__':
    unittest.main()
