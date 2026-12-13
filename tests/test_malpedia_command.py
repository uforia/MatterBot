"""The Malpedia API token goes to Malpedia and to no other host, and only a real one is sent."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# An actor whose synonyms include a MITRE group id, which is what makes the
# module ask the AttackMatrix API for that group's TTPs.
ACTOR = [{'common_name': 'Sofacy', 'synonyms': ['APT28', 'G0007'], 'name': 'x', 'alt_names': []}]


def _answer(params, payload, key=None):
    """Run process() with every request answered by `payload`. Returns (texts, calls)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.malpedia.command')
        command.settings.APIURL['malpedia']['key'] = key
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, payload, None
        result = command.process('@malpedia', 'soc', 'alice', list(params), [], None)
        return [message['text'] for message in result['messages']], list(wire.calls)


def _requests(params):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.malpedia.command')
        harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, ACTOR, None
        command.process('@malpedia', 'soc', 'alice', list(params), [], None)
        return list(wire.calls), command.settings.APIURL


class TokenTests(unittest.TestCase):
    def test_an_actor_lookup_asks_both_malpedia_and_the_mitre_source(self):
        calls, urls = _requests(['sofacy'])
        self.assertTrue([c for c in calls if c['url'].startswith(urls['malpedia']['url'])])
        self.assertEqual([c['url'] for c in calls if c['url'].startswith(urls['mitre']['url'])],
                         [urls['mitre']['url'] + 'Actors/G0007'])

    def test_the_token_is_sent_to_malpedia(self):
        calls, urls = _requests(['sofacy'])
        to_malpedia = [c for c in calls if c['url'].startswith(urls['malpedia']['url'])]
        self.assertTrue(all(harness.SENTINEL in c['carried'] for c in to_malpedia))

    def test_the_token_is_not_sent_to_any_other_host(self):
        for params in (['sofacy'], ['d41d8cd98f00b204e9800998ecf8427e']):
            calls, urls = _requests(params)
            for call in calls:
                if call['url'].startswith(urls['malpedia']['url']):
                    continue
                with self.subTest(url=call['url']):
                    self.assertNotIn(harness.SENTINEL, call['carried'])
                    self.assertNotIn('Authorization', call['carried'])


class KeyTests(unittest.TestCase):
    FAMILIES = [{'name': 'win.emotet', 'alt_names': ['Geodo', 'Heodo']}]

    def test_no_key_and_the_placeholder_send_no_token(self):
        for key in (None, '', '<your-api-key-here>'):
            texts, calls = _answer(['emotet'], self.FAMILIES, key)
            with self.subTest(key=key):
                self.assertTrue(calls)
                self.assertFalse([call for call in calls if 'Authorization' in call['carried']])
                self.assertIn('**Malware family**: `Geodo`, `Heodo`, `win.emotet`', texts[-1])

    def test_a_real_key_is_sent(self):
        _, calls = _answer(['emotet'], self.FAMILIES, 'abc123')
        self.assertTrue(all('apitoken abc123' in call['carried'] for call in calls))

    def test_a_refusal_is_shown_and_does_not_crash(self):
        texts, _ = _answer(['emotet'], {'detail': 'Invalid `token`. @all'}, 'wrong')
        self.assertEqual(texts, ['Malpedia name search for `emotet`: `Invalid token. @all`'])

    def test_an_answer_of_another_shape_is_no_result(self):
        for payload in ('text', 7, ['x', 3]):
            with self.subTest(payload=payload):
                self.assertEqual(_answer(['emotet'], payload)[0], [])

    def test_a_refused_hash_search_keeps_its_reason_in_a_code_span(self):
        texts, _ = _answer(['d41d8cd98f00b204e9800998ecf8427e'],
                           {'detail': 'Authentication credentials were not provided.'})
        # A hash is also searched for as a name; every request gets this answer here.
        self.assertEqual(texts[0], 'Malpedia hash search for `d41d8cd98f00b204e9800998ecf8427e`: '
                                   '`Authentication credentials were not provided.`')


if __name__ == '__main__':
    unittest.main()
