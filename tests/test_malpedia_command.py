"""malpedia shows actors with their TTPs, malware families and samples as cards; its token goes to Malpedia only."""

import base64
import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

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
        return [message['text'] for message in to_legacy(result)['messages']], list(wire.calls)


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
                self.assertIn('| `win.emotet` | `Geodo, Heodo` |', texts[-1])

    def test_a_real_key_is_sent(self):
        _, calls = _answer(['emotet'], self.FAMILIES, 'abc123')
        self.assertTrue(all('apitoken abc123' in call['carried'] for call in calls))

    def test_a_refusal_is_shown_and_does_not_crash(self):
        texts, _ = _answer(['emotet'], {'detail': 'Invalid `token`. @all'}, 'wrong')
        self.assertEqual(texts, ['Malpedia name search for `emotet`: `Invalid token. @all`'])

    def test_an_answer_of_another_shape_gets_a_reply(self):
        # It got none.
        for payload, expected in (('text', 'Malpedia sent no list of actors or families for `emotet`.'),
                                  (7, 'Malpedia sent no list of actors or families for `emotet`.'),
                                  (['x', 3], 'Malpedia has no actor or malware family for `emotet`.'),
                                  ([], 'Malpedia has no actor or malware family for `emotet`.')):
            with self.subTest(payload=payload):
                self.assertEqual(_answer(['emotet'], payload)[0], [expected])

    def test_a_refused_hash_search_keeps_its_reason_in_a_code_span(self):
        texts, calls = _answer(['d41d8cd98f00b204e9800998ecf8427e'],
                               {'detail': 'Authentication credentials were not provided.'})
        self.assertEqual(texts, ['Malpedia hash search for `d41d8cd98f00b204e9800998ecf8427e`: '
                                 '`Authentication credentials were not provided.`'])
        # A hash was also searched for as an actor and a family name: three requests.
        self.assertEqual([call['url'] for call in calls],
                         ['https://malpedia.caad.fkie.fraunhofer.de/api/get/sample/d41d8cd98f00b204e9800998ecf8427e/zip'])



# Malpedia's answers for "apt28" on 2026-12-15 (synonyms shortened), and AttackMatrix's for G0007 (a few entries of each).
APT28 = [{'name': 'apt28', 'common_name': 'APT28', 'synonyms': ['Sofacy', 'G0007', 'Fancy Bear']}]
APT29 = [{'name': 'apt29', 'common_name': 'APT29', 'synonyms': ['G0016']}]
G0007 = {'Metadata': {}, 'Malwares': {'S0045': {'name': ['ADVSTORESHELL']}, 'S0023': {'name': ['CHOPSTICK']}},
         'Tools': {'S0002': {'name': ['Mimikatz']}}, 'Techniques': {'T1003.003': {'name': ['NTDS']}}}
G0016 = {'Techniques': {'T1078': {'name': ['Valid', 'Accounts']}}}
FAMILIES = [{'name': 'win.xagent', 'alt_names': ['CHOPSTICK', 'Sednit']}, {'name': 'js.unidentified_003', 'alt_names': []}]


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


def _routed(params, routes):
    """process() with each request answered by the first route whose key is in its URL: (the result, its text, the URLs)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.malpedia.command')
        command.settings.APIURL['malpedia']['key'] = None
        asked = []

        def get(url, **kwargs):
            asked.append(url)
            return next((_Answer(*answer) for part, answer in routes.items() if part in url), _Answer(404, {}))

        command.requests.get = get
        result = command.process('@malpedia', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| ')]


class CardTests(unittest.TestCase):
    def test_an_actor_with_its_ttps_and_the_families(self):
        result, text, _ = _routed(['apt28'], {'find/actor/': (200, APT28), 'find/family/': (200, FAMILIES),
                                              'Actors/G0007': (200, G0007)})
        self.assertTrue(text.startswith('**Malpedia**\n\nMalpedia actor search for `apt28`:'))
        self.assertEqual(_rows(text), [
            '| Field | Value |', '| :- | :- |',
            '| **Actor** | `APT28` |',
            '| **Synonyms** | `Fancy Bear, G0007, Sofacy` |',
            '| ***MITRE ATT&CK G0007*** |  |',
            '| **Malwares** | `S0023: CHOPSTICK, S0045: ADVSTORESHELL` |',
            '| **Tools** | `S0002: Mimikatz` |',
            '| **Techniques** | `T1003.003: NTDS` |',
            '| Family | Also Known As |', '| :- | :- |',
            '| `win.xagent` | `CHOPSTICK, Sednit` |',
            '| `js.unidentified_003` | `-` |',
        ])
        self.assertIn('Malpedia malware search for `apt28`:', text)

    def test_each_actor_keeps_its_own_ttps(self):
        # They were merged into one list per subtree for all the actors found.
        result, text, _ = _routed(['apt'], {'find/actor/': (200, APT28 + APT29), 'find/family/': (200, []),
                                            'Actors/G0007': (200, G0007), 'Actors/G0016': (200, G0016)})
        first, second = (section['records'][0]['fields'] for section in result['responses'])
        self.assertNotIn('T1078: Valid Accounts', json.dumps(first))
        self.assertIn({'name': 'Techniques', 'value': 'T1078: Valid Accounts', 'group': 'MITRE ATT&CK G0016'}, second)

    def test_an_actor_without_attackmatrix(self):
        result, text, _ = _routed(['apt28'], {'find/actor/': (200, APT28), 'find/family/': (200, []),
                                              'Actors/G0007': (500, ValueError('not JSON'))})
        self.assertEqual(_rows(text)[2:], ['| **Actor** | `APT28` |', '| **Synonyms** | `Fancy Bear, G0007, Sofacy` |'])

    def test_a_sample(self):
        zipped = base64.b64encode(b'PK zip bytes').decode()
        result, text, asked = _routed(['d41d8cd98f00b204e9800998ecf8427e'], {'get/sample/': (200, {'zipped': zipped})})
        self.assertEqual(result['uploads'], [{'filename': 'd41d8cd98f00b204e9800998ecf8427e.zip', 'bytes': b'PK zip bytes'}])
        self.assertIn('Malpedia sample for `d41d8cd98f00b204e9800998ecf8427e`, attached as a zip:', text)
        self.assertIn('| **MD5** | `d41d8cd98f00b204e9800998ecf8427e` |', text)
        self.assertEqual(len(asked), 1)

    def test_every_hash_answer_gets_a_reply(self):
        sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        for answer, expected in (((404, {'detail': 'Not found.'}), f"Malpedia has no sample `{sha256}`."),
                                 ((200, {'zipped': 'not base64!'}), f"Malpedia sent a sample for `{sha256}` that could not be read."),
                                 ((500, ValueError('not JSON')), f"Malpedia sent no sample or reason for `{sha256}` (HTTP 500)."),
                                 ((200, []), f"Malpedia sent no sample or reason for `{sha256}` (HTTP 200).")):
            with self.subTest(answer=answer):
                self.assertEqual(_routed([sha256], {'get/sample/': answer})[1], expected)

    def test_what_is_not_a_name_or_hash_is_not_asked(self):
        for value in ('example.com', '192.0.2.1', 'a`b', 'd41d8cd98f00b204e9800998ecf8427'):
            with self.subTest(value=value):
                result, _, asked = _routed([value], {})
                if value == 'd41d8cd98f00b204e9800998ecf8427':  # 31 characters: a name
                    self.assertEqual(len(asked), 2)
                else:
                    self.assertEqual((result, asked), ({'messages': []}, []))


if __name__ == '__main__':
    unittest.main()
