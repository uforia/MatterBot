"""The Malpedia API token goes to Malpedia and to no other host."""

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


if __name__ == '__main__':
    unittest.main()
