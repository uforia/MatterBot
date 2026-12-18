"""caldera asks a self-hosted MITRE Caldera's v2 API and shows its answers as tables.

The answers are shaped as Caldera's schemas give them (app/objects/c_*.py in
https://github.com/mitre/caldera): an ability's platforms are on its
`executors`, and `GET /abilities` reads no filter but `sort`, `include` and
`exclude` (app/api/v2/handlers/base_object_api.py), so the module filters by
tactic itself.
"""

import contextlib
import importlib
import io
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

CONFIGURED = {'APIURL': {'caldera': {'url': 'https://caldera.probe.example/api/v2/', 'key': 'probe-key'}}}
ABILITIES = [{'ability_id': 'a1', 'name': 'Find files', 'tactic': 'collection', 'technique_id': 'T1005'},
             {'ability_id': 'a2', 'name': 'Who am I', 'tactic': 'discovery', 'technique_id': 'T1033'},
             {'ability_id': 'a3', 'name': 'List shares', 'tactic': 'Discovery', 'technique_id': 'T1135'}]


class Answer(object):
    def __init__(self, payload, status):
        self.payload, self.status_code = payload, status

    def json(self):
        if isinstance(self.payload, str):
            raise ValueError('not JSON')
        return json.loads(json.dumps(self.payload))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _run(params, payload=None, status=200, settings=CONFIGURED, raises=None):
    """process(params) with Caldera answering payload. Returns (reply text, [(url, kwargs)] of the requests)."""
    sent = []
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.caldera.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        requests = sys.modules['requests']

        def get(url, **kwargs):
            sent.append((url, kwargs))
            if raises:
                raise getattr(requests, raises)('refused')
            return Answer(payload, status)
        requests.get = get
        with contextlib.redirect_stdout(io.StringIO()):
            reply = command.process('@caldera', 'soc', 'alice', list(params), [], None)
    return '\n'.join(m['text'] for m in to_legacy(reply)['messages']), sent


class UsageTests(unittest.TestCase):
    def test_no_or_an_unknown_subcommand_gets_the_usage(self):
        for params in ([], ['abilitys']):
            with self.subTest(params=params):
                text, sent = _run(params)
                self.assertTrue(text.startswith('Usage: `@caldera <subcommand> [id]`. Subcommands: `adversaries`'), text)
                self.assertEqual(sent, [])

    def test_the_placeholder_url_or_key_is_refused(self):
        for cfg in ({'url': 'https://caldera.example.com/api/v2/', 'key': 'probe-key'},
                    {'url': 'https://caldera.probe.example/api/v2/', 'key': '<your-caldera-api-key-here>'}):
            with self.subTest(cfg=cfg):
                text, sent = _run(['agents'], settings={'APIURL': {'caldera': cfg}})
                self.assertTrue(text.startswith('Caldera is not configured.'), text)
                self.assertEqual(sent, [])

    def test_an_id_or_tactic_that_is_not_one_is_not_sent(self):
        text, sent = _run(['ability', '../x`y'])
        self.assertEqual(text, 'caldera ability: `../x y` is not a valid ID (alnum + `_-`, 1-64 chars).')
        self.assertEqual(sent, [])
        text, sent = _run(['abilities', 'disc0very'])
        self.assertEqual(text, 'caldera abilities: `disc0very` is not a tactic (letters and `-`), such as `discovery`.')
        self.assertEqual(sent, [])
        self.assertEqual(_run(['operation'])[0], 'Usage: `@caldera operation <id>` (operation)')

    def test_the_key_goes_in_the_key_header_and_redirects_are_not_followed(self):
        _, sent = _run(['agents'], [])
        url, kwargs = sent[0]
        self.assertEqual(url, 'https://caldera.probe.example/api/v2/agents')
        self.assertEqual(kwargs['headers']['KEY'], 'probe-key')
        self.assertIs(kwargs['allow_redirects'], False)


class ListTests(unittest.TestCase):
    def test_abilities_of_a_tactic_are_filtered_by_the_module(self):
        text, sent = _run(['abilities', 'Discovery'], ABILITIES)
        self.assertNotIn('params', sent[0][1])
        self.assertIn('Caldera abilities of tactic `discovery`: 2.', text)
        self.assertIn('| `Who am I` | `a2` | `discovery` | `T1033` |', text)
        self.assertIn('| `List shares` | `a3` | `Discovery` | `T1135` |', text)
        self.assertNotIn('Find files', text)

    def test_no_ability_of_the_tactic_is_said(self):
        self.assertEqual(_run(['abilities', 'impact'], ABILITIES)[0], 'Caldera has no abilities of tactic `impact`.')

    def test_a_list_is_cut_to_max_records_and_takes_data_wrapped(self):
        text, _ = _run(['abilities'], {'data': ABILITIES}, settings=dict(CONFIGURED, MAX_RECORDS=2))
        self.assertIn('Caldera abilities: 3; the first 2.', text)
        self.assertNotIn('List shares', text)

    def test_an_empty_list_and_a_shape_it_does_not_know(self):
        self.assertEqual(_run(['agents'], [])[0], 'Caldera has no agents.')
        self.assertEqual(_run(['agents'], {'agents': 'x'})[0], 'Caldera: unrecognised response shape for `agents`.')

    def test_list_values_and_long_values(self):
        agents = [{'paw': 'abcdef', 'host': 'h' * 40, 'platform': 'linux', 'contact': ['HTTP', 'TCP', 'UDP', 'DNS'],
                   'last_seen': '2026-12-01T00:00:00Z'}]
        text, _ = _run(['agents'], agents)
        self.assertIn('| `abcdef` | `%s…` | `linux` | `HTTP, TCP, UDP…` |' % ('h' * 29), text)


class DetailTests(unittest.TestCase):
    def test_an_ability_shows_the_platforms_of_its_executors(self):
        ability = {'ability_id': 'a2', 'name': 'Who am I', 'tactic': 'discovery', 'technique_id': 'T1033',
                   'executors': [{'name': 'sh', 'platform': 'linux'}, {'name': 'psh', 'platform': 'windows'},
                                 {'name': 'sh', 'platform': 'darwin'}]}
        text, sent = _run(['ability', 'a2'], ability)
        self.assertEqual(sent[0][0], 'https://caldera.probe.example/api/v2/abilities/a2')
        self.assertIn('Caldera ability `a2`:', text)
        self.assertIn('| **Platforms** | `darwin, linux, windows` |', text)
        self.assertIn('| **Executors** | `psh, sh` |', text)
        self.assertNotIn('Description', text)

    def test_an_adversary_lists_its_abilities_in_order(self):
        adversary = {'adversary_id': 'ad-1', 'name': 'Hunter', 'atomic_ordering': ['ab-%d' % i for i in range(12)]}
        text, _ = _run(['adversary', 'ad-1'], adversary)
        self.assertIn('| **Abilities** | `12` |', text)
        self.assertIn('#### Abilities in order (12, the first 10)', text)
        self.assertIn('| `1` | `ab-0` |', text)
        self.assertNotIn('ab-10', text)

    def test_an_operation_shows_its_planner_and_agents(self):
        operation = {'id': 'op-1', 'name': 'Test', 'state': 'running', 'adversary': {'name': 'Hunter'},
                     'planner': {'name': 'atomic'}, 'host_group': [{'paw': 'a'}, {'paw': 'b'}], 'chain': []}
        text, _ = _run(['operation', 'op-1'], {'data': operation})
        for expected in ('| **Adversary** | `Hunter` |', '| **Planner** | `atomic` |', '| **Agents** | `2` |',
                         '| **Links run** | `0` |'):
            self.assertIn(expected, text)


class FailureTests(unittest.TestCase):
    def test_what_caldera_answered_is_said(self):
        self.assertEqual(_run(['ability', 'a9'], {'error': 'x'}, status=404)[0], 'Caldera has no ability `a9`.')
        self.assertEqual(_run(['agents'], None, status=401)[0], 'Caldera: authentication failed — check `key`.')
        self.assertEqual(_run(['agents'], None, status=502)[0], 'Caldera returned HTTP 502.')
        self.assertEqual(_run(['agents'], '<html>')[0], 'Caldera returned a non-JSON response.')
        self.assertEqual(_run(['ability', 'a2'], ['not', 'a record'])[0],
                         'Caldera: unrecognised response shape for `ability`.')

    def test_a_failed_request(self):
        self.assertEqual(_run(['agents'], raises='RequestException')[0],
                         'The Caldera request failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
