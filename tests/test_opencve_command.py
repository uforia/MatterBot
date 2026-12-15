"""opencve signs in to OpenCVE with an organization API token, or else a user name and password.

The token goes in `Authorization: Bearer` (OpenCVE 2.4 and later). The credentials go
to OpenCVE only: the EPSS score comes from FIRST's API, which gets neither.
"""

import copy
import importlib
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

SYNTHETIC = REPO_ROOT / 'tests' / 'fixtures' / 'synthetic'
CVE = json.loads((SYNTHETIC / 'opencve.cve.json').read_text())
SEARCH = json.loads((SYNTHETIC / 'opencve.search.json').read_text())
INSTANCE = 'https://probe.example/api'  # the instance the recorded replies were made with
TOKEN = 'opc_org.tok3n1d.s3cr3tpart'
BEARER = f'"Authorization": "Bearer {TOKEN}"'


def _run(params, payload, **config):
    """process(params) with every request answered by `payload`: (reply text, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.opencve.command')
        command.settings.APIURL['opencve'].update(url=INSTANCE, **config)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, payload, None
        out = command.process('@opencve', 'soc', 'alice', list(params), [], None)
        return '\n'.join(str(m.get('text', '')) for m in out['messages']), list(wire.calls)


def _split(calls):
    """The requests to the OpenCVE instance, and those to anywhere else."""
    return ([c for c in calls if c['url'].startswith(INSTANCE + '/')],
            [c for c in calls if not c['url'].startswith(INSTANCE + '/')])


class TokenTests(unittest.TestCase):
    def test_a_cve_lookup_sends_the_token_as_a_bearer_header(self):
        text, calls = _run(['cve', 'CVE-2021-44228'], CVE['answer'], token=TOKEN)
        opencve, others = _split(calls)
        self.assertEqual([c['url'] for c in opencve], [f'{INSTANCE}/cve/CVE-2021-44228'])
        self.assertIn(BEARER, opencve[0]['carried'])
        self.assertTrue(opencve[0]['carried'].endswith('}NoneNoneNone'), 'no basic auth beside the token')
        self.assertEqual(text, CVE['reply'])
        self.assertTrue(others)

    def test_a_search_sends_the_token_with_every_request_to_opencve(self):
        text, calls = _run(['search', 'log4j'], SEARCH['answer'], token=TOKEN)
        opencve, _ = _split(calls)
        self.assertEqual([c['url'] for c in opencve], [f'{INSTANCE}/cve?search=log4j', f'{INSTANCE}/cve/CVE-2021-44228'])
        for call in opencve:
            self.assertIn(BEARER, call['carried'])
        self.assertEqual(text, SEARCH['reply'])

    def test_the_token_wins_over_a_user_name_and_password(self):
        _, calls = _run(['cve', 'CVE-2021-44228'], CVE['answer'], token=TOKEN, username='analyst', password='pw-basic-1')
        opencve, _ = _split(calls)
        self.assertIn(BEARER, opencve[0]['carried'])
        self.assertNotIn('pw-basic-1', opencve[0]['carried'])


class BasicAuthTests(unittest.TestCase):
    def test_without_a_token_the_user_name_and_password_go_in_basic_auth(self):
        text, calls = _run(['cve', 'CVE-2021-44228'], CVE['answer'], username='analyst', password='pw-basic-1')
        opencve, _ = _split(calls)
        self.assertIn("('analyst', 'pw-basic-1')", opencve[0]['carried'])
        self.assertNotIn('Authorization', opencve[0]['carried'])
        self.assertEqual(text, CVE['reply'])


class EpssTests(unittest.TestCase):
    def test_first_gets_no_credentials(self):
        for params, answer in ((['cve', 'CVE-2021-44228'], CVE['answer']), (['search', 'log4j'], SEARCH['answer'])):
            for config in ({'token': TOKEN}, {'username': 'analyst', 'password': 'pw-basic-1'}):
                with self.subTest(params=params, config=sorted(config)):
                    _, calls = _run(params, answer, **config)
                    _, others = _split(calls)
                    self.assertEqual([c['url'] for c in others], ['https://api.first.org/data/v1/epss?cve=CVE-2021-44228'])
                    for secret in ('Authorization', TOKEN, 'pw-basic-1', 'analyst'):
                        self.assertNotIn(secret, others[0]['carried'])

    def test_a_search_result_without_an_epss_score_is_still_shown(self):
        # The search left `percentile` unbound when FIRST had no score, and the lookup failed.
        answer = copy.deepcopy(SEARCH['answer'])
        answer['data'] = []
        text, _ = _run(['search', 'log4j'], answer, token=TOKEN)
        self.assertIn('| `10.0` | `-` | `-` | `CVSS:3.1/', text)
        self.assertNotIn('failed', text)


class NotConfiguredTests(unittest.TestCase):
    def test_with_no_way_to_sign_in_it_asks_for_the_token(self):
        text, calls = _run(['cve', 'CVE-2021-44228'], CVE['answer'])
        self.assertEqual(text, 'OpenCVE is not configured. Set `token` in `settings.py`.')
        self.assertEqual(calls, [])

    def test_with_half_of_basic_auth_it_asks_for_the_other_half(self):
        text, calls = _run(['cve', 'CVE-2021-44228'], CVE['answer'], password='pw-basic-1')
        self.assertEqual(text, 'OpenCVE is not configured. Set `username` in `settings.py`.')
        self.assertEqual(calls, [])


class _Response(object):
    status_code = 503

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Session(object):
    made = []

    def __init__(self):
        self.headers, self.auth, self.urls = {}, None, []
        _Session.made.append(self)

    def get(self, url, **kwargs):
        self.urls.append(url)
        return _Response()


class FeedTests(unittest.TestCase):
    """The feed's first request, which a 503 ends: enough to see how it signs in."""

    def setUp(self):
        with mock.patch.dict(sys.modules, {'requests': types.SimpleNamespace(Session=_Session)}):
            spec = importlib.util.spec_from_file_location('opencve_feed_under_test', REPO_ROOT / 'modules' / 'opencve' / 'feed.py')
            self.feed = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.feed)
        self.feed.shelve = types.SimpleNamespace(open=lambda *args, **kwargs: {})
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.history = Path(folder.name) / 'history.cache'
        self.history.touch()
        _Session.made = []

    def session(self, **settings):
        base = {'URL': 'https://opencve.example', 'API': '/api', 'HISTORY': str(self.history),
                'USERNAME': '<your-opencve-username>', 'PASSWORD': '<your-opencve-password>'}
        with self.assertRaisesRegex(RuntimeError, 'HTTP 503'):
            self.feed.query({**base, **settings})
        (session,) = _Session.made
        self.assertEqual(session.urls, ['https://opencve.example/api/cve'])
        return session

    def test_a_token_goes_in_a_bearer_header(self):
        session = self.session(TOKEN=TOKEN, USERNAME='analyst', PASSWORD='pw-basic-1')
        self.assertEqual(session.headers, {'Authorization': f'Bearer {TOKEN}'})
        self.assertIsNone(session.auth)

    def test_without_a_token_it_is_basic_auth(self):
        for settings in ({'TOKEN': '<your-opencve-api-token>'}, {'TOKEN': ''}, {}):
            with self.subTest(settings=settings):
                _Session.made = []
                session = self.session(USERNAME='analyst', PASSWORD='pw-basic-1', **settings)
                self.assertEqual(session.auth, ('analyst', 'pw-basic-1'))
                self.assertEqual(session.headers, {})


if __name__ == '__main__':
    unittest.main()
