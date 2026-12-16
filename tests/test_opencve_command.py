"""opencve shows a CVE as a card and a search as a table, and signs in to OpenCVE with an organization API token, or else a user name and password.

The token goes in `Authorization: Bearer` (OpenCVE 2.4 and later). The credentials go
to OpenCVE only: the EPSS score and percentile come from FIRST's API, which gets neither.
"""

import copy
import csv
import importlib
import importlib.util
import io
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
from matterbot_structured import to_legacy  # noqa: E402

INSTANCE = 'https://probe.example/api'
SITE = 'https://probe.example'
FIRST = 'https://api.first.org/data/v1/epss'
TOKEN = 'opc_org.tok3n1d.s3cr3tpart'
CVE_ID = 'CVE-2021-44228'


def _detail(cve_id=CVE_ID, metrics=None, **extra):
    """A record in the shape of OpenCVE's CveDetailSerializer, its metrics as in the OpenCVE knowledge base."""
    record = {'created_at': '2021-12-10T10:15:09Z', 'updated_at': '2026-12-01T00:00:00Z', 'cve_id': cve_id,
              'title': 'Example title', 'description': 'An example flaw in the example widget.',
              'weaknesses': ['CWE-20', 'CWE-502'], 'vendors': ['example', 'example$PRODUCT$widget', 'other'],
              'metrics': {
                  'cvssV4_0': {'data': {}, 'provider': None},
                  'cvssV3_1': {'data': {'score': 10, 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'}, 'provider': 'nvd'},
                  'cvssV3_0': {'data': {}, 'provider': None},
                  'cvssV2_0': {'data': {'score': 9.3, 'vector': 'AV:N/AC:M/Au:N/C:C/I:C/A:C'}, 'provider': 'nvd'},
                  'epss': {'data': {'score': 0.99999}, 'provider': 'first'},
                  'kev': {'data': {'dateAdded': '2021-12-10T00:00:00+00:00', 'dueDate': '2021-12-24T00:00:00+00:00'},
                          'provider': 'cisa'},
                  'ssvc': {'data': {'options': {'Automatable': 'yes', 'Exploitation': 'active', 'Technical Impact': 'total'},
                                    'version': '2.0.3'}, 'provider': 'vulnrichment'},
                  'threat_severity': {'data': 'Critical', 'provider': 'redhat'},
              } if metrics is None else metrics}
    record.update(extra)
    return record


def _item(number, **extra):
    """A search result in the shape of OpenCVE's CveListSerializer."""
    item = {'created_at': '2026-11-01T10:00:00Z', 'updated_at': f'2026-12-{28 - number % 28:02d}T10:00:00Z',
            'cve_id': f'CVE-2026-{1000 + number}', 'description': f'Flaw {number} in the example widget.'}
    item.update(extra)
    return item


def _first(cve_ids, epss='0.944310000', percentile='0.999700000'):
    """FIRST's answer, as its API documents it: the scores as text."""
    return {'status': 'OK', 'status-code': 200, 'version': '1.0', 'access': 'public', 'total': len(cve_ids),
            'offset': 0, 'limit': 100,
            'data': [{'cve': cve_id, 'epss': epss, 'percentile': percentile, 'date': '2026-12-16'} for cve_id in cve_ids]}


def _pages(count, size=10, fail=None, next_host=INSTANCE):
    """OpenCVE's list of `count` CVEs, `size` a page, and a record and FIRST's score for each."""
    items = [_item(number) for number in range(count)]

    def answer(url, params):
        if url.startswith(FIRST):
            return 200, _first(url.split('cve=', 1)[1].split(','))
        if url.startswith(INSTANCE + '/cve/'):
            return 200, _detail(url.rsplit('/', 1)[1])
        page = params.get('page', 1)
        if fail and page in fail:
            return fail[page]
        chunk = items[(page - 1) * size:page * size]
        if not chunk and page > 1:
            return 404, {'detail': 'Invalid page.'}
        following = f'{next_host}/cve?page={page + 1}' if page * size < count else None
        return 200, {'count': count, 'next': following, 'previous': None, 'results': chunk}
    return answer


class _Answer(object):
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return copy.deepcopy(self._payload)


def _run(params, answer, **config):
    """process(params) with each GET answered by answer(url, params) -> (status, payload), or a fixed (status, payload).

    Returns (the reply as the channel shows it, the structured reply or None, the requests made).
    """
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.opencve.command')
        command.settings.APIURL['opencve'].update({'url': INSTANCE, **config})
        calls = []

        def get(url, params=None, headers=None, auth=None, allow_redirects=True, **kwargs):
            calls.append({'url': url, 'params': dict(params or {}), 'headers': dict(headers or {}), 'auth': auth,
                          'allow_redirects': allow_redirects})
            result = answer(url, dict(params or {})) if callable(answer) else answer
            if isinstance(result, Exception):
                raise result
            return _Answer(*result)
        command.requests.get = get
        out = command.process('@opencve', 'soc', 'alice', list(params), [], None)
        structured = out if 'responses' in out else None
        legacy = to_legacy(out) if structured else out
        text = '\n'.join(str(message.get('text', '')) for message in legacy['messages'])
        return text, structured, calls


def _records(structured, index=0):
    return [{field['name']: field['value'] for field in record['fields']}
            for record in structured['responses'][index]['records']]


def _opencve(calls):
    return [call for call in calls if call['url'].startswith(INSTANCE + '/')]


def _others(calls):
    return [call for call in calls if not call['url'].startswith(INSTANCE + '/')]


def _lookup(url, params, detail=None, first=None):
    if url.startswith(FIRST):
        return first if first is not None else (200, _first([CVE_ID]))
    return detail if detail is not None else (200, _detail())


class TokenTests(unittest.TestCase):
    def test_a_cve_lookup_sends_the_token_as_a_bearer_header(self):
        _, _, calls = _run(['cve', CVE_ID], _lookup, token=TOKEN)
        (call,) = _opencve(calls)
        self.assertEqual(call['url'], f'{INSTANCE}/cve/{CVE_ID}')
        self.assertEqual(call['headers']['Authorization'], f'Bearer {TOKEN}')
        self.assertIsNone(call['auth'], 'no basic auth beside the token')

    def test_a_search_sends_the_token_with_every_request_to_opencve(self):
        _, _, calls = _run(['search', 'widget'], _pages(3), token=TOKEN)
        opencve = _opencve(calls)
        self.assertEqual(len(opencve), 4)
        for call in opencve:
            self.assertEqual(call['headers']['Authorization'], f'Bearer {TOKEN}')

    def test_the_token_wins_over_a_user_name_and_password(self):
        _, _, calls = _run(['cve', CVE_ID], _lookup, token=TOKEN, username='analyst', password='pw-basic-1')
        (call,) = _opencve(calls)
        self.assertEqual(call['headers']['Authorization'], f'Bearer {TOKEN}')
        self.assertIsNone(call['auth'])

    def test_no_request_follows_a_redirect(self):
        for params, answer in ((['cve', CVE_ID], _lookup), (['search', 'widget'], _pages(15))):
            with self.subTest(params=params):
                _, _, calls = _run(params, answer, token=TOKEN)
                self.assertTrue(calls)
                self.assertEqual({call['allow_redirects'] for call in calls}, {False})


class BasicAuthTests(unittest.TestCase):
    def test_without_a_token_the_user_name_and_password_go_in_basic_auth(self):
        text, _, calls = _run(['cve', CVE_ID], _lookup, username='analyst', password='pw-basic-1')
        (call,) = _opencve(calls)
        self.assertEqual(call['auth'], ('analyst', 'pw-basic-1'))
        self.assertNotIn('Authorization', call['headers'])
        self.assertIn(f'OpenCVE on {CVE_ID}:', text)


class EpssTests(unittest.TestCase):
    def test_first_gets_no_credentials(self):
        for params, answer in ((['cve', CVE_ID], _lookup), (['search', 'widget'], _pages(3))):
            for config in ({'token': TOKEN}, {'username': 'analyst', 'password': 'pw-basic-1'}):
                with self.subTest(params=params, config=sorted(config)):
                    _, _, calls = _run(params, answer, **config)
                    (call,) = _others(calls)
                    self.assertTrue(call['url'].startswith(FIRST + '?cve=CVE-'))
                    self.assertIsNone(call['auth'])
                    for secret in (TOKEN, 'pw-basic-1', 'analyst'):
                        self.assertNotIn(secret, json.dumps(call['headers']))
                    self.assertNotIn('Authorization', call['headers'])

    def test_a_search_asks_first_once_for_all_its_rows(self):
        _, structured, calls = _run(['search', 'widget'], _pages(25), token=TOKEN)
        (call,) = _others(calls)
        shown = [row['CVE'].split(']')[0].lstrip('[') for row in _records(structured)]
        self.assertEqual(call['url'], FIRST + '?cve=' + ','.join(shown))
        self.assertEqual(len(shown), 10)

    def test_the_score_and_percentile_come_from_first(self):
        _, structured, _ = _run(['cve', CVE_ID], _lookup, token=TOKEN)
        (card,) = _records(structured)
        self.assertEqual((card['EPSS'], card['EPSS Percentile']), ('94.43%', '99.97%'))

    def test_without_first_the_score_is_opencves_and_there_is_no_percentile(self):
        for first in ((200, _first([])), (503, ValueError('not json')), harness._RequestException('timed out')):
            with self.subTest(first=first):
                _, structured, _ = _run(['cve', CVE_ID], lambda url, params, first=first:
                                        first if url.startswith(FIRST) else (200, _detail()), token=TOKEN)
                (card,) = _records(structured)
                self.assertEqual(card['EPSS'], '100.00%')
                self.assertNotIn('EPSS Percentile', card)

    def test_a_search_result_without_an_epss_score_is_still_shown(self):
        # The search left `percentile` unbound when FIRST had no score, and the lookup failed.
        answer = _pages(3)

        def unscored(url, params):
            if url.startswith(FIRST):
                return 200, _first([])
            if '/cve/' in url:
                return 200, _detail(url.rsplit('/', 1)[1], metrics={})
            return answer(url, params)
        _, structured, _ = _run(['search', 'widget'], unscored, token=TOKEN)
        rows = _records(structured)
        self.assertEqual(len(rows), 3)
        self.assertEqual({(row['EPSS'], row['Percentile'], row['CVSS'], row['KEV']) for row in rows}, {('-', '-', '-', '-')})


class NotConfiguredTests(unittest.TestCase):
    def test_with_no_way_to_sign_in_it_asks_for_the_token(self):
        text, _, calls = _run(['cve', CVE_ID], _lookup)
        self.assertEqual(text, 'OpenCVE is not configured. Set `token` in `settings.py`.')
        self.assertEqual(calls, [])

    def test_with_half_of_basic_auth_it_asks_for_the_other_half(self):
        text, _, calls = _run(['cve', CVE_ID], _lookup, password='pw-basic-1')
        self.assertEqual(text, 'OpenCVE is not configured. Set `username` in `settings.py`.')
        self.assertEqual(calls, [])


class CardTests(unittest.TestCase):
    def card(self, detail, first=None):
        _, structured, calls = _run(['cve', CVE_ID], lambda url, params: _lookup(url, params, (200, detail), first),
                                    token=TOKEN)
        (card,) = _records(structured)
        return card, structured['responses'][0], structured, calls

    def test_the_card_shows_what_the_record_has(self):
        card, response, _, _ = self.card(_detail())
        self.assertEqual(card['CVE'], f'[{CVE_ID}]({SITE}/cve/{CVE_ID})')
        self.assertEqual(card['Title'], 'Example title')
        self.assertEqual(card['CVSS 3.1'], '10.0 critical')
        self.assertEqual(card['CVSS 3.1 Vector'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')
        self.assertEqual(card['CVSS 2.0'], '9.3 high')
        self.assertNotIn('CVSS 4.0', card)
        self.assertEqual(card['CISA KEV'], 'yes, added 2021-12-10, due 2021-12-24')
        self.assertEqual((card['SSVC Exploitation'], card['SSVC Automatable'], card['SSVC Technical Impact']),
                         ('active', 'yes', 'total'))
        self.assertEqual(card['Red Hat Severity'], 'Critical')
        self.assertEqual(card['Weaknesses'], 'CWE-20, CWE-502')
        self.assertEqual(card['Products'], 'example widget, other')
        self.assertEqual(card['Description'], 'An example flaw in the example widget.')
        self.assertEqual(response['preamble'], f'OpenCVE on {CVE_ID}:')
        self.assertEqual(list(card)[:4], ['CVE', 'Title', 'CVSS 3.1', 'CVSS 3.1 Vector'])

    def test_the_versions_are_shown_newest_first_each_with_its_own_ratings(self):
        metrics = {'cvssV2_0': {'data': {'score': 7.5, 'vector': 'AV:N'}}, 'cvssV4_0': {'data': {'score': 8.7, 'vector': 'CVSS:4.0/AV:N'}},
                   'cvssV3_0': {'data': {'score': 0.0, 'vector': 'CVSS:3.0/AV:L'}}, 'cvssV3_1': {'data': {'score': '3.9'}}}
        card, _, _, _ = self.card(_detail(metrics=metrics))
        self.assertEqual([name for name in card if name.startswith('CVSS') and not name.endswith('Vector')],
                         ['CVSS 4.0', 'CVSS 3.1', 'CVSS 3.0', 'CVSS 2.0'])
        self.assertEqual((card['CVSS 4.0'], card['CVSS 3.1'], card['CVSS 3.0'], card['CVSS 2.0']),
                         ('8.7 high', '3.9 low', '0.0 none', '7.5 high'))
        self.assertNotIn('CVSS 3.1 Vector', card)

    def test_a_score_that_is_not_one_is_left_out(self):
        metrics = {'cvssV3_1': {'data': {'score': 'n/a'}}, 'cvssV3_0': {'data': {'score': 11}},
                   'cvssV2_0': {'data': {'score': True}}, 'cvssV4_0': {'data': ['9.8']}}
        card, response, _, _ = self.card(_detail(metrics=metrics))
        self.assertFalse([name for name in card if name.startswith('CVSS')])
        self.assertNotIn('tone', response)

    def test_the_colour(self):
        cases = (
            ({'cvssV3_1': {'data': {'score': 5.0}}, 'kev': {'data': {'dateAdded': '2026-01-01T00:00:00+00:00'}}}, 'danger'),
            ({'cvssV3_1': {'data': {'score': 9.0}}, 'kev': {'data': {}}}, 'danger'),
            ({'cvssV3_1': {'data': {'score': 8.9}}}, 'warning'),
            ({'cvssV3_1': {'data': {'score': 7.0}}}, 'warning'),
            ({'cvssV3_1': {'data': {'score': 6.9}}, 'kev': {'data': {}}}, None),
            ({'cvssV4_0': {'data': {'score': 6.9}}, 'cvssV3_1': {'data': {'score': 9.8}}}, None),
            ({}, None),
        )
        for metrics, tone in cases:
            with self.subTest(metrics=metrics):
                _, response, _, _ = self.card(_detail(metrics=metrics))
                self.assertEqual(response.get('tone'), tone)

    def test_the_kev_listing(self):
        for metrics, shown in (({'kev': {'data': {}, 'provider': None}}, 'no'), ({}, None),
                               ({'kev': {'data': {'dateAdded': '2026-01-02T00:00:00+00:00'}}}, 'yes, added 2026-01-02')):
            with self.subTest(metrics=metrics):
                card, _, _, _ = self.card(_detail(metrics=metrics))
                self.assertEqual(card.get('CISA KEV'), shown)

    def test_an_unknown_ssvc_option_is_not_a_field(self):
        metrics = {'ssvc': {'data': {'options': {'Exploitation': 'poc', '**Bold** | name': 'x', 'Automatable': ['no']}}}}
        card, _, _, _ = self.card(_detail(metrics=metrics))
        self.assertEqual(card['SSVC Exploitation'], 'poc')
        self.assertFalse([name for name in card if 'Bold' in name or name == 'SSVC Automatable'])

    def test_many_products_are_cut_short(self):
        vendors = [f'vendor{n}$PRODUCT$product{n}' for n in range(30)]
        card, _, _, _ = self.card(_detail(vendors=vendors))
        self.assertTrue(card['Products'].endswith('vendor24 product24 (+5 more)'), card['Products'])

    def test_the_record_is_attached_as_json(self):
        _, response, structured, _ = self.card(_detail())
        (upload,) = structured['uploads']
        self.assertRegex(upload['filename'], r'^opencve-CVE-2021-44228-\d{8}T\d{6}\.json$')
        self.assertEqual(json.loads(upload['bytes'])['cve_id'], CVE_ID)
        self.assertEqual(response['raw_markdown'], "_The JSON file has OpenCVE's record._")

    def test_the_link_is_on_the_instance_without_api(self):
        for url, link in (('https://probe.example/api/', f'[{CVE_ID}]({SITE}/cve/{CVE_ID})'),
                          ('https://probe.example/opencve/api', f'[{CVE_ID}](https://probe.example/opencve/cve/{CVE_ID})')):
            with self.subTest(url=url):
                _, structured, calls = _run(['cve', CVE_ID], lambda u, p: _lookup(u, p), token=TOKEN, url=url)
                self.assertEqual(_records(structured)[0]['CVE'], link)
                self.assertEqual(calls[0]['url'], url.rstrip('/') + f'/cve/{CVE_ID}')


class CveIdTests(unittest.TestCase):
    def test_what_is_asked(self):
        for params, asked in ((['cve', 'cve-2021-44228'], CVE_ID), (['cve', '2021-44228'], CVE_ID), ([CVE_ID], CVE_ID),
                              (['CVE', 'CVE-2026-123456'], 'CVE-2026-123456')):
            with self.subTest(params=params):
                _, _, calls = _run(params, _lookup, token=TOKEN)
                self.assertEqual(_opencve(calls)[0]['url'], f'{INSTANCE}/cve/{asked}')

    def test_what_is_not_a_cve_id_is_not_asked(self):
        for params in (['cve', '../../organizations'], ['cve', 'CVE-2021-442'], ['cve', 'CVE-2021-44228', 'x'],
                       ['cve', 'CVE-2021-44228?x=1']):
            with self.subTest(params=params):
                text, _, calls = _run(params, _lookup, token=TOKEN)
                self.assertEqual(calls, [])
                self.assertRegex(text, r'^OpenCVE: `.*` is not a CVE ID\.$')
        text, _, calls = _run(['cve'], _lookup, token=TOKEN)
        self.assertEqual(calls, [])
        self.assertTrue(text.startswith('OpenCVE: give a CVE ID'), text)

    def test_without_a_query_type_it_says_what_to_give(self):
        for params in ([], ['log4j'], ['lookup', CVE_ID]):
            with self.subTest(params=params):
                text, _, calls = _run(params, _lookup, token=TOKEN)
                self.assertEqual(calls, [])
                self.assertTrue(text.startswith('OpenCVE: give a CVE ID'), text)

    def test_an_unknown_cve(self):
        text, _, calls = _run(['cve', 'CVE-2099-0001'], (404, {'detail': 'No Cve matches the given query.'}), token=TOKEN)
        self.assertEqual(text, 'OpenCVE does not know CVE-2099-0001.')
        self.assertEqual(len(calls), 1)

    def test_each_failure_is_answered_once(self):
        cases = (((401, {'detail': 'Invalid token.'}), 'OpenCVE refused the credentials (HTTP 401): `Invalid token.`'),
                 ((403, {'error': {'code': 'permission_denied', 'message': 'Denied.'}}),
                  'OpenCVE refused the credentials (HTTP 403): `Denied.`'),
                 ((429, {}), 'OpenCVE is rate-limiting these credentials (HTTP 429). Try again later.'),
                 ((500, ValueError('not json')), f'OpenCVE did not answer the lookup of {CVE_ID} (HTTP 500).'),
                 ((302, {}), f'OpenCVE did not answer the lookup of {CVE_ID} (HTTP 302).'),
                 ((200, ['not', 'an', 'object']),
                  f'OpenCVE answered the lookup of {CVE_ID} with something that is not a JSON object (HTTP 200).'))
        for answer, said in cases:
            with self.subTest(answer=answer):
                text, _, calls = _run(['cve', CVE_ID], answer, token=TOKEN)
                self.assertEqual(text, said)
                self.assertEqual(len(calls), 1)

    def test_an_error_of_the_bot_is_logged_and_said(self):
        text, _, _ = _run(['cve', CVE_ID], RuntimeError('boom'), token=TOKEN)
        self.assertEqual(text, 'The OpenCVE lookup failed; see the bot log for details.')


class SearchTests(unittest.TestCase):
    def test_the_search_text_and_severity_are_request_parameters(self):
        for params, sent in ((['search', 'apache', 'log4j'], {'search': 'apache log4j', 'page': 1}),
                             (['search', 'log4j', 'CVSS:High'], {'search': 'log4j', 'cvss': 'high', 'page': 1}),
                             (['search', 'cvss:critical'], {'cvss': 'critical', 'page': 1}),
                             (['search', 'a&b=c'], {'search': 'a&b=c', 'page': 1})):
            with self.subTest(params=params):
                _, _, calls = _run(params, _pages(3), token=TOKEN)
                self.assertEqual((calls[0]['url'], calls[0]['params']), (f'{INSTANCE}/cve', sent))

    def test_one_severity_at_most(self):
        for params in (['search', 'log4j', 'cvss:high,critical'], ['search', 'cvss:high', 'cvss:low'],
                       ['search', 'log4j', 'cvss:severe']):
            with self.subTest(params=params):
                text, _, calls = _run(params, _pages(3), token=TOKEN)
                self.assertEqual(calls, [])
                self.assertTrue(text.startswith('OpenCVE: `cvss:` takes one of'), text)
        text, _, calls = _run(['search'], _pages(3), token=TOKEN)
        self.assertEqual(calls, [])
        self.assertTrue(text.startswith('OpenCVE: give a CVE ID'), text)

    def test_the_table(self):
        text, structured, calls = _run(['search', 'apache', 'log4j'], _pages(3), token=TOKEN)
        response = structured['responses'][0]
        self.assertEqual(response['preamble'], 'OpenCVE finds 3 CVEs for `apache log4j`:')
        self.assertEqual(response['render'], 'table')
        self.assertNotIn('tone', response)
        first = _records(structured)[0]
        self.assertEqual(first, {'CVE': f'[CVE-2026-1000]({SITE}/cve/CVE-2026-1000)', 'CVSS': '10.0 critical (3.1)',
                                 'EPSS': '94.43%', 'Percentile': '99.97%', 'KEV': 'yes', 'Updated': '2026-12-28T10:00:00Z',
                                 'Description': 'Flaw 0 in the example widget.'})
        self.assertNotIn('uploads', structured)
        self.assertNotIn('raw_markdown', response)
        self.assertEqual([call['url'] for call in _opencve(calls)][1:], [f'{INSTANCE}/cve/CVE-2026-{n}' for n in (1000, 1001, 1002)])

    def test_a_severity_is_named_in_the_preamble(self):
        _, structured, _ = _run(['search', 'log4j', 'cvss:high'], _pages(1), token=TOKEN)
        self.assertEqual(structured['responses'][0]['preamble'], 'OpenCVE finds 1 CVE for `log4j` with a high CVSS v3.1 score:')
        _, structured, _ = _run(['search', 'cvss:critical'], _pages(2), token=TOKEN)
        self.assertEqual(structured['responses'][0]['preamble'], 'OpenCVE finds 2 CVEs with a critical CVSS v3.1 score:')

    def test_nothing_found(self):
        text, structured, calls = _run(['search', 'log4j', 'cvss:low'], (200, {'count': 0, 'next': None, 'results': []}),
                                       token=TOKEN)
        self.assertEqual(text, 'OpenCVE finds no CVE for `log4j` with a low CVSS v3.1 score.')
        self.assertIsNone(structured)
        self.assertEqual(len(calls), 1)

    def test_the_search_text_is_shown_without_markdown(self):
        text, structured, _ = _run(['search', '`x|y`'], _pages(1), token=TOKEN)
        self.assertEqual(structured['responses'][0]['preamble'], 'OpenCVE finds 1 CVE for `x/y`:')

    def test_ten_rows_each_looked_up_and_the_rest_in_a_csv_file(self):
        _, structured, calls = _run(['search', 'widget'], _pages(35), token=TOKEN)
        response = structured['responses'][0]
        self.assertEqual(response['preamble'], 'OpenCVE finds 35 CVEs for `widget`, the 10 updated most recently:')
        self.assertEqual(len(response['records']), 10)
        pages = [call['params']['page'] for call in _opencve(calls) if call['url'] == f'{INSTANCE}/cve']
        self.assertEqual(pages, [1, 2, 3, 4])
        self.assertEqual(len([call for call in _opencve(calls) if '/cve/' in call['url']]), 10)
        (upload,) = structured['uploads']
        self.assertRegex(upload['filename'], r'^opencve-search-\d{8}T\d{6}\.csv$')
        rows = list(csv.reader(io.StringIO(upload['bytes'].decode())))
        self.assertEqual(rows[0], ['CVE ID', 'Created', 'Updated', 'Description'])
        self.assertEqual(len(rows), 36)
        self.assertEqual(rows[1][0], f'=HYPERLINK("{SITE}/cve/CVE-2026-1000";"CVE-2026-1000")')
        self.assertEqual(response['raw_markdown'], '_The CSV file has all 35._')

    def test_at_most_a_hundred_cves_are_read(self):
        _, structured, calls = _run(['search', 'widget'], _pages(5000), token=TOKEN)
        pages = [call['params']['page'] for call in _opencve(calls) if call['url'] == f'{INSTANCE}/cve']
        self.assertEqual(pages, list(range(1, 11)))
        self.assertEqual(len(calls), 10 + 10 + 1)
        rows = list(csv.reader(io.StringIO(structured['uploads'][0]['bytes'].decode())))
        self.assertEqual(len(rows), 101)
        self.assertEqual(structured['responses'][0]['raw_markdown'], '_The CSV file has the 100 updated most recently._')

    def test_pages_are_asked_on_the_configured_address_not_where_next_points(self):
        _, _, calls = _run(['search', 'widget'], _pages(25, next_host='https://elsewhere.example/api'), token=TOKEN)
        self.assertTrue(calls)
        self.assertFalse([call for call in calls if 'elsewhere' in call['url']])
        self.assertEqual([call['params']['page'] for call in calls if call['url'] == f'{INSTANCE}/cve'], [1, 2, 3])

    def test_a_short_page_size_still_fills_the_table(self):
        _, structured, calls = _run(['search', 'widget'], _pages(12, size=4), token=TOKEN)
        self.assertEqual(len(_records(structured)), 10)
        self.assertEqual([call['params']['page'] for call in calls if call['url'] == f'{INSTANCE}/cve'], [1, 2, 3])
        self.assertEqual(len(list(csv.reader(io.StringIO(structured['uploads'][0]['bytes'].decode())))), 13)

    def test_a_page_that_fails_keeps_the_pages_read(self):
        for failed, said in (((500, {'detail': 'A server error occurred.'}),
                              '_Page 3 was not read: OpenCVE did not answer the search (HTTP 500): `A server error occurred.`_'),
                             ((404, {'detail': 'Invalid page.'}), None)):
            with self.subTest(failed=failed):
                _, structured, calls = _run(['search', 'widget'], _pages(40, fail={3: failed}), token=TOKEN)
                pages = [call['params']['page'] for call in calls if call['url'] == f'{INSTANCE}/cve']
                self.assertEqual(pages, [1, 2, 3])
                rows = list(csv.reader(io.StringIO(structured['uploads'][0]['bytes'].decode())))
                self.assertEqual(len(rows), 21)
                notes = structured['responses'][0]['raw_markdown'].split('\n\n')
                self.assertEqual(notes[-1], '_The CSV file has the 20 updated most recently._')
                self.assertEqual(notes[0] if said else None, said)
                self.assertEqual(len(notes), 2 if said else 1)

    def test_a_second_page_that_fails_leaves_no_file_of_only_the_table(self):
        _, structured, _ = _run(['search', 'widget'], _pages(30, fail={2: (502, ValueError('not json'))}), token=TOKEN)
        self.assertNotIn('uploads', structured)
        self.assertEqual(structured['responses'][0]['raw_markdown'],
                         '_Page 2 was not read: OpenCVE did not answer the search (HTTP 502)._')
        self.assertEqual(len(_records(structured)), 10)

    def test_a_first_page_that_fails_is_answered_once(self):
        cases = (((401, {'detail': 'Invalid token.'}), 'OpenCVE refused the credentials (HTTP 401): `Invalid token.`'),
                 ((404, {'detail': 'Not found.'}), 'OpenCVE did not answer the search (HTTP 404): `Not found.`'),
                 ((200, {'count': 3}), 'OpenCVE did not answer the search with a list of CVEs.'),
                 ((200, {'detail': 'x', 'results': 'none'}), 'OpenCVE did not answer the search with a list of CVEs.'))
        for answer, said in cases:
            with self.subTest(answer=answer):
                text, _, calls = _run(['search', 'widget'], answer, token=TOKEN)
                self.assertEqual(text, said)
                self.assertEqual(len(calls), 1)

    def test_a_row_whose_record_fails_shows_no_scores(self):
        answer = _pages(3)

        def failing(url, params):
            if url == f'{INSTANCE}/cve/CVE-2026-1001':
                return 500, {}
            if url == f'{INSTANCE}/cve/CVE-2026-1002':
                return 403, {}
            return answer(url, params)
        _, structured, _ = _run(['search', 'widget'], failing, token=TOKEN)
        rows = _records(structured)
        self.assertEqual([row['CVSS'] for row in rows], ['10.0 critical (3.1)', '-', '-'])
        self.assertEqual([row['KEV'] for row in rows], ['yes', '-', '-'])
        self.assertEqual([row['EPSS'] for row in rows], ['94.43%'] * 3)
        self.assertEqual(structured['responses'][0]['raw_markdown'], '_The scores of 2 of these CVEs were not read._')

    def test_an_id_that_is_not_a_cve_id_is_neither_linked_nor_asked(self):
        answer = _pages(2)

        def odd(url, params):
            if url == f'{INSTANCE}/cve':
                return 200, {'count': 2, 'next': None, 'results': [_item(0, cve_id='../organizations'), _item(1)]}
            return answer(url, params)
        _, structured, calls = _run(['search', 'widget'], odd, token=TOKEN)
        rows = _records(structured)
        self.assertEqual(rows[0]['CVE'], '../organizations')
        self.assertEqual(rows[0]['CVSS'], '-')
        self.assertEqual([call['url'] for call in calls][1:], [f'{INSTANCE}/cve/CVE-2026-1001', FIRST + '?cve=CVE-2026-1001'])
        self.assertEqual(structured['responses'][0]['raw_markdown'], '_The scores of 1 of these CVEs were not read._')

    def test_a_long_description_is_cut(self):
        answer = _pages(1)
        long = 'word ' * 100

        def wordy(url, params):
            if url == f'{INSTANCE}/cve':
                return 200, {'count': 1, 'next': None, 'results': [_item(0, description=long)]}
            return answer(url, params)
        _, structured, _ = _run(['search', 'widget'], wordy, token=TOKEN)
        description = _records(structured)[0]['Description']
        self.assertEqual(len(description), 200)
        self.assertTrue(description.endswith('word…'))

    def test_a_spreadsheet_runs_no_formula_from_the_answer(self):
        answer = _pages(12)

        def hostile(url, params):
            if url == f'{INSTANCE}/cve' and params['page'] == 2:
                return 200, {'count': 12, 'next': None, 'results': [
                    _item(10, cve_id='=cmd|calc', description='=HYPERLINK("http://example.com")'),
                    _item(11, description='-2+3', created_at='@SUM(A1)')]}
            return answer(url, params)
        _, structured, _ = _run(['search', 'widget'], hostile, token=TOKEN)
        rows = list(csv.reader(io.StringIO(structured['uploads'][0]['bytes'].decode())))
        self.assertEqual(rows[11][0], "'=cmd|calc")
        self.assertEqual(rows[11][3], "'=HYPERLINK(\"http://example.com\")")
        self.assertEqual((rows[12][1], rows[12][3]), ("'@SUM(A1)", "'-2+3"))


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
