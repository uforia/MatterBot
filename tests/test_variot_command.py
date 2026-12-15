"""variot shows a VARIoT vulnerability, exploit or search as a card, and asks nothing about values it cannot hold."""

import copy
import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# VARIoT's answer for VAR-202404-0001 on 2026-12-15, without a key.
VULN = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'variot.json').read_text())['answer']
EXPLOIT = {'title': {'data': 'Example Router Buffer Overflow'}, 'type': {'data': 'overflow'},
           'description': {'data': 'A crafted request crashes the web server.'},
           'tags': {'data': [{'tag': 'web'}, {'tag': 'exploit'}, {'tag': 'web'}]},
           'exploit_hash': {'data': {'local': {'md5': 'd41d8cd98f00b204e9800998ecf8427e', 'sha-1': '', 'sha-256': None}}},
           'sources': {'data': [{'db': 'PACKET.STORM`](x)', 'url': 'https://example.com/files/1/'},
                                {'db': 'EDB', 'url': 'not a link'}]},
           'sources_release_date': {'data': [{'date': '2024-03-11T14:50:22'}]},
           'last_update_date': '2024-03-21T15:36:29.805000Z', 'exploit': {'data': 'print("exploit")'}}


def _page(rows, pages=1):
    """A VARIoT search page laid out as on 2026-12-15, with made-up rows."""
    items = ''.join(
        f'<div class="accordion-item"><table class="table"><tbody><tr><td><a href="/vuln/{var}/">{var}</a></td>'
        f'<td> {cve} </td><td> {title} </td><td> CVSS V2: 9.0<br> CVSS V3: 8.8<br> Severity: <span>HIGH</span><br></td>'
        f'<td><h5 class="accordion-header"><button></button></h5></td></tr></tbody></table>'
        f'<div class="accordion-collapse"><div class="accordion-body"> Not a cell. </div></div></div>'
        for var, cve, title in rows)
    return (f'<html><body><form><input name="free_text" value="x"></form><div class="accordion">{items}</div>'
            f'<ul><li><a class="page-link" href="?page=1">Page 1 of {pages}</a></li></ul></body></html>')


ROWS = [('VAR-202404-0001', 'CVE-2024-25574', 'Example SQL injection'),
        ('VAR-202404-0002', 'CVE-2024-0001\n CVE-2024-0002', 'Example `cross-site` | scripting')]


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, (Exception, str)):
            raise ValueError('not JSON')
        return copy.deepcopy(self._payload)

    @property
    def text(self):
        return self._payload if isinstance(self._payload, str) else json.dumps(self._payload)


def _run(params, payload=VULN, status=200, settings=None):
    """process() with VARIoT answering `payload`: (the result, its text, the requests made as (url, params))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.variot.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, params=None, **kwargs):
            asked.append((url, params))
            return _Answer(status, payload)

        command.requests.get = get
        result = command.process('@variot', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class VulnerabilityTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        result, text, asked = _run(['VAR-202404-0001'])
        self.assertEqual(asked, [('https://www.variotdbs.pl/api/vuln/VAR-202404-0001/', None)])
        self.assertTrue(text.startswith('**VARIoT**\n\nVARIoT vulnerability `VAR-202404-0001`:'))
        rows = _rows(text)
        self.assertEqual(rows[:2], ['| **Title** | `Delta Electronics, INC. of DIAEnergie In SQL Injection vulnerability` |',
                                    '| **CVE** | `CVE-2024-25574` |'])
        self.assertTrue(rows[2].startswith('| **Description** | `SQL injection vulnerability exists in GetDIAE_usListParameters.'))
        self.assertEqual(rows[3:], [
            '| **CVSS v3** | `8.8 (HIGH)` |',
            '| **CVSS v2** | `9.0 (HIGH)` |',
            '| **Weakness** | `CWE-89` |',
            '| **IoT** | `Yes` |',
            '| **Released** | `January 21, 2025 at 00:00:00 UTC` |',
            '| **Last Updated** | `March 01, 2025 at 22:48:52 UTC` |',
            '| ***Links*** |  |',
            '| **References** | [www.cisa.gov](https://www.cisa.gov/news-events/ics-advisories/icsa-24-074-12), '
            '[jvn.jp](https://jvn.jp/vu/jvnvu97802107/), [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/cve-2024-25574) |',
        ])
        self.assertEqual(result['responses'][0]['tone'], 'warning')

    def test_the_colour_follows_the_cvss_v3_rating(self):
        for severity, tone in (('CRITICAL', 'danger'), ('HIGH', 'warning'), ('MEDIUM', None), ('LOW', None)):
            with self.subTest(severity=severity):
                answer = copy.deepcopy(VULN)
                for entry in answer['cvss']['data'][0]['cvssV3']:
                    entry['baseSeverity'] = severity
                self.assertEqual(_run(['VAR-202404-0001'], answer)[0]['responses'][0].get('tone'), tone)

    def test_without_cvss_scores(self):
        # The scores were read only when there were some, and used either way: the lookup failed.
        answer = dict(VULN, cvss={'data': []})
        result, text, _ = _run(['VAR-202404-0001'], answer)
        self.assertNotIn('CVSS', text)
        self.assertNotIn('tone', result['responses'][0])

    def test_a_date_in_another_layout_is_shown_as_it_came(self):
        # It failed the lookup.
        _, text, _ = _run(['VAR-202404-0001'], dict(VULN, last_update_date='15 Dec 2026'))
        self.assertIn('| **Last Updated** | `15 Dec 2026` |', text)

    def test_an_id_on_its_own_or_after_vuln(self):
        # On its own it answered "You must specify a VARIoT Vulnerability ID!".
        for params in (['VAR-202404-0001'], ['var-202404-0001'], ['vuln', 'VAR-202404-0001'], ['VULN', 'var-202404-0001']):
            with self.subTest(params=params):
                self.assertEqual(_run(params)[2], [('https://www.variotdbs.pl/api/vuln/VAR-202404-0001/', None)])


class ExploitTests(unittest.TestCase):
    def test_the_card_and_the_code(self):
        result, text, asked = _run(['VAR-E-202403-0059'], EXPLOIT)
        self.assertEqual(asked, [('https://www.variotdbs.pl/api/exploit/VAR-E-202403-0059/', None)])
        self.assertTrue(text.startswith('**VARIoT**\n\nVARIoT exploit `VAR-E-202403-0059`, its code attached:'))
        self.assertEqual(_rows(text), [
            '| **Title** | `Example Router Buffer Overflow` |',
            '| **Type** | `overflow` |',
            '| **Description** | `A crafted request crashes the web server.` |',
            '| **Tags** | `exploit, web` |',
            '| **Released** | `March 11, 2024 at 14:50:22 UTC` |',
            '| **Last Updated** | `March 21, 2024 at 15:36:29 UTC` |',
            '| ***Exploit File*** |  |',
            '| **MD5** | `d41d8cd98f00b204e9800998ecf8427e` |',
            '| ***Links*** |  |',
            '| **Sources** | [PACKETSTORMx](https://example.com/files/1/) |',  # the name's letters only; no link for "not a link"
        ])
        self.assertEqual(result['uploads'], [{'filename': 'VAR-E-202403-0059_exploit_code', 'bytes': 'print("exploit")'}])

    def test_without_code_nothing_is_attached(self):
        result, text, _ = _run(['exploit', 'VAR-E-202403-0059'], dict(EXPLOIT, exploit={'data': ''}))
        self.assertNotIn('uploads', result)
        self.assertIn('VARIoT exploit `VAR-E-202403-0059`:', text)


class SearchTests(unittest.TestCase):
    def test_a_cve_is_searched_as_a_cve(self):
        # It went into the free text, which holds titles and descriptions: a CVE was never found.
        result, text, asked = _run(['cve-2024-25574'], _page(ROWS[:1]))
        self.assertEqual(asked, [('https://www.variotdbs.pl/vulns/', {'cve': 'CVE-2024-25574'})])
        self.assertEqual([line for line in text.split('\n') if line.startswith('| ')], [
            '| VAR ID | CVE | Title | CVSS |',
            '| :- | :- | :- | :- |',
            '| [VAR-202404-0001](https://www.variotdbs.pl/vuln/VAR-202404-0001/) | `CVE-2024-25574` | '
            '`Example SQL injection` | `CVSS V2: 9.0 CVSS V3: 8.8 Severity: HIGH` |'])
        self.assertIn('VARIoT search for `CVE-2024-25574` as a CVE, 1 result:', text)

    def test_text_is_searched_in_titles_and_descriptions(self):
        # The words were joined into the URL with %20, so an & in them added a parameter.
        _, text, asked = _run(['search', 'a&b', 'router'], _page(ROWS))
        self.assertEqual(asked, [('https://www.variotdbs.pl/vulns/', {'free_text': 'a&b router'})])
        self.assertIn('VARIoT search for `a&b router` in titles and descriptions, 2 results:', text)
        self.assertIn('| `CVE-2024-0001, CVE-2024-0002` | `Example cross-site ¦ scripting` |', text)
        self.assertNotIn('Not a cell', text)

    def test_more_results_than_shown(self):
        for rows, pages, settings in ((ROWS, 1, {'LIMIT': 1}), (ROWS, 3, {})):
            with self.subTest(pages=pages, settings=settings):
                result, text, _ = _run(['router'], _page(rows, pages), settings=settings)
                self.assertIn('in titles and descriptions, the first', text)
                self.assertEqual(result['responses'][0]['raw_markdown'],
                                 '_More results on [VARIoT](https://www.variotdbs.pl/vulns/?free_text=router)._')

    def test_nothing_found(self):
        for params, expected in ((['router'], 'VARIoT: nothing found for `router` in titles and descriptions.'),
                                 (['CVE-2024-25574'], 'VARIoT: nothing found for `CVE-2024-25574` as a CVE.'),
                                 (['search', 'a`b'], 'VARIoT: nothing found for `ab` in titles and descriptions.')):
            with self.subTest(params=params):
                self.assertEqual(_run(params, _page([]))[1], expected)

    def test_values_variot_cannot_hold_are_not_asked(self):
        # `@ioc` sends every value here, and each one became a search: an address, a hash, a URL.
        for value in ('192.0.2.1', '2001:db8::1', 'example.com', 'https://example.com/a', 'd41d8cd98f00b204e9800998ecf8427e', 'AS15169'):
            with self.subTest(value=value):
                self.assertEqual(_run([value], _page(ROWS))[0], {'messages': []})
        self.assertEqual(_run(['search', 'example.com'], _page(ROWS))[2][0][1], {'free_text': 'example.com'})


class RefusedTests(unittest.TestCase):
    def test_what_is_not_an_id_is_not_asked(self):
        # The ID went into the URL's path as given: `vuln ../x` asked for another path.
        for params, expected in (
                (['vuln', '../x'], '`../x` is not a VARIoT vulnerability ID, such as `VAR-202404-0001`.'),
                (['vuln', 'VAR-E-202403-0059'], '`VAR-E-202403-0059` is not a VARIoT vulnerability ID, such as `VAR-202404-0001`.'),
                (['exploit', 'VAR-202404-0001'], '`VAR-202404-0001` is not a VARIoT exploit ID, such as `VAR-E-202403-0059`.'),
                (['exploit', 'a`b'], '`ab` is not a VARIoT exploit ID, such as `VAR-E-202403-0059`.'),
                (['vuln'], 'Give a VARIoT vulnerability ID, such as `VAR-202404-0001`.'),
                (['search'], 'Give `@variot search` something to search for.')):
            with self.subTest(params=params):
                _, text, asked = _run(params)
                self.assertEqual((text, asked), (expected, []))

    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (404, {'detail': 'Not found.', 'status_code': 404}, 'VARIoT has no vulnerability `VAR-202404-0001`.'),
                (429, {}, 'VARIoT: rate-limited (HTTP 429).'),
                (500, {}, 'VARIoT answered HTTP 500 to `VAR-202404-0001`.'),
                (200, 'not JSON', 'VARIoT sent no record for `VAR-202404-0001`.'),
                (200, [], 'VARIoT sent no record for `VAR-202404-0001`.'),
                (200, {}, 'VARIoT sent no record for `VAR-202404-0001`.')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run(['VAR-202404-0001'], payload, status)[1], expected)
        self.assertEqual(_run(['exploit', 'VAR-E-202403-0059'], {}, 404)[1], 'VARIoT has no exploit `VAR-E-202403-0059`.')
        self.assertEqual(_run(['router'], '', 503)[1], 'VARIoT answered HTTP 503 to the search for `router`.')


if __name__ == '__main__':
    unittest.main()
