"""euvd shows a record as a card and a search as a table, reads a capped number of pages, and replies to every failure."""

import csv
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

API = 'https://euvdservices.enisa.europa.eu/api/'
# EUVD's record of CVE-2021-44228, recorded on 2026-12-16 (trimmed).
LOG4SHELL = {'id': 'EUVD-2021-34768', 'description': 'Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features do not protect.',
             'datePublished': 'Dec 10, 2021, 12:00:00 AM', 'dateUpdated': 'Oct 21, 2025, 11:25:23 PM', 'baseScore': 10.0,
             'baseScoreVersion': '3.1', 'baseScoreVector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
             'references': 'https://example.org/advisory/log4j\nnot a link\n',
             'aliases': 'GHSA-jfh8-c2jp-5v3q\nCVE-2021-44228\n', 'assigner': 'apache', 'epss': 100.0,
             'exploitedSince': 'Dec 10, 2021, 12:00:00 AM',
             'enisaIdProduct': [{'product': {'name': 'Apache Log4j2', 'vendor': {'name': 'Apache Software Foundation'}}, 'product_version': '2.0-beta9 <log4j-core*'},
                                {'product': {'name': 'n/a', 'vendor': {'name': 'n/a'}}, 'product_version': 'n/a'}]}


def _item(number, updated='Dec 1, 2026, 10:00:00 AM', **extra):
    return dict({'id': f'EUVD-2025-{number}', 'description': f'Item {number}.', 'datePublished': 'Jan 1, 2025, 12:00:00 AM',
                 'dateUpdated': updated, 'baseScore': 5.0, 'baseScoreVersion': '3.1', 'aliases': f'CVE-2025-{number}\n', 'epss': 0.5}, **extra)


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


def _run(params, status=200, payload=None):
    """process() with every request answered `payload`: (result, rendered text, the URLs asked)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.euvd.command')
        asked = []

        def get(url, **kwargs):
            asked.append(url)
            return _Answer(status, payload if payload is not None else {'items': [], 'total': 0})

        command.requests.get = get
        result = command.process('@euvd', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(message['text'] for message in to_legacy(result)['messages']), asked


class RecordTests(unittest.TestCase):
    def test_an_euvd_id(self):
        for value in ('EUVD-2021-34768', 'euvd-2021-34768', '2021-34768'):
            with self.subTest(value=value):
                _, text, asked = _run(['euvd', value], payload=LOG4SHELL)
                self.assertEqual(asked, [API + 'enisaid?id=EUVD-2021-34768'])
        for row in ('EUVD record `EUVD-2021-34768`:', '| **EUVD ID** | [EUVD-2021-34768](https://euvd.enisa.europa.eu/vulnerability/EUVD-2021-34768) |',
                    '| **Aliases** | `GHSA-jfh8-c2jp-5v3q, CVE-2021-44228` |', '| **CVSS** | `10.0 (CVSS 3.1)` |', '| **EPSS** | `100.0%` |',
                    '| **Exploited Since** | `Dec 10, 2021, 12:00:00 AM` |',
                    '| **Products** | `Apache Software Foundation Apache Log4j2 2.0-beta9 <log4j-core*` |',
                    '- **Link**: [https://example.org/advisory/log4j](https://example.org/advisory/log4j)',
                    '- **Link**: `not a link`'):
            self.assertIn(row, text)

    def test_an_euvd_id_is_checked(self):
        # On main, `2021-1046&x=1` went into the query string as it was.
        result, text, asked = _run(['euvd', '2021-1046&x=1'])
        self.assertEqual((text, asked), ('EUVD: `2021-1046&x=1` is not an EUVD ID, such as `EUVD-2021-34768`.', []))
        self.assertEqual(_run(['euvd', 'EUVD-2099-1'], 404, {'error': 'x'})[1], 'EUVD has no record of `EUVD-2099-1`.')
        self.assertEqual(_run(['euvd', 'EUVD-2099-1'], 500, {})[1], 'EUVD answered HTTP 500 to the lookup of `EUVD-2099-1`.')

    def test_a_bare_cve(self):
        result, text, asked = _run(['cve-2021-44228'], payload={'items': [LOG4SHELL, _item(1)], 'total': 2})
        self.assertEqual(asked, [API + 'search?text=CVE-2021-44228&size=100'])
        self.assertIn('EUVD record for `CVE-2021-44228`:', text)
        # A text search: only the records that have the CVE ID as an alias.
        self.assertNotIn('EUVD-2025-1', text)
        self.assertEqual(result['responses'][0]['tone'], 'danger')
        self.assertEqual(_run(['CVE-2021-44228'], payload={'items': [_item(1)], 'total': 1})[1], 'EUVD has no record of `CVE-2021-44228`.')

    def test_the_tone(self):
        for extra, tone in (({'baseScore': 4.0, 'exploitedSince': 'Jan 1, 2026, 12:00:00 AM'}, 'danger'), ({'baseScore': 9.0}, 'danger'),
                            ({'baseScore': 8.9}, 'warning'), ({'baseScore': 7.0}, 'warning'), ({'baseScore': 6.9}, None), ({'baseScore': None}, None)):
            with self.subTest(extra=extra):
                result = _run(['euvd', 'EUVD-2025-1'], payload=_item(1, **extra))[0]
                self.assertEqual(result['responses'][0].get('tone'), tone)


class SearchTests(unittest.TestCase):
    def test_one_page_one_request(self):
        # On main a search always asked a second, empty page.
        result, text, asked = _run(['search', 'log4j'], payload={'items': [LOG4SHELL, _item(7, baseScore=None)], 'total': 2})
        self.assertEqual(asked, [API + 'search?text=log4j&size=100'])
        self.assertIn('EUVD results for `log4j`: 2 found.', text)
        # On main a missing score was `None`.
        self.assertIn('| [EUVD-2025-7](https://euvd.enisa.europa.eu/vulnerability/EUVD-2025-7) | `CVE-2025-7` | `-` | `0.5%` |', text)
        self.assertNotIn('uploads', result)
        # A page shorter than 100 is the last, also without a total.
        result, text, asked = _run(['search', 'x'], payload={'items': [_item(1)]})
        self.assertEqual((len(asked), text.split('\n')[2]), (1, 'EUVD results for `x`: 1 found.'))

    def test_the_text_and_the_rating_are_sent_as_asked(self):
        for words, query in (
                (['a&fromScore=10'], 'text=a%26fromScore%3D10&size=100'),
                (['apache', 'log4j', 'cvss:high'], 'text=apache%20log4j&size=100&fromScore=7.0'),
                # On main each rating asked from the next one's lowest score: high from 9.0, critical from 10.
                (['log4j', 'cvss:critical'], 'text=log4j&size=100&fromScore=9.0'),
                (['log4j', 'CVSS:Low'], 'text=log4j&size=100&fromScore=0.1')):
            with self.subTest(words=words):
                self.assertEqual(_run(['search'] + words)[2], [API + 'search?' + query])
        self.assertEqual(_run(['search', 'log4j', 'cvss:severe'])[1:], ('EUVD: `cvss:` takes `low`, `medium`, `high` or `critical`.', []))

    def test_at_most_five_pages(self):
        # On main a search for `linux` (30835 results) made 310 requests.
        page = {'items': [_item(n) for n in range(100)], 'total': 30835}
        result, text, asked = _run(['search', 'linux'], payload=page)
        self.assertEqual(asked, [API + 'search?text=linux&size=100'] + [API + f'search?text=linux&size=100&page={n}' for n in range(1, 5)])
        self.assertIn('EUVD results for `linux`: 30835 found.', text)
        self.assertIn('_EUVD has 30835; the first 500 were read. Narrow the search to see the rest._', text)
        self.assertIn('_The 10 most recently updated are shown; all 500 read are in the attached CSV._', text)

    def test_most_recently_updated_then_by_number(self):
        # On main the IDs were sorted as text: EUVD-2025-9999 before EUVD-2025-10001 and -10000.
        # A date compared as a date: as text, `Jan 2, 2027` comes before `Dec 1, 2026`.
        items = [_item(9999), _item(10000), _item(10001), _item(5, updated='Jan 2, 2027, 9:00:00 AM')]
        result = _run(['search', 'x'], payload={'items': items, 'total': 4})[0]
        shown = [record['fields'][0]['value'].split(']')[0][1:] for record in result['responses'][0]['records']]
        self.assertEqual(shown, ['EUVD-2025-5', 'EUVD-2025-10001', 'EUVD-2025-10000', 'EUVD-2025-9999'])

    def test_the_csv(self):
        items = [_item(n) for n in range(11)] + [_item(99, description='=cmd|calc', aliases='CVE-2025-99\n')]
        result = _run(['search', 'x'], payload={'items': items, 'total': 12})[0]
        rows = list(csv.reader(io.StringIO(result['uploads'][0]['bytes'].decode())))
        self.assertEqual(rows[0], ['EUVD ID', 'Aliases', 'CVSS', 'EPSS', 'Published', 'Updated', 'Description'])
        self.assertEqual(len(rows), 13)
        row = next(row for row in rows if 'EUVD-2025-99' in row[0])
        self.assertEqual(row[0], '=HYPERLINK("https://euvd.enisa.europa.eu/vulnerability/EUVD-2025-99";"EUVD-2025-99")')
        self.assertEqual(row[6], "'=cmd|calc")

    def test_the_search_text_stays_data(self):
        text = _run(['search', 'a`b', '@here'], payload={'items': [_item(1)], 'total': 1})[1]
        self.assertIn('EUVD results for `ab @here`: 1 found.', text)


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for status, payload, expected in (
                (500, ValueError('x'), 'EUVD answered HTTP 500 to the search for `log4j`.'),
                (200, {'error': 'x'}, 'EUVD sent no list of results for the search for `log4j`.'),
                (200, {'items': [], 'total': 0}, 'EUVD found nothing for `log4j`.')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run(['search', 'log4j'], status, payload)[1], expected)

    def test_what_to_ask(self):
        for params, expected in (([], 'EUVD: you need to specify one of `euvd`, `search`!'),
                                 (['search'], 'EUVD: you need to specify something to look up!'),
                                 (['search', 'cvss:high'], 'EUVD: you need to specify something to look up!')):
            with self.subTest(params=params):
                self.assertEqual(_run(params)[1:], (expected, []))


if __name__ == '__main__':
    unittest.main()
