"""metadefender shows MetaDefender's file, address and domain records as a card."""

import copy
import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
HASH = {'file_info': {'file_type_description': 'ASCII text', 'file_size': 68, 'sha256': SHA256},
        'scan_results': {'scan_all_result_a': 'Infected', 'total_detected_avs': 2, 'total_avs': 3,
                         'start_time': '2026-11-30T12:00:00Z',
                         'scan_details': {'ClamAV': {'threat_found': 'Eicar-Signature', 'scan_time': 4},
                                          'Bitdefender': {'threat_found': 'EICAR-Test-File (not a virus)', 'scan_time': 9},
                                          'K7': {'threat_found': '', 'scan_time': 2}}}}
IP = {'address': '192.0.2.1',
      'geo_info': {'country': {'code': 'NL', 'name': 'Netherlands'}, 'organization': 'Example Hosting B.V.', 'asn': 'AS64500'},
      'lookup_results': {'detected_by': 1, 'sources': [
          {'provider': 'webroot.com', 'assessment': 'malicious', 'update_time': '2026-11-29T00:00:00Z', 'category': 'Botnet'}]}}


def _run(value, payload, status=200, configured=True, settings=None):
    """process() with the API answering `payload`: (the structured result, its rendered text, the URLs asked)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.metadefender.command')
        if configured:
            harness._set_keys(command.settings)
        for name, setting in (settings or {}).items():
            setattr(command.settings, name, setting)
        wire.calls, wire.status, wire.payload = [], status, payload
        result = command.process('@metadefender', 'soc', 'alice', [value], [], None)
        text = '\n\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, [call['url'] for call in wire.calls]


def _tones(result):
    return [response.get('tone') for response in result['responses']]


class HashTests(unittest.TestCase):
    def test_the_card(self):
        result, text, urls = _run(SHA256, HASH)
        self.assertEqual(urls, [f'https://api.metadefender.com/v4/hash/{SHA256}'])
        self.assertTrue(text.startswith(f'**MetaDefender**\n\nMetaDefender hash record for `{SHA256}` (SHA256):'))
        for row in ('| **File Type** | `ASCII text` |', '| **Verdict** | `Infected` |', '| **Detection Ratio** | `2 / 3` |',
                    f'| **Report** | [MetaDefender hash report](https://metadefender.opswat.com/results/file/{SHA256}/hash/overview) |',
                    '#### Engine detections (2 of 2)', '| `ClamAV` | `Eicar-Signature` | `4` |'):
            self.assertIn(row, text)
        self.assertNotIn('K7', text)  # no detection
        self.assertEqual(_tones(result), ['danger', None])

    def test_the_colour_follows_the_verdict(self):
        for verdict, detected, tone in (('Infected', 2, 'danger'), ('Suspicious', 0, 'warning'), ('Unknown', 1, 'warning'),
                                        ('Unknown', '1', 'warning'), ('No Threat Detected', 0, None)):
            with self.subTest(verdict=verdict, detected=detected):
                answer = copy.deepcopy(HASH)
                answer['scan_results'].update(scan_all_result_a=verdict, total_detected_avs=detected)
                result, _, _ = _run(SHA256, answer)
                self.assertEqual(_tones(result)[0], tone)

    def test_engines_past_the_limit_are_counted(self):
        result, text, _ = _run(SHA256, HASH, settings={'MAX_ENGINES': 1})
        self.assertIn('#### Engine detections (1 of 2)', text)
        self.assertIn('_…1 more engine(s) not shown._', text)
        self.assertNotIn('Bitdefender', text)

    def test_the_report_links_the_hash_asked_for_when_the_api_sends_no_sha256(self):
        md5 = 'd41d8cd98f00b204e9800998ecf8427e'
        for sha256 in (None, 'x)[a](https://example.org', SHA256.upper()[:40]):
            with self.subTest(sha256=sha256):
                answer = copy.deepcopy(HASH)
                answer['file_info']['sha256'] = sha256
                _, text, _ = _run(md5, answer)
                self.assertIn(f'(https://metadefender.opswat.com/results/file/{md5}/hash/overview)', text)


class AddressAndDomainTests(unittest.TestCase):
    def test_the_card(self):
        result, text, urls = _run('192.0.2.1', IP)
        self.assertEqual(urls, ['https://api.metadefender.com/v4/ip/192.0.2.1'])
        for row in ('MetaDefender ip record for `192.0.2.1` (IP):', '| **Country** | :flag-nl: `Netherlands` |',
                    '| **Organisation** | `Example Hosting B.V.` |', '| **Detected By** | `1` |',
                    '| **Report** | [MetaDefender ip report](https://metadefender.opswat.com/threat-intelligence-feeds/ip/192.0.2.1) |',
                    '#### Detection sources (1 of 1)', '| `webroot.com` | `malicious` | `2026-11-29T00:00:00Z` | `Botnet` |'):
            self.assertIn(row, text)
        self.assertEqual(_tones(result), ['warning', None])

    def test_the_country_shows_though_the_address_is_text(self):
        # Before the port the country was read only when `address` was an object: it never showed.
        _, text, _ = _run('192.0.2.1', IP)
        self.assertIn('Netherlands', text)

    def test_a_country_without_a_usable_code_has_no_flag(self):
        for country, row in (({'name': 'Netherlands'}, '| **Country** | `Netherlands` |'),
                             ({'code': 'x`y', 'name': 'Netherlands'}, '| **Country** | `Netherlands` |'),
                             ('Netherlands', '| **Country** | `Netherlands` |')):
            with self.subTest(country=country):
                answer = copy.deepcopy(IP)
                answer['geo_info']['country'] = country
                _, text, _ = _run('192.0.2.1', answer)
                self.assertIn(row, text)

    def test_nothing_detected_is_not_coloured(self):
        answer = copy.deepcopy(IP)
        answer['lookup_results'] = {'detected_by': 0, 'sources': []}
        result, text, _ = _run('192.0.2.1', answer)
        self.assertEqual(_tones(result), [None])
        self.assertNotIn('Detection sources', text)

    def test_sources_past_the_limit_are_counted(self):
        answer = copy.deepcopy(IP)
        answer['lookup_results']['sources'] *= 3
        _, text, _ = _run('192.0.2.1', answer, settings={'MAX_SOURCES': 2})
        self.assertIn('#### Detection sources (2 of 3)', text)
        self.assertIn('_…1 more source(s) not shown._', text)

    def test_a_domain(self):
        _, text, urls = _run('hxxps://www.example[.]com/a?b=1', {'lookup_results': {'detected_by': 0}})
        self.assertEqual(urls, ['https://api.metadefender.com/v4/domain/www.example.com'])
        self.assertIn('MetaDefender domain record for `www.example.com` (domain):', text)


class RefusedTests(unittest.TestCase):
    def test_what_it_cannot_read_is_not_asked(self):
        # ipaddress takes an IPv6 zone of any text, a backtick too: it would end the code span the reply echoes it in.
        for value in ('fe80::1%eth0', 'fe80::1%`@all`', 'example.com\n/x', '192.0.2.0/24'):
            with self.subTest(value=value):
                _, text, urls = _run(value, IP)
                self.assertEqual(text, 'MetaDefender takes an IP address, a domain, a URL or a file hash (MD5, SHA1, SHA256).')
                self.assertEqual(urls, [])

    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (404, {}, 'MetaDefender: no record for `192.0.2.1` (IP).'),
                (429, {}, 'MetaDefender: rate-limited (HTTP 429). Free-tier quota may be exhausted.'),
                (500, {}, 'MetaDefender returned HTTP 500.'),
                (200, [], 'MetaDefender: unrecognised response shape for `192.0.2.1`.')):
            with self.subTest(status=status, payload=payload):
                _, text, _ = _run('192.0.2.1', payload, status)
                self.assertEqual(text, expected)

    def test_not_configured(self):
        _, text, urls = _run('192.0.2.1', IP, configured=False)
        self.assertTrue(text.startswith('MetaDefender is not configured.'))
        self.assertEqual(urls, [])


if __name__ == '__main__':
    unittest.main()
