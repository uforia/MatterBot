"""Modules that take a subcommand also answer a bare indicator, so the AI analyst can use them."""

import importlib
import json
import sys
import unittest
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


def _run(module, params):
    """process(params) with the network faked. Returns (reply text, URLs requested with their parameters, declaration)."""
    with harness._isolated(REPO_ROOT) as wire:
        cmdutils = importlib.import_module('commands.cmdutils')
        command = importlib.import_module(f'commands.{module}.command')
        harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, {}, None
        out = command.process(f'@{module}', 'soc', 'alice', list(params), [], None)
        messages = (out.get('messages') or []) if isinstance(out, dict) else []
        text = '\n'.join(str(m.get('text', '')) for m in messages)
        return text, [_sent(call) for call in wire.calls], cmdutils.declared(command.process)


def _sent(call):
    """The URL as `requests` sends it: the parameters a module passes as `params` encoded after a `?`."""
    params = json.loads(call['params'])
    return call['url'] + ('?' + urllib.parse.urlencode(params) if params else '')


class ApivoidTests(unittest.TestCase):
    def endpoint(self, params):
        _, urls, _ = _run('apivoid', params)
        return [url.split('?')[0].rstrip('/').split('/')[-1] for url in urls]

    def test_a_bare_indicator_gets_its_reputation(self):
        self.assertEqual(self.endpoint(['8.8.8.8']), ['ip-reputation'])
        self.assertEqual(self.endpoint(['2001:4860:4860::8888']), ['ip-reputation'])
        self.assertEqual(self.endpoint(['example.com']), ['domain-reputation'])
        self.assertEqual(self.endpoint(['https://example.com/a']), ['url-reputation'])

    def test_a_bare_domain_never_runs_the_dns_lookup(self):
        self.assertNotIn('dns-lookup', self.endpoint(['example.com']))

    def test_other_bare_words_are_still_an_unknown_subcommand(self):
        for word in ('d41d8cd98f00b204e9800998ecf8427e', '8.8.8.0/24', 'hello'):
            with self.subTest(word=word):
                text, urls, _ = _run('apivoid', [word])
                self.assertEqual(urls, [])
                self.assertIn('unknown subcommand', text)

    def test_subcommands_work_as_before(self):
        self.assertEqual(self.endpoint(['dnslookup', 'example.com']), ['dns-lookup'])
        self.assertEqual(self.endpoint(['iprep', '8.8.8.8']), ['ip-reputation'])
        text, urls, _ = _run('apivoid', ['iprep'])
        self.assertEqual(urls, [])
        self.assertIn('Usage', text)

    def test_offered_to_the_ai_without_narrowing_the_chat_command(self):
        _, _, declared = _run('apivoid', ['8.8.8.8'])
        self.assertEqual(declared, {'accepts': None, 'aitool': True,
                                    'ai_accepts': ['ip', 'ipv6', 'domain', 'url'], 'window': False})


class QualysTests(unittest.TestCase):
    def test_a_bare_ip_is_searched(self):
        _, urls, _ = _run('qualys', ['8.8.8.8'])
        self.assertEqual(len(urls), 2, 'one request for the token, one for the search')

    def test_a_bare_domain_gets_the_domain_search_which_asks_nothing(self):
        text, urls, _ = _run('qualys', ['example.com'])
        self.assertEqual(urls, [])
        self.assertIn('domain search is not implemented', text)

    def test_other_bare_words_query_nothing(self):
        for word in ('d41d8cd98f00b204e9800998ecf8427e', 'https://example.com/a', '2001:4860:4860::8888', 'hello'):
            with self.subTest(word=word):
                self.assertEqual(_run('qualys', [word])[1], [])

    def test_query_types_work_as_before(self):
        self.assertEqual(len(_run('qualys', ['software', 'openssl'])[1]), 2)
        self.assertEqual(len(_run('qualys', ['ip', '8.8.8.8'])[1]), 2)

    def test_offered_to_the_ai_without_narrowing_the_chat_command(self):
        _, _, declared = _run('qualys', ['8.8.8.8'])
        self.assertEqual(declared, {'accepts': None, 'aitool': True, 'ai_accepts': ['ip', 'domain'], 'window': False})


class CveAndAsnTests(unittest.TestCase):
    def test_a_bare_cve_is_looked_up(self):
        for module, ending, types in (('vulncheck', '/index/vulncheck-nvd2?cve=CVE-2021-44228', ['cve', 'ip', 'domain']),
                                      ('opencve', '/cve/CVE-2021-44228', ['cve'])):
            with self.subTest(module=module):
                _, urls, declared = _run(module, ['CVE-2021-44228'])
                self.assertTrue(urls and urls[0].endswith(ending), urls)
                self.assertEqual(declared['ai_accepts'], types)
        _, urls, declared = _run('euvd', ['CVE-2021-44228'])
        self.assertIn('search?text=CVE-2021-44228', urls[0])
        self.assertEqual(declared['ai_accepts'], ['cve'])

    def test_vulncheck_looks_up_a_bare_ipv4_address_or_domain_in_its_c2_index(self):
        for word, ending in (('198.51.100.7', '/index/vulncheck-c2?ip=198.51.100.7'),
                             ('c2.example.com', '/index/vulncheck-c2?hostname=c2.example.com')):
            with self.subTest(word=word):
                urls = _run('vulncheck', [word])[1]
                self.assertTrue(urls and urls[0].endswith(ending), urls)

    def test_query_types_work_as_before(self):
        self.assertTrue(_run('opencve', ['cve', 'CVE-2021-44228'])[1][0].endswith('/cve/CVE-2021-44228'))
        self.assertIn('/cve?search=log4j', _run('opencve', ['search', 'log4j'])[1][0])
        self.assertIn('search?text=log4j', _run('euvd', ['search', 'log4j'])[1][0])
        for module, usage in (('opencve', 'OpenCVE: give a CVE ID'), ('euvd', 'you need to specify one of')):
            text, urls, _ = _run(module, ['log4j'])
            self.assertEqual(urls, [], module)
            self.assertIn(usage, text)

    def test_an_as_number_is_looked_up_with_or_without_its_prefix(self):
        for value in ('AS15169', '15169'):
            with self.subTest(value=value):
                self.assertTrue(_run('asnwhois', [value])[1][0].endswith('15169'))
                self.assertTrue(_run('peeringdb', [value])[1])
        for module in ('asnwhois', 'peeringdb'):
            self.assertEqual(_run(module, ['AS15169'])[2]['ai_accepts'], ['asn'])
            self.assertEqual(_run(module, ['example.com'])[1], [], module)
class HaveibeenpwnedTests(unittest.TestCase):
    def test_a_single_word_gets_usage_instead_of_a_crash(self):
        for params in (['example.com'], ['email'], ['breach']):
            with self.subTest(params=params):
                text, urls, _ = _run('haveibeenpwned', params)
                self.assertEqual(urls, [])
                self.assertIn('search type and a value', text)

    def test_a_search_type_with_a_value_is_looked_up(self):
        _, urls, _ = _run('haveibeenpwned', ['breach', 'Adobe'])
        self.assertTrue(urls[0].endswith('/breach/Adobe'), urls)


class AlreadyRoutedTests(unittest.TestCase):
    """These chose a query type for a bare indicator before they were marked."""

    def test_they_send_a_request_for_each_type_they_declare(self):
        samples = harness.SAMPLES
        for module in ('shodan', 'censys', 'greynoise', 'reversinglabs'):
            _, _, declared = _run(module, [samples['ip']])
            self.assertTrue(declared['aitool'], module)
            for itype in declared['ai_accepts']:
                with self.subTest(module=module, itype=itype):
                    self.assertTrue(_run(module, [samples[itype]])[1])


if __name__ == '__main__':
    unittest.main()
