"""Modules that take a subcommand also answer a bare indicator, so the AI analyst can use them."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


def _run(module, params):
    """process(params) with the network faked. Returns (reply text, URLs requested, declaration)."""
    with harness._isolated(REPO_ROOT) as wire:
        cmdutils = importlib.import_module('commands.cmdutils')
        command = importlib.import_module(f'commands.{module}.command')
        harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, {}, None
        out = command.process(f'@{module}', 'soc', 'alice', list(params), [], None)
        messages = (out.get('messages') or []) if isinstance(out, dict) else []
        text = '\n'.join(str(m.get('text', '')) for m in messages)
        return text, [call['url'] for call in wire.calls], cmdutils.declared(command.process)


class ApivoidTests(unittest.TestCase):
    def endpoint(self, params):
        _, urls, _ = _run('apivoid', params)
        return [url.split('?')[0].rstrip('/').split('/')[-3] for url in urls]

    def test_a_bare_indicator_gets_its_reputation(self):
        self.assertEqual(self.endpoint(['8.8.8.8']), ['iprep'])
        self.assertEqual(self.endpoint(['2001:4860:4860::8888']), ['iprep'])
        self.assertEqual(self.endpoint(['example.com']), ['domainbl'])
        self.assertEqual(self.endpoint(['https://example.com/a']), ['urlrep'])

    def test_a_bare_domain_never_runs_the_dns_lookup(self):
        self.assertNotIn('dnslookup', self.endpoint(['example.com']))

    def test_other_bare_words_are_still_an_unknown_subcommand(self):
        for word in ('d41d8cd98f00b204e9800998ecf8427e', '8.8.8.0/24', 'hello'):
            with self.subTest(word=word):
                text, urls, _ = _run('apivoid', [word])
                self.assertEqual(urls, [])
                self.assertIn('unknown subcommand', text)

    def test_subcommands_work_as_before(self):
        self.assertEqual(self.endpoint(['dnslookup', 'example.com']), ['dnslookup'])
        self.assertEqual(self.endpoint(['iprep', '8.8.8.8']), ['iprep'])
        text, urls, _ = _run('apivoid', ['iprep'])
        self.assertEqual(urls, [])
        self.assertIn('Usage', text)

    def test_offered_to_the_ai_without_narrowing_the_chat_command(self):
        _, _, declared = _run('apivoid', ['8.8.8.8'])
        self.assertEqual(declared, {'accepts': None, 'aitool': True,
                                    'ai_accepts': ['ip', 'ipv6', 'domain', 'url']})


class QualysTests(unittest.TestCase):
    def test_a_bare_ip_or_domain_is_searched(self):
        for value in ('8.8.8.8', 'example.com'):
            with self.subTest(value=value):
                _, urls, _ = _run('qualys', [value])
                self.assertEqual(len(urls), 2, 'one request for the token, one for the search')

    def test_other_bare_words_query_nothing(self):
        for word in ('d41d8cd98f00b204e9800998ecf8427e', 'https://example.com/a', '2001:4860:4860::8888', 'hello'):
            with self.subTest(word=word):
                self.assertEqual(_run('qualys', [word])[1], [])

    def test_query_types_work_as_before(self):
        self.assertEqual(len(_run('qualys', ['software', 'openssl'])[1]), 2)
        self.assertEqual(len(_run('qualys', ['ip', '8.8.8.8'])[1]), 2)

    def test_offered_to_the_ai_without_narrowing_the_chat_command(self):
        _, _, declared = _run('qualys', ['8.8.8.8'])
        self.assertEqual(declared, {'accepts': None, 'aitool': True, 'ai_accepts': ['ip', 'domain']})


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
