"""hackertarget answers a bare indicator, so the AI analyst can use it."""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from commands import cmdutils  # noqa: E402


class FakeResponse(object):
    def __init__(self, text, status_code=200):
        self.text = text
        self.status_code = status_code


def _run(params, text='A : 192.0.2.1', status_code=200):
    """Run process() with the API answering `text`. Returns (result, requests made)."""
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')
    fake.RequestException = Exception

    def get(url, params=None, headers=None, allow_redirects=None, timeout=None):
        sent.append((url, params))
        return FakeResponse(text, status_code)
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.hackertarget.command', None)
    try:
        command = importlib.import_module('commands.hackertarget.command')
        return command.process('@hackertarget', 'soc', 'alice', params, [], None), sent, command
    finally:
        sys.modules.pop('commands.hackertarget.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


class BareIndicatorTests(unittest.TestCase):
    def test_a_bare_domain_gets_its_dns_records(self):
        result, sent, _ = _run(['Example.COM'])
        self.assertEqual(sent, [('https://api.hackertarget.com/dnslookup/', {'q': 'example.com'})])
        self.assertIn('A : 192.0.2.1', result['messages'][0]['text'])

    def test_a_defanged_domain_is_accepted(self):
        _, sent, _ = _run(['example[.]com'])
        self.assertEqual(sent, [('https://api.hackertarget.com/dnslookup/', {'q': 'example.com'})])

    def test_a_bare_ip_gets_its_as(self):
        _, sent, _ = _run(['1.1.1.1'])
        self.assertEqual(sent, [('https://api.hackertarget.com/aslookup/', {'q': '1.1.1.1'})])

    def test_other_indicator_types_query_nothing(self):
        for value in ('d41d8cd98f00b204e9800998ecf8427e', 'https://example.com/x', '2001:db8::1', 'hello'):
            with self.subTest(value=value):
                result, sent, _ = _run([value])
                self.assertEqual((result, sent), ({'messages': []}, []))

    def test_a_bare_indicator_never_runs_mtr(self):
        _, _, command = _run(['example.com'])
        self.assertNotIn('mtr', command.BARE_INDICATOR_SUBCOMMANDS.values())


class SubcommandTests(unittest.TestCase):
    def test_subcommands_work_as_before(self):
        _, sent, _ = _run(['subdomains', 'example.com'])
        self.assertEqual(sent, [('https://api.hackertarget.com/hostsearch/', {'q': 'example.com'})])
        _, sent, _ = _run(['mtr', 'example.com'])
        self.assertEqual(sent, [('https://api.hackertarget.com/mtr/', {'q': 'example.com'})])

    def test_a_subcommand_without_a_target_gets_usage(self):
        result, sent, _ = _run(['dns'])
        self.assertEqual(sent, [])
        self.assertIn('Usage', result['messages'][0]['text'])

    def test_an_address_with_a_zone_is_no_target(self):
        # ipaddress keeps any text after the %: it would be sent, and echoed in a code span.
        for sub in ('asn', 'rdns', 'geoip', 'mtr'):
            for target in ('fe80::1%eth0', 'fe80::1%`@all[p](https:evil.example)y'):
                with self.subTest(sub=sub, target=target):
                    result, sent, _ = _run([sub, target])
                    self.assertEqual(sent, [])
                    self.assertIn('is not a valid target', result['messages'][0]['text'])

    def test_an_address_without_a_zone_is_still_sent(self):
        _, sent, _ = _run(['asn', '2001:db8::1'])
        self.assertEqual(sent, [('https://api.hackertarget.com/aslookup/', {'q': '2001:db8::1'})])


class DeclarationTests(unittest.TestCase):
    def test_offered_to_the_ai_for_domains_and_ips_only(self):
        _, _, command = _run(['example.com'])
        self.assertEqual(cmdutils.declared(command.process),
                         {'accepts': None, 'aitool': True, 'ai_accepts': ['domain', 'ip'], 'window': False})

    def test_dispatch_is_not_narrowed(self):
        # `@hackertarget dns example.com`: dispatch classifies the first word,
        # `dns`, which is no indicator. Declaring handles() would drop the command.
        _, _, command = _run(['example.com'])
        self.assertIsNone(getattr(command.process, 'accepts', None))


if __name__ == '__main__':
    unittest.main()
