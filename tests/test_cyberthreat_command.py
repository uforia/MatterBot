"""cyberthreat shows what cyberthreat.nl's Hosting Intelligence knows about an address, a domain or an actor, as a card.

The recorded answers hold no indicator: the address, domain and host name in them are
<REDACTED>, and their queries are values reserved for documentation. The module needs
tldextract (requirements.txt) for a name's registered domain.
"""

import importlib
import importlib.util
import json
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

ADDRESS = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'cyberthreat.json').read_text())
DOMAIN = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'cyberthreat' / 'domain.json').read_text())
FILTERS = 'type=Bad&type=Bulletproof&type=Fastflux&type=Botnet&credibility=6'
API = 'https://cyberthreat.nl/api/v2/'
# The recorded answers fail R0 without it too (tests/test_command_output_safety.py), which says why.
NEEDS_TLDEXTRACT = unittest.skipUnless(importlib.util.find_spec('tldextract'), 'needs tldextract (requirements.txt)')


def _run(value, payload, status=200, actors=None, key='k-123'):
    """process() with the API answering `payload`: (the result, the rendered message or None, the requests made).

    `actors` is the actor list the module already has; None leaves it to fetch the list.
    """
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.cyberthreat.command')
        command.settings.APIURL['cyberthreat']['apikey'] = key
        command._actorlist = {} if actors is None else actors
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@ct', 'soc', 'alice', [value], [], None)
        messages = to_legacy(result)['messages'] if result else []
        return result, (messages[0] if messages else None), wire.calls


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| **')]


def _hit(domain='example.com', fqdn='example.com', actor='bulletproofhost', kind='Fastflux', credibility=3,
         last_seen='2026-11-30T12:00:00.000000Z'):
    return {'domain': domain, 'fqdn': fqdn, 'actor': actor, 'type': kind, 'credibility': credibility, 'last_seen': last_seen}


@NEEDS_TLDEXTRACT
class RecordedTests(unittest.TestCase):
    def test_the_recorded_address(self):
        _, message, calls = _run(ADDRESS['query'], ADDRESS['answer'])
        self.assertEqual([call['url'] for call in calls], [f'{API}addresses/192.0.2.1?{FILTERS}'])
        self.assertTrue(message['text'].startswith('**cyberthreat.nl**\n\ncyberthreat.nl *Hosting Intelligence* for `192.0.2.1`:'))
        self.assertEqual(_rows(message), ['| **Actor** | `abushost` |', '| **Network** | `Fastflux` |',
                                          '| **Credibility** | `4 · Doubtful` |', '| **Last Seen** | `2026-12-15` |'])
        (attachment,) = message['card']['attachments']
        self.assertEqual(attachment['color'], '#E8A317')
        self.assertEqual([field['title'] for field in attachment['fields']], ['Actor', 'Network', 'Credibility', 'Last Seen'])

    def test_the_recorded_domain(self):
        _, message, calls = _run(DOMAIN['query'], DOMAIN['answer'])
        self.assertEqual([call['url'] for call in calls], [f'{API}domains?domain=example.com&{FILTERS}'])
        self.assertTrue(message['text'].startswith('**cyberthreat.nl**\n\ncyberthreat.nl *Hosting Intelligence* for `example.com`:'))
        self.assertEqual(_rows(message), ['| **Domain** | `<REDACTED>` |', '| **Actor** | `abushost` |',
                                          '| **Network** | `Fastflux` |', '| **Credibility** | `3 · Possible` |',
                                          '| **Last Seen** | `2026-12-15` |'])

    def test_where_tldextract_is_installed_its_recorded_answers_are_not_skipped(self):
        # CI installs it: there, a module that cannot load must fail R0, not be skipped.
        self.assertIsNone(harness.missing_preloaded("ModuleNotFoundError: No module named 'tldextract'"))

    def test_the_recordings_hold_no_indicator(self):
        for recording, keys in ((ADDRESS, ('address',)), (DOMAIN, ('domain', 'fqdn'))):
            hits = recording['answer'] if isinstance(recording['answer'], list) else recording['answer']['results']
            for hit in hits:
                self.assertEqual({hit[key] for key in keys}, {'<REDACTED>'})
        self.assertEqual((ADDRESS['query'], DOMAIN['query']), ('192.0.2.1', 'www.example.com'))


@NEEDS_TLDEXTRACT
class DomainTests(unittest.TestCase):
    def test_several_hits_on_one_domain(self):
        answer = {'results': [
            _hit(credibility=3, last_seen='2026-11-01T00:00:00.000000Z'),
            _hit(fqdn='www.example.com', credibility=2, last_seen='2026-11-30T00:00:00.000000Z'),
            _hit(fqdn='mail.example.com', actor='abushost', kind='Bulletproof', credibility=4,
                 last_seen='2026-10-01T00:00:00.000000Z'),
        ]}
        _, message, _ = _run('example.com', answer)
        self.assertEqual(_rows(message), [
            '| **Domain** | `example.com` |',
            '| **Actor** | `abushost, bulletproofhost` |',
            '| **Network** | `Bulletproof, Fastflux` |',
            '| **Credibility** | `2 · Probable` |',
            '| **Last Seen** | `2026-11-30` |',
            '| **Subdomains** | `mail.example.com, www.example.com` |',
        ])

    def test_the_registered_domain_is_looked_up(self):
        for value, domain in (('https://www.example.co.uk/a', 'example.co.uk'), ('hxxp://www[.]example[.]com', 'example.com'),
                              ('mysite.blogspot.com', 'mysite.blogspot.com'), ('WWW.EXAMPLE.ORG', 'example.org'),
                              ('www.bücher.example.com', 'example.com'), ('bücher.com', 'xn--bcher-kva.com')):
            with self.subTest(value=value):
                calls = _run(value, {'results': []})[2]
                self.assertEqual([call['url'] for call in calls], [f'{API}domains?domain={domain}&{FILTERS}'])

    def test_no_record(self):
        for answer in ({'results': []}, {'results': ['x']}, [], {}):
            with self.subTest(answer=answer):
                self.assertEqual(_run('example.com', answer)[1]['text'], 'cyberthreat.nl has no record of `example.com`.')


@NEEDS_TLDEXTRACT
class AddressTests(unittest.TestCase):
    def test_a_defanged_address_with_a_port(self):
        calls = _run('192.0.2[.]1:443', [])[2]
        self.assertEqual([call['url'] for call in calls], [f'{API}addresses/192.0.2.1?{FILTERS}'])

    def test_no_record(self):
        for answer in ([], ['x'], {}, {'results': []}):
            with self.subTest(answer=answer):
                self.assertEqual(_run('192.0.2.1', answer)[1]['text'], 'cyberthreat.nl has no record of `192.0.2.1`.')

    def test_credibility_it_does_not_know_is_shown_as_sent(self):
        for credibility, shown in ((9, '9'), ('high', 'high'), (1, '1 · Confirmed')):
            with self.subTest(credibility=credibility):
                answer = [dict(ADDRESS['answer'][0], credibility=credibility)]
                self.assertIn(f'| **Credibility** | `{shown}` |', _rows(_run('192.0.2.1', answer)[1]))

    def test_a_field_it_does_not_send_is_left_out(self):
        _, message, _ = _run('192.0.2.1', [{'actor': 'abushost'}])
        self.assertEqual(_rows(message), ['| **Actor** | `abushost` |'])


@NEEDS_TLDEXTRACT
class ActorTests(unittest.TestCase):
    ACTORS = {'abushost': {'name': 'abushost', 'description': 'Bulletproof hosting for phishing kits.'}}

    def test_an_actor_by_its_handle(self):
        _, message, calls = _run('Abushost', [], actors=self.ACTORS)
        self.assertEqual(calls, [])
        self.assertEqual(_rows(message), ['| **Actor** | `abushost` |',
                                          '| **Description** | `Bulletproof hosting for phishing kits.` |'])

    def test_the_actor_list_is_fetched_on_first_use(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.cyberthreat.command')
            command.settings.APIURL['cyberthreat']['apikey'] = 'k-123'
            wire.calls, wire.status, wire.raise_exc = [], 200, None
            wire.payload = {'results': list(self.ACTORS.values())}
            result = to_legacy(command.process('@ct', 'soc', 'alice', ['abushost'], [], None))
            self.assertEqual([call['url'] for call in wire.calls], [f'{API}actors'])
            self.assertIn('Bulletproof hosting', result['messages'][0]['text'])


@NEEDS_TLDEXTRACT
class RequestTests(unittest.TestCase):
    def test_anything_else_asks_nothing(self):
        for value in ('not a domain', 'localhost', 'd41d8cd98f00b204e9800998ecf8427e', 'CVE-2021-44228', 'host.invalid-tld',
                      '192.0.2.1\n', 'x.a`b.com', 'evil&credibility=1.com', 'a b.com'):
            with self.subTest(value=value):
                self.assertEqual(_run(value, [])[0::2], (None, []))

    def test_the_key_is_sent_in_a_header(self):
        calls = _run('192.0.2.1', [])[2]
        self.assertEqual(json.loads(calls[0]['carried'].split('}')[0] + '}').get('Authorization'), 'Token k-123')
        self.assertNotIn('k-123', calls[0]['url'])

    def test_without_a_key_nothing_is_asked(self):
        result, message, calls = _run('192.0.2.1', [], key='<APIKEY>')
        self.assertEqual(calls, [])
        self.assertIn('cyberthreat.nl is not configured', message['text'])

    def test_a_server_error_is_asked_once_more_at_once(self):
        start = time.monotonic()
        _, message, calls = _run('192.0.2.1', {}, status=502)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual([call['url'] for call in calls], [f'{API}addresses/192.0.2.1?{FILTERS}'] * 2)
        self.assertEqual(message['text'], 'The cyberthreat.nl lookup failed; see the bot log for details.')

    def test_a_refusal_is_reported_without_its_text(self):
        _, message, calls = _run('192.0.2.1', {'detail': 'Invalid token.'}, status=401)
        self.assertEqual(len(calls), 1)
        self.assertEqual(message['text'], 'The cyberthreat.nl lookup failed; see the bot log for details.')

    # Actor handles, network types and subdomains are cyberthreat.nl's text.
    def test_api_text_stays_in_its_code_span(self):
        answer = {'results': [_hit(fqdn='x` @all | [y](https://evil.example)\nz.example.com', actor='a` @here')]}
        rows = _rows(_run('example.com', answer)[1])
        self.assertIn('| **Actor** | `a @here` |', rows)
        self.assertIn('| **Subdomains** | `x @all ¦ [y](https://evil.example) z.example.com` |', rows)


if __name__ == '__main__':
    unittest.main()
