"""misp shows each event that holds a value as a section of its own, with a reply for every failed search."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

BASE = 'https://misp.example.com'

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

    @property
    def content(self):
        return self._payload if isinstance(self._payload, bytes) else json.dumps(self._payload).encode()


def _text(result):
    return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


def _event(ident, info, stamp, attributes=(), objects=(), tags=()):
    return {'Event': {'id': ident, 'info': info, 'timestamp': stamp, 'Attribute': list(attributes),
                      'Object': list(objects), 'Tag': [{'name': tag} for tag in tags]}}


def _attribute(value, category='Network activity', kind='ip-dst', comment=''):
    return {'value': value, 'category': category, 'type': kind, 'comment': comment}


def _run(params, status, answer, url=BASE, key='abc'):
    """(the result, its text, the requests: (url, json body, headers))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.misp.command')
        command.settings.APIURL, command.settings.APIENDPOINT, command.settings.APIKEY = url, url + '/events/restSearch', key
        asked = []

        def post(url, **kwargs):
            asked.append((url, kwargs.get('json'), kwargs.get('headers')))
            return _Answer(status, answer)

        command.requests.post = post
        result = command.process('@misp', 'soc', 'alice', list(params), [], None)
        return result, _text(result), asked


def _events(result):
    """Each event's fields as {name: value}, in the order shown."""
    return [{field['name']: field['value'] for field in section['records'][0]['fields']}
            for section in result['responses'][1:]]


TECHNIQUES = ('misp-galaxy:mitre-attack-pattern="Query Registry - T1012"',
              'misp-galaxy:mitre-attack-pattern="Match Legitimate Name or Location - T1036.005"',
              'misp-galaxy:mitre-attack-pattern="Masquerading - T1036"')


class CardTests(unittest.TestCase):
    def test_an_event_as_a_section_of_its_own(self):
        answer = {'response': [_event('42', 'Phishing campaign', '1764547200',
                                      [_attribute('192.0.2.10', kind='ip-dst|port', comment='C2 at http://192.0.2.10/')],
                                      tags=('tlp:green', 'Phishing'))]}
        result, text, _ = _run(['192.0.2.10'], 200, answer)
        self.assertTrue(text.startswith('**MISP**\n\nMISP search for `192.0.2.10`: 1 event(s):'))
        self.assertEqual(result['responses'][1]['render'], 'kv')
        self.assertEqual(_events(result), [{
            'Event': '[42](https://misp.example.com/events/view/42)', 'Date': '2025-12-01T00:00:00Z', 'Name': 'Phishing campaign',
            'Category': 'Network activity', 'IoC Type': 'ip-dst and port', 'Comment': 'C2 at hxxp://192.0.2.10/',
            'TLP': 'green', 'Tags': 'Phishing'}])
        self.assertNotIn('inherited', text)

    def test_attack_techniques_by_id_without_the_tag_syntax(self):
        answer = {'response': [_event('42', 'x', '1764547200', [_attribute('192.0.2.10')], tags=TECHNIQUES + (
            'misp-galaxy:mitre-attack-pattern="A technique without its ID"', 'misp-galaxy:producer="CIRCL"', 'type:OSINT'))]}
        result, text, _ = _run(['192.0.2.10'], 200, answer)
        event, = _events(result)
        self.assertEqual(event['ATT&CK Techniques'], 'A technique without its ID, T1012 Query Registry, T1036 Masquerading, '
                                                     'T1036.005 Match Legitimate Name or Location')
        self.assertEqual((event['Producer'], event['Tags']), ('CIRCL', 'type:OSINT'))
        self.assertNotIn('misp-galaxy', text)
        groups = [field.get('group') for field in result['responses'][1]['records'][0]['fields']]
        self.assertEqual(groups[-2:], ['Galaxies', 'Galaxies'])

    def test_a_tag_that_is_not_a_galaxy_tag_stays_a_tag(self):
        for tag in ('misp-galaxy:Mitre Attack="x"', 'misp-galaxy:producer=CIRCL', 'misp-galaxy:producer="a"b'):
            with self.subTest(tag=tag):
                answer = {'response': [_event('42', 'x', '1764547200', [_attribute('192.0.2.10')], tags=(tag,))]}
                self.assertEqual(_events(_run(['192.0.2.10'], 200, answer)[0])[0]['Tags'], tag)

    def test_without_a_comment_or_tags_they_are_left_out(self):
        answer = {'response': [_event('42', 'x', '1764547200', [_attribute('192.0.2.10')])]}
        self.assertEqual(list(_events(_run(['192.0.2.10'], 200, answer)[0])[0]), ['Event', 'Date', 'Name', 'Category', 'IoC Type'])

    def test_a_value_matches_whatever_its_case(self):
        sha = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
        answer = {'response': [_event('1', 'x', '1764547200', [_attribute(sha.lower(), 'Payload delivery', 'sha256')])]}
        event, = _events(_run([sha], 200, answer)[0])
        self.assertEqual((event['Category'], event['IoC Type']), ('Payload delivery', 'sha256'))

    def test_an_event_without_attributes_of_its_own_uses_its_objects(self):
        answer = {'response': [_event('1', 'x', '1764547200', objects=[{'Attribute': [_attribute('example.com', kind='domain')]}])]}
        event, = _events(_run(['example.com'], 200, answer)[0])
        self.assertEqual((event['Category'], event['IoC Type']), ('Network activity', 'domain'))

    def test_an_event_that_holds_the_value_elsewhere_says_why_it_is_empty(self):
        answer = {'response': [_event('1', 'x', '1764547200', [_attribute('192.0.2.99')])]}
        result, text, _ = _run(['192.0.2.10'], 200, answer)
        event, = _events(result)
        self.assertEqual((event['Category'], event['IoC Type']), ('-', '-'))
        self.assertTrue(text.endswith('_An event without a Category or IoC Type may hold the value as an inherited or related attribute._'))

    def test_more_events_than_shown(self):
        answer = {'response': [_event(str(n), f'event {n}', '1764547200', [_attribute('192.0.2.10')]) for n in range(7)]}
        result, text, _ = _run(['192.0.2.10'], 200, answer)
        self.assertIn('MISP search for `192.0.2.10`: 7 events, the newest 5:', text)
        self.assertEqual([event['Name'] for event in _events(result)], [f'event {n}' for n in range(5)])
        self.assertTrue(text.endswith('_Your MISP instance has the rest._'))

    def test_the_event_is_a_link_only_for_a_numeric_id_on_an_instance_url(self):
        answer = {'response': [_event('4a', 'x', '1764547200', [_attribute('192.0.2.10')])]}
        self.assertEqual(_events(_run(['192.0.2.10'], 200, answer)[0])[0]['Event'], '-')
        answer = {'response': [_event('4', 'x', '1764547200', [_attribute('192.0.2.10')])]}
        self.assertEqual(_events(_run(['192.0.2.10'], 200, answer, url='<your-MISP-instance>')[0])[0]['Event'], '-')

    def test_the_card_has_an_attachment_per_event(self):
        answer = {'response': [_event(str(n), f'event {n}', '1764547200', [_attribute('192.0.2.10')], tags=TECHNIQUES)
                               for n in range(2)]}
        card = to_legacy(_run(['192.0.2.10'], 200, answer)[0])['messages'][0]['card']
        self.assertEqual(card['text'], '**MISP**\n\nMISP search for `192.0.2.10`: 2 event(s):')
        self.assertEqual(len(card['attachments']), 2)
        titles = [field['title'] for field in card['attachments'][0]['fields']]
        self.assertEqual(titles, ['Event', 'Date', 'Name', 'Category', 'IoC Type', 'Galaxies', 'ATT&CK Techniques'])


class RequestTests(unittest.TestCase):
    def test_the_value_goes_in_the_body_and_the_key_in_the_header(self):
        _, _, asked = _run(['hxxp://example[.]com/a'], 200, {'response': []})
        [(url, body, headers)] = asked
        self.assertEqual(url, BASE + '/events/restSearch')
        self.assertEqual(body['value'], 'http://example.com/a')
        self.assertEqual(headers, {'Accept': 'application/json', 'Content-Type': 'application/json', 'Authorization': 'abc'})

    def test_every_failed_answer_gets_a_reply(self):
        for status, answer, expected in (
                (403, {'name': 'Authentication failed.', 'message': 'Authentication failed.'},
                 'The MISP API returned an unexpected response `Authentication failed.`.'),
                (500, ValueError('not JSON'), 'MISP sent no JSON for `192.0.2.10` (HTTP 500).'),
                (200, {'response': 'x'}, 'MISP sent no list of events for `192.0.2.10` (HTTP 200).'),
                (200, [], 'MISP sent no list of events for `192.0.2.10` (HTTP 200).')):
            with self.subTest(status=status, answer=answer):
                self.assertEqual(_run(['192.0.2.10'], status, answer)[1], expected)

    def test_no_event_no_reply(self):
        # @ioc asks it about every value.
        self.assertEqual(_run(['192.0.2.10'], 200, {'response': []})[0], {'messages': []})

    def test_the_search_is_echoed_in_its_code_span(self):
        self.assertEqual(_run(['a`b', '@all'], 500, ValueError('x'))[1], 'MISP sent no JSON for `ab @all` (HTTP 500).')


if __name__ == '__main__':
    unittest.main()
