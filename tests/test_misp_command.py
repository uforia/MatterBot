"""misp shows the events that hold a value as a table, with a reply for every failed search."""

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


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `') or line.startswith('| [')]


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


class CardTests(unittest.TestCase):
    def test_an_event_row_by_row(self):
        answer = {'response': [_event('42', 'Phishing campaign', '1764547200',
                                      [_attribute('192.0.2.10', kind='ip-dst|port', comment='C2 at http://192.0.2.10/')],
                                      tags=('tlp:green', 'Phishing'))]}
        text = _run(['192.0.2.10'], 200, answer)[1]
        self.assertTrue(text.startswith('**MISP**\n\nMISP search for `192.0.2.10`: 1 event(s):'))
        self.assertEqual(_rows(text)[0], '| `2025-12-01T00:00:00Z` | [42](https://misp.example.com/events/view/42) '
                                         '| `Phishing campaign` | `Network activity` | `ip-dst and port` '
                                         '| `C2 at hxxp://192.0.2.10/` | `Phishing, tlp:green` |')
        self.assertNotIn('inherited', text)

    def test_a_value_matches_whatever_its_case(self):
        sha = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
        answer = {'response': [_event('1', 'x', '1764547200', [_attribute(sha.lower(), 'Payload delivery', 'sha256')])]}
        self.assertIn('| `Payload delivery` | `sha256` |', _run([sha], 200, answer)[1])

    def test_an_event_without_attributes_of_its_own_uses_its_objects(self):
        answer = {'response': [_event('1', 'x', '1764547200', objects=[{'Attribute': [_attribute('example.com', kind='domain')]}])]}
        self.assertIn('| `Network activity` | `domain` |', _run(['example.com'], 200, answer)[1])

    def test_an_event_that_holds_the_value_elsewhere_says_why_it_is_empty(self):
        answer = {'response': [_event('1', 'x', '1764547200', [_attribute('192.0.2.99')])]}
        text = _run(['192.0.2.10'], 200, answer)[1]
        self.assertEqual(_rows(text), ['| `2025-12-01T00:00:00Z` | [1](https://misp.example.com/events/view/1) | `x` | - | - | - | - |'])
        self.assertIn('_An event without a Category, IoC Type or Comment may hold the value as an inherited or related attribute._', text)

    def test_more_events_than_shown(self):
        answer = {'response': [_event(str(n), f'event {n}', '1764547200', [_attribute('192.0.2.10')]) for n in range(7)]}
        text = _run(['192.0.2.10'], 200, answer)[1]
        self.assertIn('MISP search for `192.0.2.10`: 7 events, the newest 5:', text)
        self.assertEqual(len(_rows(text)), 5)
        self.assertIn('_Your MISP instance has the rest._', text)

    def test_the_event_is_a_link_only_for_a_numeric_id_on_an_instance_url(self):
        answer = {'response': [_event('4a', 'x', '1764547200', [_attribute('192.0.2.10')])]}
        self.assertIn('| `2025-12-01T00:00:00Z` | - | `x` |', _run(['192.0.2.10'], 200, answer)[1])
        answer = {'response': [_event('4', 'x', '1764547200', [_attribute('192.0.2.10')])]}
        self.assertIn('| `2025-12-01T00:00:00Z` | - | `x` |', _run(['192.0.2.10'], 200, answer, url='<your-MISP-instance>')[1])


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
