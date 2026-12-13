"""botscout gives a verdict only when BotScout gave one (#400).

The answers are the ones botscout.com gave on 2026-12-13.
"""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


class _Body(harness._Response):
    def __init__(self, status, body):
        super().__init__(status, None)
        self._body = body

    @property
    def content(self):
        return self._body.encode()


def _run(query, answers, key=None, status=200):
    """`answers` maps a request's parameter (`all`, `ip`, `mail`, `name`) to the body BotScout sends."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.botscout.command')
        command.settings.APIURL['botscout']['key'] = key
        asked = []

        def get(url, **kwargs):
            asked.append(url)
            parameter = url.split('?')[1].split('=')[0]
            return _Body(status, answers.get(parameter, ''))

        command.requests.get = get
        result = command.process('@botscout', 'soc', 'alice', [query], [], None)
        return '\n'.join(m['text'] for m in result['messages']), asked


class VerdictTests(unittest.TestCase):
    def test_listed(self):
        text, asked = _run('8.8.8.8', {'all': 'Y|ALL|8|IP'})
        self.assertIn('| **Verdict** | `Bot / Malicious` :red_circle: |', text)
        self.assertIn('| **Seen As** | `IP Address` |\n| **Detected** | `8` times |', text)
        self.assertEqual(asked, ['https://botscout.com/test/?all=8.8.8.8'])

    def test_not_listed_is_not_called_safe(self):
        text, _ = _run('192.0.2.77', {'all': 'N|ALL|0|IP'})
        self.assertIn('| **Verdict** | `Not listed` :white_circle: |', text)
        self.assertNotIn('Safe', text)
        self.assertNotIn('green', text)

    def test_an_empty_answer_is_no_verdict(self):
        text, asked = _run('192.0.2.77', {})
        self.assertEqual(text, 'BotScout gave no verdict for `192.0.2.77`: its answer was empty.')
        self.assertEqual([a.split('?')[1] for a in asked], ['all=192.0.2.77', 'ip=192.0.2.77'])

    def test_a_message_from_botscout_is_no_verdict(self):
        text, _ = _run('notanip', {'all': '! Missing Data- Halting.'})
        self.assertEqual(text, 'BotScout gave no verdict for `notanip`: it said: `! Missing Data- Halting.`.')

    def test_another_status_is_reported(self):
        text, _ = _run('8.8.8.8', {'all': 'Y|ALL|8|IP'}, status=503)
        self.assertEqual(text, 'BotScout did not answer the lookup (HTTP 503).')


class SecondAskTests(unittest.TestCase):
    def test_an_address_all_does_not_answer_is_asked_as_mail(self):
        text, asked = _run('test@example.com', {'mail': 'Y|MAIL|948'})
        self.assertIn(':red_circle:', text)
        self.assertIn('| **Seen As** | `E-mail Address` |\n| **Detected** | `948` times |', text)
        self.assertEqual([a.split('?')[1] for a in asked], ['all=test@example.com', 'mail=test@example.com'])

    def test_a_name_is_asked_as_name(self):
        text, asked = _run('john', {'name': 'Y|NAME|1402'})
        self.assertIn('`Name / Text`', text)
        self.assertTrue(asked[-1].endswith('?name=john'))

    def test_the_key_goes_on_both_asks_and_the_value_is_encoded(self):
        _, asked = _run('a b&c@example.com', {}, key='k1')
        self.assertEqual([a.split('?')[1] for a in asked],
                         ['all=a%20b%26c@example.com&key=k1', 'mail=a%20b%26c@example.com&key=k1'])


class ShapeTests(unittest.TestCase):
    def test_the_three_shapes(self):
        with harness._isolated(REPO_ROOT):
            read = importlib.import_module('commands.botscout.command')._read
            self.assertEqual(read('Y|ALL|8|IP'), ('y', [('IP Address', '8')]))
            self.assertEqual(read('Y|IP|8'), ('y', [('IP Address', '8')]))
            self.assertEqual(read('Y|MULTI|IP|1|MAIL|948|NAME|0'),
                             ('y', [('IP Address', '1'), ('E-mail Address', '948'), ('Name / Text', '0')]))
            self.assertEqual(read('N'), ('n', []))
            self.assertEqual(read(''), (None, []))


if __name__ == '__main__':
    unittest.main()
