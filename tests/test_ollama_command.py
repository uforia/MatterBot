"""ollama works with an API key set.

The line that should add the Authorization header looked a key up instead
(`headers['Authorization', ...]`), which raises KeyError: with APIKEY set,
every question was answered with the error line and no request was sent.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from test_command_input_handling import _Isolated  # noqa: E402


class OllamaKeyTests(unittest.TestCase):
    def test_with_a_key_the_question_is_sent_with_a_bearer_header(self):
        with _Isolated('ollama') as module:
            self.assertEqual(module.command.settings.APIKEY, harness.SENTINEL)
            module.wire.payload = {'response': 'forty-two'}
            text, urls = module.run('what', 'is', 'six', 'times', 'seven')
            calls = list(module.wire.calls)
        self.assertEqual(len(urls), 1)
        self.assertIn(f'"Authorization": "Bearer {harness.SENTINEL}"', calls[0]['carried'])
        self.assertIn('forty-two', text)

    def test_without_a_key_no_authorization_header_is_sent(self):
        with _Isolated('ollama') as module:
            module.command.settings.APIKEY = None
            module.wire.payload = {'response': 'forty-two'}
            text, urls = module.run('what', 'is', 'six', 'times', 'seven')
            calls = list(module.wire.calls)
        self.assertEqual(len(urls), 1)
        self.assertNotIn('Authorization', calls[0]['carried'])
        self.assertIn('forty-two', text)


if __name__ == '__main__':
    unittest.main()
