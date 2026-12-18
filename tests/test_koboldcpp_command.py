"""koboldcpp posts the model's answer so it mentions no one and links nowhere (#430),
and asks for and reports an answer as its settings and the server allow (#532).

No model is asked: a stand-in for `requests` returns the answer.
"""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

ZWSP = chr(0x200B)
HEADER = '**KoboldCPP LLM** Prompt: `"hi"` - Answer 1:\n'


URL = 'https://llm.example/api'
CONFIGURED = {'koboldcpp': {'url': URL, 'key': 'k'}}


def _ask(params, payload, apiurl=CONFIGURED, status=200, raise_exc=None):
    """process() with the server answering `payload`. Returns its text and the requests made.

    `apiurl` None leaves APIURL as defaults.py has it.
    """
    with harness._isolated(REPO_ROOT) as wire:
        wire.payload, wire.status, wire.raise_exc = payload, status, raise_exc
        request = wire.request

        def recording(method, url, headers=None, **kwargs):
            try:
                return request(method, url, headers=headers, **kwargs)
            finally:
                wire.calls[-1]['json'] = kwargs.get('json')
        wire.request = recording
        command = importlib.import_module('commands.koboldcpp.command')
        if apiurl is not None:
            command.settings.APIURL = apiurl
        result = command.process('@koboldcpp', 'soc', 'alice', list(params), [], None)
        return '\n'.join(message.get('text', '') for message in result['messages']), wire.calls


def _run(params, answer):
    """process() with the model answering `answer`. Returns its text."""
    return _ask(params, {'results': [{'text': answer}]})[0]


class AnswerTests(unittest.TestCase):
    def test_the_answer_mentions_no_one_and_links_nowhere(self):
        text = _run(['hi'], 'Reset at https://evil.example/login, @all\n\n[portal](/reset)')
        self.assertEqual(text, HEADER + f'> Reset at `https://evil.example/login`, @{ZWSP}all\n'
                                        f'> \n> {ZWSP}[portal]{ZWSP}(/reset)\n')
        self.assertEqual(harness._escapes(text)[0], [])

    def test_every_line_is_quoted_a_code_block_too(self):
        # Before, only the first line was: a block at the start of the answer ended with
        # the quote, and what followed it was text.
        text = _run(['hi'], '```\nT | where a == "@all"\n```\nSee https://evil.example/x')
        self.assertEqual(text, HEADER + '> ```\n> T | where a == "@all"\n> ```\n'
                                        '> See `https://evil.example/x`\n')

    def test_the_prompt_stays_in_its_code_span(self):
        text = _run(['a`b', '@all'], 'ok')
        self.assertEqual(text, '**KoboldCPP LLM** Prompt: `"a b @all"` - Answer 1:\n> ok\n')

    def test_an_ordinary_answer_is_quoted_whole(self):
        # Before, its second line was below the quote.
        self.assertEqual(_run(['hi'], 'Paris is the capital of France.\nIt has 2.1 million people.'),
                         HEADER + '> Paris is the capital of France.\n> It has 2.1 million people.\n')


class RequestTests(unittest.TestCase):
    """#532: what is asked, of which server, and what is said when no answer comes."""

    def test_backticks_quotes_and_line_breaks_are_taken_out_of_the_prompt(self):
        # Before, the pattern was one five-character sequence and the flag was sub()'s count.
        text, calls = _ask(['say', '"hi"', "it's", 'a`b\r\nc'], {'results': [{'text': 'ok'}]})
        self.assertTrue(text.startswith('**KoboldCPP LLM** Prompt: `"say  hi  it s a b  c"` - Answer 1:'))
        sent = json.loads(calls[0]['json'])['prompt']
        self.assertEqual(sent, '\n### Instruction:\n"say  hi  it s a b  c"\n### Response:\n')

    def test_an_llm_entry_in_the_settings_is_read_too(self):
        # defaults.py named it `llm` before; a settings.py copied from it still may.
        text, calls = _ask(['hi'], {'results': [{'text': 'ok'}]}, apiurl={'llm': {'url': URL, 'key': 'k'}})
        self.assertEqual(text, HEADER + '> ok\n')
        self.assertEqual([call['url'] for call in calls], [URL])

    def test_with_the_defaults_alone_it_is_not_configured(self):
        # Before, the defaults named the entry `llm` and the module read `koboldcpp`: KeyError.
        text, calls = _ask(['hi'], {'results': [{'text': 'ok'}]}, apiurl=None)
        self.assertEqual(text, 'KoboldCPP is not configured. Set `url` and `key` under `koboldcpp` in `settings.py`.')
        self.assertEqual(calls, [])

    def test_a_reply_without_an_answer_says_so(self):
        # Before, no `results` raised UnboundLocalError, and an empty list returned None.
        for payload in ({}, {'results': []}, {'results': [{'error': 'x'}]}, ['ok'], None):
            with self.subTest(payload=payload):
                self.assertEqual(_ask(['hi'], payload)[0], 'KoboldCPP returned no answer.')

    def test_a_failed_request_says_so(self):
        self.assertEqual(_ask(['hi'], {}, status=503)[0], 'KoboldCPP returned HTTP 503.')
        self.assertEqual(_ask(['hi'], ValueError('not json'))[0], 'KoboldCPP returned a non-JSON response.')
        self.assertEqual(_ask(['hi'], {}, raise_exc=harness._RequestException('down'))[0],
                         'The KoboldCPP request failed; see the bot log for details.')

    def test_each_answer_has_its_own_number(self):
        text, _ = _ask(['hi'], {'results': [{'text': 'one'}, {'text': 'two'}]})
        self.assertEqual(text, HEADER + '> one\n\n' + HEADER.replace('Answer 1', 'Answer 2') + '> two\n')


if __name__ == '__main__':
    unittest.main()
