"""koboldcpp posts the model's answer so it mentions no one and links nowhere (#430).

No model is asked: a stand-in for `requests` returns the answer.
"""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

ZWSP = chr(0x200B)
HEADER = '**KoboldCPP LLM** Prompt: `"hi"` - Answer 1:\n'


def _run(params, answer):
    """process() with the model answering `answer`. Returns its text."""
    with harness._isolated(REPO_ROOT) as wire:
        wire.payload = {'results': [{'text': answer}]}
        command = importlib.import_module('commands.koboldcpp.command')
        command.settings.APIURL = {'koboldcpp': {'url': 'https://llm.example/api', 'key': 'k'}}
        result = command.process('@koboldcpp', 'soc', 'alice', list(params), [], None)
        return '\n'.join(message.get('text', '') for message in result['messages'])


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
        self.assertEqual(text, '**KoboldCPP LLM** Prompt: `"ab @all"` - Answer 1:\n> ok\n')

    def test_an_ordinary_answer_is_quoted_whole(self):
        # Before, its second line was below the quote.
        self.assertEqual(_run(['hi'], 'Paris is the capital of France.\nIt has 2.1 million people.'),
                         HEADER + '> Paris is the capital of France.\n> It has 2.1 million people.\n')


if __name__ == '__main__':
    unittest.main()
