"""A failed request must not put the exception's text in the reply.

An exception from `requests` carries the URL it was calling. Several APIs take
their key in that URL, so `str(e)` in a reply posts the key to the channel, and
hands it to the AI analyst's LLM endpoint and to MCP clients. The traceback
belongs in the bot log; the channel gets a fixed line.
"""

import importlib
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# What a requests exception looks like for an API that takes its key in the URL.
RAISED = f'GET https://api.example/?key={harness.SENTINEL} {harness.EXCTEXT}'
# A reply's text built from the caught exception: str(e), {e} or {str(e)} after a 'text' key.
ECHOES = re.compile(r"""['"]text['"]\s*:.*(str\(e\)|\{e\}|\{str\(e\)\}|repr\(e\))""")


def leaks(module):
    """The inputs for which `module` echoes the raised exception, or None if it cannot be imported here."""
    found = []
    with harness._isolated(REPO_ROOT) as wire:
        try:
            command = importlib.import_module(f'commands.{module}.command')
        except Exception:
            return None     # needs a third-party package the stdlib-only run does not have
        harness._set_keys(command.settings)
        bind = (getattr(command.settings, 'BINDS', None) or ['@probe'])[0]
        for label, value in list(harness.SAMPLES.items()) + [('free text', harness.FREE_TEXT)]:
            text, _, _ = harness._call(command.process, bind, wire, value,
                                       raise_exc=harness._RequestException(RAISED))
            if harness.SENTINEL in text or harness.EXCTEXT in text:
                found.append(label)
    return found


class ErrorReplyTests(unittest.TestCase):
    def test_no_command_module_echoes_a_failed_request_into_its_reply(self):
        offenders, checked = {}, 0
        for path in sorted((REPO_ROOT / 'commands').glob('*/command.py')):
            found = leaks(path.parent.name)
            if found is None:
                continue
            checked += 1
            if found:
                offenders[path.parent.name] = found
        self.assertGreater(checked, 60, 'too few modules could be imported for this to mean anything')
        self.assertEqual(offenders, {}, 'log the exception and reply with a fixed line, without str(e)')

    def test_no_reply_is_built_from_an_exception_in_the_source(self):
        # The behavioural test above only reaches a handler when the faked request
        # is what fails, and only in modules it can import. This one reads the source.
        offenders = []
        for path in sorted((REPO_ROOT / 'commands').glob('*/command.py')):
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                if ECHOES.search(line):
                    offenders.append(f'{path.parent.name}/command.py:{number}')
        self.assertEqual(offenders, [], 'log the exception and reply with a fixed line, without str(e)')

    def test_the_source_check_recognises_the_ways_it_was_written(self):
        for line in ("messages.append({'text': 'An error occurred: ' + str(e)})",
                     "return {'messages': [{'text': f\"Request failed: `{e}`\"}]}",
                     "{'text': 'Error: `%s`' % (str(e),)}",
                     '{"text": f"Error: {str(e)}"}'):
            with self.subTest(line=line):
                self.assertTrue(ECHOES.search(line))
        for line in ("{'text': 'The Shodan lookup failed; see the bot log for details.'}",
                     "{'text': f\"Request failed: `{type(e).__name__}`\"}",
                     "log.exception('failed: %s', str(e))"):
            with self.subTest(line=line):
                self.assertFalse(ECHOES.search(line))


if __name__ == '__main__':
    unittest.main()
