"""welcome keeps an attachment's name and the words it was given inside the code span it echoes them in (#430)."""

import importlib
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

HOSTILE = 'x`@all[p](https://evil.example/p)y'
# A file name holds no '/'.
HOSTILE_NAME = 'a`@all[p](https:evil.example)b.md'


class Users:
    def get_user_by_username(self, name):
        if name == 'alice':
            return {'id': 'u' * 26}
        raise Exception('404 user not found')

    def get_user(self, uid):
        if uid == 'me':
            return {'id': 'b' * 26}
        return {'id': uid, 'roles': 'system_user system_admin', 'username': 'alice'}


class Teams:
    def get_user_teams(self, uid):
        return [{'id': 't' * 26}]


class Channels:
    def get_channel_by_name(self, team_id, name):
        return {'id': 'c' * 26}

    def get_channel_member(self, cid, uid):
        return {'roles': 'channel_user'}

    def get_channel_members(self, cid, params=None):
        return []


class Files:
    def __init__(self, content=b'hi', error=None):
        self.content, self.error = content, error

    def get_file(self, file_id):
        if self.error is not None:
            raise self.error
        return types.SimpleNamespace(content=self.content)


def _run(params, files=(), file_store=None):
    """process() as a system admin in `town-square`, with the state in a temporary folder. Returns its text."""
    conn = types.SimpleNamespace(users=Users(), teams=Teams(), channels=Channels(), files=file_store or Files())
    with tempfile.TemporaryDirectory() as folder, harness._isolated(REPO_ROOT):
        defaults = importlib.import_module('commands.welcome.defaults')
        defaults.DB_PATH = str(Path(folder) / 'state.db')
        command = importlib.import_module('commands.welcome.command')
        result = command.process('@welcome', 'town-square', '@alice', list(params), list(files), conn)
        return '\n'.join(message.get('text', '') for message in result['messages'])


class EchoTests(unittest.TestCase):
    def test_an_attachments_name_stays_in_its_code_span(self):
        attached = [{'id': 'f1', 'name': HOSTILE_NAME, 'mime_type': 'text/markdown'}]
        for store, expected in (
                (Files(error=Exception('boom')), 'Could not read attached file `a@all[p](https:evil.example)b.md` (boom).'),
                (Files(b'x' * (100 * 1024 + 1)),
                 'Attached file `a@all[p](https:evil.example)b.md` is too large (102401 bytes; cap 102400).'),
                (Files(b'\xff\xfe'), 'Attached file `a@all[p](https:evil.example)b.md` is not valid UTF-8')):
            with self.subTest(expected=expected[:40]):
                text = _run(['set'], attached, store)
                self.assertTrue(text.startswith(expected), text)
                self.assertEqual(harness._escapes(text)[0], [])

    def test_the_words_it_was_given_stay_in_their_code_span(self):
        for params, expected in (
                (['reset', HOSTILE], 'Could not resolve `x@all[p](https://evil.example/p)y` to a user — use `@username`.'),
                (['admin', 'add', HOSTILE], 'Could not resolve `x@all[p](https://evil.example/p)y` to a user — use `@username`.'),
                (['admin', HOSTILE], 'Unknown admin subcommand `x@all[p](https://evil.example/p)y`. Use `add`, `remove`, or `list`.')):
            with self.subTest(params=params):
                text = _run(params)
                self.assertEqual(text, expected)
                self.assertEqual(harness._escapes(text)[0], [])

    def test_ordinary_words_read_as_before(self):
        self.assertEqual(_run(['reset', '@nobody']), 'Could not resolve `@nobody` to a user — use `@username`.')


if __name__ == '__main__':
    unittest.main()
