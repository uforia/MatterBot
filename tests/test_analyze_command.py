"""analyze answers without an attached file instead of failing (#394)."""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


class Files:
    def get_file(self, file_id):
        return types.SimpleNamespace(content=b'hello')


def _run(params, files):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.analyze.command')
        command.settings.AUTOEXEC = ['@vt']
        return command.process('@analyze', 'soc', 'alice', list(params), files, types.SimpleNamespace(files=Files()))['messages']


class AnalyzeTests(unittest.TestCase):
    def test_without_a_file_it_says_what_it_needs(self):
        for params in ([], ['8.8.8.8'], ['some', 'words']):
            self.assertEqual(_run(params, []), [{'text': 'Attach one or more files to analyze.'}])

    def test_with_a_file_it_lists_it_and_runs_the_follow_up_commands(self):
        sha256 = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
        messages = _run([], [{'id': 'f1', 'name': 'a.bin', 'size': 5, 'mime_type': 'application/octet-stream'}])
        self.assertIn('**Analysis for `1` file(s)**', messages[0]['text'])
        self.assertIn(f'`{sha256}`', messages[0]['text'])
        self.assertEqual(messages[1], {'text': f'@vt {sha256}'})

    def test_a_files_name_stays_in_its_table_cell(self):
        # A file name holds no '/', but a backtick, a pipe or a mention.
        text = _run([], [{'id': 'f1', 'name': 'a`@all|[p](https:evil.example)b.bin', 'size': 5, 'mime_type': 'x/y'}])[0]['text']
        self.assertIn('| `a@all/[p](https:evil.example)b.bin` | `5` |', text)
        self.assertEqual(harness._escapes(text)[0], [])

    def test_the_size_column_is_right_aligned(self):
        text = _run([], [{'id': 'f1', 'name': 'a.bin', 'size': 5, 'mime_type': 'x/y'}])[0]['text']
        self.assertEqual(text.split('\n')[3], '| :- | -: | :- | :- |')


if __name__ == '__main__':
    unittest.main()
