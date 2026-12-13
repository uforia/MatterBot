"""ransomlook answers an unknown name and an error page instead of failing (#393)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

GROUPS = ['lockbit', 'lockbit3', 'qilin', 'mario esxi']
GROUP = [{'meta': 'A group.', 'locations': [
    {'fqdn': 'x.onion', 'title': 'Blog', 'available': True, 'updated': '2026-12-01', 'lastscrape': '2026-12-01 10:00:00', 'screen': 'cG5n'},
    {'fqdn': 'y.onion', 'title': None, 'available': False, 'updated': None, 'lastscrape': None, 'screen': None}]}, []]


def _run(params, answers):
    """`answers` maps the end of a request's address to (status, body)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.ransomlook.command')
        asked = []

        def get(url=None, **kwargs):
            asked.append(url)
            status, body = next((v for k, v in answers.items() if url.endswith(k)), (404, ValueError('not JSON')))
            return harness._Response(status, body)

        command.requests.get = get
        result = command.process('@ransomlook', 'soc', 'alice', list(params), [], None)
        _run.uploads = [u['filename'] for m in result['messages'] for u in m.get('uploads', [])]
        return '\n'.join(m['text'] for m in result['messages']), asked


class NoMatchTests(unittest.TestCase):
    def test_an_unknown_group_is_said_to_match_nothing(self):
        text, asked = _run(['group', 'zzzznotagroup'], {'/groups': (200, GROUPS)})
        self.assertEqual(text, 'No group matches `zzzznotagroup`. `@ransomlook groups` lists them all.')
        self.assertEqual(len(asked), 1)

    def test_an_unknown_market_too(self):
        text, _ = _run(['market', 'zzzz'], {'/markets': (200, ['hydra'])})
        self.assertEqual(text, 'No market matches `zzzz`. `@ransomlook markets` lists them all.')

    def test_an_empty_list_of_names_matches_nothing(self):
        text, _ = _run(['group', 'qilin'], {'/groups': (200, [])})
        self.assertIn('No group matches `qilin`', text)


class MatchTests(unittest.TestCase):
    def test_a_name_that_is_also_part_of_another_is_looked_up(self):
        text, asked = _run(['group', 'lockbit'], {'/groups': (200, GROUPS), '/group/lockbit': (200, GROUP)})
        self.assertIn('**Ransomlook Group Information for `lockbit`**', text)
        self.assertTrue(asked[-1].endswith('/group/lockbit'))

    def test_a_screenshot_is_named_after_the_group_that_was_looked_up(self):
        _run(['group', 'lockbit'], {'/groups': (200, GROUPS), '/group/lockbit': (200, GROUP)})
        self.assertEqual(_run.uploads, ['lockbit-x.onion-2026-12-01.png'])

    def test_several_partial_matches_are_listed(self):
        text, asked = _run(['group', 'lock'], {'/groups': (200, GROUPS)})
        self.assertIn('multiple groups match your query: `lockbit`, `lockbit3`', text)
        self.assertEqual(len(asked), 1)


class StatusTests(unittest.TestCase):
    def test_an_error_page_is_reported_with_its_status(self):
        for params in (['groups'], ['markets'], ['posts'], ['group', 'qilin'], ['market', 'hydra']):
            with self.subTest(params=params):
                text, _ = _run(params, {})
                self.assertEqual(text, 'RansomLook did not answer the lookup (HTTP 404).')

    def test_the_group_page_failing_after_the_list_answered(self):
        text, _ = _run(['group', 'qilin'], {'/groups': (200, GROUPS), '/group/qilin': (500, ValueError('x'))})
        self.assertEqual(text, 'RansomLook did not answer the lookup (HTTP 500).')


class TelegramTests(unittest.TestCase):
    def test_the_subcommands_the_api_dropped_are_not_offered(self):
        for sub in ('tgchannels', 'tgmessages'):
            text, asked = _run([sub, 'x'], {})
            self.assertIn('Please specify one of `group`, `groups`, `market`, `markets`, `posts`!', text)
            self.assertEqual(asked, [])
        defaults = importlib.import_module('commands.ransomlook.defaults')
        self.assertEqual(sorted(defaults.HELP), ['DEFAULT', 'group', 'groups', 'market', 'markets', 'posts'])


if __name__ == '__main__':
    unittest.main()
