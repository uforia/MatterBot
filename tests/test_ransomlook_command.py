"""ransomlook answers an unknown name and an error page instead of failing (#393).

The answers are shaped as RansomLook's API gives them (website/web/api/genericapi.py
in https://github.com/RansomLook/RansomLook): `group/<name>` and `market/<name>`
answer [record, posts], a site's screenshot is base64, and a post's screenshot
is a path RansomLook serves, screenshots/<group>/<file>.png.
"""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

GROUPS = ['lockbit', 'lockbit3', 'qilin', 'mario esxi']
GROUP = [{'meta': 'A group.', 'locations': [
    {'fqdn': 'x.onion', 'title': 'Blog', 'available': True, 'updated': '2026-12-01', 'lastscrape': '2026-12-01 10:00:00', 'screen': 'cG5n'},
    {'fqdn': 'y.onion', 'title': None, 'available': False, 'updated': None, 'lastscrape': None, 'screen': None}]}, []]


def _run(params, answers):
    """`answers` maps the end of a request's address to (status, body)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.ransomlook.command')
        asked = []

        def get(url=None, **kwargs):
            asked.append(url)
            status, body = next((v for k, v in answers.items() if url.endswith(k)), (404, ValueError('not JSON')))
            return harness._Response(status, body)

        command.requests.get = get
        result = to_legacy(command.process('@ransomlook', 'soc', 'alice', list(params), [], None))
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
        self.assertIn('RansomLook group `lockbit`:', text)
        self.assertTrue(asked[-1].endswith('/group/lockbit'))

    def test_a_screenshot_is_named_after_the_group_that_was_looked_up(self):
        _run(['group', 'lockbit'], {'/groups': (200, GROUPS), '/group/lockbit': (200, GROUP)})
        self.assertEqual(_run.uploads, ['lockbit-x.onion-2026-12-01.png'])

    def test_several_partial_matches_are_listed(self):
        text, asked = _run(['group', 'lock'], {'/groups': (200, GROUPS)})
        self.assertIn('multiple groups match your query: `lockbit`, `lockbit3`', text)
        self.assertEqual(len(asked), 1)


def _posts(n, group='akira'):
    return [{'discovered': '2026-12-%02d 00:00:00' % (28 - i), 'group_name': group, 'post_title': 'Victim %d' % i,
             'description': 'Data published', 'screen': 'screenshots/%s/v%d.png' % (group, i)} for i in range(n)]


class UsageTests(unittest.TestCase):
    def test_no_subcommand_gets_the_list(self):
        text, asked = _run([], {})
        self.assertEqual(text, 'Please specify one of `group`, `groups`, `market`, `markets`, `posts`!')
        self.assertEqual(asked, [])

    def test_a_name_is_echoed_without_its_backtick(self):
        text, _ = _run(['group', 'zz`z'], {'/groups': (200, GROUPS)})
        self.assertEqual(text, 'No group matches `zz z`. `@ransomlook groups` lists them all.')

    def test_many_partial_matches_are_cut(self):
        names = ['gang%02d' % i for i in range(25)]
        text, _ = _run(['group', 'gang'], {'/groups': (200, names)})
        self.assertTrue(text.endswith('`gang19` and 5 more'), text)

    def test_a_number_alone_is_a_name_and_a_name_is_quoted_in_the_address(self):
        names = ['2027 dataleaks', 'mario esxi']
        _, asked = _run(['group', '2027'], {'/groups': (200, names), '/group/2027%20dataleaks': (200, GROUP)})
        self.assertTrue(asked[-1].endswith('/group/2027%20dataleaks'), asked)
        _, asked = _run(['group', 'mario', 'esxi', '3'], {'/groups': (200, names), '/group/mario%20esxi': (200, GROUP)})
        self.assertTrue(asked[-1].endswith('/group/mario%20esxi'), asked)


class RecordTests(unittest.TestCase):
    def test_the_sites_posts_and_screenshots(self):
        group = [dict(GROUP[0], meta='A group.<br/>Second line'), _posts(4)]
        text, _ = _run(['group', 'lockbit', '2'], {'/groups': (200, GROUPS), '/group/lockbit': (200, group)})
        self.assertIn('| **Description** | `A group. / Second line` |', text)
        self.assertIn('| `x[.]onion` | `Blog` | `yes` | `2026-12-01` |', text)
        self.assertIn('| `y[.]onion` | - | `no` | - |', text)
        self.assertIn('#### Posts (4, the last 2)', text)
        self.assertIn('| `2026-12-28 00:00:00` | `Victim 0` | `Data published` | '
                      '[screenshot](https://www.ransomlook.io/screenshots/akira/v0.png) |', text)
        self.assertNotIn('Victim 2', text)
        self.assertEqual(_run.uploads, ['lockbit-x.onion-2026-12-01.png'])

    def test_a_screenshot_that_is_not_base64_is_left_out(self):
        locations = [dict(GROUP[0]['locations'][0], screen='not base64!'),
                     {'fqdn': 'z/z.onion', 'available': True, 'lastscrape': '2026-12-02 00:00:00', 'screen': 'cG5n'}]
        group = [{'meta': None, 'locations': locations}, []]
        text, _ = _run(['group', 'qilin'], {'/groups': (200, GROUPS), '/group/qilin': (200, group)})
        self.assertIn('| `z/z[.]onion` | - | `yes` | - |', text)
        self.assertEqual(_run.uploads, ['qilin-z_z.onion-2026-12-02.png'])

    def test_an_empty_record_is_said(self):
        text, _ = _run(['market', 'hydra'], {'/markets': (200, ['hydra']), '/market/hydra': (200, [])})
        self.assertEqual(text, 'RansomLook has no details of the market `hydra`.')


class NamesTests(unittest.TestCase):
    def test_the_names_width_to_a_row(self):
        text, _ = _run(['groups'], {'/groups': (200, ['qilin', 'Akira', 'lockbit', 'b', 'c', 'd', 'e'])})
        self.assertIn('RansomLook tracks 7 groups.', text)
        self.assertIn('| `Akira` | `b` | `c` | `d` | `e` | `lockbit` |\n| `qilin` | - | - | - | - | - |', text)


class PostsTests(unittest.TestCase):
    def test_the_count_asked_is_shown(self):
        text, asked = _run(['posts', '3'], {'/recent/3': (200, _posts(3))})
        self.assertIn('The newest 3 RansomLook posts:', text)
        self.assertIn('Victim 2', text)

    def test_the_count_is_at_most_a_hundred(self):
        _, asked = _run(['posts', '100000'], {'/recent/100': (200, _posts(2))})
        self.assertTrue(asked[0].endswith('/recent/100'), asked)

    def test_a_word_is_looked_for_in_the_newest_hundred(self):
        answer = _posts(12) + _posts(3, 'qilin')
        text, asked = _run(['posts', 'Qilin', '2'], {'/recent/100': (200, answer)})
        self.assertTrue(asked[0].endswith('/recent/100'), asked)
        self.assertIn('3 of the newest 100 RansomLook posts hold `Qilin`; the first 2:', text)
        self.assertEqual(text.count('| `qilin` |'), 2)
        self.assertNotIn('`akira`', text)

    def test_a_word_no_post_holds_is_said(self):
        self.assertEqual(_run(['posts', 'zz`z'], {'/recent/100': (200, _posts(3))})[0],
                         'None of the newest 100 RansomLook posts holds `zz z`.')

    def test_a_screenshot_path_is_linked_only_when_it_is_one(self):
        posts = [dict(_posts(1)[0], screen='screenshots/mario esxi/a b.png'),
                 dict(_posts(1)[0], screen='screenshots/../../etc/x.png'),
                 dict(_posts(1)[0], screen='https://evil.example/x.png')]
        text, _ = _run(['posts', '3'], {'/recent/3': (200, posts)})
        self.assertIn('[screenshot](https://www.ransomlook.io/screenshots/mario%20esxi/a%20b.png)', text)
        self.assertEqual(text.count('[screenshot]'), 1)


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
