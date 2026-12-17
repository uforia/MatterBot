"""The feedsearch command: what the feeds said about a CVE or an ATT&CK technique (#434).

The posts it shows are third-party text, some of it written by attackers (the
names on a leak site), so they are judged as module output is: by R1 of
test_command_output_safety, on the message the bot renders.
"""

import importlib
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import feedstore  # noqa: E402
import test_command_output_safety as harness  # noqa: E402
from commands import cmdutils  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

command = importlib.import_module('commands.feedsearch.command')


class FeedsearchTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / 'posts.db')
        saved = dict(feedstore._configured)
        self.addCleanup(feedstore._configured.update, saved)
        feedstore.configure({'feedstore': self.path, 'feedstore_days': 90})
        self.now = time.time()

    def keep(self, text, link='https://blog.example/a', module='blog', days_ago=1):
        feedstore.record(self.path, module, [(text, link)], 90, now=self.now - days_ago * 86400)

    def from_article(self, value, link='https://blog.example/b'):
        feedstore.record(self.path, 'blog', [('Blog: a loader', link)], 90, now=self.now - 3600, articles=True)
        (post, _link), = feedstore.due_articles(self.path, 10)
        feedstore.article_read(self.path, post, {value})

    def run_query(self, *params):
        result = to_legacy(command.process('@feedsearch', 'soc', 'analyst', list(params), [], None))
        return result['messages'][0]

    def test_it_declares_what_it_looks_up_and_is_a_tool(self):
        declared = cmdutils.declared(command.process)
        self.assertEqual(set(declared['accepts']), {
            cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1,
            cmdutils.SHA256, cmdutils.CVE, cmdutils.TECHNIQUE})
        self.assertTrue(declared['aitool'])

    def test_the_posts_newest_first(self):
        self.keep('NCSC: [Fortinet fixes CVE-2026-1234](https://ncsc.example/1)\n>Patch now.\n',
                  link='https://ncsc.example/1', module='ncsc', days_ago=3)
        self.keep('Blog: [Exploited: CVE-2026-1234](https://blog.example/2)', link='https://blog.example/2')
        text = self.run_query('cve-2026-1234')['text']
        self.assertIn('2 feed post(s) of the last 90 days mention `CVE-2026-1234`:', text)
        rows = [line for line in text.splitlines() if line.startswith('| `')]
        self.assertEqual(len(rows), 2)
        self.assertIn('`blog`', rows[0])
        self.assertIn('`Blog: Exploited: CVE-2026-1234`', rows[0])
        self.assertIn('[open](https://blog.example/2)', rows[0])
        self.assertIn('`NCSC: Fortinet fixes CVE-2026-1234`', rows[1])
        self.assertIn(time.strftime('`%Y-%m-%d`', time.gmtime(self.now - 3 * 86400)), rows[1])

    def test_a_technique_finds_its_sub_techniques(self):
        self.keep('Blog: [PowerShell loaders](https://blog.example/p)\n>T1059.001 everywhere\n')
        self.assertIn('mention `T1059`', self.run_query('t1059')['text'])

    def test_it_says_how_many_more_there_are(self):
        for number in range(command.settings.RESULTS + 2):
            self.keep(f'Blog: [Part {number} on CVE-2026-1234](https://blog.example/{number})',
                      link=f'https://blog.example/{number}')
        text = self.run_query('CVE-2026-1234')['text']
        self.assertIn(f'{command.settings.RESULTS + 2} feed post(s) of the last 90 days mention '
                      f'`CVE-2026-1234`; the {command.settings.RESULTS} newest:', text)

    def test_nothing_found(self):
        self.keep('Blog: [Something else, CVE-2026-9999](https://blog.example/a)')
        self.assertEqual(self.run_query('CVE-2026-1234'),
                         {'text': 'Feed search: no feed post of the last 90 days mentions `CVE-2026-1234`.'})

    def test_no_store(self):
        self.assertEqual(self.run_query('CVE-2026-1234'),
                         {'text': 'Feed search: no feed post has been stored yet.'})
        feedstore.configure({})
        self.assertEqual(self.run_query('CVE-2026-1234'),
                         {'text': 'Feed search: the feed store is switched off (Modules.feedstore).'})

    def test_an_unreadable_store_says_so_without_the_error(self):
        Path(self.path).write_text('not a database, ' * 100)
        with self.assertLogs('MatterBot', 'ERROR') as logged:
            self.assertEqual(self.run_query('CVE-2026-1234'),
                             {'text': 'Feed search: the feed store cannot be read; see the bot log.'})
        self.assertIn('unreadable', logged.output[0])

    def test_anything_else_gets_the_usage(self):
        for params in ([], ['AS15169'], ['10.0.0.0/8'], ['certutil'], ['T1059.01']):
            with self.subTest(params=params):
                self.assertIn('give one indicator', self.run_query(*params)['text'])

    def test_a_hostile_post_stays_in_its_cell(self):
        self.keep(f'CVE-2026-1234 {harness.HOSTILE} [x](https://evil.example/y)')
        message = self.run_query('CVE-2026-1234')
        lines = [message['text']] + harness._card_lines(message.get('card'))
        for text in lines:
            problems, _shown = harness._escapes(text)
            self.assertEqual(problems, [], text)

    def test_a_hostile_link_cannot_close_its_own(self):
        self.keep('Blog: CVE-2026-1234', link='https://evil.example/a)[b](https://other.example)|`x` @all')
        text = self.run_query('CVE-2026-1234')['text']
        row = next(line for line in text.splitlines() if line.startswith('| `'))
        self.assertIn('[open](https://evil.example/a%29%5Bb%5D%28https://other.example%29%7C%60x%60%20@all)', row)
        self.assertEqual(row.count('|'), 6)

    def test_a_hostile_query_stays_in_its_code_span(self):
        # A URL can hold a backtick; the reply echoes the query in a code span.
        query = 'https://evil.example/a`@all'
        self.keep('Blog: CVE-2026-1234')
        nothing = self.run_query(query)['text']
        self.from_article(query)
        found = self.run_query(query)['text']
        for text in (nothing, found):
            with self.subTest(text=text[:40]):
                self.assertEqual(harness._escapes(text)[0], [], text)
                self.assertIn('`https://evil.example/a%60@all`', text)

    def test_a_value_only_the_article_names_says_so(self):
        self.from_article('192.0.2.74')
        text = self.run_query('192.0.2.74')['text']
        self.assertIn('Found in the article', text)
        self.assertIn('| `the article` |', text)

    # feedarticles keeps the form feedstore.canonical() gives, and the query is put in that form too.
    def test_an_ipv6_address_is_found_however_it_is_written(self):
        self.from_article(feedstore.canonical('2001:DB8:0:0:0:0:0:1', 'ipv6'))
        self.assertIn('mention `2001:db8::1`', self.run_query('2001:db8::1')['text'])
        self.assertIn('mention `2001:db8::1`', self.run_query('2001:DB8:0:0:0:0:0:1')['text'])

    def test_a_url_is_found_whatever_the_case_of_its_host(self):
        self.from_article(feedstore.canonical('https://EVIL.example.net/A.php', 'url'))
        self.assertIn('1 feed post(s)', self.run_query('hxxps://evil[.]EXAMPLE[.]net/A.php')['text'])
        self.assertIn('1 feed post(s)', self.run_query('HXXPS://evil[.]example[.]net/A.php')['text'])
        self.assertIn('no feed post', self.run_query('https://evil.example.net/a.php')['text'])

    def test_the_echoed_value_stays_on_its_line(self):
        self.assertEqual(command._code('a`b\nc\rd'), 'a%60b%0Ac%0Dd')

    def test_only_web_links_are_links(self):
        for link in ('javascript:alert(1)', 'ftp://files.example/a', 'https://', None, 'http://[::1'):
            with self.subTest(link=link):
                self.assertEqual(command._link(link), '-')


if __name__ == '__main__':
    unittest.main()
