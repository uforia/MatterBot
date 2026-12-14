"""Which indicators people looked up, where and when (#435)."""

import ast
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import matterbot_seen  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_command_output_safety as harness  # noqa: E402

DAY = 86400
NOW = 1_800_000_000.0
POST = 'a' * 26
OTHER_POST = 'b' * 26


class Clock(object):
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


class SettingsTests(unittest.TestCase):
    def test_off_unless_asked_for_and_there_is_a_statefile(self):
        self.assertFalse(matterbot_seen.settings({}).on)
        self.assertFalse(matterbot_seen.settings({'seen': True}).on)
        self.assertFalse(matterbot_seen.settings({'seen': 'yes', 'statefile': 's.db'}).on)
        self.assertTrue(matterbot_seen.settings({'seen': True, 'statefile': 's.db'}).on)
        self.assertIsNone(matterbot_seen.Seen.from_config({'statefile': 's.db'}))

    def test_days_and_names(self):
        chosen = matterbot_seen.settings({'seen': True, 'statefile': 's.db', 'seen_days': '30', 'seen_names': True})
        self.assertEqual((chosen.days, chosen.names), (30, True))
        for bad in (0, -5, 'x', None):
            with self.subTest(bad=bad):
                self.assertEqual(matterbot_seen.settings({'seen_days': bad}).days, matterbot_seen.DEFAULT_DAYS)
        # Only a real True names people.
        self.assertFalse(matterbot_seen.settings({'seen_names': 'yes'}).names)


class StoreCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / 'state.db')
        self.clock = Clock()

    def store(self, **kwargs):
        kwargs.setdefault('clock', self.clock)
        return matterbot_seen.Seen(self.path, **kwargs)

    def typed(self, store, value='185.196.9.74', channel='chan-soc', post=POST, user='user-alice', **modules):
        return store.record(value, 'ip', '@ioc', 'command', modules or {'virustotal': 'ok', 'lolbas': 'empty'},
                            channel=channel, post=post, user=user)

    def rows(self):
        db = sqlite3.connect(self.path)
        try:
            return db.execute('SELECT value, origin, channel, post, key, user, modules FROM seen ORDER BY id').fetchall()
        finally:
            db.close()


class RecordTests(StoreCase):
    def test_a_lookup_is_one_record_with_its_modules(self):
        store = self.store()
        self.assertTrue(self.typed(store))
        (value, origin, channel, post, key, user, modules), = self.rows()
        self.assertEqual((value, origin, channel, post, key), ('185.196.9.74', 'command', 'chan-soc', POST, None))
        self.assertEqual(json.loads(modules), {'virustotal': 'ok', 'lolbas': 'empty'})
        self.assertIsNone(user)    # naming is off

    def test_the_user_only_with_naming_on(self):
        self.typed(self.store(names=True))
        self.assertEqual(self.rows()[0][5], 'user-alice')

    def test_switching_naming_off_forgets_the_names_kept(self):
        self.typed(self.store(names=True))
        self.store().lookups('185.196.9.74')
        self.assertIsNone(self.rows()[0][5])

    def test_a_name_written_by_a_process_with_naming_on_is_not_read_with_it_off(self):
        quiet = self.store()
        quiet.lookups('185.196.9.74')          # has forgotten the names it found
        self.typed(self.store(names=True))     # another process, configured otherwise
        self.assertEqual(self.rows()[0][5], 'user-alice')
        self.assertIsNone(quiet.lookups('185.196.9.74')[0]['user'])

    def test_the_analyst_adds_to_one_record_per_post_and_indicator(self):
        store = self.store()
        for module, outcome in (('virustotal', 'ok'), ('abuseipdb', 'cached'), ('virustotal', 'error')):
            store.note('185.196.9.74', 'ip', '@ai', module, outcome, 'chan-soc', POST)
        store.note('185.196.9.74', 'ip', '@ai', 'shodan', 'ok', 'chan-soc', OTHER_POST)
        store.note('evil.example', 'domain', '@ai', 'crtsh', 'empty', 'chan-soc', POST)
        rows = self.rows()
        self.assertEqual(len(rows), 3)
        self.assertEqual(json.loads(rows[0][6]), {'virustotal': 'error', 'abuseipdb': 'cached'})
        self.assertEqual(rows[0][1], 'analyst')

    def test_records_older_than_the_retention_go_on_the_next_write(self):
        store = self.store(days=30)
        self.typed(store)
        self.clock.now += 31 * DAY
        self.assertEqual(store.lookups('185.196.9.74'), [])     # out of a search at once
        self.typed(store, value='evil.example')
        self.assertEqual([row[0] for row in self.rows()], ['evil.example'])

    def test_the_file_is_only_for_its_owner(self):
        self.store()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_file_that_cannot_be_written_does_not_raise(self):
        os.mkdir(self.path)     # a directory, not a database
        with self.assertLogs('MatterBot', 'ERROR'):
            self.assertFalse(self.typed(self.store()))
            self.assertFalse(self.store().note('185.196.9.74', 'ip', '@ai', 'x', 'ok', 'c', POST))

    def test_an_unknown_origin_is_a_bug(self):
        with self.assertRaises(ValueError):
            self.store().record('185.196.9.74', 'ip', '@ioc', 'channel', {})


class NameTests(StoreCase):
    """The username, kept next to the user id with naming on, for the MCP server (#435 part 2)."""

    def names(self):
        db = sqlite3.connect(self.path)
        try:
            return [row[0] for row in db.execute('SELECT name FROM seen ORDER BY id')]
        finally:
            db.close()

    def test_kept_only_with_naming_on(self):
        self.store().record('1.2.3.4', 'ip', '@ioc', 'command', {}, channel='c', user='u-1', name='alice')
        self.store(names=True).record('1.2.3.4', 'ip', '@ioc', 'command', {}, channel='c', user='u-1', name='alice')
        self.store(names=True).note('1.2.3.4', 'ip', '@ai', 'crtsh', 'ok', 'c', POST, 'u-1', name='alice')
        self.assertEqual(self.names(), [None, 'alice', 'alice'])
        self.assertEqual([r['name'] for r in self.store(names=True).lookups('1.2.3.4')], ['alice', 'alice', None])
        # Read with naming off: not shown, and forgotten.
        self.assertEqual({r['name'] for r in self.store().lookups('1.2.3.4')}, {None})
        self.assertEqual(self.names(), [None, None, None])

    def test_a_name_written_by_a_process_with_naming_on_is_not_read_with_it_off(self):
        quiet = self.store()
        quiet.lookups('1.2.3.4')                  # has forgotten the names it found
        self.store(names=True).record('1.2.3.4', 'ip', '@ioc', 'command', {}, channel='c', user='u-1', name='alice')
        self.assertEqual(self.names(), ['alice'])
        self.assertIsNone(quiet.lookups('1.2.3.4')[0]['name'])

    def test_a_file_from_before_gets_the_column(self):
        db = sqlite3.connect(self.path)
        db.execute('CREATE TABLE seen (id INTEGER PRIMARY KEY, value TEXT NOT NULL, kind TEXT NOT NULL, '
                   'command TEXT NOT NULL, origin TEXT NOT NULL, ts REAL NOT NULL, channel TEXT, post TEXT, '
                   'key TEXT, user TEXT, modules TEXT NOT NULL)')
        db.execute("INSERT INTO seen (value, kind, command, origin, ts, channel, user, modules) "
                   "VALUES ('1.2.3.4', 'ip', '@ioc', 'command', ?, 'c', 'u-1', '{}')", (NOW,))
        db.commit()
        db.close()
        store = self.store(names=True)
        self.assertTrue(store.record('1.2.3.4', 'ip', '@ioc', 'command', {}, channel='c', user='u-2', name='bob'))
        self.assertEqual([(r['user'], r['name']) for r in store.lookups('1.2.3.4')], [('u-2', 'bob'), ('u-1', None)])


class InfoTests(StoreCase):
    """What the bot tells the server: that it writes here, and the start of a link to a post."""

    def test_the_link_base_is_written_with_the_mark_and_cleared_without(self):
        server = self.store(require_marker=True)
        self.assertFalse(server.shared())
        self.assertIsNone(server.permalink())
        self.store().mark(permalink='https://chat.example/team/pl/')
        self.assertTrue(server.shared())
        self.assertEqual(server.permalink(), 'https://chat.example/team/pl/')
        self.store().mark()
        self.assertIsNone(server.permalink())

    def test_the_bot_searches_its_own_file_unmarked(self):
        self.assertTrue(self.store().shared())

    def test_a_file_that_cannot_be_read_is_not_shared(self):
        os.mkdir(self.path)
        server = self.store(require_marker=True)
        with self.assertLogs('MatterBot', level='ERROR'):
            self.assertFalse(server.shared())
        self.assertIsNone(server.permalink())

    def test_the_channels_with_records_within_retention(self):
        store = self.store()
        self.typed(store, channel='chan-b')
        self.typed(store, channel='chan-a')
        self.typed(store, channel='chan-a')
        store.record('1.2.3.4', 'ip', 'ioc_lookup', 'mcp', {}, key='k')
        self.assertEqual(store.channels(), ['chan-a', 'chan-b'])
        # Past the retention period: left out before they are deleted.
        self.clock.now += 91 * DAY
        self.assertEqual(store.channels(), [])


class ChannelAccessTests(StoreCase):
    """Which channels' lookups each person's own MCP key may see."""

    def setUp(self):
        super().setUp()
        self.seen = self.store()
        for channel in ('chan-soc', 'chan-ir', 'chan-left', 'chan-empty'):
            self.typed(self.seen, channel=channel)
        self.members = {'chan-soc': ['u-alice', 'u-bob', 'u-other'], 'chan-ir': ['u-bob'], 'chan-empty': ['u-other']}
        self.asked = []

    def members_of(self, channel):
        self.asked.append(channel)
        if channel not in self.members:
            raise RuntimeError('403: the bot left')
        return self.members[channel]

    def access(self, users=('u-alice', 'u-bob', 'u-carol'), name_of=lambda c: c.upper()):
        return matterbot_seen.channel_access(self.seen, users, self.members_of, name_of)

    def test_each_user_the_channels_they_are_in_with_their_names(self):
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            access = self.access()
        self.assertEqual(access, {'u-alice': {'chan-soc': 'CHAN-SOC'},
                                  'u-bob': {'chan-soc': 'CHAN-SOC', 'chan-ir': 'CHAN-IR'},
                                  'u-carol': {}})
        # A channel the bot cannot read counts as having no members.
        self.assertIn('chan-left', logs.output[0])
        # Once per channel, however many users.
        self.assertEqual(sorted(self.asked), ['chan-empty', 'chan-ir', 'chan-left', 'chan-soc'])

    def test_a_name_that_cannot_be_looked_up_is_a_dash(self):
        def broken(channel):
            raise RuntimeError('gone')
        with self.assertLogs('MatterBot', level='WARNING'):
            self.assertEqual(self.access(users=['u-alice'], name_of=broken), {'u-alice': {'chan-soc': '-'}})

    def test_nobody_asked_about_asks_nothing(self):
        self.assertEqual(self.access(users=[]), {})
        self.assertEqual(self.asked, [])


class AnalystNoteTests(StoreCase):
    """What the AI analyst is told of earlier lookups."""

    def setUp(self):
        super().setUp()
        self.seen = self.store()
        self.typed(self.seen, channel='chan-soc', post=POST, virustotal='ok', shodan='cached', crtsh='empty')
        self.clock.now += 60
        self.seen.note('185.196.9.74', 'ip', '@ai', 'crtsh', 'ok', 'chan-soc', OTHER_POST, 'u-bob')
        self.typed(self.seen, channel='chan-private', post='c' * 26)
        self.seen.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'x': 'ok'}, key='user.alice')

    def note(self, values=('185.196.9.74',), exclude=(), **kwargs):
        return matterbot_seen.analyst_note(self.seen, list(values), 'chan-soc', exclude, **kwargs)

    def test_this_channels_lookups_newest_first(self):
        note = self.note()
        self.assertIn('- `185.196.9.74`: looked up 2 time(s): ', note)
        self.assertIn('with `@ai (analyst)` (1 sources, 1 had data); ', note)
        self.assertIn('with `@ioc` (3 sources, 2 had data).', note)
        self.assertLess(note.index('@ai (analyst)'), note.index('`@ioc`'))
        self.assertIn('not that the indicator is malicious', note)
        # Not another channel's, not one made over MCP.
        self.assertNotIn('ioc_lookup', note)
        self.assertNotIn(' 3 time(s)', note)

    def test_not_those_of_this_thread(self):
        self.assertIn('looked up 1 time(s)', self.note(exclude={OTHER_POST}))
        self.assertEqual(self.note(exclude={POST, OTHER_POST}), '')

    def test_nothing_to_say_is_nothing(self):
        self.assertEqual(self.note(values=['9.9.9.9']), '')
        self.assertEqual(self.note(values=[]), '')
        self.assertEqual(matterbot_seen.analyst_note(None, ['185.196.9.74'], 'chan-soc'), '')

    def test_who_only_with_naming_on(self):
        self.assertNotIn(' by ', self.note(user_name=lambda user: 'bob'))
        self.seen.names = True
        self.seen.note('185.196.9.74', 'ip', '@ai', 'crtsh', 'ok', 'chan-soc', 'd' * 26, 'u-carol', name='carol')
        note = self.note(user_name=lambda user: None)
        self.assertIn(' by carol', note)

    def test_a_few_lookups_of_a_few_indicators(self):
        for n in range(5):
            self.clock.now += 1
            self.typed(self.seen, channel='chan-soc', post=f'{n}' * 26)
        note = self.note(per_value=3)
        self.assertIn('looked up 7 time(s)', note)
        self.assertIn('; 4 more before that.', note)
        values = [f'10.0.0.{n}' for n in range(12)]
        for value in values:
            self.typed(self.seen, value=value, channel='chan-soc')
        self.assertEqual(self.note(values=values, max_values=10).count('\n- `'), 10)

    def test_a_hostile_value_stays_in_its_code_span(self):
        url = 'http://evil.example/`](x)'
        self.typed(self.seen, value=url, channel='chan-soc')
        self.assertIn('`http://evil.example/%60](x)`', self.note(values=[url]))

    def test_a_search_that_fails_is_nothing(self):
        os.remove(self.path)
        os.mkdir(self.path)
        with self.assertLogs('MatterBot', level='ERROR'):
            self.assertEqual(self.note(), '')


class MarkerTests(StoreCase):
    def test_a_server_records_only_in_a_file_the_bot_marked(self):
        server = self.store(require_marker=True)
        with self.assertLogs('MatterBot', 'WARNING') as logged:
            self.assertFalse(server.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'x': 'ok'}, key='k'))
        self.assertIn('has never marked this file', logged.output[0])
        self.assertEqual(self.rows(), [])
        self.assertTrue(self.store().mark())
        self.assertTrue(server.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'x': 'ok'}, key='k'))
        self.assertEqual(len(self.rows()), 1)

    def test_the_bot_needs_no_marker(self):
        self.assertTrue(self.typed(self.store()))


class VisibilityTests(StoreCase):
    def setUp(self):
        super().setUp()
        self.seen = self.store(names=True)
        self.typed(self.seen, channel='chan-soc')
        self.clock.now += 60
        self.typed(self.seen, channel='chan-private', post=OTHER_POST)
        self.clock.now += 60
        self.seen.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'x': 'ok'}, key='user.alice')
        self.clock.now += 60
        self.seen.record('185.196.9.74', 'ip', 'virustotal', 'mcp', {'virustotal': 'ok'}, key='ci-pipeline')

    def where(self, records):
        return [r['channel'] or r['key'] for r in records]

    def test_channels_by_membership_and_newest_first(self):
        records = self.seen.visible('185.196.9.74', lambda c: c == 'chan-soc')
        self.assertEqual(self.where(records), ['chan-soc'])
        records = self.seen.visible('185.196.9.74', lambda c: True)
        self.assertEqual(self.where(records), ['chan-private', 'chan-soc'])

    def test_mcp_records_by_key_and_with_naming_on_to_everyone_asked_for(self):
        self.assertEqual(self.where(self.seen.visible('185.196.9.74', lambda c: False, keys={'user.alice'})),
                         ['user.alice'])
        self.assertEqual(self.where(self.seen.visible('185.196.9.74', lambda c: False, all_mcp=True)),
                         ['ci-pipeline', 'user.alice'])

    def test_with_naming_off_mcp_records_are_only_their_keys(self):
        quiet = self.store(names=False)
        self.assertEqual(self.where(quiet.visible('185.196.9.74', lambda c: False, all_mcp=True)), [])
        self.assertEqual(self.where(quiet.visible('185.196.9.74', lambda c: False, keys={'ci-pipeline'})),
                         ['ci-pipeline'])

    def test_membership_asks_once_per_channel_and_a_refusal_hides(self):
        asked = []

        def ask(channel):
            asked.append(channel)
            if channel != 'chan-soc':
                raise RuntimeError('403')
        member_of = matterbot_seen.membership(ask, known={'dm-alice'})
        self.assertEqual([member_of(c) for c in ('chan-soc', 'chan-x', 'chan-soc', 'dm-alice')],
                         [True, False, True, True])
        self.assertEqual(asked, ['chan-soc', 'chan-x'])


class AnswerTests(StoreCase):
    def setUp(self):
        super().setUp()
        self.seen = self.store()
        self.typed(self.seen, channel='chan-soc')
        self.clock.now += 60
        self.typed(self.seen, channel='chan-private', post=OTHER_POST, virustotal='ok', shodan='cached',
                   crtsh='empty', lolbas='timeout')

    def ask(self, params=('185.196.9[.]74',), chanid='chan-soc', direct=False, member_of=lambda c: True, **kwargs):
        kwargs.setdefault('channel_name', {'chan-soc': 'SOC', 'chan-private': 'IR war room'}.get)
        kwargs.setdefault('permalink', lambda post: f'https://chat.example/team/pl/{post}')
        return matterbot_seen.answer(self.seen, list(params), chanid, direct, member_of, **kwargs)

    def text(self, result):
        return result['messages'][0]['text']

    def test_in_a_channel_only_that_channels_lookups_whatever_membership_says(self):
        text = self.text(self.ask())
        self.assertIn('was looked up 1 time(s) in this channel', text)
        self.assertIn('`SOC`', text)
        self.assertNotIn('IR war room', text)
        self.assertIn(f'[open](https://chat.example/team/pl/{POST})', text)

    def test_in_a_direct_message_every_channel_the_asker_is_in(self):
        text = self.text(self.ask(chanid='dm-alice', direct=True, member_of=lambda c: c == 'chan-private'))
        self.assertIn('in the channels you are in', text)
        self.assertIn('IR war room', text)
        self.assertIn('`4, 2 had data`', text)
        self.assertNotIn('`SOC`', text)

    def test_nobody_looked(self):
        self.assertEqual(self.text(self.ask(chanid='chan-other')),
                         'Nobody looked up `185.196.9.74` in this channel in the last 90 days.')

    def test_not_an_indicator_and_off(self):
        for params in ([], ['certutil'], ['a', 'b']):
            with self.subTest(params=params):
                self.assertEqual(self.text(self.ask(params)), matterbot_seen.USAGE)
        self.assertEqual(self.text(matterbot_seen.answer(None, ['1.2.3.4'], 'c', False, None)), matterbot_seen.OFF)

    def test_who_only_with_naming_on(self):
        self.assertNotIn('Who', self.text(self.ask()))
        self.seen.names = True
        self.typed(self.seen, user='user-bob')
        text = self.text(self.ask(user_name={'user-bob': 'bob'}.get))
        self.assertIn('| Who |', text)
        self.assertIn('`bob`', text)

    def test_a_name_that_cannot_be_looked_up_is_left_out(self):
        def broken(_):
            raise RuntimeError('mattermost down')
        text = self.text(self.ask(channel_name=broken, permalink=broken))
        self.assertIn('`-`', text)
        self.assertNotIn('[open]', text)

    def test_a_hostile_channel_name_stays_in_its_cell(self):
        text = self.text(self.ask(channel_name=lambda c: harness.HOSTILE))
        self.assertEqual(harness._escapes(text)[0], [], text)

    def test_a_link_is_only_a_plain_web_address(self):
        for link in ('javascript:alert(1)', 'https://chat.example/x)[y](https://evil.example', None):
            with self.subTest(link=link):
                self.assertNotIn('[open]', self.text(self.ask(permalink=lambda post, link=link: link)))

    def test_a_hostile_query_stays_in_its_code_span(self):
        self.seen.record('https://evil.example/a`@all', 'url', '@ioc', 'command', {'x': 'ok'}, channel='chan-soc')
        for text in (self.text(self.ask(['https://evil.example/a`@all'])),
                     self.text(self.ask(['https://evil.example/b`@all']))):
            with self.subTest(text=text[:40]):
                self.assertEqual(harness._escapes(text)[0], [], text)

    def test_mcp_and_analyst_records_say_so(self):
        self.seen.note('185.196.9.74', 'ip', '@ai', 'virustotal', 'ok', 'chan-soc', 'c' * 26)
        self.seen.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'x': 'ok'}, key='user.alice')
        text = self.text(self.ask(chanid='dm-alice', direct=True, member_of=lambda c: c == 'chan-soc',
                                  own_keys={'user.alice'}))
        self.assertIn('`@ai (analyst)`', text)
        self.assertIn('`ioc_lookup (key user.alice)`', text)
        self.assertIn('`MCP`', text)

    def test_over_mcp_the_scope_and_only_in_a_shared_file(self):
        text = self.text(self.ask(direct=True, scope='in the lookups this key may see'))
        self.assertIn('looked up 2 time(s) in the lookups this key may see in the last 90 days', text)
        server = self.store(require_marker=True)
        self.seen = server
        self.assertEqual(self.text(self.ask(direct=True)), matterbot_seen.NOT_SHARED)
        self.store().mark()
        self.assertIn('looked up 2 time(s)', self.text(self.ask(direct=True)))

    def test_who_falls_back_to_the_name_kept(self):
        self.seen.names = True
        self.seen.record('185.196.9.74', 'ip', '@ioc', 'command', {}, channel='chan-soc', user='u-9', name='nina')
        self.assertIn('| `nina` |', self.text(self.ask()))
        self.assertIn('| `Nina Live` |', self.text(self.ask(user_name=lambda user: 'Nina Live')))

    def test_a_channel_answer_never_shows_mcp_lookups(self):
        # Whatever it posts in a channel, every member of it reads.
        self.seen.names = True
        self.seen.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'x': 'ok'}, key='user.alice')
        text = self.text(self.ask(own_keys={'user.alice'}))
        self.assertNotIn('MCP', text)
        self.assertIn('looked up 1 time(s) in this channel', text)

    def test_the_newest_ten_and_how_many_more(self):
        for _ in range(12):
            self.clock.now += 1
            self.typed(self.seen)
        text = self.text(self.ask())
        self.assertIn('looked up 13 time(s) in this channel in the last 90 days; the 10 newest', text)


MATTERBOT = ROOT / 'matterbot.py'


def _method(name):
    source = MATTERBOT.read_text()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(source, node)
    raise AssertionError(name)


class BotWiringTests(unittest.TestCase):
    """matterbot.py cannot be imported without its dependencies, so its part is
    read from the source: where lookups are recorded, and what `@seen` is given."""

    def test_a_typed_command_is_one_record_after_all_its_modules_ran(self):
        source = _method('handle_post')
        gather = source.index('outcomes = await asyncio.gather(*(_run_module(m) for m in modules_to_run))')
        record = source.index("self._seen.record, value, indicator_type, command, 'command',")
        self.assertLess(gather, record)
        self.assertIn('if self._seen and indicator_type:', source[gather:record])
        self.assertIn("dict(zip(modules_to_run, outcomes)), channel=chanid, post=post['id'],", source)
        # Only a recognised indicator is recorded.
        self.assertIn('value, indicator_type = cmdutils.classify(params[0])', source)
        self.assertIn('value = indicator_type = None', source)

    def test_every_module_run_says_how_it_went(self):
        source = _method('call_module')
        for status in ("return 'ok' if matterbot_core.result_text(result) else 'empty'",
                       "return 'limited'", "return 'error'"):
            self.assertIn(status, source)
        self.assertIn("return 'timeout'", _method('handle_post'))
        self.assertIn('return await self.call_module(', _method('handle_post'))

    def test_seen_is_a_command_of_its_own_at_the_start_of_a_line(self):
        source = _method('handle_post')
        self.assertIn('or (idx == 0 and word.lower() in matterbot_seen.COMMANDS)', source)
        self.assertIn('elif command in matterbot_seen.COMMANDS:', source)
        self.assertIn('await self.seen_message(userid, params, chaninfo, rootid)', source)

    def test_seen_is_answered_by_matterbot_seen_with_the_asker_and_the_channel(self):
        source = _method('seen_message')
        self.assertIn("self._seen, params, chanid, chaninfo['type'] == 'D', member_of,", source)
        self.assertIn('self.mmDriver.channels.get_channel_member(channel, userid), known={chanid}', source)
        self.assertIn('own_keys={matterbot_keys.SELF_PREFIX + str(username).lower()} if username else set(),', source)

    def test_the_analyst_notes_its_lookups_only_when_recording_is_on(self):
        self.assertIn('note_lookup=self._ai_note if self._seen else None,', _method('__init__'))
        note = _method('_ai_note')
        self.assertIn("self._seen.note, value, kind, self.ai.bind, module, status, ctx['chanid'], ctx['post_id'],",
                      note)
        self.assertIn("ctx['userid'], name=ctx['username']))", note)

    def test_the_analyst_is_told_of_earlier_lookups_only_when_recording_is_on(self):
        self.assertIn('seen_note=self._ai_seen if self._seen else None,', _method('__init__'))
        seen = _method('_ai_seen')
        self.assertIn("matterbot_seen.analyst_note, self._seen, values, ctx['chanid'], thread,", seen)
        self.assertIn('run_in_executor', seen)

    def test_a_typed_command_keeps_the_username_too(self):
        self.assertIn("user=userid, name=username))", _method('handle_post'))

    def test_self_service_keys_get_their_channels_with_their_modules(self):
        sync = _method('_mcp_sync_forever')
        self.assertLess(sync.index('channels = self._seen_access(owners)'),
                        sync.index('store.refresh(userid, modules, channels.get(userid, {}))'))
        self.assertIn('matterbot_seen.channel_access(self._seen, active, self._channel_members,',
                      _method('_seen_access'))

    def test_the_bot_marks_the_file_when_it_starts(self):
        source = _method('__init__')
        self.assertIn('self._seen = matterbot_seen.Seen.from_config(options.Modules)', source)
        self.assertIn('if self._seen and self._seen.mark(permalink=self._seen_permalink):', source)
        # The link base is worked out before it is written.
        self.assertLess(source.index('self._seen_permalink = matterbot_seen.permalink_base(options.Matterbot)'),
                        source.index('self._seen.mark(permalink=self._seen_permalink)'))
        # Before the analyst is built, which reads self._seen.
        self.assertLess(source.index('self._seen = matterbot_seen.Seen.from_config('),
                        source.index('self.ai = ai_analyst.AIAnalyst('))

    def test_the_mcp_server_records_only_in_a_file_the_bot_marked(self):
        source = (ROOT / 'matterbot_mcp.py').read_text()
        self.assertIn('seen = matterbot_seen.Seen.from_config(modules, require_marker=True)', source)


class PermalinkTests(unittest.TestCase):
    def test_from_the_connection_settings_or_siteurl(self):
        self.assertEqual(matterbot_seen.permalink_base({'scheme': 'https', 'host': 'chat.example', 'port': 443,
                                                        'teamname': 'soc'}), 'https://chat.example/soc/pl/')
        self.assertEqual(matterbot_seen.permalink_base({'scheme': 'http', 'host': 'mm', 'port': 8065,
                                                        'teamname': 'soc'}), 'http://mm:8065/soc/pl/')
        self.assertEqual(matterbot_seen.permalink_base({'siteurl': 'https://chat.example/', 'host': 'mm',
                                                        'teamname': 'soc'}), 'https://chat.example/soc/pl/')
        self.assertIsNone(matterbot_seen.permalink_base({'host': 'mm'}))


if __name__ == '__main__':
    unittest.main()
