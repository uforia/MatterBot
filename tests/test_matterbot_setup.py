"""Tests for matterbot_setup.py: setting up a channel the bot was added to, in a
direct message to a bot admin.

The conversation and the store run on the standard library. What matterbot.py
does with them is checked by reading its source: it cannot be imported without
Mattermost.
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import matterbot_setup
from matterbot_setup import Context, Session, SetupStore

MATTERBOT = ROOT / 'matterbot.py'
ADMIN = 'a' * 26
OTHER_ADMIN = 'b' * 26
BOT = 'c' * 26


def context(**changes):
    values = dict(
        channel='Incident 42',
        commands={'crtsh': {'chans': []}, 'shodan': {'chans': []}, 'virustotal': {'chans': []}},
        paid=['shodan', 'virustotal'],
        bound=[],
        topics={'Advisories': ['cisa', 'ncsc'], 'News': ['bleeping']},
        feeds=['bleeping', 'cisa', 'ncsc'],
        welcome=True,
    )
    values.update(changes)
    return Context(**values)


def session(step, answers=None):
    return Session('chan1', 'incident-42', ADMIN, None, step, dict(answers or {}), 0.0, 0.0, False)


class Clock(object):
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class WhoIsAskedTests(unittest.TestCase):
    def test_only_user_ids_are_admins_to_message(self):
        self.assertEqual(matterbot_setup.admin_ids([ADMIN, 'system_admin', '', None, OTHER_ADMIN]),
                         [ADMIN, OTHER_ADMIN])
        self.assertEqual(matterbot_setup.admin_ids(None), [])

    def test_the_newest_post_about_the_bot_names_who_added_it(self):
        posts = {'order': ['p3', 'p2', 'p1'], 'posts': {
            'p3': {'type': '', 'message': 'hello'},
            'p2': {'type': 'system_add_to_channel', 'props': {'userId': ADMIN, 'addedUserId': BOT}},
            'p1': {'type': 'system_add_to_channel', 'props': {'userId': OTHER_ADMIN, 'addedUserId': BOT}},
        }}
        self.assertEqual(matterbot_setup.adder_of(posts, BOT), ADMIN)

    def test_a_post_about_someone_else_names_nobody(self):
        posts = {'order': ['p1'], 'posts': {
            'p1': {'type': 'system_add_to_channel', 'props': {'userId': ADMIN, 'addedUserId': OTHER_ADMIN}}}}
        self.assertIsNone(matterbot_setup.adder_of(posts, BOT))
        self.assertIsNone(matterbot_setup.adder_of(None, BOT))
        self.assertIsNone(matterbot_setup.adder_of({'order': ['gone'], 'posts': {}}, BOT))

    def test_a_message_that_starts_with_a_command_is_not_an_answer(self):
        words = {'!map', '@ioc', '!setup'}
        self.assertFalse(matterbot_setup.is_answer('!map status', words))
        self.assertFalse(matterbot_setup.is_answer('@IOC 8.8.8.8', words))
        self.assertFalse(matterbot_setup.is_answer('   ', words))
        self.assertTrue(matterbot_setup.is_answer('free', words))
        # A welcome text may name a command further on.
        self.assertTrue(matterbot_setup.is_answer('Welcome! Use @ioc to look things up.', words))


class StepTests(unittest.TestCase):
    def test_every_question_in_order(self):
        steps, step, answers = [], None, {'welcome': True}
        while True:
            step = matterbot_setup.next_step(step, context(), answers)
            if not step:
                break
            steps.append(step)
        self.assertEqual(steps, ['modules', 'feeds', 'welcome', 'delivery'])

    def test_no_question_about_what_the_bot_does_not_have(self):
        ctx = context(feeds=[], topics={}, welcome=False)
        self.assertEqual(matterbot_setup.next_step('modules', ctx, {}), None)
        self.assertEqual(matterbot_setup.next_step(None, ctx, {}), 'modules')

    def test_no_delivery_question_without_a_welcome(self):
        self.assertIsNone(matterbot_setup.next_step('welcome', context(), {}))
        self.assertEqual(matterbot_setup.next_step('welcome', context(), {'welcome': True}), 'delivery')

    def test_every_step_has_a_question(self):
        for step in matterbot_setup.STEPS:
            self.assertTrue(matterbot_setup.prompt(step, context()))
        with self.assertRaises(ValueError):
            matterbot_setup.prompt('nonsense', context())

    def test_the_modules_question_counts_the_groups_and_says_what_is_there(self):
        text = matterbot_setup.prompt('modules', context(bound=['crtsh']))
        self.assertIn('`free` (1), `paid` (2), `all` (3)', text)
        self.assertIn('It has now: `crtsh`', text)


class AnswerTests(unittest.TestCase):
    def test_a_group_binds_its_modules_and_moves_on(self):
        outcome = matterbot_setup.answer(session('modules'), 'paid', context())
        self.assertEqual(outcome.actions, [('bind', ['shodan', 'virustotal'])])
        self.assertEqual(outcome.step, 'feeds')
        self.assertEqual(outcome.answers['modules'], ['shodan', 'virustotal'])
        self.assertIn('**Feeds.**', outcome.text)

    def test_an_unknown_module_asks_again_and_changes_nothing(self):
        outcome = matterbot_setup.answer(session('modules'), 'crtsh nosuchthing', context())
        self.assertEqual((outcome.step, outcome.actions), ('modules', []))
        self.assertIn('`nosuchthing`', outcome.text)
        self.assertNotIn('modules', outcome.answers)

    def test_an_empty_group_asks_again(self):
        outcome = matterbot_setup.answer(session('modules'), 'paid', context(paid=[]))
        self.assertEqual((outcome.step, outcome.actions), ('modules', []))
        self.assertIn('`paid` holds no module', outcome.text)

    def test_skip_adds_nothing_and_moves_on(self):
        for word in ('skip', 'None', 'no'):
            outcome = matterbot_setup.answer(session('modules'), word, context())
            self.assertEqual((outcome.step, outcome.actions), ('feeds', []))

    def test_cancel_stops_and_says_what_stays(self):
        outcome = matterbot_setup.answer(session('feeds', {'modules': ['crtsh']}), 'cancel', context())
        self.assertIsNone(outcome.step)
        self.assertEqual(outcome.actions, [])
        self.assertIn('What you chose stays: command modules `crtsh`', outcome.text)
        outcome = matterbot_setup.answer(session('modules'), 'Stop', context())
        self.assertIn('Nothing was changed', outcome.text)

    def test_a_topic_stands_for_its_feeds_whatever_its_case(self):
        outcome = matterbot_setup.answer(session('feeds'), 'advisories', context())
        self.assertEqual(outcome.actions, [('subscribe', ['cisa', 'ncsc'])])
        self.assertEqual(outcome.step, 'welcome')

    def test_an_unknown_feed_asks_again(self):
        outcome = matterbot_setup.answer(session('feeds'), 'News nosuchfeed', context())
        self.assertEqual((outcome.step, outcome.actions), ('feeds', []))
        self.assertIn('`nosuchfeed`', outcome.text)

    def test_the_welcome_is_kept_as_written(self):
        text = "Welcome {user}!\n\n- Read the pinned post\n- Ask in ~general"
        outcome = matterbot_setup.answer(session('welcome'), '  ' + text + '\n', context())
        self.assertEqual(outcome.actions, [('welcome', text)])
        self.assertEqual(outcome.step, 'delivery')

    def test_a_delivery_that_is_not_one_asks_again(self):
        outcome = matterbot_setup.answer(session('delivery', {'welcome': True}), 'email', context())
        self.assertEqual((outcome.step, outcome.actions), ('delivery', []))

    def test_the_last_answer_ends_with_the_status_of_the_modules_and_a_summary(self):
        before = {'modules': ['crtsh'], 'feeds': ['cisa'], 'welcome': True}
        outcome = matterbot_setup.answer(session('delivery', before), 'Both', context())
        self.assertIsNone(outcome.step)
        self.assertEqual(outcome.actions, [('delivery', 'both'), ('status', ['crtsh'])])
        self.assertIn('is done', outcome.text)
        self.assertIn('Command modules added: `crtsh`', outcome.text)
        self.assertIn('Feeds added: `cisa`', outcome.text)
        self.assertIn('delivered as `both`', outcome.text)

    def test_no_status_when_no_module_was_added(self):
        outcome = matterbot_setup.answer(session('welcome'), 'skip', context())
        self.assertIsNone(outcome.step)
        self.assertEqual(outcome.actions, [])
        self.assertIn('No command modules added', outcome.text)
        self.assertIn('No welcome set', outcome.text)

    def test_the_summary_leaves_out_what_the_bot_does_not_have(self):
        text = matterbot_setup.summary(context(feeds=[], welcome=False), {})
        self.assertNotIn('Feeds', text)
        self.assertNotIn('welcome set', text.lower())


class TextTests(unittest.TestCase):
    def test_a_channel_name_cannot_leave_its_code_span(self):
        ctx = context(channel='evil` **bold** `x')
        for text in (matterbot_setup.intro(ctx), matterbot_setup.prompt('modules', ctx),
                     matterbot_setup.summary(ctx, {}), matterbot_setup.unattended(ctx),
                     matterbot_setup.waiting(ctx, 'other`one'), matterbot_setup.removed('a`b')):
            self.assertEqual(text.count('`') % 2, 0, text)
            self.assertNotIn('evil`', text)

    def test_the_intro_names_who_added_the_bot_or_says_it_was_asked(self):
        self.assertIn('by @alice', matterbot_setup.intro(context(), by='alice'))
        asked = matterbot_setup.intro(context(), asked=True)
        self.assertIn('as you asked', asked)
        self.assertNotIn('I was added', asked)

    def test_busy_repeats_the_question_only_to_the_admin_answering_it(self):
        self.assertIn('**Feeds.**', matterbot_setup.busy(context(), 'feeds'))
        self.assertIn('another bot admin', matterbot_setup.busy(context()))


class FeedTests(unittest.TestCase):
    def feedmap(self):
        return {'TOPICS': {'Advisories': ['cisa']}, 'MODULES': {
            'cisa': {'NAME': 'CISA', 'CHANNELS': ['soc']},
            'ncsc': {'NAME': 'NCSC'},
            'broken': {},
        }}

    def test_subscribing_adds_the_channel_once(self):
        feedmap = self.feedmap()
        self.assertEqual(matterbot_setup.subscribe(feedmap, 'incident-42', ['cisa', 'ncsc', 'broken', 'gone']),
                         ['cisa', 'ncsc'])
        self.assertEqual(feedmap['MODULES']['cisa']['CHANNELS'], ['soc', 'incident-42'])
        self.assertEqual(feedmap['MODULES']['ncsc']['CHANNELS'], ['incident-42'])
        self.assertEqual(matterbot_setup.subscribe(feedmap, 'incident-42', ['cisa']), [])
        self.assertNotIn('CHANNELS', feedmap['MODULES']['broken'])

    def test_all_is_every_feed(self):
        self.assertEqual(matterbot_setup.select_feeds(['*'], {}, ['b', 'a']), (['a', 'b'], []))

    def test_the_answer_to_a_feeds_step(self):
        self.assertIn('`cisa`', matterbot_setup.subscribed_text(['cisa'], 'Incident 42'))
        self.assertIn('had those feeds already', matterbot_setup.subscribed_text([], 'Incident 42'))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / 'state.db'
        self.clock = Clock()

    def tearDown(self):
        self.folder.cleanup()

    def store(self, **kwargs):
        return SetupStore(self.path, clock=self.clock, **kwargs)

    def test_a_second_channel_waits_for_the_first(self):
        store = self.store()
        first, new = store.start('c1', 'one', ADMIN, 'modules', added_by=ADMIN)
        self.assertTrue(new)
        self.assertFalse(first.queued)
        self.clock.now += 1
        second, new = store.start('c2', 'two', ADMIN, 'modules')
        self.assertTrue(new)
        self.assertTrue(second.queued)
        self.assertEqual(store.active(ADMIN).channel_id, 'c1')
        # Another admin is not held up.
        third, _ = store.start('c3', 'three', OTHER_ADMIN, 'modules')
        self.assertFalse(third.queued)

    def test_starting_a_channel_twice_gives_back_the_first(self):
        store = self.store()
        store.start('c1', 'one', ADMIN, 'modules')
        again, new = store.start('c1', 'one', OTHER_ADMIN, 'modules')
        self.assertFalse(new)
        self.assertEqual(again.admin_id, ADMIN)

    def test_answers_survive_a_restart(self):
        self.store().start('c1', 'one', ADMIN, 'modules', answers={'asked': True})
        self.store().advance('c1', 'feeds', {'asked': True, 'modules': ['crtsh']})
        active = self.store().active(ADMIN)
        self.assertEqual(active.step, 'feeds')
        self.assertEqual(active.answers, {'asked': True, 'modules': ['crtsh']})

    def test_finishing_starts_the_next_one(self):
        store = self.store()
        store.start('c1', 'one', ADMIN, 'modules')
        self.clock.now += 1
        store.start('c2', 'two', ADMIN, 'modules')
        following = store.finish('c1')
        self.assertEqual(following.channel_id, 'c2')
        self.assertFalse(following.queued)
        self.assertIsNone(store.finish('c2'))
        self.assertIsNone(store.active(ADMIN))

    def test_an_unanswered_setup_is_dropped_and_the_next_can_start(self):
        store = self.store(expires=60)
        store.start('c1', 'one', ADMIN, 'modules')
        self.clock.now += 1
        store.start('c2', 'two', ADMIN, 'modules')
        self.clock.now += 61
        self.assertIsNone(store.active(ADMIN))
        self.assertEqual(store.promote(ADMIN).channel_id, 'c2')
        self.assertIsNone(store.promote(ADMIN))

    def test_a_new_setup_after_an_expired_one_does_not_wait(self):
        store = self.store(expires=60)
        store.start('c1', 'one', ADMIN, 'modules')
        self.clock.now += 61
        fresh, _ = store.start('c2', 'two', ADMIN, 'modules')
        self.assertFalse(fresh.queued)

    def test_leaving_a_channel_drops_its_setup(self):
        store = self.store()
        store.start('c1', 'one', ADMIN, 'modules')
        self.clock.now += 1
        store.start('c2', 'two', ADMIN, 'modules')
        self.clock.now += 1
        store.start('c3', 'three', ADMIN, 'modules')
        dropped, following = store.forget('c3')
        self.assertTrue(dropped.queued)
        self.assertIsNone(following)
        dropped, following = store.forget('c1')
        self.assertEqual(dropped.channel_id, 'c1')
        self.assertEqual(following.channel_id, 'c2')
        self.assertEqual(store.forget('never'), (None, None))

    def test_the_state_file_is_private(self):
        self.store()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_without_a_state_file_it_works_in_memory(self):
        store = SetupStore(None, clock=self.clock)
        store.start('c1', 'one', ADMIN, 'modules')
        store.advance('c1', 'welcome', {'modules': ['crtsh']})
        self.assertEqual(store.active(ADMIN).step, 'welcome')
        self.assertFalse(self.path.exists())


class MatterbotWiringTests(unittest.TestCase):
    """matterbot.py cannot be imported here, so its wiring is read from the source."""

    @classmethod
    def setUpClass(cls):
        cls.source = MATTERBOT.read_text()

    def test_the_bot_being_added_starts_a_setup(self):
        self.assertRegex(self.source, r"join_user_id == self\.my_id and join_channel_id and "
                                      r"options\.Matterbot\.get\('setup_on_join', False\)")
        # The event waits, so the post that names who added the bot starts the setup.
        self.assertIn("self.setup_joined(join_channel_id, delay=matterbot_setup.JOIN_DELAY)", self.source)
        self.assertGreater(matterbot_setup.JOIN_DELAY, 0)
        self.assertIn("post.get('type') == 'system_add_to_channel'", self.source)
        self.assertIn("props.get('addedUserId') == self.my_id", self.source)

    def test_a_direct_message_that_is_no_command_goes_to_the_setup(self):
        self.assertIn("matterbot_setup.is_answer(post.get('message'), self._command_words())", self.source)
        self.assertIn("(idx == 0 and word.lower() in matterbot_setup.COMMANDS)", self.source)
        self.assertIn("elif command in matterbot_setup.COMMANDS:", self.source)

    def test_a_config_yaml_without_the_setting_does_not_ask(self):
        # An existing deployment's config.yaml has no setup_on_join: it keeps behaving as before.
        self.assertEqual(self.source.count("options.Matterbot.get('setup_on_join', False)"), 2)
        self.assertNotIn("options.Matterbot.get('setup_on_join', True)", self.source)

    def test_being_removed_drops_the_setup_and_keeps_the_bindings(self):
        start = self.source.index("if 'remover_id' in event and chanid and 'user_id' not in event:")
        block = self.source[start:self.source.index("if (options.Matterbot['welcome']", start)]
        self.assertIn("await self.setup_removed(chanid)", block)
        self.assertNotIn("update_bindmap", block)
        self.assertNotIn(".remove(", block)

    def test_every_action_an_answer_can_carry_is_carried_out(self):
        acts = self.source[self.source.index('async def _setup_act'):self.source.index('async def setup_removed')]
        for action in ('bind', 'subscribe', 'welcome', 'delivery', 'status'):
            self.assertIn(f"'{action}'", acts)

    def test_both_configurations_have_the_switch(self):
        for name in ('config.defaults.yaml', 'config.container.yaml'):
            self.assertRegex((ROOT / name).read_text(), r'(?m)^  setup_on_join: True\b', name)


if __name__ == '__main__':
    unittest.main()
