"""The bot reacts to a message when it starts on it (Matterbot.working_reaction).

The logic is in matterbot_core. What matterbot.py does with it is checked by
reading its source: it cannot be imported without Mattermost.
"""

import logging
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import matterbot_core  # noqa: E402

MATTERBOT = (ROOT / 'matterbot.py').read_text()


class _Reactions:
    def __init__(self, fail=None):
        self.made, self.fail = [], fail

    def create_reaction(self, options=None):
        if self.fail:
            raise self.fail
        self.made.append(options)


def _driver(fail=None):
    return types.SimpleNamespace(reactions=_Reactions(fail))


class SettingTests(unittest.TestCase):
    def test_the_default_is_eyes(self):
        self.assertEqual(matterbot_core.working_reaction(), 'eyes')
        self.assertEqual(matterbot_core.working_reaction(True), 'eyes')

    def test_with_or_without_colons(self):
        self.assertEqual(matterbot_core.working_reaction(':hourglass_flowing_sand:'), 'hourglass_flowing_sand')
        self.assertEqual(matterbot_core.working_reaction(' +1 '), '+1')
        self.assertEqual(matterbot_core.working_reaction('Eyes'), 'eyes')

    def test_what_switches_it_off(self):
        for setting in ('', None, False, 0, 3, 'two words', 'x' * 65, '\U0001F440', ['eyes']):
            with self.subTest(setting=setting):
                self.assertEqual(matterbot_core.working_reaction(setting), '')


class AcknowledgeTests(unittest.TestCase):
    def test_it_reacts_to_the_message_as_the_bot(self):
        driver = _driver()
        self.assertTrue(matterbot_core.acknowledge(driver, 'bot-1', 'post-9'))
        self.assertEqual(driver.reactions.made, [{'user_id': 'bot-1', 'post_id': 'post-9', 'emoji_name': 'eyes'}])

    def test_switched_off_it_asks_nothing(self):
        driver = _driver()
        self.assertFalse(matterbot_core.acknowledge(driver, 'bot-1', 'post-9', ''))
        self.assertFalse(matterbot_core.acknowledge(driver, 'bot-1', None))
        self.assertEqual(driver.reactions.made, [])

    def test_a_refusal_is_logged_on_one_line_and_not_raised(self):
        logger = logging.getLogger('test-working-reaction')
        with self.assertLogs(logger, level='WARNING') as caught:
            self.assertFalse(matterbot_core.acknowledge(_driver(PermissionError('no\nadd_reaction permission')),
                                                        'bot-1', 'post-9', 'eyes', logger))
        self.assertEqual(caught.output, [
            'WARNING:test-working-reaction:Could not react to post-9 with :eyes: (PermissionError: no add_reaction permission)'])


class WiringTests(unittest.TestCase):
    def test_a_command_and_a_question_for_the_analyst_are_acknowledged_before_they_wait_their_turn(self):
        self.assertEqual(MATTERBOT.count('await self.acknowledge(post)\n'), 2)
        for started in ('await self.ai.handle(', 'await asyncio.gather(*(_run_module(m) for m in modules_to_run))'):
            before = MATTERBOT[:MATTERBOT.index(started)]
            acknowledged = before.rindex('await self.acknowledge(post)')
            # ...and before the per-user gate, so a queued question shows it too.
            self.assertLess(acknowledged, before.rindex('async with self._semaphore_for(userid):'))

    def test_help_and_the_admin_commands_are_not(self):
        for call in ('await self.help_message(', 'await self.bind_message(', 'await self.feed_message('):
            line_start = MATTERBOT.index(call)
            self.assertNotIn('acknowledge', MATTERBOT[line_start - 200:line_start])

    def test_the_answer_does_not_wait_for_the_reaction(self):
        body = MATTERBOT[MATTERBOT.index('    async def acknowledge(self, post):'):MATTERBOT.index('    async def handle_post(')]
        self.assertIn('loop.run_in_executor(None, matterbot_core.acknowledge,', body)
        self.assertNotIn('await loop.run_in_executor', body)


if __name__ == '__main__':
    unittest.main()
