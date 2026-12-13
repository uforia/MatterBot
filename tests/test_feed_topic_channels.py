"""Modules.topic_channels: a source posts to the channel of its topic instead of its own default channel."""

import logging
import os
import sys
import textwrap
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_matterfeed_failures import MatterfeedTestCase  # noqa: E402

if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
import matterfeed  # noqa: E402

FEED = """
    def query(settings=None):
        return [["newsfeed", text] for text in %r]
"""


def _posts(*pairs):
    return [[channel, text, []] for channel, text in pairs]


class TopicPostsTests(unittest.TestCase):
    def move(self, posts, mapping, own=('newsfeed',), topics=('Exploits', 'CTI')):
        return matterfeed.topic_posts(posts, list(own), list(topics), mapping)

    def test_without_a_mapping_nothing_changes(self):
        posts = _posts(('newsfeed', 'a'))
        for mapping in (None, {}, 'exploits', {'Reversing': 're'}):
            self.assertEqual(self.move(posts, mapping), (posts, {}))

    def test_the_own_channel_becomes_the_topics_channel(self):
        posts, moved = self.move(_posts(('newsfeed', 'a'), ('newsfeed', 'b')), {'Exploits': 'feed-exploits'})
        self.assertEqual(posts, _posts(('feed-exploits', 'a'), ('feed-exploits', 'b')))
        self.assertEqual(moved, {('feed-exploits', 'a'): ['newsfeed'], ('feed-exploits', 'b'): ['newsfeed']})

    def test_a_value_that_is_no_channel_changes_nothing(self):
        posts = _posts(('newsfeed', 'a'))
        for mapping in ({'Exploits': 3}, {'Exploits': None}, {'Exploits': {'x': 1}}, {'Exploits': [None, 4]}):
            self.assertEqual(self.move(posts, mapping), (posts, {}))

    def test_a_channel_someone_subscribed_stays(self):
        posts, _ = self.move(_posts(('newsfeed', 'a'), ('soc', 'a')), {'exploits': 'feed-exploits'})
        self.assertEqual(posts, _posts(('feed-exploits', 'a'), ('soc', 'a')))

    def test_two_mapped_topics_are_two_channels_and_a_list_is_several(self):
        posts, _ = self.move(_posts(('newsfeed', 'a')), {'Exploits': 'feed-exploits', 'CTI': ['feed-cti', 'soc']})
        self.assertEqual(posts, _posts(('feed-exploits', 'a'), ('feed-cti', 'a'), ('soc', 'a')))

    def test_a_post_is_not_sent_twice_to_one_channel(self):
        posts, _ = self.move(_posts(('newsfeed', 'a'), ('soc', 'a')), {'Exploits': 'soc'})
        self.assertEqual(posts, _posts(('soc', 'a')))

    def test_a_topic_mapped_to_the_own_channel_stays_there(self):
        posts, moved = self.move(_posts(('newsfeed', 'a')), {'Exploits': 'newsfeed'})
        self.assertEqual((posts, moved), (_posts(('newsfeed', 'a')), {}))


class RunModuleTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.name = self.add_module('sploit', FEED % ['seed'])
        entry = self.manager.feedmap['MODULES'][self.name]
        entry['TOPICS'] = ['Exploits']
        entry['SETTINGS'] = dict(entry.get('SETTINGS') or {}, CHANNELS=['newsfeed'])
        self.sent = []
        self.manager.handleMsg = lambda channel, module_name, content, uploads=None: self.sent.append((channel, content))
        self.runs = 0

    def configure(self, **modules):
        self._patch('options', types.SimpleNamespace(debug=False, Modules=modules))

    def serve(self, texts):
        feed = self.modules_dir / self.name / 'feed.py'
        feed.write_text(textwrap.dedent(FEED % list(texts)))
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        before = len(self.sent)
        self.assertIs(True, self.manager.runModule(self.name))
        return self.sent[before:]

    def test_without_the_setting_it_posts_where_it_always_did(self):
        self.configure()
        self.serve(['one'])
        self.assertEqual(self.serve(['one', 'two']), [('newsfeed', 'two')])

    def test_with_it_a_new_entry_goes_to_the_topics_channel(self):
        self.configure(topic_channels={'Exploits': 'feed-exploits'})
        self.serve(['one'])
        self.assertEqual(self.serve(['one', 'two']), [('feed-exploits', 'two')])

    def test_turning_it_on_does_not_post_what_was_already_posted(self):
        self.configure()
        self.serve(['one'])
        self.serve(['one', 'two'])                                   # 'two' was posted in newsfeed
        self.configure(topic_channels={'Exploits': 'feed-exploits'})
        self.assertEqual(self.serve(['one', 'two']), [])
        self.assertEqual(self.serve(['one', 'two', 'three']), [('feed-exploits', 'three')])
        # ...and it is remembered for the new channel, so a later cycle says nothing either.
        self.assertEqual(self.serve(['one', 'two', 'three']), [])

    def test_turning_it_off_again_posts_what_is_in_the_feed_once_more(self):
        # A known limit: what was posted in the topic's channel was never recorded
        # for the default channel, so going back posts it there once.
        self.configure(topic_channels={'Exploits': 'feed-exploits'})
        self.serve(['one'])
        self.serve(['one', 'two'])
        self.configure()
        self.assertEqual(self.serve(['one', 'two']), [('newsfeed', 'one'), ('newsfeed', 'two')])
        self.assertEqual(self.serve(['one', 'two']), [])

    def test_with_batches_on_the_batch_goes_to_the_topics_channel(self):
        entries = ['Sploit: [%d](https://x.example/%d)' % (n, n) for n in range(4)]
        self.manager.feedmap['MODULES'][self.name]['NAME'] = 'Sploit'
        self.configure()
        self.serve(entries[:1])
        self.serve(entries[:2])                                      # entry 1 was posted in newsfeed
        self.configure(topic_channels={'Exploits': 'feed-exploits'}, batch_posts=True)
        self.assertEqual(self.serve(entries), [
            ('feed-exploits', '**Sploit**: 2 new\n- [2](https://x.example/2)\n- [3](https://x.example/3)')])
        self.assertEqual(self.serve(entries), [])


class ResourceNotFound(Exception):
    """Named like the error the Mattermost library raises for a channel that does not exist."""


class _Channels:
    def __init__(self, existing=(), refuse_create=None):
        self.existing, self.refuse_create, self.calls = dict(existing), refuse_create, []

    def get_channel_by_name(self, team_id, name):
        self.calls.append(('get', team_id, name))
        if name not in self.existing:
            raise ResourceNotFound(name)
        return {'id': self.existing[name]}

    def add_user(self, channel_id, options=None):
        self.calls.append(('join', channel_id, options))

    def create_channel(self, options):
        self.calls.append(('create', options))
        if self.refuse_create:
            raise self.refuse_create
        return {'id': 'new-' + options['name']}


class CreateChannelsTests(MatterfeedTestCase):
    def prepare(self, channels, **modules):
        self._patch('options', types.SimpleNamespace(debug=False, Modules=modules))
        self.manager.mmDriver = types.SimpleNamespace(channels=channels)
        self.manager.my_team_id, self.manager.me = 'team-1', {'id': 'bot-1'}
        self.manager.channels = {'newsfeed': 'id-newsfeed'}
        self.manager.ensureTopicChannels()
        return channels.calls

    def test_the_names(self):
        self.assertEqual(matterfeed.topic_channel_names({'A': 'one', 'B': ['two', 'one'], 'C': None, 'D': 3}), ['one', 'two'])
        self.assertEqual(matterfeed.topic_channel_names(None), [])

    def test_off_by_default_nothing_is_asked(self):
        self.assertEqual(self.prepare(_Channels(), topic_channels={'Exploits': 'feed-exploits'}), [])
        self.assertEqual(self.manager.channels, {'newsfeed': 'id-newsfeed'})

    def test_a_channel_that_does_not_exist_is_created_public_in_the_bots_team(self):
        calls = self.prepare(_Channels(), topic_channels={'Exploits': 'feed-exploits'}, topic_channels_create=True)
        self.assertEqual(calls, [('get', 'team-1', 'feed-exploits'), ('create', {
            'team_id': 'team-1', 'name': 'feed-exploits', 'display_name': 'feed-exploits', 'type': 'O'})])
        self.assertEqual(self.manager.channels['feed-exploits'], 'new-feed-exploits')
        self.assertIn('Channels : created the feed-exploits channel ...', self.logged(logging.INFO))

    def test_a_channel_that_exists_is_joined_and_not_made_again(self):
        calls = self.prepare(_Channels({'feed-exploits': 'id-9'}), topic_channels={'Exploits': 'feed-exploits'},
                             topic_channels_create=True)
        self.assertEqual(calls, [('get', 'team-1', 'feed-exploits'), ('join', 'id-9', {'user_id': 'bot-1'})])
        self.assertEqual(self.manager.channels['feed-exploits'], 'id-9')

    def test_a_channel_the_bot_is_in_is_left_alone(self):
        self.assertEqual(self.prepare(_Channels(), topic_channels={'CTI': 'newsfeed'}, topic_channels_create=True), [])

    def test_a_refusal_is_logged_and_the_other_channels_still_come(self):
        channels = _Channels({'feed-cti': 'id-3'}, refuse_create=PermissionError('You do not have\nthe appropriate permissions'))
        self.prepare(channels, topic_channels={'Exploits': 'feed-exploits', 'CTI': 'feed-cti'}, topic_channels_create=True)
        self.assertNotIn('feed-exploits', self.manager.channels)
        self.assertEqual(self.manager.channels['feed-cti'], 'id-3')
        self.assertEqual(self.logged(logging.ERROR), [
            'Channels : could not join or create the feed-exploits channel: PermissionError: You do not have the appropriate permissions'])

    def test_an_error_that_is_not_no_such_channel_makes_no_channel(self):
        channels = _Channels()
        channels.get_channel_by_name = lambda team_id, name: (_ for _ in ()).throw(ConnectionError('down'))
        self.prepare(channels, topic_channels={'Exploits': 'feed-exploits'}, topic_channels_create=True)
        self.assertEqual(channels.calls, [])
        self.assertIn('ConnectionError: down', self.logged(logging.ERROR)[0])

    def test_a_name_mattermost_would_not_take_is_not_tried(self):
        calls = self.prepare(_Channels(), topic_channels={'Exploits': 'Feed Exploits!'}, topic_channels_create=True)
        self.assertEqual(calls, [])
        self.assertIn("'Feed Exploits!' is not a name a Mattermost channel can have", self.logged(logging.ERROR)[0])


if __name__ == '__main__':
    unittest.main()
