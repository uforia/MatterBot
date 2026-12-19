"""Modules.feed_icons: a feed source's icon at the start of its posts, as a custom emoji (#517)."""

import ast
import importlib.machinery
import json
import logging
import os
import struct
import sys
import tempfile
import textwrap
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_matterfeed_failures import MatterfeedTestCase, matterfeed  # noqa: E402
from test_feedarticles import FakeResponse, FakeSession, resolver  # noqa: E402

if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
import feedarticles  # noqa: E402
import feedicons  # noqa: E402

PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
PUBLIC = resolver({'site.example': '93.184.216.34', 'cdn.example': '93.184.216.35'})


def png(width=64, height=64, padding=0):
    return PNG_SIGNATURE + b'\x00\x00\x00\rIHDR' + struct.pack('>II', width, height) + b'\x08\x06\x00\x00\x00' + b'\x00' * (4 + padding)


def ico(*images):
    """A .ico file holding `images`, each (side, bytes)."""
    header = b'\x00\x00\x01\x00' + struct.pack('<H', len(images))
    offset, entries, data = 6 + 16 * len(images), b'', b''
    for side, image in images:
        entries += bytes([side % 256, side % 256, 0, 0]) + struct.pack('<HHII', 1, 32, len(image), offset + len(data))
        data += image
    return header + entries + data


GIF = b'GIF89a' + struct.pack('<HH', 32, 32) + b'\x00' * 3
JPEG = b'\xff\xd8\xff\xe0' + b'\x00' * 20
WEBP = b'RIFF\x00\x00\x00\x00WEBPVP8 ' + b'\x00' * 10
BITMAP = b'(\x00\x00\x00' + b'\x00' * 36


class SettingTests(unittest.TestCase):
    def test_off_unless_true_or_a_name(self):
        for value in (None, False, 0, 1, '', '   ', ['newspaper']):
            with self.subTest(value=value):
                self.assertIsNone(feedicons.fallback(value))

    def test_true_is_the_newspaper_and_a_name_is_that_emoji(self):
        self.assertEqual(feedicons.fallback(True), 'newspaper')
        self.assertEqual(feedicons.fallback('rocket'), 'rocket')
        self.assertEqual(feedicons.fallback(':rocket:'), 'rocket')
        # On, but no name an emoji can have: the newspaper.
        self.assertEqual(feedicons.fallback('not an emoji!'), 'newspaper')

    def test_emoji_names(self):
        self.assertEqual(feedicons.emoji(' :Big_Sign+1: '), 'Big_Sign+1')
        for value in (None, 5, '', '::', 'two words', 'a' * 65, 'x)', '[x](https://x.example)'):
            with self.subTest(value=value):
                self.assertIsNone(feedicons.emoji(value))

    def test_the_uploaded_name(self):
        self.assertEqual(feedicons.name_for('abb'), 'feed_abb')
        self.assertEqual(feedicons.name_for('Cert.EU'), 'feed_cert_eu')
        self.assertEqual(len(feedicons.name_for('x' * 80)), 64)


class TextTests(unittest.TestCase):
    def test_on_the_first_line(self):
        self.assertEqual(feedicons.with_icon('feed_abb', 'ABB Advisories: [A](https://a.example)\n>About.'),
                         ':feed_abb: ABB Advisories: [A](https://a.example)\n>About.')
        # Bold is not a list: a batch keeps its first line.
        self.assertEqual(feedicons.with_icon('feed_x', '**Blog**: 2 new\n- [a](https://a.example)'),
                         ':feed_x: **Blog**: 2 new\n- [a](https://a.example)')

    def test_above_markdown_that_must_start_its_line(self):
        for text in ('# Heading', '| a | b |\n|:-|:-|', '> quote', '- item', '* item', '+ item', '1. item',
                     '2) item', '```\ncode\n```', '~~~\ncode', '    code', '\tcode'):
            with self.subTest(text=text):
                self.assertEqual(feedicons.with_icon('feed_x', text), f':feed_x:\n{text}')

    def test_no_icon_no_change(self):
        for icon in (None, ''):
            self.assertEqual(feedicons.with_icon(icon, '# x'), '# x')


class SiteTests(unittest.TestCase):
    def test_the_host_of_the_feed(self):
        self.assertEqual(feedicons.site({'URL': 'https://psirt.site.example/rss/feed.xml'}), 'https://psirt.site.example/')
        self.assertEqual(feedicons.site({'URLS': ('http://site.example/a.xml', 'https://b.example/b.xml')}),
                         'http://site.example/')
        self.assertEqual(feedicons.site({'URL': 'https://site.example:8443/feed'}), 'https://site.example/')

    def test_a_first_label_that_is_only_the_feed(self):
        self.assertEqual(feedicons.site({'URL': 'https://feeds.site.example/x'}), 'https://site.example/')
        self.assertEqual(feedicons.site({'URL': 'https://api.msrc.site.example/rss'}), 'https://msrc.site.example/')
        self.assertEqual(feedicons.site({'URL': 'https://rss.example/x'}), 'https://rss.example/')

    def test_nothing_to_fetch(self):
        for settings in ({}, {'URL': None}, {'URL': 'ftp://site.example/feed'}, {'URL': 'not a url'},
                         {'URL': 'https://site.example/feed', 'ICON': 'rocket'},
                         {'URL': 'https://site.example/feed', 'LEAK_SITE': True},
                         {'URL': 'http://abcdefghijklmnop.onion/feed'},
                         {'URL': 'https://feeds.feedburner.com/SomeBlog'},
                         {'URLS': {'Someone': 'https://social.example/@someone.rss'}}, {'URLS': ()},
                         {'URL': 'http://[::1'}):
            with self.subTest(settings=settings):
                self.assertIsNone(feedicons.site(settings))

    def test_an_icon_setting_that_is_no_emoji_does_not_stop_the_fetch(self):
        self.assertEqual(feedicons.site({'URL': 'https://site.example/feed', 'ICON': 'two words'}), 'https://site.example/')


class LinkTests(unittest.TestCase):
    def test_the_most_promising_first_and_the_favicon_last(self):
        page = ('<html><head>'
                '<link rel="icon" href="/favicon.ico" sizes="16x16">'
                '<link rel="shortcut icon" href="https://cdn.example/old.ico">'
                '<link rel="icon" type="image/svg+xml" href="/icon.svg">'
                '<link rel="icon" href="/icon-16.png" sizes="16x16">'
                '<link rel="icon" type="image/png" href="icon-192.png" sizes="192x192">'
                '<link rel="apple-touch-icon" href="/apple.png">'
                '<link rel="stylesheet" href="/style.css">'
                '<link rel="icon" href="data:image/png;base64,AAAA">'
                '</head><body><link rel="icon" href="/icon-192.png"></body></html>')
        self.assertEqual(feedicons.links(page, 'https://site.example/en/'), [
            'https://site.example/en/icon-192.png',
            'https://site.example/apple.png',
            'https://site.example/icon-16.png',
            'https://site.example/icon-192.png',
            'https://cdn.example/old.ico',
            'https://site.example/favicon.ico',
        ])

    def test_relative_to_the_base_the_page_names(self):
        page = '<base href="https://cdn.example/s/"><link rel="icon" href="i.png">'
        self.assertEqual(feedicons.links(page, 'https://site.example/'),
                         ['https://cdn.example/s/i.png', 'https://site.example/favicon.ico'])

    def test_a_page_that_names_none(self):
        self.assertEqual(feedicons.links('<p>hi', 'https://site.example/a/b'), ['https://site.example/favicon.ico'])
        self.assertEqual(feedicons.links('<<<>>><link rel=icon', 'https://site.example/'), ['https://site.example/favicon.ico'])


class ReadableTests(unittest.TestCase):
    def test_what_mattermost_reads(self):
        self.assertEqual(feedicons.readable(png()), (png(), 'png'))
        self.assertEqual(feedicons.readable(GIF), (GIF, 'gif'))
        self.assertEqual(feedicons.readable(JPEG), (JPEG, 'jpg'))
        self.assertEqual(feedicons.readable(WEBP), (WEBP, 'webp'))

    def test_the_largest_png_inside_a_ico(self):
        self.assertEqual(feedicons.readable(ico((16, BITMAP), (48, png(48, 48)), (32, png(32, 32)))), (png(48, 48), 'png'))
        self.assertEqual(feedicons.readable(ico((0, png(256, 256)), (48, png(48, 48)))), (png(256, 256), 'png'))

    def test_what_it_does_not(self):
        for data in (b'', b'<html>', b'<svg xmlns="http://www.w3.org/2000/svg"/>', ico((16, BITMAP)),
                     ico((16, png())) [:30], b'\x00\x00\x01\x00', png(2000, 64), png(64, 0),
                     png(padding=feedicons.MAX_IMAGE_BYTES)):
            with self.subTest(data=data[:12]):
                self.assertIsNone(feedicons.readable(data))


class FindTests(unittest.TestCase):
    def getter(self, answers):
        asked = []

        def get(url, page, max_bytes, read_seconds):
            asked.append((url, page))
            answer = answers.get(url, feedarticles.FetchError('HTTP 404'))
            if isinstance(answer, Exception):
                raise answer
            return answer, url, 'utf-8'
        return get, asked

    def test_the_first_icon_the_page_names_that_mattermost_reads(self):
        get, asked = self.getter({
            'https://site.example/': b'<link rel="icon" type="image/png" href="/a.png"><link rel="icon" href="/b.png">',
            'https://site.example/a.png': b'<html>not a picture',
            'https://site.example/b.png': png(),
        })
        self.assertEqual(feedicons.find('https://site.example/', get), (png(), 'png', 'https://site.example/b.png'))
        self.assertEqual(asked, [('https://site.example/', True), ('https://site.example/a.png', False),
                                 ('https://site.example/b.png', False)])

    def test_the_favicon_when_the_page_cannot_be_read(self):
        get, asked = self.getter({'https://site.example/': feedarticles.FetchError('HTTP 503'),
                                  'https://site.example/favicon.ico': ico((32, png(32, 32)))})
        self.assertEqual(feedicons.find('https://site.example/', get)[2], 'https://site.example/favicon.ico')

    def test_at_most_max_tries_icons_the_favicon_always_among_them(self):
        links = ''.join(f'<link rel="icon" type="image/png" href="/{i}.png">' for i in range(6))
        get, asked = self.getter({'https://site.example/': links.encode()})
        with self.assertRaises(feedicons.NoIcon) as raised:
            feedicons.find('https://site.example/', get)
        self.assertEqual([url for url, _page in asked[1:]],
                         ['https://site.example/0.png', 'https://site.example/1.png', 'https://site.example/favicon.ico'])
        self.assertIn('https://site.example/favicon.ico: HTTP 404', str(raised.exception))

    def test_says_what_it_tried(self):
        get, _asked = self.getter({'https://site.example/': b'<p>no icons</p>', 'https://site.example/favicon.ico': BITMAP})
        with self.assertRaises(feedicons.NoIcon) as raised:
            feedicons.find('https://site.example/', get)
        self.assertEqual(str(raised.exception), 'https://site.example/favicon.ico: not a picture Mattermost reads')

    def test_within_its_time(self):
        clock = iter([0, feedicons.SITE_SECONDS])
        get, asked = self.getter({'https://site.example/': b'<p>no icons</p>'})
        with self.assertRaises(feedicons.NoIcon) as raised:
            feedicons.find('https://site.example/', get, clock=lambda: next(clock))
        self.assertEqual(asked, [('https://site.example/', True)])
        self.assertEqual(str(raised.exception), 'out of time')


class GetTests(unittest.TestCase):
    """feedarticles.get(), which reads the pictures: a page is cut off, a picture refused."""

    def test_a_picture_of_any_type(self):
        session = FakeSession(FakeResponse(body=png(), kind='image/x-icon', encoding=None))
        self.assertEqual(feedarticles.get('https://site.example/favicon.ico', session, PUBLIC, page=False),
                         (png(), 'https://site.example/favicon.ico', None))

    def test_the_address_after_the_redirects(self):
        session = FakeSession(FakeResponse(301, location='https://cdn.example/x/'), FakeResponse(body=b'<p>a</p>'))
        self.assertEqual(feedarticles.get('https://site.example/', session, PUBLIC)[1], 'https://cdn.example/x/')

    def test_a_picture_too_large_is_refused(self):
        response = FakeResponse(body=b'x' * 101, kind='image/png')
        response.chunk = 10
        with self.assertRaises(feedarticles.FetchError) as raised:
            feedarticles.get('https://site.example/i.png', FakeSession(response), PUBLIC, page=False, max_bytes=100)
        self.assertEqual((str(raised.exception), raised.exception.retry), ('larger than 100 bytes', False))
        response = FakeResponse(body=b'x' * 100, kind='image/png')
        response.chunk = 10
        self.assertEqual(len(feedarticles.get('https://site.example/i.png', FakeSession(response), PUBLIC, page=False,
                                              max_bytes=100)[0]), 100)

    def test_a_page_is_cut_off(self):
        response = FakeResponse(body=b'<p>' + b'x' * 200)
        response.chunk = 10
        self.assertEqual(len(feedarticles.get('https://site.example/', FakeSession(response), PUBLIC, max_bytes=100)[0]), 100)

    def test_not_inside_the_network(self):
        with self.assertRaises(feedarticles.FetchError):
            feedarticles.get('https://inside.example/favicon.ico', FakeSession(),
                             resolver({'inside.example': '10.0.0.5'}), page=False)


class HoldTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / 'abb.icon')

    def test_holds_until_its_date(self):
        self.assertIsNone(feedicons.held(self.path))
        feedicons.hold(self.path, 'no icon here', days=30, now=1000)
        self.assertEqual(feedicons.held(self.path, now=1000 + 29 * 86400), 'no icon here')
        self.assertIsNone(feedicons.held(self.path, now=1000 + 30 * 86400))
        feedicons.release(self.path)
        self.assertFalse(Path(self.path).exists())
        feedicons.release(self.path)   # gone already: no error

    def test_a_file_it_cannot_read_holds_nothing(self):
        for text in ('', '{', '[]', '{"until": "soon"}', '{"reason": "x"}'):
            with self.subTest(text=text):
                Path(self.path).write_text(text)
                self.assertIsNone(feedicons.held(self.path))

    def test_no_path_no_file(self):
        feedicons.hold(None, 'x')
        feedicons.release(None)
        self.assertIsNone(feedicons.held(None))


# What mattermostdriver raises, by name: matterfeed tells them apart by type name.
class ResourceNotFound(Exception):
    pass


class FeatureDisabled(Exception):
    pass


class NotEnoughPermissions(Exception):
    pass


class InvalidOrMissingParameters(Exception):
    pass


def driver_error(error):
    """What mattermostdriver does with an HTTP error: log it at ERROR, on its own logger, then raise it."""
    logging.getLogger('mattermostdriver.websocket').error(str(error))
    raise error


class FakeMattermost:
    def __init__(self, known=(), lookup_error=None, upload_error=None):
        self.known, self.lookup_error, self.upload_error = set(known), lookup_error, upload_error
        self.looked_up, self.uploads = [], []
        self.emoji = types.SimpleNamespace(get_custom_emoji_by_name=self.get_custom_emoji_by_name)
        self.client = types.SimpleNamespace(post=self.post)

    def get_custom_emoji_by_name(self, name):
        self.looked_up.append(name)
        if self.lookup_error:
            driver_error(self.lookup_error)
        if name not in self.known:
            driver_error(ResourceNotFound('We couldn’t find the emoji.'))
        return {'name': name}

    def post(self, endpoint, data=None, files=None):
        self.uploads.append((endpoint, json.loads(data['emoji']), files))
        if self.upload_error:
            driver_error(self.upload_error)
        self.known.add(json.loads(data['emoji'])['name'])
        return {}


FEED = """
    def query(settings=None):
        return %r
"""


class Records(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


class IconTestCase(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.mattermost = FakeMattermost()
        self.manager.mmDriver = self.mattermost
        self.manager.me = {'id': 'botuserid'}
        self.configure(feed_icons=True)
        self.driver = Records()
        driver_log = logging.getLogger('mattermostdriver.websocket')
        driver_log.addHandler(self.driver)
        self.addCleanup(driver_log.removeHandler, self.driver)

    def configure(self, debug=False, **modules):
        self._patch('options', types.SimpleNamespace(debug=debug, Modules=modules))

    def module(self, name='blog', entries=(), **settings):
        self.add_module(name, FEED % [list(e) for e in entries])
        self.manager.feedmap['MODULES'][name]['NAME'] = 'Blog'
        self.manager.feedmap['MODULES'][name]['SETTINGS'] = settings
        self.manager.modules[name]['icon'] = str(self.tmp / f'{name}.icon')
        return name


class WithIconTests(IconTestCase):
    def test_off_by_default(self):
        self.configure()
        self.module()
        self.assertEqual(self.manager.withIcon('blog', 'Blog: [a](https://a.example)'), 'Blog: [a](https://a.example)')
        self.assertEqual(self.mattermost.looked_up, [])

    def test_the_sources_emoji_looked_up_once_a_run(self):
        self.module()
        self.mattermost.known.add('feed_blog')
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':feed_blog: Blog: a')
        self.assertEqual(self.manager.withIcon('blog', '# b'), ':feed_blog:\n# b')
        self.assertEqual(self.mattermost.looked_up, ['feed_blog'])

    def test_the_fallback_while_mattermost_has_none(self):
        self.module()
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':newspaper: Blog: a')
        self.manager.icons = {}
        self.configure(feed_icons='rocket')
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':rocket: Blog: a')

    def test_the_modules_own_icon_without_asking(self):
        self.module(ICON=':butterfly:')
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':butterfly: Blog: a')
        self.assertEqual(self.mattermost.looked_up, [])

    def test_no_custom_emoji_here_is_the_fallback_without_an_error(self):
        self.module()
        for error in (FeatureDisabled('Custom emoji are disabled'), NotEnoughPermissions('no')):
            with self.subTest(error=type(error).__name__):
                self.manager.icons = {}
                self.mattermost.lookup_error = error
                self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':newspaper: Blog: a')
        self.assertEqual(self.logged(40), [])

    def test_a_lookup_that_fails_otherwise_is_the_fallback_and_said(self):
        self.mattermost.lookup_error = ConnectionError('reset')
        self.module()
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':newspaper: Blog: a')
        self.assertEqual(self.logged(40), ['Error    : blog icon not looked up: ConnectionError: reset'])

    def test_never_stops_a_post(self):
        self.module()
        self.manager.iconFor = mock.Mock(side_effect=RuntimeError('boom'))
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), 'Blog: a')
        self.assertEqual(self.logged(40), ['Error    : blog post sent without its icon: RuntimeError: boom'])


def entry(number):
    return ('news', f'Blog: [Post {number}](https://blog.example/{number})')


class PostTests(IconTestCase):
    """The icon is in the post Mattermost gets, and nowhere else."""

    def setUp(self):
        super().setUp()
        del self.manager.handleMsg            # the real one, with a fake createPost under it
        self.manager.channels = {'news': 'channelid'}
        self.sent, self.stored = [], []
        self.manager.createPost = lambda channel, text, uploads=(), previews=True: self.sent.append(text)
        self.manager.storePosts = lambda module_name, posts: self.stored.extend(text for text, _link in posts)
        self.mattermost.known.add('feed_blog')
        self.module()
        self.runs = 0

    def serve(self, *entries):
        feed = self.modules_dir / 'blog' / 'feed.py'
        feed.write_text(textwrap.dedent(FEED % [list(e) for e in entries]))
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        self.manager.icons = {}               # a run is a fresh worker
        before = len(self.sent)
        self.assertTrue(self.manager.runModule('blog'))
        return self.sent[before:]

    def test_mattermost_gets_the_icon_the_history_and_the_store_do_not(self):
        self.serve(entry(0))                                       # the first run posts nothing
        self.assertEqual(self.serve(entry(0), entry(1)), [':feed_blog: ' + entry(1)[1]])
        self.assertEqual(self.stored, [entry(1)[1]])
        self.assertEqual(self.serve(entry(0), entry(1)), [])

    def test_turning_it_on_or_off_posts_nothing_again(self):
        self.configure()
        self.serve(entry(0))
        self.assertEqual(self.serve(entry(0), entry(1)), [entry(1)[1]])
        self.configure(feed_icons=True)
        self.assertEqual(self.serve(entry(0), entry(1), entry(2)), [':feed_blog: ' + entry(2)[1]])
        self.configure()
        self.assertEqual(self.serve(entry(0), entry(1), entry(2)), [])

    def test_a_batch_gets_it_once(self):
        self.configure(feed_icons=True, batch_posts=True)
        self.serve(entry(0))
        self.assertEqual(self.serve(entry(0), entry(1), entry(2)), [
            ':feed_blog: **Blog**: 2 new\n- [Post 1](https://blog.example/1)\n- [Post 2](https://blog.example/2)'])


class FetchIconTests(IconTestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(feedicons, 'find', return_value=(png(), 'png', 'https://site.example/i.png'))
        self.find = patcher.start()
        self.addCleanup(patcher.stop)

    def test_uploaded_as_the_sources_emoji_by_the_bot(self):
        self.module(URL='https://site.example/feed.xml')
        self.manager.fetchIcons()
        self.assertEqual(self.find.call_args.args[0], 'https://site.example/')
        self.assertEqual(self.mattermost.uploads, [('/emoji', {'name': 'feed_blog', 'creator_id': 'botuserid'},
                                                    {'image': ('feed_blog.png', png())})])
        self.assertEqual(self.logged(20)[-1], 'Icon     : blog is :feed_blog:, from https://site.example/i.png ...')
        # Once a process.
        self.manager.fetchIcons()
        self.assertEqual((self.find.call_count, len(self.mattermost.uploads), len(self.mattermost.looked_up)), (1, 1, 1))

    def test_fetches_through_the_public_address_check(self):
        self.module(URL='https://site.example/feed.xml')
        self.manager.fetchIcons()
        get = self.find.call_args.args[1]
        self.assertIs(get.func, feedarticles.get)
        self.assertEqual(get.keywords, {'timeout': feedicons.TIMEOUT})

    def test_an_emoji_mattermost_has_is_not_fetched(self):
        self.module(URL='https://site.example/feed.xml')
        Path(self.manager.modules['blog']['icon']).write_text('{"until": 0}')
        self.mattermost.known.add('feed_blog')
        self.manager.fetchIcons()
        self.assertEqual((self.find.call_count, self.mattermost.uploads), (0, []))
        self.assertFalse(Path(self.manager.modules['blog']['icon']).exists())

    def test_nothing_for_a_source_without_a_site(self):
        self.module(URL='https://site.example/feed.xml', LEAK_SITE=True)
        self.module(name='social', URLS={'Someone': 'https://social.example/@someone.rss'})
        self.module(name='own', URL='https://site.example/feed.xml', ICON='rocket')
        self.manager.fetchIcons()
        self.assertEqual((self.find.call_count, self.mattermost.looked_up), (0, []))
        # Asked again each cycle: a settings.py can drop its ICON.
        self.manager.feedmap['MODULES']['own']['SETTINGS'].pop('ICON')
        self.manager.fetchIcons()
        self.assertEqual(self.mattermost.looked_up, ['feed_own'])

    def test_a_site_without_an_icon_is_held_for_30_days(self):
        self.module(URL='https://site.example/feed.xml')
        self.find.side_effect = feedicons.NoIcon('https://site.example/favicon.ico: HTTP 404')
        self.manager.fetchIcons()
        record = json.loads(Path(self.manager.modules['blog']['icon']).read_text())
        self.assertEqual(record['reason'], 'https://site.example/favicon.ico: HTTP 404')
        self.assertAlmostEqual(record['until'], time.time() + 30 * 86400, delta=60)
        self.assertIn('Icon     : blog has no icon Mattermost reads; :newspaper: for 30 days', self.logged(20)[-1])
        self.manager.fetchIcons()
        self.assertEqual(self.find.call_count, 1)

    def test_a_picture_mattermost_does_not_take_is_held(self):
        self.module(URL='https://site.example/feed.xml')
        self.mattermost.upload_error = InvalidOrMissingParameters('Unable to create emoji. Image exceeds maximum dimensions.')
        self.manager.fetchIcons()
        self.assertIn('Mattermost did not take it', feedicons.held(self.manager.modules['blog']['icon']))

    def test_no_custom_emoji_here_stops_until_tomorrow(self):
        self.module(URL='https://site.example/feed.xml')
        self.module(name='other', URL='https://other.example/feed.xml')
        self.mattermost.lookup_error = FeatureDisabled('Custom emoji have been disabled by the system admin.')
        self.manager.fetchIcons()
        self.manager.fetchIcons()
        self.assertEqual(self.mattermost.looked_up, ['feed_blog'])
        self.assertEqual(len(self.logged(40)), 1)
        self.assertIn('Mattermost takes no custom emoji from this account (FeatureDisabled', self.logged(40)[0])
        self.assertAlmostEqual(self.manager.iconsRefused, time.time() + 86400, delta=60)
        # Not the sites' fault: nothing held.
        self.assertIsNone(feedicons.held(self.manager.modules['blog']['icon']))

    def test_not_allowed_to_upload_stops_too(self):
        self.module(URL='https://site.example/feed.xml')
        self.mattermost.upload_error = NotEnoughPermissions('You do not have the appropriate permissions.')
        self.manager.fetchIcons()
        self.assertGreater(self.manager.iconsRefused, time.time())
        self.assertIsNone(feedicons.held(self.manager.modules['blog']['icon']))

    def test_another_failure_is_tried_again_next_cycle(self):
        self.module(URL='https://site.example/feed.xml')
        self.mattermost.upload_error = ConnectionError('reset')
        self.manager.fetchIcons()
        self.assertEqual(self.logged(40), ['Error    : blog icon not fetched, trying again next cycle: ConnectionError: reset ...'])
        self.mattermost.upload_error = None
        self.manager.fetchIcons()
        self.assertIn('feed_blog', self.mattermost.known)

    def test_none_started_after_its_time(self):
        self.module(URL='https://site.example/feed.xml')
        self._patch('ICON_SECONDS', 0)
        self.manager.fetchIcons()
        self.assertEqual(self.mattermost.looked_up, [])

    def test_not_when_off_or_in_debug_mode(self):
        self.module(URL='https://site.example/feed.xml')
        for debug, modules in ((False, {}), (True, {'feed_icons': True})):
            self.configure(debug, **modules)
            self.manager.fetchIcons()
        self.assertEqual(self.mattermost.looked_up, [])


class DriverLogTests(IconTestCase):
    """mattermostdriver logs every HTTP error at ERROR; asking for an emoji, matterfeed logs what the answer means instead."""

    def test_an_emoji_not_there_yet_is_no_error(self):
        self.module()
        self.assertEqual(self.manager.withIcon('blog', 'Blog: a'), ':newspaper: Blog: a')
        self.assertEqual((self.driver.records, self.logged(40)), ([], []))

    def test_fetching_says_what_happened_once(self):
        self.module(URL='https://site.example/feed.xml')
        with mock.patch.object(feedicons, 'find', return_value=(png(), 'png', 'https://site.example/i.png')):
            self.mattermost.upload_error = InvalidOrMissingParameters('Unable to create emoji. Image exceeds maximum dimensions.')
            self.manager.fetchIcons()
        self.assertEqual(self.driver.records, [])
        self.assertIn('Icon     : blog icon from https://site.example/i.png not taken by Mattermost', self.logged(20)[-1])
        self.assertIn('Image exceeds maximum dimensions.', self.logged(20)[-1])

    def test_a_refusal_is_one_line(self):
        self.module(URL='https://site.example/feed.xml')
        self.mattermost.lookup_error = FeatureDisabled('Custom emoji have been disabled by the system admin.')
        self.manager.fetchIcons()
        self.assertEqual(self.driver.records, [])
        self.assertEqual(len(self.logged(40)), 1)

    def test_the_driver_logs_as_ever_elsewhere(self):
        log = logging.getLogger('mattermostdriver.websocket')
        log.error('outside')
        with matterfeed.quiet_driver():
            log.error('inside')
            other = threading.Thread(target=log.error, args=('another thread',))
            other.start()
            other.join()
            with matterfeed.quiet_driver():
                pass
            log.error('inside, after a nested one')
        log.error('after')
        self.assertEqual(self.driver.records, ['outside', 'another thread', 'after'])

    def test_the_logger_is_the_one_mattermostdriver_logs_on(self):
        spec = importlib.machinery.PathFinder.find_spec('mattermostdriver')
        if spec is None or not spec.submodule_search_locations:
            self.skipTest('mattermostdriver is not installed')
        client = Path(list(spec.submodule_search_locations)[0]) / 'client.py'
        self.assertIn(f"getLogger('{matterfeed.DriverQuiet.LOGGER}')", client.read_text())


class WiringTests(unittest.TestCase):
    def test_after_the_articles_every_cycle(self):
        tree = ast.parse((ROOT / 'matterfeed.py').read_text())
        loop = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'runModules')
        calls = [n.func.attr for n in ast.walk(loop) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == 'self']
        self.assertLess(calls.index('readArticles'), calls.index('fetchIcons'))

    def test_every_module_has_a_file_for_why_it_has_no_icon(self):
        source = (ROOT / 'matterfeed.py').read_text()
        self.assertIn("modules[module_name]['icon'] = f\"{root}/{module_name}.icon\"", source)
        lines = (ROOT / '.gitignore').read_text().splitlines()
        self.assertIn('modules/*/*.icon', lines)
        self.assertIn('modules/*/*.icon.tmp', lines)

    def test_the_setting_is_off_in_the_defaults(self):
        self.assertIn('  feed_icons: False\n', (ROOT / 'config.defaults.yaml').read_text())


if __name__ == '__main__':
    unittest.main()
