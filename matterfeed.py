#!/usr/bin/env python3

import ast
import collections
import contextlib
from concurrent.futures import TimeoutError, CancelledError
import configargparse
import copy
import fnmatch
import functools
import importlib.util
import json
import logging
import multiprocessing
import pebble
import os
import re
import sys
import threading
import time
import traceback
import uuid
from mattermostdriver import Driver

import feedarticles
import feedhistory
import feedicons
import feedscorer
import feedstore

# The articles read after each cycle (Modules.feedstore_articles): at most this
# many, and none started after this many seconds, so that the next cycle starts
# on time. What is left waits for the next cycle.
ARTICLES_PER_CYCLE = 30
ARTICLE_SECONDS = 120
# The source icons fetched after each cycle (Modules.feed_icons): none started
# after this many seconds. What is left waits for the next cycle.
ICON_SECONDS = 60
# How long to wait before asking again when Mattermost takes no custom emoji from the bot.
ICONS_REFUSED_SECONDS = 86400


class DriverQuiet(logging.Filter):
    """Keeps mattermostdriver's own log line out, in a thread inside quiet_driver().

    mattermostdriver logs every HTTP error it gets at ERROR, on this logger,
    before it raises it. When a source's emoji is asked for, a 404 is an answer
    ("not uploaded yet"), and the caller logs what any answer means, with the
    message the exception carries.
    """
    LOGGER = 'mattermostdriver.websocket'
    local = threading.local()

    def filter(self, record):
        return not getattr(self.local, 'on', False)


logging.getLogger(DriverQuiet.LOGGER).addFilter(DriverQuiet())


@contextlib.contextmanager
def quiet_driver():
    """mattermostdriver logs nothing in this thread meanwhile (see DriverQuiet)."""
    before = getattr(DriverQuiet.local, 'on', False)
    DriverQuiet.local.on = True
    try:
        yield
    finally:
        DriverQuiet.local.on = before


def load_feedutils():
    """The shared feed helpers, loaded from the modules dir by path.

    feedutils lives in the modules dir, which findModules() takes off sys.path
    again once discovery is done: about 200 module directories, modules/socket
    among them, do not belong on the import path. Loading it by path and
    registering it in sys.modules is enough for `import feedutils` to work, here
    and in every feed module, without putting that directory back.
    """
    loaded = sys.modules.get('feedutils')
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location('feedutils', os.path.join(module_path, 'feedutils.py'))
    if not spec or spec.loader is None:
        raise ImportError(f"Could not load feedutils from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules['feedutils'] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules['feedutils']
        raise
    return module


class TokenAuth():
    def __call__(self, r):
        r.headers['Authorization'] = "Bearer %s" % options.Matterbot['password']
        r.headers['X-Requested-With'] = 'XMLHttpRequest'
        return r


class MattermostManager(object):
    def __init__(self, log):
        self.log = log
        if options.debug:
            self.log.info("Going to set up driver for connection to %s " % (options.Matterbot['host'],))
        self.mmDriver = Driver(options={
            'url'       : options.Matterbot['host'],
            'port'      : options.Matterbot['port'],
            'login_id'  : options.Matterbot['username'],
            'token'     : options.Matterbot['password'],
            'basepath'  : options.Matterbot['basepath'],
            'scheme'    : options.Matterbot['scheme'],
            'auth'      : TokenAuth,
            #'debug'     : options.debug,
            'keepalive' : True,
            'keepalive_delay': 30,
            'websocket_kw_args': {'ping_interval': 5},
        })
        self.me = self.mmDriver.users.get_user( user_id='me' )
        self.my_team_id = self.mmDriver.teams.get_team_by_name(options.Matterbot['teamname'])['id']
        self.channels = {}
        self.channels = self.update_channels()
        self.test = {}

    def update_channels(self):
        try:
            self.log.info("Starting : Updating channels ...")
            channelmap = copy.deepcopy(self.channels)
            userchannels = self.mmDriver.channels.get_channels_for_user(self.me['id'],self.my_team_id)
            for userchannel in userchannels:
                channel_info = self.mmDriver.channels.get_channel(userchannel['id'])
                if channel_info['name'] not in channelmap:
                    self.log.info(f"Found    : {channel_info['name']} channel ...")
                    channelmap[channel_info['name']] = channel_info['id']
            self.log.info("Complete : Channels updated ...")
            return channelmap
        except Exception:
            if options.debug:
                self.log.exception("Error   : Cannot update channel map, announcements in additional channels might not work!")
            return {}

    def ensureTopicChannels(self):
        """With Modules.topic_channels_create: be in every channel topic_channels names.

        A channel the bot is not in is joined when it exists and created, as a
        public channel in the bot's team, when it does not. Nothing here may
        stop the loop: a channel that could be neither is logged, and posts for
        it are then logged as not sent, as for any channel the bot is not in.
        """
        try:
            modules = getattr(options, 'Modules', None) or {}
            if not modules.get('topic_channels_create'):
                return
            for name in topic_channel_names(modules.get('topic_channels')):
                if name in self.channels:
                    continue
                if not CHANNEL_NAME_RX.fullmatch(name):
                    self.log.error(f"Channels : '{name}' is not a name a Mattermost channel can have; not created ...")
                    continue
                try:
                    try:
                        info = self.mmDriver.channels.get_channel_by_name(self.my_team_id, name)
                        self.mmDriver.channels.add_user(info['id'], options={'user_id': self.me['id']})
                        self.log.info(f"Channels : joined the {name} channel ...")
                    except Exception as e:
                        # Only "there is no such channel" is a reason to make one.
                        if type(e).__name__ != 'ResourceNotFound':
                            raise
                        info = self.mmDriver.channels.create_channel(options={
                            'team_id': self.my_team_id, 'name': name, 'display_name': name, 'type': 'O'})
                        self.log.info(f"Channels : created the {name} channel ...")
                    self.channels[name] = info['id']
                except Exception as e:
                    reason = ''.join(c if c.isprintable() else ' ' for c in f"{type(e).__name__}: {e}")
                    self.log.error(f"Channels : could not join or create the {name} channel: {reason}")
        except Exception as e:
            self.log.error(f"Channels : could not see to the topic channels: {type(e).__name__}: {e}")

    def load_feedmap(self):
        try:
            with open(options.Modules['feedmap'],'r') as f:
                return json.load(f)
        except Exception:
            if options.debug:
                self.log.exception(f"Error   : Cannot read {options.Modules['feedmap']} file. Announcements in additional channels might not work!")
            return {}

    def update_feedmap(self):
        try:
            with open(options.Modules['feedmap'],'w') as f:
                json.dump(self.feedmap,f)
        except Exception:
            self.log.exception("An error occurred updating the `%s` feedmap file; config changes were not successfully saved!" % (options.Matterbot['feedmap'],))

    def createPost(self, channel, text, uploads = [], previews = True):
        # Raises when Mattermost does not take the post. It used to catch that
        # here and say so only in debug mode, so the caller recorded the post
        # as sent and it was never tried again.
        # previews=False: Mattermost shows no preview of the post's links
        # (the web, desktop and mobile apps read this prop).
        props = {} if previews else {'props': {'remove_link_preview': 'true'}}
        for block in split_message(text, options.Matterbot['msglength']):
            if len(uploads):
                file_ids = []
                for upload in uploads['uploads']:
                    filename = upload['filename']
                    payload = upload['bytes']
                    if not isinstance(payload, (bytes, bytearray)):
                        payload = payload.encode()
                    file_id = self.mmDriver.files.upload_file(
                        channel_id=channel,
                        files={'files': (filename, payload)}
                    )['file_infos'][0]['id']
                    file_ids.append(file_id)
                self.mmDriver.posts.create_post(options={'channel_id': channel,
                                                        'message': block,
                                                        'file_ids': file_ids,
                                                        **props,
                                                        })
            else:
                self.mmDriver.posts.create_post(options={'channel_id': channel,
                                                        'message': block,
                                                        **props,
                                                        })

    def linkPreviews(self, module_name):
        """Whether Mattermost may preview the links in this module's posts: its LINK_PREVIEWS setting, on by default.

        For a source whose pages carry a large preview picture, which makes
        every post of it take up a screen.
        """
        entry = ((getattr(self, 'feedmap', None) or {}).get('MODULES') or {}).get(module_name) or {}
        return (entry.get('SETTINGS') or {}).get('LINK_PREVIEWS', True) is not False

    def moduleSettings(self, module_name):
        entry = ((getattr(self, 'feedmap', None) or {}).get('MODULES') or {}).get(module_name) or {}
        return entry.get('SETTINGS') or {}

    def withIcon(self, module_name, content):
        """The post's text with its source's emoji in front, with Modules.feed_icons on (see feedicons).

        The emoji is looked up once a run. This never raises: a post goes out,
        with its icon or without.
        """
        try:
            fallback = feedicons.fallback((getattr(options, 'Modules', None) or {}).get('feed_icons'))
            if not fallback:
                return content
            icons = self.__dict__.setdefault('icons', {})
            if module_name not in icons:
                icons[module_name] = self.iconFor(module_name, fallback)
            return feedicons.with_icon(icons[module_name], content)
        except Exception as e:
            self.log.error(f"Error    : {module_name} post sent without its icon: {type(e).__name__}: {e}")
            return content

    def iconFor(self, module_name, fallback):
        """The emoji a module's posts start with: its ICON setting, else feed_<module> when Mattermost has it, else `fallback`."""
        own = feedicons.emoji(self.moduleSettings(module_name).get('ICON'))
        if own:
            return own
        name = feedicons.name_for(module_name)
        try:
            with quiet_driver():
                self.mmDriver.emoji.get_custom_emoji_by_name(name)
            return name
        except Exception as e:
            # Not there yet (404), or no custom emoji here: fetchIcons() says so in the log.
            if type(e).__name__ != 'ResourceNotFound' and type(e).__name__ not in feedicons.REFUSALS:
                self.log.error(f"Error    : {module_name} icon not looked up: {type(e).__name__}: {e}")
            return fallback

    def handleMsg(self, channel, module_name, content, uploads = None):
        """Post to a channel. False when Mattermost did not take the post, so the caller can try it again.

        A channel the bot is not in is not that: no later cycle changes it, so
        it is logged and counts as handled, as it always did.
        """
        logcontent = content.replace('\n', '. ')[:40]
        if options.debug:
            self.log.info(f"Message  : {module_name.lower()} => {channel} => {logcontent} ...")
        if channel not in self.channels:
            self.log.error(f"Error   : Cannot handle {module_name} message: the bot is not in the '{channel}' channel")
            return True
        try:
            self.createPost(self.channels[channel], self.withIcon(module_name, content), uploads or [],
                            previews=self.linkPreviews(module_name))
            return True
        except Exception as e:
            # The message can quote what the server answered; keep it on one line.
            reason = ''.join(c if c.isprintable() else ' ' for c in f"{type(e).__name__}: {e}")
            self.log.error(f"Error   : Cannot post {module_name} message to {channel}: {reason}")
            if options.debug:
                self.log.error(f"Traceback: {traceback.format_exc()}")
            return False

    def loadScorer(self):
        """The operator's relevance scorer for this cycle, or None (see feedscorer)."""
        try:
            scorer = feedscorer.load(options.Modules.get('scorer'))
        except Exception as e:
            # No scorer is the safe state: every post is posted, as without the hook.
            self.log.error(f"Scorer   : not loaded, every post is posted unscored: {e}")
            return None
        if scorer is not None:
            self.log.info(f"Scorer   : {scorer.source}: posts scoring below {scorer.threshold:g} are not posted ...")
        return scorer

    def withheld(self, module_name, channel, content, logcontent):
        """Whether the operator's scorer keeps this post out of the channel. Says so in the log when it does.

        The scorer can only withhold: its answer decides whether the existing
        post is sent, and nothing else. Whatever goes wrong here, the post is sent.
        """
        scorer = getattr(self, 'scorer', None)
        if scorer is None:
            return False
        try:
            verdict = scorer.judge(module_name, channel, content)
            if verdict.failure:
                self.log.warning(f"Scorer   : {module_name} => {channel} => {logcontent} ... posted unscored: {verdict.failure}")
            if verdict.post:
                return False
            self.log.info(f"Dropped  : {module_name} => {channel} => {logcontent} ... "
                          f"score {verdict.score:g} is below {scorer.threshold:g}: {verdict.reason}")
            return True
        except Exception as e:
            self.log.error(f"Scorer   : {module_name} => {channel} => {logcontent} ... posted unscored: {type(e).__name__}: {e}")
            return False

    def findModules(self):
        try:
            sys.path.append(module_path)
            modules = {}
            for root, dirs, files in os.walk(module_path):
                for module in fnmatch.filter(files, "feed.py"):
                    module_name = root.split('/')[-1]
                    if options.debug:
                        self.log.info(f"Found    : {module_name} module ...")
                    if module_name not in modules:
                        modules[module_name] = {}
                    modules[module_name]['cache'] = f"{root}/{module_name}.posts"
                    # The shelve the post history was kept in before; read once (feedhistory).
                    modules[module_name]['legacy_cache'] = f"{root}/{module_name}.cache"
                    # Why the source has no icon yet, while that holds (feedicons).
                    modules[module_name]['icon'] = f"{root}/{module_name}.icon"

                    # Load the module settings and build the feedmap
                    settings_file = os.path.join(module_path, module_name, "settings.py")
                    if not os.path.exists(settings_file):
                        settings_file = os.path.join(module_path, module_name, "defaults.py")
                        if not os.path.exists(settings_file):
                            raise ImportError(f"No configuration found for {module_name} ...")
                    unique_settings_name = f"settings_{uuid.uuid4().hex}"
                    spec = importlib.util.spec_from_file_location(unique_settings_name, settings_file)
                    if not spec or spec.loader is None:
                        raise ImportError(f"Could not load spec for {settings_file} ...")
                    settings = importlib.util.module_from_spec(spec)
                    sys.modules[spec.name] = settings
                    try:
                        spec.loader.exec_module(settings)
                    except Exception:
                        raise ImportError(f"Settings for {module_name} could not be loaded...")
                    if 'MODULES' not in self.feedmap:
                        self.feedmap['MODULES'] = {}
                    # Migrate old feedmap format to new
                    if module_name in self.feedmap:
                        if module_name not in self.feedmap['MODULES']:
                            self.log.info(f"Fixing   : Old feedmap format found, moving root node for '{module_name}' module to MODULES node ...")
                            self.feedmap['MODULES'][module_name] = self.feedmap[module_name]
                            self.log.info(f"Fixing   : Removing old root node for '{module_name}' ...")
                            del self.feedmap[module_name]
                        else:
                            self.log.info(f"Fixing   : Old feedmap format found, removing root node for '{module_name}' module ...")
                            del self.feedmap[module_name]
                    # New module, create an entry for it
                    if module_name not in self.feedmap['MODULES']:
                        settings_dict = {k: v for k, v in vars(settings).items() if not k.startswith('__')}
                        self.feedmap['MODULES'][module_name] = {
                            'NAME': getattr(settings,'NAME'),
                            'CHANNELS': [],
                            'TOPICS': [],
                            'ADMIN_ONLY': True,
                            'SETTINGS': settings_dict,
                        }
                    # Create the appropriate subnodes if non-existent
                    if 'TOPICS' not in self.feedmap:
                        self.feedmap['TOPICS'] = {}
                    if 'CHANNELS' not in self.feedmap['MODULES'][module_name]:
                        self.feedmap['MODULES'][module_name]['CHANNELS'] = []
                    # The settings a module is called with are the ones on disk: its
                    # settings.py, or else its defaults.py. They were copied here the
                    # day the module was first seen and never again, so a changed
                    # address in defaults.py, or a settings.py written later, did
                    # nothing for an install that already knew the module.
                    settings_dict = {k: v for k, v in vars(settings).items() if not k.startswith('__')}
                    stored = self.feedmap['MODULES'][module_name].get('SETTINGS')
                    if isinstance(stored, dict):
                        changed = settings_changes(stored, settings_dict)
                        if changed:
                            # The names only: a value can be an address with a token in it.
                            self.log.info(f"Fixing   : Module '{module_name}' settings follow {os.path.basename(settings_file)} "
                                          f"again: {', '.join(changed)} ...")
                    self.feedmap['MODULES'][module_name]['SETTINGS'] = settings_dict
                    if 'TOPICS' not in self.feedmap['MODULES'][module_name]:
                        self.feedmap['MODULES'][module_name]['TOPICS'] = []
                    # Set the default values from the config in the modules if non-existent
                    if 'ADMIN_ONLY' not in self.feedmap['MODULES'][module_name]:
                        self.feedmap['MODULES'][module_name]['ADMIN_ONLY'] = True
                    if hasattr(settings,'ADMIN_ONLY'):
                        self.feedmap['MODULES'][module_name]['ADMIN_ONLY'] = getattr(settings,'ADMIN_ONLY')
                    if hasattr(settings,'CHANNELS'):
                        for channel in getattr(settings,'CHANNELS'):
                            if channel not in self.feedmap['MODULES'][module_name]['CHANNELS']:
                                self.feedmap['MODULES'][module_name]['CHANNELS'].append(channel)
                    if hasattr(settings,'TOPICS'):
                        for topic in getattr(settings,'TOPICS'):
                            if topic not in self.feedmap['MODULES'][module_name]['TOPICS']:
                                self.feedmap['MODULES'][module_name]['TOPICS'].append(topic)
                            if topic not in self.feedmap['TOPICS']:
                                self.feedmap['TOPICS'][topic] = []
                            if module_name not in self.feedmap['TOPICS'][topic]:
                                self.feedmap['TOPICS'][topic].append(module_name)
                        for topic in list(self.feedmap['TOPICS'].keys()):
                            if module_name in self.feedmap['TOPICS'][topic] and topic not in getattr(settings, 'TOPICS'):
                                self.log.info(f"Fixing   : Module '{module_name}' no longer covers the {topic} topic, removing from the {topic} list ...")
                                self.feedmap['TOPICS'][topic].remove(module_name)
            # Clear out modules that no longer exist from the feedmap file
            for module_name in list(self.feedmap.keys()):
                if module_name not in ('TOPICS', 'MODULES'):
                    self.log.info(f"Fixing   : Now missing module '{module_name}' in old feedmap format found, removing leftover root node ...")
                    del self.feedmap[module_name]
            # Remove modules from the topics list that no longer exist
            for topic in list(self.feedmap['TOPICS']):
                newtopicmodulelist = set(self.feedmap['TOPICS'][topic]) & set(list(modules.keys()))
                difference = set(self.feedmap['TOPICS'][topic]) - newtopicmodulelist
                if len(difference):
                    self.log.info(f"Fixing   : Now missing module '{module_name}' removed from {topic} list ...")
                self.feedmap['TOPICS'][topic] = sorted(list(newtopicmodulelist))
            # A module that is gone from disk leaves the feedmap too. It used to
            # stay under MODULES, with its channels, and was listed as a feed
            # one can subscribe to for as long as the file lived.
            for module_name in sorted(set(self.feedmap['MODULES']) - set(modules)):
                self.log.info(f"Fixing   : Module '{module_name}' no longer exists, removing it from the feedmap ...")
                del self.feedmap['MODULES'][module_name]
            # Save the feedmap and summarize the results
            self.log.info(f"Saving   : New feedmap {options.Modules['feedmap']} ...")
            self.update_feedmap()
            self.log.info(f"Starting : {len(self.feedmap['MODULES'])} module(s) ...")
            return modules
        except Exception as e:
            if options.debug:
                self.log.error(f"Error   : {str(e)}\nTraceback: {traceback.format_exc()}")
            else:
                self.log.error(f"Error   : Cannot discover feed modules: {str(e)}")
        finally:
            sys.path.remove(module_path)

    def onComplete(self, future):
        try:
            result = future.result()
        except Exception as e:
            if options.debug:
                self.log.error(f"Error   : {str(e)}\nTraceback: {traceback.format_exc()}")

    def runModules(self):
        while True:
            history = None
            pool = None
            succeeded = []
            try:
                success = 0
                failures = []
                self.feedmap = self.load_feedmap()
                self.modules = self.findModules()
                self.channels = self.update_channels()
                self.ensureTopicChannels()
                self.scorer = self.loadScorer()
                # Python 3.14 changed the default multiprocessing start method
                # on Linux from 'fork' to 'forkserver'. Under forkserver the
                # worker is a fresh interpreter that re-imports matterfeed.py as
                # a plain module (not __main__), so it cannot unpickle the bound
                # method self.runModule nor see the __main__-scoped `options`
                # global — every module fails instantly. Pin 'fork' to restore
                # the pre-3.14 behavior this pool relies on.
                mp_context = multiprocessing.get_context('fork')
                with pebble.ProcessPool(max_workers=options.Modules['threads'], context=mp_context) as pool:
                    futures = []
                    for module_name in self.modules:
                        self.log.info(f"Starting : {module_name} module ...")
                        future = pool.schedule(self.runModule, args=(module_name,), timeout=options.Modules['timeout'])
                        future.add_done_callback(self.onComplete)
                        futures.append([module_name, future])
                    for module_name, future in futures:
                        if self.collectResult(module_name, future):
                            success += 1
                            succeeded.append(module_name)
                        else:
                            failures.append(module_name)
            except Exception as e:
                if options.debug:
                    self.log.error(f"Error   :{str(e)}\nTraceback: {traceback.format_exc()}")
                else:
                    self.log.error(f"Error   :{str(e)}")
                failures.append('<feed run>')
            finally:
                if pool is not None:
                    pool.stop()
                    pool.join()
            self.log.info(run_summary(success, failures, options.Modules['timer']))
            self.reportFailures(succeeded, failures)
            self.readArticles()
            self.fetchIcons()
            time.sleep(options.Modules['timer'])

    def reportFailures(self, succeeded, failures):
        """Tell the configured channel which modules keep failing, and which work again.

        Off unless Modules.alerts names a channel. Nothing here may stop the
        loop: whatever goes wrong is logged and the next cycle goes on.
        """
        try:
            alerts = options.Modules.get('alerts') or {}
            channel = alerts.get('channel')
            if not channel:
                return
            if not hasattr(self, 'streaks'):
                self.streaks, self.alerted = {}, set()
            text = failure_notice(self.streaks, self.alerted, succeeded,
                                  [name for name in failures if name in self.modules],
                                  alerts.get('after', DEFAULT_ALERT_AFTER))
            if not text:
                return
            if channel not in self.channels:
                self.log.error(f"Alerts   : the bot is not in the '{channel}' channel; not said there: {text}")
                return
            self.createPost(self.channels[channel], text)
            self.log.info(f"Alerts   : {channel} <= {text}")
        except Exception as e:
            self.log.error(f"Alerts   : could not report failing modules: {type(e).__name__}: {e}")

    def collectResult(self, module_name, future):
        """Wait for one module's worker; True if the module ran successfully.

        A worker that returns normally is not thereby a success: runModule
        catches its own exceptions, so it reports failure by returning False.
        """
        try:
            if future.result() is False:
                # The worker already logged why, at ERROR.
                self.log.info(f"Failed   : {module_name} module ...")
                return False
            self.log.info(f"Complete : {module_name} module ...")
            return True
        except TimeoutError as e:
            if options.debug:
                self.log.error(f"Timeout : {module_name} module ...\nTraceback: {str(e)}\n{traceback.format_exc()}")
            else:
                self.log.info(f"Timeout  : {module_name} module ...")
            return False
        except CancelledError as e:
            if options.debug:
                self.log.error(f"Canceled: {module_name} module ...\nTraceback: {str(e)}\n{traceback.format_exc()}")
            else:
                self.log.info(f"Canceled : {module_name} module ...")
            return False
        except Exception as e:
            if options.debug:
                self.log.error(f"Error   : {module_name} module ...\nTraceback: {str(e)}\n{traceback.format_exc()}")
            else:
                self.log.info(f"Error    : {module_name} module failed: {type(e).__name__}: {e}")
            return False
        finally:
            if not future.done():
                future.cancel()

    def runModule(self, module_name):
        # Returns False when the module failed. Nothing may escape as an
        # exception -- everything below is caught -- so the return value is the
        # only way the parent process learns that this run was not a success.
        failed = False
        # Posts are recorded as they are sent; see feedhistory for why.
        history = None
        # The posts this run sent, for the feed store; written once, at the end.
        sent_posts = []
        cache = self.modules[module_name]['cache']
        try:
            legacy_cache = self.modules[module_name].get('legacy_cache')
            history = feedhistory.PostHistory(cache, module_name, legacy_path=legacy_cache)
            first_run = history.first_run
            if history.recovered_from:
                self.log.error(f"Error    : {module_name} post history was unreadable, moved to {history.recovered_from}; re-seeding ...")
            if history.migrated is not None:
                self.log.info(f"Upgraded : {module_name} post history {legacy_cache} copied to {cache}: {history.migrated} post(s) ...")
            if history.legacy_discarded:
                self.log.info(f"Upgraded : {module_name} old-format post history {legacy_cache} discarded; re-seeding ...")
            if first_run:
                self.log.info(f"Seeding  : {module_name} first run, recording the current feed without posting ...")
            else:
                self.log.info(f"Found    : {module_name} post history cache: {cache} ...")
            if history.pruned:
                self.log.info(f"Pruned   : {module_name} forgot {history.pruned} post(s) not seen for {feedhistory.RETENTION_DAYS} days ...")
            if history.prune_error:
                self.log.error(f"Error    : {module_name} retention sweep of {cache} failed, will retry: {history.prune_error}")
            seeded = 0
            unsent = 0
            aborted = False
            items = self.callModule(module_name, self.feedmap['MODULES'][module_name]['SETTINGS'])
            if items is None:  # callModule's signal that the module failed
                failed = True
            if items:
                posts = []
                for newspost in items:
                    try:
                        channel, content, uploads = newspost
                    except ValueError:
                        channel, content = newspost
                        uploads = []
                    if [channel, content, uploads] not in posts:
                        posts.append([channel, content, uploads])
                    if module_name in self.feedmap['MODULES']:
                        for newschannel in self.feedmap['MODULES'][module_name]['CHANNELS']:
                            if [newschannel, content, uploads] not in posts:
                                posts.append([newschannel, content, uploads])
                # Modules.topic_channels: a source goes to the channel(s) of its topics
                # instead of its own default channel (see topic_posts()).
                entry = self.feedmap['MODULES'].get(module_name) or {}
                posts, moved = topic_posts(posts, (entry.get('SETTINGS') or {}).get('CHANNELS'), entry.get('TOPICS'),
                                           (getattr(options, 'Modules', None) or {}).get('topic_channels'))
                feedutils = load_feedutils()
                # "ignore": an entry that was posted is not posted again when its
                # text changes. Anything else: it is, as it always was.
                ignore_edits = (getattr(options, 'Modules', None) or {}).get('edited_posts') == 'ignore'
                # Modules.batch_posts: several new entries of this source for one
                # channel go out as one post (see batch_text()). Off by default.
                batch_from = batch_minimum((getattr(options, 'Modules', None) or {}).get('batch_posts'))
                waiting = {}
                for post in posts:
                    channel, content, uploads = post
                    came_from = moved.get((channel, str(content)))
                    # Make sure we're not triggering self-calls
                    if not content.startswith('@') and not content.startswith('!'):
                        # An `@` from the feed must not notify anyone; a module's own
                        # feedutils.mention() does. Done before the post is looked up
                        # in the history, so that it is known by the text that is posted.
                        # Which entry this is, apart from its text, if the module says so.
                        identity = getattr(content, 'identity', None)
                        # The group and its line (feedutils.grouped()) go when the text is rendered.
                        group = getattr(content, 'group', None)
                        line = getattr(content, 'line', None)
                        heading = getattr(content, 'heading', None)
                        content = feedutils.render_mentions(content)
                        line = feedutils.render_mentions(line) if group and line else None
                        heading = feedutils.render_mentions(heading) if line and heading else None
                        post = [channel, content, uploads]
                        logcontent = content.replace('\n', '. ')[:40]
                        try:
                            seen = history.seen(post, refresh=not options.debug, identity=identity,
                                                by_identity=ignore_edits)
                        except feedhistory.BadPost as e:
                            # A module bug (non-JSON value in the post), not a
                            # store problem: skip this post, keep the rest.
                            self.log.error(f"Error    : {module_name} post skipped, cannot identify it: {e}: {channel} => {logcontent} ...")
                            continue
                        except Exception as e:
                            # Posting without being able to record is the loop
                            # this history exists to prevent: stop the run.
                            self.log.error(f"Error    : {module_name} post history {cache} unreadable: {type(e).__name__}: {e}; stopping this run, nothing further posted ...")
                            aborted = True
                            break
                        delivered = True
                        # An entry that was posted in the source's default channel before
                        # its topic got a channel of its own is not news there: it is
                        # recorded for the new channel without being posted again.
                        moved_here = False
                        if not seen and came_from and not first_run:
                            try:
                                moved_here = any(history.seen([old, content, uploads], refresh=False, identity=identity,
                                                              by_identity=ignore_edits) for old in came_from)
                            except Exception:
                                moved_here = False
                        if not first_run and not moved_here:
                            if not seen:
                                # A post the scorer withholds is still recorded below,
                                # like one that was sent, so it is judged once.
                                if not self.withheld(module_name, channel, content, logcontent):
                                    if (batch_from or line) and not options.debug and not uploads and batch_line('', content) is not None:
                                        # Sent, and recorded, after the loop: alone or with the others.
                                        waiting.setdefault(channel, []).append((post, identity, group, line, heading))
                                        continue
                                    try:
                                        if not options.debug:
                                            self.log.info(f"Posting  : {module_name} => {channel} => {logcontent} ...")
                                            # False is "Mattermost did not take it". Such a post is
                                            # not recorded, so the next cycle sends it again.
                                            if self.handleMsg(channel, module_name, content, uploads) is False:
                                                delivered = False
                                                unsent += 1
                                            else:
                                                sent_posts.append((content, feedstore.link_of(content, identity)))
                                        else:
                                            self.log.info(f"DbgMsg   : {module_name} => {channel} => {logcontent} ...")
                                    except Exception as e:
                                        if options.debug:
                                            self.log.error(f"Error   : {module_name}\nTraceback: {str(e)}\n{traceback.format_exc()}")
                            else:
                                if options.debug:
                                    self.log.info(f"DbgMsg   : Already in post history for {module_name}: {channel} => {logcontent} ...")
                        if not seen and delivered:
                            if not options.debug:
                                try:
                                    history.record(post, identity=identity)
                                    seeded += 1
                                except Exception as e:
                                    sent = "nothing was posted" if first_run else "it was already posted and will be posted again each cycle until the store is writable"
                                    self.log.error(f"Error    : {module_name} could not record a post in {cache}: {type(e).__name__}: {e}; {sent}; stopping this run ...")
                                    aborted = True
                                    break
                            else:
                                self.log.info(f"DbgCache : {module_name} => {channel} => {logcontent} ...")
                if waiting and not aborted:
                    recorded, missed, aborted = self.sendWaiting(module_name, waiting, batch_from, history, cache, sent_posts)
                    seeded += recorded
                    unsent += missed
            # A first run only counts once the feed was actually recorded. A
            # fetch that failed (callModule returns None) or returned nothing,
            # or an aborted seed,
            # leaves the next cycle a first run too, so a feed that was down
            # during its first run is not marked seeded-empty and then posted
            # whole as "new" once it is back. The cost is that a feed is only
            # seeded on the first cycle it serves something, which is also the
            # first cycle it could have posted. Debug mode records nothing, so
            # it never completes one either.
            if first_run and items and not aborted and not options.debug:
                history.complete_first_run()
                self.log.info(f"Seeded   : {module_name} first run complete, {seeded} item(s) recorded, nothing posted ...")
            if aborted:
                # Stopped before every post was recorded: not a success.
                failed = True
            if unsent:
                self.log.error(f"Error    : {module_name} could not send {unsent} post(s); not recorded, so the next cycle tries again ...")
                failed = True
            if options.debug and not failed:
                self.log.info(f"Complete : {module_name} module ...")
        except Exception as e:
            failed = True
            if options.debug:
                self.log.error(f"Error   : {module_name} ...\nTraceback: {traceback.format_exc()}")
            else:
                self.log.error(f"Error   : {module_name} module failed: {str(e)}")
        finally:
            if history is not None:
                history.close()
            self.storePosts(module_name, sent_posts)
        return not failed

    def storePosts(self, module_name, posts):
        """Keep the posts a run sent in the feed store, for `@feedsearch` (see feedstore).

        Nothing here fails the run: the posts are out, and a store that cannot
        be written only means they cannot be searched for.
        """
        if not posts or options.debug:
            return
        path = None
        try:
            store = feedstore.settings(getattr(options, 'Modules', None) or {})
            path = store.path
            if not path:
                return
            module_dir = os.path.join(module_path, module_name)
            if module_name not in store.private and feedstore.logs_in(module_dir):
                return
            articles = self.readsArticles(module_name, module_dir, store)
            added = feedstore.record(path, module_name, posts, store.days, articles=articles)
            if added:
                queued = ', their articles queued' if articles else ''
                self.log.info(f"Stored   : {module_name} {added} post(s) in the feed store {path}{queued} ...")
        except Exception as e:
            self.log.error(f"Error    : {module_name} could not keep its posts in the feed store {path}: "
                           f"{type(e).__name__}: {e}; they were posted, but cannot be searched for ...")

    def readsArticles(self, module_name, module_dir, store):
        """Whether the articles of this module's posts are read (Modules.feedstore_articles).

        Never for a module that logs in (its articles are behind the login) or
        one that posts from leak sites (the attackers write that text), named or not.
        """
        if module_name not in store.articles:
            return False
        if feedstore.logs_in(module_dir) or feedstore.declares(module_dir, 'LEAK_SITE'):
            self.log.error(f"Error    : {module_name} is in Modules.feedstore_articles, but it logs in to its "
                           f"source or posts from leak sites; its articles are not read ...")
            return False
        return True

    def readArticles(self):
        """Read the queued articles (see feedarticles), after the cycle's posts are out.

        At most ARTICLES_PER_CYCLE, and none started after ARTICLE_SECONDS, so
        that the next cycle starts on time. Nothing here stops the loop.
        """
        if options.debug:
            return
        path = None
        try:
            store = feedstore.settings(getattr(options, 'Modules', None) or {})
            path = store.path
            if not path or not store.articles:
                return
            due = feedstore.due_articles(path, ARTICLES_PER_CYCLE)
            if not due:
                return
            if getattr(self, 'warninglists', None) is None:
                # Without them every article fills the store with common domains:
                # no list, no reading.
                self.warninglists = feedarticles.Warninglists()
            counts = collections.Counter()
            deadline = time.monotonic() + ARTICLE_SECONDS
            for post, link in due:
                if time.monotonic() >= deadline:
                    break
                self.readArticle(path, post, link, counts)
            self.log.info(f"Articles : read {counts['read']}, {counts['found']} indicator(s) kept, "
                          f"{counts['retry']} to try again, {counts['given up']} given up ...")
        except Exception as e:
            self.log.error(f"Error    : feed store {path}: articles not read: {type(e).__name__}: {e} ...")

    def readArticle(self, path, post, link, counts):
        """Read one queued article. A failure counts against this article only."""
        try:
            page = feedarticles.fetch(link)
            found = feedarticles.indicators(feedarticles.article_text(page),
                                            feedarticles.page_host(link), self.warninglists)
        except feedarticles.FetchError as e:
            reason, retry = str(e), e.retry
        except Exception as e:
            # Left in the queue, it would come first again and stop every cycle's reading.
            reason, retry = type(e).__name__, True
        else:
            counts['read'] += 1
            counts['found'] += feedstore.article_read(path, post, found)
            return
        if feedstore.article_failed(path, post, retry=retry):
            counts['given up'] += 1
            self.log.info(f"Articles : {link} not read ({reason}), given up ...")
        else:
            counts['retry'] += 1
            self.log.info(f"Articles : {link} not read ({reason}), trying again later ...")

    def fetchIcons(self):
        """Upload an icon for each source that has none yet, as its feed_<module> emoji (see feedicons).

        After the cycle's posts, like readArticles(): none started after
        ICON_SECONDS, the rest at the next cycle. A source is looked at once a
        process, and again when its .icon file stops holding. Nothing here
        stops the loop.
        """
        if options.debug:
            return
        fallback = feedicons.fallback((getattr(options, 'Modules', None) or {}).get('feed_icons'))
        if not fallback or time.time() < self.__dict__.get('iconsRefused', 0):
            return
        done = self.__dict__.setdefault('iconsDone', set())
        deadline = time.monotonic() + ICON_SECONDS
        for module_name in sorted(self.modules):
            if module_name in done:
                continue
            if time.monotonic() >= deadline:
                break
            try:
                state = self.fetchIcon(module_name, fallback)
            except Exception as e:
                self.log.error(f"Error    : {module_name} icon not fetched, trying again next cycle: {one_line(e)} ...")
                continue
            if state == 'refused':
                return
            if state == 'done':
                done.add(module_name)

    def fetchIcon(self, module_name, fallback):
        """Look after one source's icon. 'done': nothing left to do for it; 'held': not now; 'refused': no custom emoji here.

        'none': nothing to fetch for it, now: its own ICON, a leak site, or no
        site of its own. Settings are read every cycle, so it is asked again.
        """
        home = feedicons.site(self.moduleSettings(module_name))
        if not home:
            return 'none'
        path = (self.modules.get(module_name) or {}).get('icon')
        if feedicons.held(path):
            return 'held'
        name = feedicons.name_for(module_name)
        try:
            with quiet_driver():
                self.mmDriver.emoji.get_custom_emoji_by_name(name)
            feedicons.release(path)
            return 'done'
        except Exception as e:
            if type(e).__name__ in feedicons.REFUSALS:
                return self.iconsRefusedBy(e)
            if type(e).__name__ != 'ResourceNotFound':
                raise
        try:
            image, ext, address = feedicons.find(home, functools.partial(feedarticles.get, timeout=feedicons.TIMEOUT))
        except feedicons.NoIcon as e:
            feedicons.hold(path, str(e))
            self.log.info(f"Icon     : {module_name} has no icon Mattermost reads; :{fallback}: for "
                          f"{feedicons.SITE_RETRY_DAYS} days ({printable(e)}) ...")
            return 'held'
        try:
            with quiet_driver():
                self.mmDriver.client.post('/emoji', data={'emoji': json.dumps({'name': name, 'creator_id': self.me['id']})},
                                          files={'image': (f'{name}.{ext}', image)})
        except Exception as e:
            if type(e).__name__ in feedicons.REFUSALS:
                return self.iconsRefusedBy(e)
            if type(e).__name__ not in ('InvalidOrMissingParameters', 'ContentTooLarge'):
                raise
            feedicons.hold(path, f'{address}: Mattermost did not take it: {one_line(e)}')
            self.log.info(f"Icon     : {module_name} icon from {address} not taken by Mattermost; :{fallback}: for "
                          f"{feedicons.SITE_RETRY_DAYS} days ({one_line(e)}) ...")
            return 'held'
        feedicons.release(path)
        self.log.info(f"Icon     : {module_name} is :{name}:, from {address} ...")
        return 'done'

    def iconsRefusedBy(self, e):
        """Mattermost takes no custom emoji from this account: switched off, or not allowed. Ask again in a day."""
        self.iconsRefused = time.time() + ICONS_REFUSED_SECONDS
        self.log.error(f"Error    : Mattermost takes no custom emoji from this account ({one_line(e)}); "
                       f"feed posts start with the fallback emoji; asking again in a day ...")
        return 'refused'

    def sendWaiting(self, module_name, waiting, batch_from, history, cache, sent=None):
        """Send the new posts runModule() held back, per channel. Returns (recorded, not sent, aborted).

        `batch_from` or more of them for one channel are one post. Fewer go out
        one by one, as they always did, except that two or more of one group
        (feedutils.grouped()) are one post. A post is recorded only when
        Mattermost took the post it is in, so the next cycle tries the rest again.
        Each entry of a post that went out is added to `sent`, on its own, for
        the feed store.
        """
        recorded, missed = 0, 0
        name = (self.feedmap.get('MODULES', {}).get(module_name) or {}).get('NAME') or module_name
        for channel, entries in waiting.items():
            if batch_from and len(entries) >= batch_from:
                groups = [(batch_text(name, [entry[0][1] for entry in entries]), entries)]
            else:
                groups = group_posts(name, entries)
            for text, group in groups:
                logcontent = text.replace('\n', '. ')[:40]
                self.log.info(f"Posting  : {module_name} => {channel} => {logcontent} ...")
                try:
                    delivered = self.handleMsg(channel, module_name, text, []) is not False
                except Exception as e:
                    self.log.error(f"Error   : {module_name}: {type(e).__name__}: {e}")
                    delivered = False
                if not delivered:
                    missed += len(group)
                    continue
                for post, identity, *_ in group:
                    if sent is not None:
                        sent.append((post[1], feedstore.link_of(post[1], identity)))
                    try:
                        history.record(post, identity=identity)
                        recorded += 1
                    except Exception as e:
                        self.log.error(f"Error    : {module_name} could not record a post in {cache}: {type(e).__name__}: {e}; "
                                       f"it was already posted and will be posted again each cycle until the store is writable; stopping this run ...")
                        return recorded, missed, True
        return recorded, missed, False

    def callModule(self, module_name, *args, **kwargs):
        spec = None
        try:
            # Load the module
            importlib.invalidate_caches()
            # A feed module, and the FeedResult normalisation below, `import
            # feedutils`. See load_feedutils() for why that needs no sys.path.
            feedutils = load_feedutils()
            # Ask a feed only for what changed since this module last read it
            # (see feedutils, "Conditional requests"). Modules.conditional_requests: False
            # switches it off.
            conditional = (getattr(options, 'Modules', None) or {}).get('conditional_requests', True)
            feedutils.remember_fetches_in(
                os.path.join(module_path, module_name, f"{module_name}.fetches.json") if conditional else None)
            module_file = os.path.join(module_path, module_name, "feed.py")
            if not os.path.exists(module_file):
                raise ImportError(f"No feed.py found for {module_name} ...")
            unique_module_name = f"feed_{uuid.uuid4().hex}"
            spec = importlib.util.spec_from_file_location(unique_module_name, module_file)
            if not spec or spec.loader is None:
                raise ImportError(f"Could not load spec for {module_file} ...")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            try:
                spec.loader.exec_module(module)
            except Exception:
                raise ImportError(f"Module {module_name} could not be executed...")
            func = getattr(module, 'query')
            if not callable(func):
                raise AttributeError(f"The 'query' function is not callable in {module_name} ...")

            # Run the module and normalise its return. A module may return the
            # legacy plain list of posts, or a feedutils.FeedResult carrying
            # both posts and per-source errors. Log the errors here, centrally,
            # so a module never has to swallow them silently.
            #
            # Returns the posts, or None when the module failed: it raised, or
            # it reported errors and produced no posts. An empty list with no
            # errors is a module that ran and had nothing to say, which is not
            # a failure. (A module does not report which sources succeeded, so
            # "one source down, the others quiet" also lands on None.)
            items, errors = feedutils.split_result(func(*args, **kwargs))
            # Errors with no posts at all is not a "partial" result.
            nothing_worked = bool(errors) and not items
            # Reporting an error must never cost us the posts we already have.
            # split_result() guarantees well-formed pairs, but this loop runs
            # after the module's posts were collected, so a raise here would be
            # caught below and discard all of them -- belt and braces.
            for error in errors:
                try:
                    source, message = error
                except (TypeError, ValueError):
                    source, message = feedutils.UNKNOWN_SOURCE, error
                if nothing_worked:
                    self.log.error(f"Failed   : {module_name} module: {source}: {message}")
                else:
                    self.log.warning(f"Partial  : {module_name} module: {source}: {message}")
            if nothing_worked:
                return None
            return items
        except Exception as e:
            if options.debug:
                self.log.error(f"Error   :{str(e)}\nTraceback: {traceback.format_exc()}")
            else:
                # The message can quote what a remote server sent; keep it on one line.
                message = ''.join(c if c.isprintable() else ' ' for c in str(e))
                self.log.error(f"Error   : {module_name} module call failed: {message}")
            return None
        finally:
            if spec and spec.name in sys.modules:
                del sys.modules[spec.name]
                if options.debug:
                    self.log.info(f"Unloaded : {module_name} ({spec.name}) module ...")


def printable(text):
    """`text` as one printable line for the log: it can quote what a server answered."""
    return ''.join(c if c.isprintable() else ' ' for c in str(text))


def one_line(e):
    """An exception as one printable line for the log."""
    return printable(f"{type(e).__name__}: {e}")


def settings_changes(stored, current):
    """The names of the settings that differ between what the feedmap holds and what is on disk.

    The feedmap is JSON, so what it holds went through JSON once (a tuple came
    back as a list); the settings on disk are compared the same way.
    """
    def as_stored(value):
        try:
            return json.loads(json.dumps(value, default=str))
        except (TypeError, ValueError):
            return str(value)
    names = set(stored) | set(current)
    return sorted(name for name in names
                  if name not in stored or name not in current or as_stored(current[name]) != stored[name])


# What Mattermost takes as a channel's name (its handle, not its display name).
CHANNEL_NAME_RX = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}')


def _channel_list(value):
    """A topic's channel or channels as a list. Anything else in the config (a number, a mapping) is none."""
    if isinstance(value, str):
        return [value]
    return list(value) if isinstance(value, (list, tuple)) else []


def topic_channel_names(mapping):
    """Every channel Modules.topic_channels names, once, in the order they are named."""
    names = []
    for value in (mapping.values() if isinstance(mapping, dict) else []):
        for channel in _channel_list(value):
            if isinstance(channel, str) and channel and channel not in names:
                names.append(channel)
    return names


def topic_posts(posts, own_channels, topics, mapping):
    """(posts, moved): `posts` with a source's own channel replaced by the channels of its topics.

    `mapping` is Modules.topic_channels: a topic's name to a channel or a list
    of channels. A source that has a topic in it no longer posts to its own
    default channels (`own_channels`, the CHANNELS of its settings) but to the
    channels of its topics that are in the mapping. A channel it was subscribed
    to otherwise is not touched, and neither is a source without a mapped topic.

    `moved` says for a (channel, text) that was put somewhere else which
    channels it came from.
    """
    if not isinstance(mapping, dict) or not mapping:
        return posts, {}
    wanted = {str(name).lower(): value for name, value in mapping.items()}
    targets = []
    for topic in topics or []:
        value = wanted.get(str(topic).lower())
        for channel in _channel_list(value):
            if isinstance(channel, str) and channel and channel not in targets:
                targets.append(channel)
    own = set(own_channels or [])
    if not targets or not own:
        return posts, {}
    result, moved = [], {}
    for channel, content, uploads in posts:
        for to in (targets if channel in own else [channel]):
            if channel in own and to != channel:
                origin = moved.setdefault((to, str(content)), [])
                if channel not in origin:
                    origin.append(channel)
            if [to, content, uploads] not in result:
                result.append([to, content, uploads])
    return result, moved


DEFAULT_BATCH_FROM = 2


def batch_minimum(setting):
    """Modules.batch_posts as the number of new entries from which they are one post; 0 is off.

    True is DEFAULT_BATCH_FROM. A number is that number, and never less than 2:
    one entry is not a batch.
    """
    if setting is True:
        return DEFAULT_BATCH_FROM
    if isinstance(setting, bool) or not isinstance(setting, int):
        return 0
    return max(2, setting) if setting > 0 else 0


def batch_line(name, content):
    """One entry as a line of a batch, or None for a post that cannot be one.

    A post that can is a first line, and under it nothing but a quoted
    description: what feedutils.rss_post() makes. The line is that first line
    without the source's name in front; the description is left out. Anything
    else (a table, several paragraphs) is a post of its own.
    """
    lines = str(content).strip('\n').split('\n')
    first = lines[0].strip()
    if not first or first.startswith(('|', '>', '#', '-', '*')):
        return None
    if any(line.strip() and not line.lstrip().startswith('>') for line in lines[1:]):
        return None
    prefix = f'{name}: '
    if name and first.startswith(prefix):
        first = first[len(prefix):]
    return first


def batch_text(name, contents):
    """Several new entries of one source as one post: the source once, then a line for each."""
    lines = [batch_line(name, content) for content in contents]
    return f'**{name}**: {len(lines)} new\n' + '\n'.join(f'- {line}' for line in lines)


def group_text(name, group, lines, heading=None):
    """New entries of one group (a CVE) as one post: the source and the group once, then each entry's line.

    `heading`, when the module gave one, names the group in place of the bare group.
    """
    label = ' '.join(str(heading).split()) if heading else f"`{str(group).replace('`', '')}`"
    return f'**{name}**: {len(lines)} new for {label}\n' + '\n'.join(f'- {line}' for line in lines)


def group_posts(name, entries):
    """[(text, entries)] for one channel's waiting (post, identity, group, line, heading) entries, in feed order.

    Two or more entries of one group are one post, where the first of them
    stood, under the first one's heading; every other entry is a post of its
    own, with its own text.
    """
    members = {}
    for entry in entries:
        if entry[2] and entry[3]:
            members.setdefault(entry[2], []).append(entry)
    posts, sent = [], set()
    for entry in entries:
        together = members.get(entry[2]) if entry[2] and entry[3] else None
        if together and len(together) > 1:
            if entry[2] not in sent:
                sent.add(entry[2])
                heading = together[0][4] if len(together[0]) > 4 else None
                posts.append((group_text(name, entry[2], [member[3] for member in together], heading), together))
            continue
        posts.append((entry[0][1], [entry]))
    return posts


def split_message(text, limit):
    """`text` as the posts it takes to stay within Mattermost's `limit` characters a post.

    Cut between lines where it can. A single line longer than the limit is cut
    inside the line. Nothing of the text is left out: the loop this replaces
    dropped the line that did not fit at every cut.
    """
    if len(text) <= limit:
        return [text]
    blocks, block = [], ''
    for line in text.split('\n'):
        while len(line) > limit:
            if block:
                blocks.append(block)
                block = ''
            blocks.append(line[:limit])
            line = line[limit:]
        candidate = f"{block}\n{line}" if block else line
        if len(candidate) > limit:
            blocks.append(block)
            block = line
        else:
            block = candidate
    if block:
        blocks.append(block)
    # A block of nothing but blank lines is not a post Mattermost accepts.
    return [b for b in (b.strip('\n') for b in blocks) if b.strip()]


def run_summary(success, failures, timer):
    """The line that closes a cycle. Names the modules that failed, so a feed
    that has gone dark is visible without reading back through the whole log."""
    total = success + len(failures)
    named = f", failed: {', '.join(sorted(failures))}" if failures else ""
    return f"Finished : {success}/{total} modules ran successfully{named}, sleeping {timer} seconds ..."


DEFAULT_ALERT_AFTER = 6


def failure_notice(streaks, alerted, succeeded, failed, after=DEFAULT_ALERT_AFTER):
    """What to tell the alert channel after a cycle, or '' when there is nothing new.

    `streaks` (module -> cycles failed in a row) and `alerted` (the modules the
    channel was told about) are kept between cycles and updated here. A module
    is named once, when it has failed `after` cycles in a row, and once more
    when it works again. One that is neither in `succeeded` nor in `failed`
    did not run this cycle and keeps its count.
    """
    try:
        after = max(1, int(after))
    except (TypeError, ValueError):
        after = DEFAULT_ALERT_AFTER
    newly, recovered = [], []
    for name in failed:
        streaks[name] = streaks.get(name, 0) + 1
        if streaks[name] >= after and name not in alerted:
            alerted.add(name)
            newly.append(name)
    for name in succeeded:
        streaks.pop(name, None)
        if name in alerted:
            alerted.discard(name)
            recovered.append(name)
    lines = []
    if newly:
        names = ', '.join(f'`{name}`' for name in sorted(newly))
        lines.append(f"Feed modules that failed {after} cycles in a row: {names}. The matterfeed log says why.")
    if recovered:
        names = ', '.join(f'`{name}`' for name in sorted(recovered))
        lines.append(f"Feed modules that work again: {names}.")
    return '\n'.join(lines)


def main(log):
    mm = MattermostManager(log)
    try:
        mm.runModules()
    except Exception as e:
        if options.debug:
            log.error(f"Error   :{str(e)}\nTraceback: {traceback.format_exc()}")

if __name__ == '__main__' :
    '''
    Interactive run from the command-line
    '''
    parser = configargparse.ArgParser(config_file_parser_class=configargparse.YAMLConfigFileParser,
                                      description='Matterfeed loads modules '
                                                  'and sends their output '
                                                  'to Mattermost.',
                                                  default_config_files=['config.yaml'])
    parser.add('--Matterbot', type=str, help='Matterfeed configuration, as a dictionary (see YAML config)')
    parser.add('--Modules', type=str, help='Modules configuration, as a dictionary (see YAML config)')
    parser.add('--debug', default=False, action='store_true', help='Enable debug mode and log to foreground')
    options, unknown = parser.parse_known_args()
    options.Matterbot = ast.literal_eval(options.Matterbot)
    options.Modules = ast.literal_eval(options.Modules)
    if not options.debug:
        logging.basicConfig(level=logging.INFO, filename=options.Matterbot['logfile'], format='%(levelname)s - %(name)s - %(asctime)s - %(message)s')
    else:
        logging.basicConfig(level=logging.DEBUG,format='%(levelname)s - %(name)s - %(asctime)s - %(message)s')
    log = logging.getLogger('MatterFeed')
    log.info('>>> Starting matterfeed ...')
    if options.debug:
        log.info('>>> WARNING: debug logging enabled ...')
    else:
        log.info('>>> Debug logging disabled ...')
    # argostranslate logs every translated line at INFO ("('paragraphs:', ...)",
    # "('apply_packaged_translation', ...)"), which floods the feed log. Import it
    # here in the parent (before the fork pool starts) so its logger exists, then
    # pin it to WARNING; forked workers inherit this and never reset it to INFO.
    try:
        import argostranslate.utils  # noqa: F401 -- import runs its own logger.setLevel(logging.INFO)
        logging.getLogger('argostranslate.utils').setLevel(logging.WARNING)
    except ImportError:
        pass  # translation modules not installed / not in use
    try:
        current_dir = os.path.dirname(__file__)
        module_path = os.path.abspath(os.path.expanduser(options.Modules['moduledir']))
        main(log)
    except KeyboardInterrupt:
        log.info('<<< Stopping matterfeed ...')
        sys.exit(0)
