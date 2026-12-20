#!/usr/bin/env python3

"""Setting up a channel MatterBot was added to, in a direct message to a bot admin.

MatterBot answers nothing in a channel it is added to (README, "Configuring
Matterbot behavior"). So when it is added to one, it asks a bot admin, one
question at a time, what that channel should get: which command modules, which
feeds, and a welcome for the people who join. Nothing is enabled before the
admin answers, and an answer only adds: what the channel has already stays.
`!unbind`, `@unsub` and `@welcome clear` take things away.

Who is asked: whoever added the bot, if they are a bot admin; otherwise the
first bot admin `Matterbot.botadmins` names by user id. A bot admin can also
start it with `!setup` in a channel. An admin answers one setup at a time; a
second channel waits until the first is done, and a setup nobody answered for
a day is dropped.

Standard library only, like matterbot_admin.py: matterbot.py cannot be imported
by the CI runner, so the conversation lives here. matterbot.py hands it what
only Mattermost knows (a Context) and carries out what an answer decides
(Outcome.actions).
"""

import json
import os
import re
import sqlite3
import threading
import time
from collections import namedtuple

import matterbot_admin

COMMANDS = ('!setup', '@setup')
# Seconds the `user_added` event waits before it starts a setup. The
# `system_add_to_channel` post names who added the bot; given time to arrive, it
# starts the setup with them, and the event then finds the setup started.
JOIN_DELAY = 5
# A setup nobody answered for this long is dropped, so the next can start.
EXPIRES = 24 * 3600
DELIVERY = ('dm', 'channel', 'both')
STEPS = ('modules', 'feeds', 'welcome', 'delivery')

_SKIP = frozenset({'skip', 'none', 'no', 'nothing', '-'})
_CANCEL = frozenset({'cancel', 'stop', 'quit', 'abort'})
# A Mattermost user id: 26 lower-case letters and digits. A botadmins entry
# that is not one is a role name, and a role cannot be sent a message.
_USER_ID_RE = re.compile(r'[a-z0-9]{26}')

Context = namedtuple('Context', 'channel commands paid bound topics feeds welcome')
Context.__doc__ = """What the bot knows that a setup needs.

channel: the channel's display name. commands: {module: entry} of the loaded
command modules. paid: MCP.paid_modules. bound: the modules the channel has
now. topics: {topic: [feed]}. feeds: the feed names. welcome: whether the
welcome module is loaded.
"""

Session = namedtuple('Session', 'channel_id channel_name admin_id added_by step answers started updated queued')

Outcome = namedtuple('Outcome', 'step answers actions text')
Outcome.__doc__ = """What an answer decided.

step: the next question, or None when the setup is over. answers: what has been
chosen so far. actions: [(name, value)] for matterbot.py to carry out, in order:
('bind', [module]), ('subscribe', [feed]), ('welcome', message),
('delivery', mode), ('status', [module]). An action that fails keeps the setup
at the question it was asked from. text: what to say after the actions.
"""


def _code(text):
    """A name from Mattermost or from a person, safe inside `code`."""
    return ' '.join(str(text).replace('`', "'").split())[:80] or '?'


def _listed(words):
    return ', '.join(f'`{_code(word)}`' for word in words)


# --- Who is asked ------------------------------------------------------------------

def admin_ids(botadmins):
    """The `Matterbot.botadmins` entries that are user ids, in their order."""
    return [str(entry) for entry in (botadmins or []) if _USER_ID_RE.fullmatch(str(entry))]


def adder_of(posts, bot_id):
    """Who added the bot to a channel: the user id from the newest
    `system_add_to_channel` post about the bot, or None.

    `posts` is what Mattermost answers for a channel's posts:
    {'order': [id, ...], 'posts': {id: post}}, newest first.
    """
    posts = posts or {}
    by_id = posts.get('posts') or {}
    for post_id in posts.get('order') or []:
        post = by_id.get(post_id) or {}
        props = post.get('props') or {}
        if post.get('type') == 'system_add_to_channel' and props.get('addedUserId') == bot_id:
            return props.get('userId') or None
    return None


def is_answer(message, command_words):
    """Whether a direct message is an answer to the setup, not a command:
    a message that starts with a command is that command."""
    words = (message or '').split()
    return bool(words) and words[0].lower() not in command_words


# --- The questions -------------------------------------------------------------------

def next_step(step, ctx, answers):
    """The question after `step` (None: the first), or None when there is none.
    A question about something this bot does not have is not asked."""
    later = STEPS if step is None else STEPS[STEPS.index(step) + 1:]
    for candidate in later:
        if candidate == 'feeds' and not ctx.feeds:
            continue
        if candidate == 'welcome' and not ctx.welcome:
            continue
        if candidate == 'delivery' and not answers.get('welcome'):
            continue
        return candidate
    return None


def _groups(ctx):
    paid = set(ctx.paid or ())
    commands = ctx.commands or {}
    n_paid = sum(1 for module in commands if module in paid)
    return len(commands) - n_paid, n_paid, len(commands)


def intro(ctx, by=None, asked=False):
    """The first message of a setup. `by` is the username of whoever added the
    bot; `asked` is a setup started with `!setup`."""
    if asked:
        opening = f"Setting up `{_code(ctx.channel)}`, as you asked."
    else:
        who = f' by @{_code(by)}' if by else ''
        opening = (f"I was added to `{_code(ctx.channel)}`{who}. I answer nothing there until it is set up, "
                   "so I have a few questions.")
    return (opening + " `skip` passes one, `cancel` stops; a message that starts with a command, "
            "like `!map`, runs that command.")


def prompt(step, ctx):
    """The question for `step`."""
    channel = _code(ctx.channel)
    if step == 'modules':
        n_free, n_paid, n_all = _groups(ctx)
        text = (f"**Command modules.** Which should `{channel}` get? Name modules, or a group: "
                f"`free` ({n_free}), `paid` ({n_paid}), `all` ({n_all}). `!map` lists them.")
        if ctx.bound:
            text += f" It has now: {_listed(sorted(ctx.bound))}."
        return text
    if step == 'feeds':
        topics = sorted(ctx.topics or {})
        shown = _listed(topics[:12]) + (f' and {len(topics) - 12} more' if len(topics) > 12 else '')
        return (f"**Feeds.** Which feeds should post in `{channel}`? Name topics"
                + (f" ({shown})" if topics else '') + " or feeds, or `all`. `@feeds` in the channel lists them.")
    if step == 'welcome':
        return (f"**Welcome.** What should people who join `{channel}` be told? Write it as one message: "
                "Markdown and line breaks are kept, and `{user}` becomes the name of who joined.")
    if step == 'delivery':
        return ("**Delivery.** Send the welcome in a direct message (`dm`), in the channel (`channel`), "
                "or `both`? `skip` keeps `dm`.")
    raise ValueError(f'no question for step {step!r}')


def summary(ctx, answers):
    """What a finished setup did, and how to change it."""
    lines = [f"Setup of `{_code(ctx.channel)}` is done."]
    modules = answers.get('modules') or []
    feeds = answers.get('feeds') or []
    lines.append(f"Command modules added: {_listed(modules)}." if modules else "No command modules added.")
    if ctx.feeds:
        lines.append(f"Feeds added: {_listed(feeds)}." if feeds else "No feeds added.")
    if ctx.welcome:
        lines.append(f"Welcome set, delivered as `{answers.get('delivery') or 'dm'}`."
                     if answers.get('welcome') else "No welcome set.")
    lines.append("To change it: `!bind` and `!unbind` in the channel, `@sub` and `@unsub` for feeds, "
                 "`@welcome` for the welcome, or `!setup` there to go through this again.")
    return '\n'.join(lines)


def stopped(ctx, answers):
    """What a cancelled setup leaves behind."""
    kept = []
    if answers.get('modules'):
        kept.append(f"command modules {_listed(answers['modules'])}")
    if answers.get('feeds'):
        kept.append(f"feeds {_listed(answers['feeds'])}")
    if answers.get('welcome'):
        kept.append('the welcome')
    return (f"Setup of `{_code(ctx.channel)}` stopped. "
            + (f"What you chose stays: {'; '.join(kept)}." if kept else "Nothing was changed.")
            + " `!setup` in the channel starts it again.")


def busy(ctx, step=None):
    """`!setup` in a channel being set up already. `step` is the question the
    admin who asked is at; None when the setup is someone else's, or waits."""
    text = f"`{_code(ctx.channel)}` is being set up already"
    if step:
        return f"{text}. {prompt(step, ctx)}"
    return f"{text}, by another bot admin or after the setup you are answering now."


def waiting(ctx, current):
    """A setup that waits for the one the admin is answering, in channel `current`."""
    return f"I was also added to `{_code(ctx.channel)}`. I will ask about it when `{_code(current)}` is done."


def unattended(ctx):
    """To whoever added the bot, when no bot admin can be asked."""
    return (f"I was added to `{_code(ctx.channel)}`. I answer nothing there until a bot admin sets it up, "
            "with `!setup` in the channel.")


def removed(channel):
    """A setup dropped because the bot left the channel. `channel` is its name."""
    return f"I was removed from `{_code(channel)}`, so its setup stopped."


def subscribe(feedmap, channel, feeds):
    """Subscribe a channel to feeds in a feedmap (as matterfeed reads it), in place.
    Returns the feeds that were added; one it had already is left as it was."""
    added = []
    for feed in feeds:
        entry = (feedmap.get('MODULES') or {}).get(feed)
        if not entry or 'NAME' not in entry:
            continue
        channels = entry.setdefault('CHANNELS', [])
        if channel not in channels:
            channels.append(channel)
            added.append(feed)
    return added


def subscribed_text(added, channel):
    """The answer to a feeds step. `channel` is the display name."""
    if not added:
        return f"`{_code(channel)}` had those feeds already."
    return f"Now posting in `{_code(channel)}`: {_listed(added)}."


def select_feeds(words, topics, feeds):
    """The feeds a list of topics and feed names stands for: (feeds, unknown).
    Topics and names are matched without regard to case; `all` or `*` is every feed."""
    topics = topics or {}
    feeds = list(feeds or [])
    by_topic = {topic.lower(): topic for topic in topics}
    by_name = {feed.lower(): feed for feed in feeds}
    chosen, unknown = set(), []
    for word in words:
        key = word.lower()
        if key in ('all', '*'):
            chosen.update(feeds)
        elif key in by_topic:
            chosen.update(feed for feed in topics[by_topic[key]] if feed in by_name.values())
        elif key in by_name:
            chosen.add(by_name[key])
        elif word not in unknown:
            unknown.append(word)
    return sorted(chosen), unknown


def answer(session, text, ctx):
    """What the admin's answer to the current question decides."""
    step = session.step
    answers = dict(session.answers or {})
    words = (text or '').split()
    plain = ' '.join(words).lower()
    if plain in _CANCEL:
        return Outcome(None, answers, [], stopped(ctx, answers))
    actions = []
    if plain in _SKIP:
        pass
    elif step == 'modules':
        modules, unknown, empty = matterbot_admin.select(words, ctx.commands or {}, ctx.paid)
        if unknown:
            return Outcome(step, answers, [], f"I have no module or group {_listed(unknown)}. "
                           "Name modules from `!map`, or `free`, `paid` or `all`. Or `skip`.")
        if not modules:
            return Outcome(step, answers, [], f"{_listed(empty)} holds no module. Name another, or `skip`.")
        answers['modules'] = modules
        actions.append(('bind', modules))
    elif step == 'feeds':
        feeds, unknown = select_feeds(words, ctx.topics, ctx.feeds)
        if unknown:
            return Outcome(step, answers, [], f"I have no feed or topic {_listed(unknown)}. "
                           "Name another, `all`, or `skip`.")
        answers['feeds'] = feeds
        actions.append(('subscribe', feeds))
    elif step == 'welcome':
        # The message as written: its line breaks are what `@welcome set` cannot take.
        answers['welcome'] = True
        actions.append(('welcome', text.strip()))
    elif step == 'delivery':
        if plain not in DELIVERY:
            return Outcome(step, answers, [], "Answer `dm`, `channel` or `both`, or `skip`.")
        answers['delivery'] = plain
        actions.append(('delivery', plain))
    following = next_step(step, ctx, answers)
    if following:
        return Outcome(following, answers, actions, prompt(following, ctx))
    if answers.get('modules'):
        actions.append(('status', answers['modules']))
    return Outcome(None, answers, actions, summary(ctx, answers))


# --- Where a setup stands --------------------------------------------------------------

class SetupStore(object):
    """The setups under way, in the shared state file (Modules.statefile).

    With no file (statefile set to "") they are kept in memory, and a restart
    forgets them. One setup per admin is active; the others wait, queued.
    """

    def __init__(self, path=None, clock=time.time, expires=EXPIRES):
        self.path = str(path) if path else None
        self.clock = clock
        self.expires = expires
        self._lock = threading.Lock()
        self._memory = None
        if not self.path:
            self._memory = sqlite3.connect(':memory:', check_same_thread=False, isolation_level=None)
            self._schema(self._memory)
        elif not os.path.exists(self.path):
            try:
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
            except OSError:
                pass   # reported by the first operation that needs the file

    @staticmethod
    def _schema(db):
        db.execute('CREATE TABLE IF NOT EXISTS channel_setup ('
                   'channel_id TEXT PRIMARY KEY, channel_name TEXT NOT NULL, admin_id TEXT NOT NULL, '
                   'added_by TEXT, step TEXT NOT NULL, answers TEXT NOT NULL, started REAL NOT NULL, '
                   'updated REAL NOT NULL, queued INTEGER NOT NULL)')

    def _run(self, work):
        """Run `work(db)` under the lock, on the file or in memory."""
        with self._lock:
            if self._memory:
                return work(self._memory)
            db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
            try:
                self._schema(db)
                return work(db)
            finally:
                db.close()

    _COLUMNS = 'channel_id, channel_name, admin_id, added_by, step, answers, started, updated, queued'

    @staticmethod
    def _session(row):
        if not row:
            return None
        values = list(row)
        values[5] = json.loads(values[5] or '{}')
        values[8] = bool(values[8])
        return Session(*values)

    def _get(self, db, channel_id):
        return self._session(db.execute(f'SELECT {self._COLUMNS} FROM channel_setup WHERE channel_id = ?',
                                        (channel_id,)).fetchone())

    def _active(self, db, admin_id):
        """The admin's active setup; one nobody answered for too long is dropped."""
        session = self._session(db.execute(f'SELECT {self._COLUMNS} FROM channel_setup '
                                           'WHERE admin_id = ? AND queued = 0', (admin_id,)).fetchone())
        if session and self.clock() - session.updated > self.expires:
            db.execute('DELETE FROM channel_setup WHERE channel_id = ?', (session.channel_id,))
            return None
        return session

    def _promote(self, db, admin_id):
        """With no active setup: make the admin's oldest queued one active."""
        if self._active(db, admin_id):
            return None
        row = db.execute('SELECT channel_id FROM channel_setup WHERE admin_id = ? AND queued = 1 '
                         'ORDER BY started LIMIT 1', (admin_id,)).fetchone()
        if not row:
            return None
        db.execute('UPDATE channel_setup SET queued = 0, updated = ? WHERE channel_id = ?', (self.clock(), row[0]))
        return self._get(db, row[0])

    def start(self, channel_id, channel_name, admin_id, step, added_by=None, answers=None):
        """Begin a setup: (session, new). `new` is False when the channel already
        has one, which is returned as it stands. A new setup is queued when its
        admin is answering another."""
        def work(db):
            existing = self._get(db, channel_id)
            if existing:
                return existing, False
            self._promote(db, admin_id)
            queued = 1 if self._active(db, admin_id) else 0
            now = self.clock()
            db.execute(f'INSERT INTO channel_setup ({self._COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                       (channel_id, channel_name, admin_id, added_by, step, json.dumps(answers or {}),
                        now, now, queued))
            return self._get(db, channel_id), True
        return self._run(work)

    def active(self, admin_id):
        """The setup the admin is answering, or None."""
        return self._run(lambda db: self._active(db, admin_id))

    def promote(self, admin_id):
        """With no active setup: start the admin's oldest queued one and return
        it, or None."""
        return self._run(lambda db: self._promote(db, admin_id))

    def advance(self, channel_id, step, answers):
        """Record an answer: the next question and what was chosen so far."""
        self._run(lambda db: db.execute('UPDATE channel_setup SET step = ?, answers = ?, updated = ? '
                                        'WHERE channel_id = ?',
                                        (step, json.dumps(answers or {}), self.clock(), channel_id)))

    def finish(self, channel_id):
        """End a setup. Returns the same admin's next one, now active, or None."""
        def work(db):
            session = self._get(db, channel_id)
            db.execute('DELETE FROM channel_setup WHERE channel_id = ?', (channel_id,))
            return self._promote(db, session.admin_id) if session else None
        return self._run(work)

    def forget(self, channel_id):
        """Drop a channel's setup, when the bot is removed from it. Returns
        (dropped, next): the setup that was dropped, or None, and when it was
        the active one, the admin's next setup, now active."""
        def work(db):
            session = self._get(db, channel_id)
            if not session:
                return None, None
            db.execute('DELETE FROM channel_setup WHERE channel_id = ?', (channel_id,))
            return session, (None if session.queued else self._promote(db, session.admin_id))
        return self._run(work)
