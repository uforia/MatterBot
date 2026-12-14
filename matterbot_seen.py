"""Which indicators people looked up, where and when (#435).

So that a lookup can answer "has anyone looked at this before?". One record per
lookup of one indicator: a command typed in a channel, the AI analyst answering
one post, or one call of an MCP client. The modules the lookup ran are listed
inside it, each with its outcome in the terms of
matterbot_core.CommandRunner.run_outcome(): ok, empty, cached, limited, timeout,
error. The answers themselves are not kept: they stay in the thread, where
Mattermost decides who may read them.

Records live in Modules.statefile, next to the lookup cache, and are deleted
after Modules.seen_days. The user is kept only with Modules.seen_names on: on a
server where people use their real names, a record of who looked up what is a
per-person log of lookups.

Who may see a record:
- One made in a channel: the members of that channel. `@seen` in a channel
  answers with that channel's records only, because whatever it posts there
  every member reads. In a direct message to the bot it answers from every
  channel the asker is a member of.
- One made over MCP has no channel: the key that made it, and with naming on
  everyone who may use `@seen` in a direct message, and every key.
- Over MCP (`seen_before`), a person's own key (user.<name>) also sees the
  records of the channels that person is in. The server has no Mattermost
  credential, so the bot works that out and writes it next to the key
  (channel_access(), matterbot_keys.KeyStore.refresh()).
- The AI analyst sees the records of the channel it answers in, made outside
  the thread it answers (analyst_note()).

The bot and the MCP server must write to the same file; if they do not, a
search in one would not find what the other recorded, and say "nobody looked"
when someone did. The bot marks the file when it starts (mark()); a server
built with require_marker records nothing in a file without that mark, and
does not search it either.

Stdlib only, like matterbot_core and matterbot_keys, so it runs under the test
runner.
"""

import collections
import json
import logging
import os
import re
import sqlite3
import time

import matterbot_structured

log = logging.getLogger('MatterBot')

DEFAULT_DAYS = 90
RESULTS = 10
COMMANDS = ('!seen', '@seen')
ORIGINS = ('command', 'analyst', 'mcp')
# Outcomes in which a source returned something.
HAD_DATA = frozenset({'ok', 'cached'})
_BUSY_SECONDS = 5
_MARKDOWN = 'x-mb:markdown'
_POST_ID_RE = re.compile(r'\A[a-z0-9]{26}\Z')

_SCHEMA = (
    'CREATE TABLE IF NOT EXISTS seen (id INTEGER PRIMARY KEY, value TEXT NOT NULL, kind TEXT NOT NULL, '
    'command TEXT NOT NULL, origin TEXT NOT NULL, ts REAL NOT NULL, channel TEXT, post TEXT, '
    'key TEXT, user TEXT, modules TEXT NOT NULL, name TEXT)',
    'CREATE INDEX IF NOT EXISTS seen_value_ts ON seen (value, ts)',
    'CREATE INDEX IF NOT EXISTS seen_ts ON seen (ts)',
    'CREATE INDEX IF NOT EXISTS seen_post ON seen (post, value)',
    # Written by the bot when it starts: see the module docstring.
    'CREATE TABLE IF NOT EXISTS seen_marker (name TEXT PRIMARY KEY, ts REAL NOT NULL)',
    # What else the bot tells the server: the start of a link to a post.
    'CREATE TABLE IF NOT EXISTS seen_info (name TEXT PRIMARY KEY, value TEXT NOT NULL)',
)
_FIELDS = ('id', 'value', 'kind', 'command', 'origin', 'ts', 'channel', 'post', 'key', 'user', 'modules', 'name')

USAGE = ('`@seen <indicator>`: when it was looked up before, where, and how many sources had '
         'something. In a channel, that channel\'s lookups; in a direct message to me, those of '
         'every channel you are in.')
NOT_SHARED = ('MatterBot does not use this file for its lookup records, so I cannot say who looked '
              'before: the bot and this server need the same Modules.statefile.')
# The analyst's note lists at most this many indicators, and lookups of each.
NOTE_VALUES = 10
NOTE_LOOKUPS = 3
OFF = 'Lookups are not being recorded here (Modules.seen is off), so I cannot say who looked before.'
UNREADABLE = 'The record of lookups cannot be read; see the bot log.'

Settings = collections.namedtuple('Settings', 'on days names')


def settings(modules_config):
    """The Settings a `Modules:` block asks for. Off without `seen: True` and a statefile."""
    modules_config = modules_config or {}
    try:
        days = int(modules_config.get('seen_days', DEFAULT_DAYS))
    except (TypeError, ValueError):
        days = DEFAULT_DAYS
    if days < 1:
        days = DEFAULT_DAYS
    on = modules_config.get('seen') is True and bool(modules_config.get('statefile'))
    return Settings(on, days, modules_config.get('seen_names') is True)


class Seen(object):
    """The records, in the shared state file.

    Writing fails open, like the call counters next to it: a record that
    cannot be written must not stop a lookup. The error is logged instead.
    """

    def __init__(self, path, days=DEFAULT_DAYS, names=False, require_marker=False, clock=time.time):
        self.path = str(path)
        self.days = days
        self.names = names
        self.require_marker = require_marker
        self.clock = clock
        self._forgot_names = False
        self._has_name = False
        self._complained = None
        self._warned_unshared = None
        if not os.path.exists(self.path):
            try:
                # It holds what people looked up.
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
            except OSError:
                pass   # reported by the first operation that needs the file

    @classmethod
    def from_config(cls, modules_config, **kwargs):
        """A Seen for this `Modules:` block, or None when recording is off."""
        chosen = settings(modules_config)
        if not chosen.on:
            return None
        return cls(modules_config['statefile'], chosen.days, chosen.names, **kwargs)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=_BUSY_SECONDS, isolation_level=None)
        try:
            for statement in _SCHEMA:
                db.execute(statement)
            if not self._has_name:
                # A file from before the name was kept has not got the column.
                if 'name' not in {row[1] for row in db.execute('PRAGMA table_info(seen)')}:
                    db.execute('ALTER TABLE seen ADD COLUMN name TEXT')
                self._has_name = True
            if not self.names and not self._forgot_names:
                # Naming was switched off: the names already kept go now, not
                # after seen_days.
                db.execute('UPDATE seen SET user = NULL, name = NULL WHERE user IS NOT NULL OR name IS NOT NULL')
                self._forgot_names = True
        except BaseException:
            db.close()
            raise
        return db

    def _complain(self, what):
        # At most once a minute: every lookup passes through here.
        now = time.monotonic()
        if self._complained is None or now - self._complained >= 60:
            self._complained = now
            log.exception(f"Lookup records {self.path}: {what} failed; carrying on without it")

    # -- the bot marks the file it writes, the MCP server checks for it --

    def mark(self, permalink=None):
        """Say that the bot writes here. Called once, when it starts.

        `permalink` is the start of a link to a post (permalink_base()), for
        the server, which does not know the Mattermost server's address.
        """
        try:
            db = self._connect()
            try:
                db.execute("INSERT INTO seen_marker (name, ts) VALUES ('bot', ?) "
                           "ON CONFLICT(name) DO UPDATE SET ts = excluded.ts", (self.clock(),))
                if permalink:
                    db.execute("INSERT INTO seen_info (name, value) VALUES ('permalink', ?) "
                               "ON CONFLICT(name) DO UPDATE SET value = excluded.value", (str(permalink),))
                else:
                    db.execute("DELETE FROM seen_info WHERE name = 'permalink'")
            finally:
                db.close()
            return True
        except sqlite3.Error:
            self._complain('marking the file')
            return False

    def _marked(self, db):
        return db.execute("SELECT 1 FROM seen_marker WHERE name = 'bot'").fetchone() is not None

    def shared(self):
        """Whether the records here may be searched: always for the bot, and for a
        server only in a file the bot marked. False if the file cannot be read."""
        if not self.require_marker:
            return True
        try:
            db = self._connect()
            try:
                return self._marked(db)
            finally:
                db.close()
        except sqlite3.Error:
            self._complain('checking the mark')
            return False

    def permalink(self):
        """The start of a link to a post, as the bot wrote it, or None."""
        try:
            db = self._connect()
            try:
                row = db.execute("SELECT value FROM seen_info WHERE name = 'permalink'").fetchone()
            finally:
                db.close()
        except sqlite3.Error:
            self._complain('reading the link to posts')
            return None
        return row[0] if row else None

    # -- writing --

    def _write(self, what, work):
        try:
            db = self._connect()
        except sqlite3.Error:
            return self._complain(what)
        try:
            if self.require_marker and not self._marked(db):
                self._unshared()
                return False
            db.execute('BEGIN IMMEDIATE')
            try:
                work(db, self.clock())
                db.execute('DELETE FROM seen WHERE ts < ?', (self.clock() - self.days * 86400,))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
            return True
        except sqlite3.Error:
            return self._complain(what)
        finally:
            db.close()

    def _unshared(self):
        now = time.monotonic()
        if self._warned_unshared is None or now - self._warned_unshared >= 3600:
            self._warned_unshared = now
            log.warning(f"Lookup records {self.path}: MatterBot has never marked this file, so it does "
                        "not read it; nothing is recorded here. The bot and the MCP server need the same "
                        "Modules.statefile, and Modules.seen on in both.")

    def record(self, value, kind, command, origin, modules, channel=None, post=None, key=None, user=None,
               name=None):
        """Keep one lookup. `modules` is {module: outcome}. False if nothing was written.

        `user` is the Mattermost user id, `name` the username: shown where the
        user id cannot be looked up, by the MCP server.
        """
        if origin not in ORIGINS:
            raise ValueError(origin)
        modules = {str(module): str(outcome) for module, outcome in (modules or {}).items()}

        def work(db, now):
            db.execute('INSERT INTO seen (value, kind, command, origin, ts, channel, post, key, user, modules, '
                       'name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                       (value, kind, command, origin, now, channel, post, key,
                        user if self.names else None, json.dumps(modules, sort_keys=True),
                        name if self.names else None))

        return self._write('recording a lookup', work)

    def note(self, value, kind, command, module, outcome, channel, post, user=None, name=None):
        """One lookup of the AI analyst: added to the record for this post and indicator.

        Written at once, not when the answer is done: a crash in between would
        lose it.
        """
        def work(db, now):
            row = db.execute("SELECT id, modules FROM seen WHERE origin = 'analyst' AND post = ? AND value = ? "
                             'ORDER BY id LIMIT 1', (post, value)).fetchone()
            if row:
                try:
                    modules = json.loads(row[1])
                except ValueError:
                    modules = {}
                modules[str(module)] = str(outcome)
                db.execute('UPDATE seen SET modules = ? WHERE id = ?', (json.dumps(modules, sort_keys=True), row[0]))
            else:
                db.execute('INSERT INTO seen (value, kind, command, origin, ts, channel, post, key, user, modules, '
                           "name) VALUES (?, ?, ?, 'analyst', ?, ?, ?, NULL, ?, ?, ?)",
                           (value, kind, command, now, channel, post, user if self.names else None,
                            json.dumps({str(module): str(outcome)}), name if self.names else None))

        return self._write('recording a lookup of the analyst', work)

    # -- reading --

    def lookups(self, value):
        """Every record of `value` within the retention period, newest first. Raises sqlite3.Error."""
        db = self._connect()
        try:
            rows = db.execute(f"SELECT {', '.join(_FIELDS)} FROM seen WHERE value = ? AND ts >= ? "
                              'ORDER BY ts DESC, id DESC', (value, self.clock() - self.days * 86400)).fetchall()
        finally:
            db.close()
        found = []
        for row in rows:
            record = dict(zip(_FIELDS, row))
            try:
                record['modules'] = json.loads(record['modules'])
            except ValueError:
                record['modules'] = {}
            if not self.names:
                record['user'] = record['name'] = None
            found.append(record)
        return found

    def channels(self):
        """The ids of the channels that have records, within the retention period. Raises sqlite3.Error."""
        db = self._connect()
        try:
            rows = db.execute('SELECT DISTINCT channel FROM seen WHERE channel IS NOT NULL AND ts >= ?',
                              (self.clock() - self.days * 86400,)).fetchall()
        finally:
            db.close()
        return sorted(row[0] for row in rows)

    def visible(self, value, member_of, keys=(), all_mcp=False):
        """The records of `value` that this asker may see, newest first. Raises sqlite3.Error.

        `member_of(channel id)` says whether the asker is a member of that
        channel. `keys` are MCP key names whose records are the asker's own.
        `all_mcp`: every record made over MCP, which counts only with naming on.
        """
        keys = set(keys or ())
        shown = []
        for record in self.lookups(value):
            if record['channel']:
                if member_of(record['channel']):
                    shown.append(record)
            elif record['key'] in keys or (all_mcp and self.names):
                shown.append(record)
        return shown


def membership(ask, known=()):
    """member_of() for `@seen` in a direct message: asks Mattermost once per channel.

    `ask(channel id)` returns normally when the asker is a member and raises
    when not, or when the bot may not read that channel's members (it left):
    either way the records stay hidden.
    """
    answers = {channel: True for channel in known}

    def member_of(channel):
        if channel not in answers:
            try:
                ask(channel)
                answers[channel] = True
            except Exception:
                answers[channel] = False
        return answers[channel]

    return member_of


def channel_access(store, userids, members_of, name_of):
    """{user id: {channel id: name}}: the channels with records that each user is in.

    For the MCP server, which shows a person's own key the records of their
    channels but cannot ask Mattermost who is in them. Asks `members_of(channel
    id)` once per channel that has records, however many users there are. A
    channel it cannot read (the bot left it) counts as having no members: its
    records are then shown to nobody. `name_of(channel id)` is what the answer
    shows for it. Raises sqlite3.Error when the records cannot be read.
    """
    userids = set(userids)
    access = {userid: {} for userid in userids}
    if not userids:
        return access
    for channel in store.channels():
        try:
            members = set(members_of(channel)) & userids
        except Exception:
            log.warning(f"Lookup records: the members of channel {channel} could not be read; "
                        "its lookups are shown to no MCP key")
            continue
        if not members:
            continue
        try:
            name = name_of(channel)
        except Exception:
            name = None
        for userid in members:
            access[userid][channel] = str(name or '-')
    return access


def _cmdutils():
    from commands import cmdutils   # not at import time: see matterbot_core._cmdutils()
    return cmdutils


def answer(store, params, chanid, direct, member_of, own_keys=(), channel_name=None, user_name=None,
           permalink=None, limit=RESULTS, scope=None):
    """The reply to `@seen <indicator>`, as a result in the legacy shape ({'messages': [...]}).

    In a channel (`direct` false) only that channel's records count, whatever
    `member_of` says. The name callbacks turn ids into what is shown; any of
    them may fail, and then the id is not shown at all. `scope` says where the
    records come from, in place of "in the channels you are in" (MCP).
    """
    if store is None:
        return {'messages': [{'text': OFF}]}
    if not store.shared():
        return {'messages': [{'text': NOT_SHARED}]}
    cmdutils = _cmdutils()
    value, kind = cmdutils.classify(params[0]) if len(params) == 1 and isinstance(params[0], str) else (None, None)
    if kind is None:
        return {'messages': [{'text': USAGE}]}
    if not direct:
        def member_of(channel):
            return channel == chanid
    try:
        records = store.visible(value, member_of, keys=own_keys if direct else (), all_mcp=direct)
    except sqlite3.Error:
        log.exception(f"Lookup records {store.path}: a search failed")
        return {'messages': [{'text': UNREADABLE}]}
    where = (scope or 'in the channels you are in') if direct else 'in this channel'
    if not records:
        return {'messages': [{'text': f'Nobody looked up `{_code(value)}` {where} in the last {store.days} days.'}]}
    shown = records[:limit]
    more = f'; the {len(shown)} newest' if len(records) > len(shown) else ''
    preamble = (f'`{_code(value)}` was looked up {len(records)} time(s) {where} in the last '
                f'{store.days} days{more}. "Had data" means a source returned something, '
                'not that the indicator is malicious.')
    names = {'channel': _safe(channel_name), 'user': _safe(user_name), 'link': _safe(permalink)}
    return matterbot_structured.to_legacy({
        'source': 'Seen before',
        'responses': [{'preamble': preamble, 'records': [_row(r, names, store.names) for r in shown],
                       'render': 'table'}],
    })


def _safe(callback):
    def call(value):
        if not callback or not value:
            return None
        try:
            return callback(value)
        except Exception:
            return None
    return call


def _row(record, names, show_user):
    modules = record['modules']
    had = sum(1 for outcome in modules.values() if outcome in HAD_DATA)
    if record['origin'] == 'mcp':
        where, asked = 'MCP', f"{record['command']} (key {record['key'] or '?'})"
    else:
        where = names['channel'](record['channel']) or '-'
        asked = record['command'] if record['origin'] == 'command' else f"{record['command']} (analyst)"
    fields = [
        {'name': 'When', 'value': time.strftime('%Y-%m-%d %H:%M', time.gmtime(record['ts'])) + ' UTC'},
        {'name': 'Where', 'value': where},
        {'name': 'Asked with', 'value': asked},
        {'name': 'Sources', 'value': f'{len(modules)}, {had} had data'},
    ]
    if show_user:
        # Looked up now where the bot can; the name kept with the record where
        # it cannot (the MCP server), or when the user is gone.
        who = names['user'](record['user']) or record.get('name')
        fields.append({'name': 'Who', 'value': str(who) if who else '-'})
    link = names['link'](record['post']) if record['post'] and _POST_ID_RE.match(record['post']) else None
    fields.append({'name': 'Post', 'value': f'[open]({link})' if _plain_url(link) else '-', 'stixtype': _MARKDOWN})
    return {'fields': fields}


def analyst_note(store, values, chanid, exclude_posts=(), user_name=None,
                 max_values=NOTE_VALUES, per_value=NOTE_LOOKUPS):
    """What the AI analyst is told about earlier lookups of the indicators in its thread, or ''.

    Only the records of this channel, the one the answer is posted in, and not
    those made in this thread (`exclude_posts`): those the model reads in the
    thread itself. A record says that someone looked, not what was found.
    Never raises: the analyst answers without it.
    """
    if store is None or not values:
        return ''
    exclude_posts = {post for post in exclude_posts if post}
    lines = []
    try:
        for value in sorted(values)[:max_values]:
            records = [record for record in store.visible(value, lambda channel: channel == chanid)
                       if record['post'] not in exclude_posts]
            if not records:
                continue
            parts = []
            for record in records[:per_value]:
                modules = record['modules']
                had = sum(1 for outcome in modules.values() if outcome in HAD_DATA)
                asked = record['command'] if record['origin'] == 'command' else f"{record['command']} (analyst)"
                part = (f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(record['ts']))} UTC with "
                        f"`{_code(asked)}` ({len(modules)} sources, {had} had data)")
                # lookups() leaves user and name out with naming off.
                who = _safe(user_name)(record['user']) or record.get('name')
                if who:
                    part += f' by {who}'
                parts.append(part)
            more = f'; {len(records) - len(parts)} more before that' if len(records) > len(parts) else ''
            lines.append(f"- `{_code(value)}`: looked up {len(records)} time(s): {'; '.join(parts)}{more}.")
    except sqlite3.Error:
        log.exception(f"Lookup records {store.path}: the analyst's search failed")
        return ''
    if not lines:
        return ''
    return '\n'.join([
        f'Earlier lookups in this channel, outside this thread, in the last {store.days} days. They '
        'say that someone looked, not what was found; "had data" means a source returned something, '
        'not that the indicator is malicious:',
        *lines,
        'If an indicator was looked up before, say so in one line, with when. It is no evidence '
        f'either way. `{COMMANDS[1]} <indicator>` lists those lookups with links to them.',
    ])


def _plain_url(url):
    # Built by the bot from its own configuration and a post id; checked all
    # the same, because it is put in a link as it is.
    return isinstance(url, str) and re.fullmatch(r'https?://[A-Za-z0-9.:/_-]+', url) is not None


def _code(value):
    # A URL can hold a backtick, and the preamble is Markdown.
    return str(value).replace('`', '%60')


def permalink_base(matterbot_config):
    """'https://chat.example/team/pl/', from Matterbot.siteurl or the connection settings, or None."""
    config = matterbot_config or {}
    team = config.get('teamname')
    site = config.get('siteurl')
    if not site:
        scheme, host, port = config.get('scheme') or 'https', config.get('host'), config.get('port')
        if not host:
            return None
        standard = {'https': 443, 'http': 80}.get(scheme)
        site = f'{scheme}://{host}' + ('' if port in (None, '', standard) else f':{port}')
    if not team:
        return None
    return f"{str(site).rstrip('/')}/{team}/pl/"
