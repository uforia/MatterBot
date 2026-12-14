#!/usr/bin/env python3

"""Keys for the MCP server: who may call it, which modules, and how often.

A key is a long random string that a client sends with every request. It is
shown once, when it is issued; only its SHA-256 is stored, so reading the
database does not yield a usable key. (A plain hash is enough here: the key is
256 random bits, not a password someone chose.)

Each key carries a name, the modules it may call, a budget of calls per hour
and per day, an optional expiry, and whether it was revoked. The modules are
named one by one, or as a group (GROUPS): `all`, `free` or `paid`. Keys live in
the SQLite file that holds the call counters (matterbot_core.Quota), which is
what lets MatterBot issue a key that the MCP server, another process, honours
at once.

There are two kinds. An admin issues a key for anyone and names its modules.
With self-service switched on, a Mattermost user can also ask for a key of
their own: its modules are whatever that user may use in a direct message to
the bot, and MatterBot keeps that list up to date. The MCP server never talks
to Mattermost. It reads the list MatterBot last wrote, and if that is older
than `grant_seconds` it grants nothing: a bot that has stopped checking must
not leave yesterday's permissions standing.

Standard library only: MatterBot imports this for its `@mcp` commands, and the
CI runner installs nothing.
"""

import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from collections import namedtuple

log = logging.getLogger('MatterBot')

PREFIX = 'mbk_'
NAME_RE = re.compile(r'\A[a-z0-9][a-z0-9._-]{0,79}\Z')
# Names of self-service keys: `user.<mattermost username>`. An admin cannot issue one.
SELF_PREFIX = 'user.'
DEFAULTS = {'per_hour': 60, 'per_day': 500, 'expires_days': 0}
# What a key can hold in place of module names: every module the server exposes,
# or those the operator did (`paid`) or did not (`free`) list in MCP.paid_modules.
# A group is not expanded when the key is issued. The server works out what is
# in it on every call, so a module added or reclassified later is covered.
GROUPS = frozenset({'all', 'free', 'paid'})


def allows(granted, module, paid=()):
    """Whether a key holding `granted` may call `module`. `paid` is MCP.paid_modules.

    On a key, a group's word always means the group: a module that happens to be
    called `free` is not opened by name, only by the group it falls in.
    """
    return ((module in granted and module not in GROUPS) or 'all' in granted
            or ('paid' if module in paid else 'free') in granted)


USAGE = (
    '**MCP keys**\n'
    '- `issue <name> modules=<all|free|paid|a,b,...> [per_hour=N] [per_day=N] [expires=DAYS] [bot=yes]`: '
    'create a key. It is shown once. `free` and `paid` follow `MCP.paid_modules` in the '
    'configuration, and can be combined with names: `modules=free,shodan`. `bot=yes` is for the '
    'key of MatterBot\'s own AI analyst (`AI.mcp_key`): the server does not record its lookups, '
    'because MatterBot records them itself, with the user and the channel.\n'
    '- `list`: every key, with its modules, budget and state.\n'
    '- `revoke <name>`: stop a key working, at once.\n'
    '- `usage [name] [days=N]`: calls per key and module.'
)


class KeyError_(Exception):
    """A request about keys that cannot be carried out. str() is for the admin."""


# owner: the Mattermost user id a self-service key belongs to, else None.
# checked: when MatterBot last wrote that key's modules.
# bot: the key of MatterBot's own AI analyst; see matterbot_seen.
# channels: {channel id: name} whose lookup records a self-service key may
# see (matterbot_seen); written by MatterBot with the modules.
_FIELDS = 'name modules per_hour per_day created issued_by expires revoked last_used owner checked bot channels'


class Key(namedtuple('Key', _FIELDS)):
    __slots__ = ()

    def state(self, now):
        if self.revoked:
            return 'revoked'
        if self.expires and self.expires <= now:
            return 'expired'
        return 'active'

    @property
    def limits(self):
        """The budget in the form matterbot_core.Quota.acquire() takes."""
        return {'per_hour': self.per_hour, 'per_day': self.per_day}


def digest(token):
    return hashlib.sha256(token.encode('utf-8', 'replace')).hexdigest()


class KeyStore(object):
    """The keys and their usage, in the shared state file.

    Reading a key fails CLOSED: a store that cannot be read has no valid keys.
    That is the opposite of the call counters next to it, and on purpose. A
    broken counter must not stop lookups; a broken key store must not let
    anyone in.
    """

    def __init__(self, path, clock=time.time, grant_seconds=900):
        self.path = str(path)
        self.clock = clock
        self.grant_seconds = grant_seconds
        if not os.path.exists(self.path):
            try:
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
            except OSError:
                pass   # reported by the first operation that needs the file

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            db.execute('CREATE TABLE IF NOT EXISTS mcp_keys ('
                       'name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, modules TEXT NOT NULL, '
                       'per_hour INTEGER NOT NULL, per_day INTEGER NOT NULL, created REAL NOT NULL, '
                       'issued_by TEXT NOT NULL, expires REAL, revoked REAL, last_used REAL)')
            db.execute('CREATE TABLE IF NOT EXISTS mcp_usage ('
                       'key TEXT NOT NULL, module TEXT NOT NULL, day TEXT NOT NULL, '
                       'calls INTEGER NOT NULL DEFAULT 0, cached INTEGER NOT NULL DEFAULT 0, '
                       'refused INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (key, module, day))')
            # Added with self-service keys (owner, checked) and the lookup
            # records (bot, channels); a file from before has not got them.
            have = {row[1] for row in db.execute('PRAGMA table_info(mcp_keys)')}
            for column, kind in (('owner', 'TEXT'), ('checked', 'REAL'), ('bot', 'INTEGER'),
                                 ('channels', 'TEXT')):
                if column not in have:
                    db.execute(f'ALTER TABLE mcp_keys ADD COLUMN {column} {kind}')
        except BaseException:
            db.close()
            raise
        return db

    _COLUMNS = ('name, modules, per_hour, per_day, created, issued_by, expires, revoked, last_used, owner, '
                'checked, bot, channels')

    @staticmethod
    def _key(row):
        try:
            modules = frozenset(json.loads(row[1]))
        except (ValueError, TypeError):
            modules = frozenset()   # a row that cannot be read grants nothing
        channels = {}
        if row[9]:
            # Only a person's own key is in channels; anything else that is
            # stored there opens nothing.
            try:
                stored = json.loads(row[12] or '{}')
            except (ValueError, TypeError):
                stored = {}
            if isinstance(stored, dict):
                channels = {str(channel): str(name) for channel, name in stored.items()}
        return Key(row[0], modules, *row[2:11], bool(row[11]), channels)

    # -- for the server --

    def authenticate(self, token):
        """The active key this token belongs to, or None."""
        if not isinstance(token, str) or not token.startswith(PREFIX):
            return None
        return self._active('hash = ?', digest(token))

    def get(self, name):
        """The active key of this name, or None. Asked again on every call, so
        that a revoked key stops working in the middle of a session."""
        return self._active('name = ?', name)

    def _active(self, where, value):
        try:
            db = self._connect()
            try:
                row = db.execute(f'SELECT {self._COLUMNS} FROM mcp_keys WHERE {where}', (value,)).fetchone()
            finally:
                db.close()
        except sqlite3.Error:
            log.exception(f"Key store {self.path}: cannot be read; no key is accepted")
            return None
        if not row:
            return None
        key = self._key(row)
        now = self.clock()
        if key.state(now) != 'active':
            return None
        if key.owner and (key.checked is None or now - key.checked > self.grant_seconds or now < key.checked):
            # Still that person's key, but nobody has confirmed lately what
            # they may use. It opens nothing until MatterBot checks again.
            return key._replace(modules=frozenset(), channels={})
        return key

    def record(self, name, module, outcome):
        """Count one call for the usage view. outcome: calls, cached or refused."""
        if outcome not in ('calls', 'cached', 'refused'):
            raise ValueError(outcome)
        now = self.clock()
        day = time.strftime('%Y-%m-%d', time.gmtime(now))
        try:
            db = self._connect()
            try:
                db.execute(f'INSERT INTO mcp_usage (key, module, day, {outcome}) VALUES (?, ?, ?, 1) '
                           f'ON CONFLICT(key, module, day) DO UPDATE SET {outcome} = {outcome} + 1',
                           (name, module, day))
                db.execute('UPDATE mcp_keys SET last_used = ? WHERE name = ?', (now, name))
            finally:
                db.close()
        except sqlite3.Error:
            log.exception(f"Key store {self.path}: usage of key {name} could not be recorded")

    # -- for the admin --

    def issue(self, name, modules, per_hour, per_day, expires_days=0, issued_by='', owner=None, bot=False):
        """Create a key and return it. This is the only time it exists in full.

        With `owner`, a Mattermost user id, it is that user's self-service key
        and replaces any they had: one person, one key. `bot` marks the key of
        MatterBot's own AI analyst, whose lookups the server does not record.
        """
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise KeyError_('A key name is 1 to 80 characters: lower-case letters, digits, `.`, `_` and `-`.')
        if bool(owner) != name.startswith(SELF_PREFIX):
            raise KeyError_(f'Names that start with `{SELF_PREFIX}` are for the keys people request themselves.')
        modules = sorted({str(module).lower() for module in modules})
        if not modules:
            raise KeyError_('A key needs at least one module: `modules=crtsh,abuseipdb`, '
                            'or a group: `modules=all`, `modules=free`, `modules=paid`.')
        if owner and GROUPS.intersection(modules):
            raise KeyError_('A key someone requests themselves cannot hold a group of modules.')
        if owner and bot:
            raise KeyError_('A key someone requests themselves is not the bot\'s.')
        for label, value in (('per_hour', per_hour), ('per_day', per_day)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise KeyError_(f'`{label}` must be a whole number, 1 or more.')
        if isinstance(expires_days, bool) or not isinstance(expires_days, (int, float)) or expires_days < 0:
            raise KeyError_('`expires` is a number of days, or 0 for a key that does not expire.')
        now = self.clock()
        token = PREFIX + secrets.token_urlsafe(32)
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute(f'SELECT {self._COLUMNS} FROM mcp_keys WHERE name = ?', (name,)).fetchone()
                existing = self._key(row) if row else None
                if existing and existing.state(now) == 'active' and not (owner and existing.owner == owner):
                    raise KeyError_(f'There is already an active key named `{name}`. Revoke it first.')
                if owner:
                    db.execute('DELETE FROM mcp_keys WHERE owner = ?', (owner,))
                db.execute('DELETE FROM mcp_keys WHERE name = ?', (name,))
                db.execute('INSERT INTO mcp_keys (name, hash, modules, per_hour, per_day, created, issued_by, '
                           'expires, owner, checked, bot) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                           (name, digest(token), json.dumps(modules), per_hour, per_day, now, str(issued_by),
                            now + expires_days * 86400 if expires_days else None,
                            owner or None, now if owner else None, 1 if bot else 0))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        finally:
            db.close()
        whose = " (the bot's)" if bot else ''
        log.info(f"mcp: key {name}{whose} issued by {issued_by or '?'} for modules {', '.join(modules)}")
        return token

    def revoke(self, name, revoked_by=''):
        """Revoke a key. False if there is no active key of that name."""
        db = self._connect()
        try:
            done = db.execute('UPDATE mcp_keys SET revoked = ? WHERE name = ? AND revoked IS NULL',
                              (self.clock(), name)).rowcount
        finally:
            db.close()
        if done:
            log.info(f"mcp: key {name} revoked by {revoked_by or '?'}")
        return bool(done)

    # -- self-service keys: MatterBot writes, the server reads --

    def owners(self):
        """Mattermost user ids that hold a self-service key which is not revoked or expired."""
        db = self._connect()
        try:
            rows = db.execute('SELECT owner FROM mcp_keys WHERE owner IS NOT NULL AND revoked IS NULL '
                              'AND (expires IS NULL OR expires > ?)', (self.clock(),)).fetchall()
        finally:
            db.close()
        return [row[0] for row in rows]

    def owned(self, owner):
        """The self-service key of this user as it is stored, whatever its state, or None."""
        db = self._connect()
        try:
            row = db.execute(f'SELECT {self._COLUMNS} FROM mcp_keys WHERE owner = ?', (owner,)).fetchone()
        finally:
            db.close()
        return self._key(row) if row else None

    def refresh(self, owner, modules, channels=None):
        """Record what this user may use, as of now. False if they hold no live key.

        `channels` ({channel id: name}) are those whose lookup records the key
        may see (matterbot_seen.channel_access()); None leaves them as they are.
        """
        modules = sorted({str(module).lower() for module in modules} - GROUPS)
        db = self._connect()
        try:
            if channels is None:
                done = db.execute('UPDATE mcp_keys SET modules = ?, checked = ? WHERE owner = ? AND revoked IS NULL',
                                  (json.dumps(modules), self.clock(), owner)).rowcount
            else:
                channels = {str(channel): str(name) for channel, name in channels.items()}
                done = db.execute('UPDATE mcp_keys SET modules = ?, channels = ?, checked = ? '
                                  'WHERE owner = ? AND revoked IS NULL',
                                  (json.dumps(modules), json.dumps(channels, sort_keys=True), self.clock(),
                                   owner)).rowcount
        finally:
            db.close()
        return bool(done)

    def revoke_owner(self, owner):
        key = self.owned(owner)
        return bool(key) and self.revoke(key.name, revoked_by=key.name)

    def list(self):
        db = self._connect()
        try:
            rows = db.execute(f'SELECT {self._COLUMNS} FROM mcp_keys ORDER BY name').fetchall()
        finally:
            db.close()
        return [self._key(row) for row in rows]

    def usage(self, name=None, days=7):
        """[(key, module, calls, cached, refused)] over the last `days` days."""
        since = time.strftime('%Y-%m-%d', time.gmtime(self.clock() - (days - 1) * 86400))
        query = ('SELECT key, module, SUM(calls), SUM(cached), SUM(refused) FROM mcp_usage '
                 'WHERE day >= ?' + (' AND key = ?' if name else '') + ' GROUP BY key, module ORDER BY key, module')
        db = self._connect()
        try:
            return db.execute(query, (since, name) if name else (since,)).fetchall()
        finally:
            db.close()


# --- The admin commands: `@mcp ...` in Mattermost, `matterbot_mcp.py keys ...` --

def _when(timestamp):
    return time.strftime('%Y-%m-%d %H:%M', time.gmtime(timestamp)) if timestamp else '-'


def _options(words):
    """Split `a b key=value` into (['a', 'b'], {'key': 'value'})."""
    plain, options = [], {}
    for word in words:
        name, sep, value = word.partition('=')
        if sep and name.isidentifier():
            options[name.lower()] = value
        else:
            plain.append(word)
    return plain, options


def _number(options, name, default):
    if name not in options:
        return default
    try:
        return int(options[name])
    except ValueError:
        raise KeyError_(f'`{name}` must be a whole number.') from None


def admin_command(store, words, actor='', known=None, defaults=None, paid=None):
    """Carry out one key command and return the answer as Markdown.

    `words` is what followed `@mcp` or `keys`. `known` is the set of modules
    the server can expose, if the caller knows it: a key cannot be issued for
    anything else. `paid` is MCP.paid_modules, to say what a group holds right
    now. The caller decides WHO may do this; nothing here checks.
    """
    settings = dict(DEFAULTS)
    settings.update({k: v for k, v in (defaults or {}).items() if k in DEFAULTS and v is not None})
    try:
        plain, options = _options([str(word) for word in words])
        action = plain[0].lower() if plain else 'help'
        if action == 'issue':
            return _issue(store, plain[1:], options, actor, known, settings, paid or ())
        if action == 'list':
            return _list(store)
        if action == 'revoke':
            if len(plain) != 2:
                raise KeyError_('Which key? `revoke <name>`.')
            if not store.revoke(plain[1].lower(), actor):
                raise KeyError_(f'There is no active key named `{plain[1]}`.')
            return f'Key `{plain[1].lower()}` is revoked. It stops working at once.'
        if action == 'usage':
            return _usage(store, plain[1].lower() if len(plain) > 1 else None, _number(options, 'days', 7))
        return USAGE
    except KeyError_ as problem:
        return str(problem)
    except sqlite3.Error:
        log.exception(f"Key store {store.path}: an admin command failed")
        return 'The key store could not be read or written. The log has the details.'


def _issue(store, plain, options, actor, known, settings, paid=()):
    unknown = set(options) - {'modules', 'per_hour', 'per_day', 'expires', 'bot'}
    if len(plain) != 1 or unknown:
        raise KeyError_('`issue <name> modules=<all|free|paid|a,b,...> [per_hour=N] [per_day=N] [expires=DAYS] '
                        '[bot=yes]`')
    bot = options.get('bot', 'no').lower()
    if bot not in ('yes', 'no'):
        raise KeyError_('`bot` is `yes` or `no`.')
    modules = [m.strip().lower() for m in options.get('modules', '').split(',') if m.strip()]
    if known is not None:
        strangers = sorted(set(modules) - set(known) - GROUPS)
        if strangers:
            raise KeyError_(f"Not issued: `{'`, `'.join(strangers)}` cannot be exposed by the MCP server. "
                            f"It can expose: `{'`, `'.join(sorted(known)) or 'nothing'}`.")
    per_hour = _number(options, 'per_hour', settings['per_hour'])
    per_day = _number(options, 'per_day', settings['per_day'])
    expires = _number(options, 'expires', settings['expires_days'])
    name = plain[0].lower()
    token = store.issue(name, modules, per_hour, per_day, expires, issued_by=actor, bot=bot == 'yes')
    note = ('\n\nIt is the bot\'s key: the server does not record the lookups made with it, because '
            'MatterBot records them itself.' if bot == 'yes' else '')
    return (f'Key `{name}` is issued for `{"`, `".join(sorted(set(modules)))}`: {per_hour} calls an hour, '
            f'{per_day} a day, ' + (f'valid for {expires} days' if expires else 'no expiry') + '.\n\n'
            f'`{token}`\n\n'
            'This is the only time the key is shown. The client sends it as the header '
            '`Authorization: Bearer <key>`.' + note + _group_note(modules, known, paid))


def _group_note(modules, known, paid):
    """What the groups on a new key stand for, and which modules that is today."""
    groups = sorted(GROUPS.intersection(modules))
    if not groups:
        return ''
    note = (f"\n\n`{'`, `'.join(groups)}` is a group, not a fixed list: it follows what the server exposes"
            + (' and `MCP.paid_modules`' if set(groups) != {'all'} else '')
            + ', also for modules added later.')
    if known is not None:
        now = sorted(module for module in known if allows(set(modules), module, paid))
        note += f" Today the key can call: `{'`, `'.join(now) or 'nothing'}`."
    return note


def _list(store):
    keys = store.list()
    if not keys:
        return 'No keys have been issued.'
    now = store.clock()
    lines = ['| Key | State | Modules | Per hour | Per day | Issued | By | Expires | Last used |',
             '| :- | :- | :- | -: | -: | :- | :- | :- | :- |']
    for key in keys:
        lines.append(f"| {key.name}{' (bot)' if key.bot else ''} | {key.state(now)} | {', '.join(sorted(key.modules))} | {key.per_hour} | "
                     f"{key.per_day} | {_when(key.created)} | {key.issued_by or '-'} | {_when(key.expires)} | "
                     f"{_when(key.last_used)} |")
    return '\n'.join(lines)


def _usage(store, name, days):
    if days < 1:
        raise KeyError_('`days` must be 1 or more.')
    rows = store.usage(name, days)
    if not rows:
        return f"No calls recorded{f' for `{name}`' if name else ''} in the last {days} day(s)."
    lines = [f'Calls in the last {days} day(s), in UTC days. "Cached" answers spent no API call.', '',
             '| Key | Module | Calls | Cached | Refused |', '| :- | :- | -: | -: | -: |']
    lines.extend(f'| {key} | {module} | {calls} | {cached} | {refused} |'
                 for key, module, calls, cached, refused in rows)
    return '\n'.join(lines)


# --- Self-service: `@mcp key` from any Mattermost user, if the operator allows it --

SELF_USAGE = (
    '**Your MCP key**\n'
    '- `key`: get a key of your own. If you already have one, it is replaced.\n'
    '- `key status`: what your key may call, and when it was last used.\n'
    '- `key revoke`: stop your key working.'
)


def help_text(direct, enabled, admin, self_service):
    """What `!help @mcp` answers one person in one place, or '' if `@mcp` is of
    no use to them there: it works only in a direct message, with the state
    file on, for a bot admin or, with self-service on, for anyone.
    """
    if not direct or not enabled:
        return ''
    parts = [text for text, shown in ((USAGE, admin), (SELF_USAGE, self_service)) if shown]
    if not parts:
        return ''
    return '\n\n'.join(['`@mcp` manages the keys of the MCP server. Send these after `@mcp`, '
                        'in a direct message to me.'] + parts)


def granted_modules(userid, bindings, members):
    """The modules a user's own key may call.

    The rule MatterBot applies to a command in a direct message: a module is
    yours if you are a member of a channel it is bound to. `bindings` is
    {module: [channel names]} and `members` is {channel name: user ids}. A
    module bound to `any` is open to every user.
    """
    return sorted(module for module, channels in bindings.items()
                  if 'any' in channels or any(userid in members.get(channel, ()) for channel in channels))


def self_command(store, words, owner, username, modules, defaults=None):
    """Carry out `@mcp key ...` for one user and return the answer as Markdown.

    `modules` is what granted_modules() says this user may call right now. The
    caller has established who the user is and that self-service is on.
    """
    settings = dict(DEFAULTS)
    settings.update({k: v for k, v in (defaults or {}).items() if k in DEFAULTS and v is not None})
    action = str(words[0]).lower() if words else 'issue'
    try:
        if action == 'issue' and len(words) <= 1:
            if not modules:
                raise KeyError_('No key issued: you are not in a channel that an MCP module is bound to.')
            name = SELF_PREFIX + str(username).lower()
            token = store.issue(name, modules, settings['per_hour'], settings['per_day'],
                                settings['expires_days'], issued_by='self-service', owner=owner)
            return (f'Your key `{name}`: {settings["per_hour"]} calls an hour, {settings["per_day"]} a day'
                    + (f', valid for {settings["expires_days"]} days' if settings['expires_days'] else '') + '.\n\n'
                    f'`{token}`\n\n'
                    'This is the only time the key is shown, and any key you had before has stopped working. '
                    'Your client sends it as the header `Authorization: Bearer <key>`.\n\n'
                    f'It can call `{"`, `".join(modules)}` now. That follows the channels you are in: '
                    'join or leave a channel and the list changes within a few minutes.')
        if action == 'status' and len(words) == 1:
            key = store.owned(owner)
            if not key:
                return 'You have no MCP key. Send `@mcp key` to get one.'
            return (f'Your key `{key.name}` is {key.state(store.clock())}. Modules as last checked '
                    f'({_when(key.checked)} UTC): `{"`, `".join(sorted(key.modules)) or "none"}`. '
                    f'Budget: {key.per_hour} calls an hour, {key.per_day} a day. Last used: {_when(key.last_used)}.')
        if action == 'revoke' and len(words) == 1:
            if not store.revoke_owner(owner):
                return 'You have no active MCP key.'
            return 'Your MCP key is revoked. It stops working at once.'
        return SELF_USAGE
    except KeyError_ as problem:
        return str(problem)
    except sqlite3.Error:
        log.exception(f"Key store {store.path}: a self-service command failed")
        return 'The key store could not be read or written. Ask a bot admin to look at the log.'
