#!/usr/bin/env python3

"""Keys for the MCP server: who may call it, which modules, and how often.

A key is a long random string that a client sends with every request. It is
shown once, when it is issued; only its SHA-256 is stored, so reading the
database does not yield a usable key. (A plain hash is enough here: the key is
256 random bits, not a password someone chose.)

Each key carries a name, an explicit list of modules, a budget of calls per
hour and per day, an optional expiry, and whether it was revoked. Keys live in
the SQLite file that holds the call counters (matterbot_core.Quota), which is
what lets MatterBot issue a key that the MCP server, another process, honours
at once.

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
NAME_RE = re.compile(r'\A[a-z0-9][a-z0-9._-]{0,63}\Z')
DEFAULTS = {'per_hour': 60, 'per_day': 500, 'expires_days': 0}

USAGE = (
    '**MCP keys**\n'
    '- `issue <name> modules=<a,b,...> [per_hour=N] [per_day=N] [expires=DAYS]`: '
    'create a key. It is shown once.\n'
    '- `list`: every key, with its modules, budget and state.\n'
    '- `revoke <name>`: stop a key working, at once.\n'
    '- `usage [name] [days=N]`: calls per key and module.'
)


class KeyError_(Exception):
    """A request about keys that cannot be carried out. str() is for the admin."""


_FIELDS = 'name modules per_hour per_day created issued_by expires revoked last_used'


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

    def __init__(self, path, clock=time.time):
        self.path = str(path)
        self.clock = clock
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
        except BaseException:
            db.close()
            raise
        return db

    _COLUMNS = 'name, modules, per_hour, per_day, created, issued_by, expires, revoked, last_used'

    @staticmethod
    def _key(row):
        try:
            modules = frozenset(json.loads(row[1]))
        except (ValueError, TypeError):
            modules = frozenset()   # a row that cannot be read grants nothing
        return Key(row[0], modules, *row[2:])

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
        return key if key.state(self.clock()) == 'active' else None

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

    def issue(self, name, modules, per_hour, per_day, expires_days=0, issued_by=''):
        """Create a key and return it. This is the only time it exists in full."""
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise KeyError_('A key name is 1 to 64 characters: lower-case letters, digits, `.`, `_` and `-`.')
        modules = sorted({str(module).lower() for module in modules})
        if not modules:
            raise KeyError_('A key needs at least one module: `modules=crtsh,abuseipdb`.')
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
                if row and self._key(row).state(now) == 'active':
                    raise KeyError_(f'There is already an active key named `{name}`. Revoke it first.')
                db.execute('DELETE FROM mcp_keys WHERE name = ?', (name,))
                db.execute('INSERT INTO mcp_keys (name, hash, modules, per_hour, per_day, created, issued_by, '
                           'expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                           (name, digest(token), json.dumps(modules), per_hour, per_day, now, str(issued_by),
                            now + expires_days * 86400 if expires_days else None))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        finally:
            db.close()
        log.info(f"mcp: key {name} issued by {issued_by or '?'} for modules {', '.join(modules)}")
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


def admin_command(store, words, actor='', known=None, defaults=None):
    """Carry out one key command and return the answer as Markdown.

    `words` is what followed `@mcp` or `keys`. `known` is the set of modules
    the server can expose, if the caller knows it: a key cannot be issued for
    anything else. The caller decides WHO may do this; nothing here checks.
    """
    settings = dict(DEFAULTS)
    settings.update({k: v for k, v in (defaults or {}).items() if k in DEFAULTS and v is not None})
    try:
        plain, options = _options([str(word) for word in words])
        action = plain[0].lower() if plain else 'help'
        if action == 'issue':
            return _issue(store, plain[1:], options, actor, known, settings)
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


def _issue(store, plain, options, actor, known, settings):
    unknown = set(options) - {'modules', 'per_hour', 'per_day', 'expires'}
    if len(plain) != 1 or unknown:
        raise KeyError_('`issue <name> modules=<a,b,...> [per_hour=N] [per_day=N] [expires=DAYS]`')
    modules = [m.strip().lower() for m in options.get('modules', '').split(',') if m.strip()]
    if known is not None:
        strangers = sorted(set(modules) - set(known))
        if strangers:
            raise KeyError_(f"Not issued: `{'`, `'.join(strangers)}` cannot be exposed by the MCP server. "
                            f"It can expose: `{'`, `'.join(sorted(known)) or 'nothing'}`.")
    per_hour = _number(options, 'per_hour', settings['per_hour'])
    per_day = _number(options, 'per_day', settings['per_day'])
    expires = _number(options, 'expires', settings['expires_days'])
    name = plain[0].lower()
    token = store.issue(name, modules, per_hour, per_day, expires, issued_by=actor)
    return (f'Key `{name}` is issued for `{"`, `".join(sorted(set(modules)))}`: {per_hour} calls an hour, '
            f'{per_day} a day, ' + (f'valid for {expires} days' if expires else 'no expiry') + '.\n\n'
            f'`{token}`\n\n'
            'This is the only time the key is shown. The client sends it as the header '
            '`Authorization: Bearer <key>`.')


def _list(store):
    keys = store.list()
    if not keys:
        return 'No keys have been issued.'
    now = store.clock()
    lines = ['| Key | State | Modules | Per hour | Per day | Issued | By | Expires | Last used |',
             '| :- | :- | :- | -: | -: | :- | :- | :- | :- |']
    for key in keys:
        lines.append(f"| {key.name} | {key.state(now)} | {', '.join(sorted(key.modules))} | {key.per_hour} | "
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
