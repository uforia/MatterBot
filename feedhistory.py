#!/usr/bin/env python3
"""Per-module "already posted" store for matterfeed.

Feed modules run in pebble workers under a hard timeout, and a timed-out
worker is killed outright -- no `finally`, no last write. So the history is
never "collect in memory, persist at the end": every post is written through
the moment it is recorded, and nothing after a kill is needed for it to count.

Layout: one SQLite file per module (`<module>.posts`, WAL), one table of
key -> value:

  post:<sha256>    -> time the post was last seen in its feed; dropped
                      after RETENTION_DAYS without being seen
  meta:seeded      -> time "this module's first run has completed"
  meta:pruned_at   -> time of the last retention sweep
  meta:created     -> time the store was made (and the old one read)

A key is a digest of the whole post (channel, text, uploads), attachment bytes
replaced by their own digest, so the store holds ~100 bytes per post rather
than the post itself.

The store this replaced was a shelve (`<module>.cache`), whose values are
pickles. When a module's new store is made, the keys of its old one are
copied across without reading a single value: a `post:` key is taken as seen
now, and a `meta:seeded` key means the first run had completed. The old files
are removed once the copy is committed, so it happens once. An old store that
still holds the list format (everything under the module name) is not copied:
it is removed and the module re-seeds, as it did before. A first run records
what the feed currently serves and posts nothing, so neither way re-posts.

Stdlib-only, like feedutils, so it is testable under the dependency-free CI
runner.
"""

import dbm
import hashlib
import json
import os
import sqlite3
import time

# How long a post stays "seen" after it was last observed in its feed. Expiry
# therefore means "absent from the feed for this long", not "first posted this
# long ago": a feed that keeps serving an item keeps it seen indefinitely.
RETENTION_DAYS = 90

_KEY_PREFIX = 'post:'
_SEEDED = 'meta:seeded'
_PRUNED_AT = 'meta:pruned_at'
_CREATED = 'meta:created'
_PRUNE_INTERVAL = 86400
_REFRESH_INTERVAL = 86400
# Files a dbm backend may keep for one path: sqlite3 (the path, plus -wal/-shm
# after a kill), gdbm (the path), ndbm (.db, or .pag/.dir), dumb (.dat/.dir/.bak).
_DBM_SUFFIXES = ('', '-wal', '-shm', '.db', '.pag', '.dat', '.dir', '.bak')
# The files SQLite keeps for the store.
_STORE_SUFFIXES = ('', '-wal', '-shm')
# SQLITE_CORRUPT and SQLITE_NOTADB: the file is not a store that can be read.
# Anything else (a lock, permissions, a full disk) is not corruption.
_UNREADABLE = (11, 26)


class BadPost(TypeError):
    """A post whose shape cannot be given an identity (non-JSON value inside).
    A module bug, not a store failure: skip the post, keep the run going."""


def _canonical(value):
    """json.dumps `default` hook: bytes become their digest, never the payload."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {'__bytes_sha256__': hashlib.sha256(bytes(value)).hexdigest()}
    raise TypeError(f'post contains a value of type {type(value).__name__}')


def post_key(post):
    """Stable identity for a post: equal posts map to the same key in any process.

    The whole post counts -- channel, content and uploads -- the same identity
    the original `post not in history[module]` list compare used.
    """
    try:
        canonical = json.dumps(post, sort_keys=True, separators=(',', ':'),
                               ensure_ascii=False, default=_canonical)
    except (TypeError, ValueError) as e:
        raise BadPost(str(e)) from e
    # surrogatepass: feed JSON can carry a lone surrogate (a truncated emoji);
    # the key must still be derivable, or that one item stops the whole run.
    return _KEY_PREFIX + hashlib.sha256(canonical.encode('utf-8', 'surrogatepass')).hexdigest()


def identity_key(channel, identity):
    """Key for "the entry `identity` (its link) was posted to `channel`", whatever its text was."""
    canonical = json.dumps(['identity', str(channel), str(identity)], separators=(',', ':'), ensure_ascii=False)
    return _KEY_PREFIX + hashlib.sha256(canonical.encode('utf-8', 'surrogatepass')).hexdigest()


def _files(path, suffixes):
    return [path + suffix for suffix in suffixes if os.path.exists(path + suffix)]


class _Table:
    """The store's table, used like the mapping the shelve was. Every write is committed on return."""

    def __init__(self, connection):
        self._c = connection

    def get(self, key, default=None):
        row = self._c.execute('SELECT value FROM history WHERE key = ?', (key,)).fetchone()
        return default if row is None else row[0]

    def __getitem__(self, key):
        row = self._c.execute('SELECT value FROM history WHERE key = ?', (key,)).fetchone()
        if row is None:
            raise KeyError(key)
        return row[0]

    def __setitem__(self, key, value):
        self._c.execute('INSERT OR REPLACE INTO history (key, value) VALUES (?, ?)', (key, float(value)))

    def __contains__(self, key):
        return self._c.execute('SELECT 1 FROM history WHERE key = ?', (key,)).fetchone() is not None


class PostHistory:
    """Open with `first_run`; call `seen`/`record` per post; `complete_first_run`
    once a first-run seed finished; `close` in a finally.

    `legacy_path` is where the module's old shelve store is, if anywhere.

    Attributes for the caller's log line: `first_run`, `migrated` (posts copied
    from the old store, or None), `legacy_discarded` (the old store held the
    list format), `recovered_from` (path the unreadable store was moved to, or
    None), `pruned` (keys expired at this open), `prune_error` (sweep failed, str).
    """

    def __init__(self, path, module_name, retention_days=RETENTION_DAYS, legacy_path=None):
        self._path = path
        self._module_name = module_name
        self._legacy_path = legacy_path
        self._retention = retention_days * 86400
        self.migrated = None
        self.legacy_discarded = False
        self.recovered_from = None
        self.pruned = 0
        self.prune_error = None
        self._connection = self._open_or_recover()
        try:
            self._db = _Table(self._connection)
            self._create()
            self.first_run = self._db.get(_SEEDED) is None
            if not self.first_run:
                self._prune()
        except Exception:
            self._connection.close()
            raise

    # -- opening ---------------------------------------------------------------

    def _open(self):
        # Autocommit, WAL, synchronous NORMAL: a committed write survives the
        # process being killed, which is the only durability this needs.
        connection = sqlite3.connect(self._path, isolation_level=None, timeout=30)
        try:
            connection.execute('PRAGMA journal_mode=WAL')
            connection.execute('PRAGMA synchronous=NORMAL')
            connection.execute('CREATE TABLE IF NOT EXISTS history (key TEXT PRIMARY KEY, value REAL NOT NULL) WITHOUT ROWID')
        except Exception:
            connection.close()
            raise
        return connection

    def _open_or_recover(self):
        try:
            return self._open()
        except sqlite3.DatabaseError as e:
            # Recover only when the file is not a store at all: failing on it
            # every cycle would need an operator to delete the file by hand.
            # A lock, a permission problem or a full disk must propagate, not
            # have a healthy history moved out from under them.
            if getattr(e, 'sqlite_errorcode', None) not in _UNREADABLE:
                raise
            aside = f'{self._path}.unreadable-{int(time.time())}'
            for file in _files(self._path, _STORE_SUFFIXES):
                os.replace(file, aside + file[len(self._path):])
            self.recovered_from = aside
            return self._open()

    def _create(self):
        """Mark a new store as made, with the keys of the old store if there is one. Once."""
        if self._db.get(_CREATED) is not None:
            return
        legacy = self._legacy_keys()
        now = time.time()
        self._connection.execute('BEGIN IMMEDIATE')
        try:
            if legacy is not None:
                self._connection.executemany('INSERT OR IGNORE INTO history (key, value) VALUES (?, ?)',
                                             ((key, now) for key in legacy if key.startswith(_KEY_PREFIX)))
                if _SEEDED in legacy:
                    self._db[_SEEDED] = now
                self._db[_PRUNED_AT] = now
                self.migrated = sum(1 for key in legacy if key.startswith(_KEY_PREFIX))
            self._db[_CREATED] = now
            self._connection.execute('COMMIT')
        except BaseException:
            self._connection.execute('ROLLBACK')
            raise
        # Committed: the old store is not needed again. A kill before this
        # leaves files that are never read, since the store is made now.
        if legacy is not None or self.legacy_discarded:
            for file in _files(self._legacy_path, _DBM_SUFFIXES):
                os.remove(file)

    def _legacy_keys(self):
        """The keys of the old store, as text; None when there is none to copy.

        The values are pickles and are never read. An old store in the list
        format, or one whose format is not recognised, is not copied.
        """
        if not self._legacy_path:
            return None
        kind = dbm.whichdb(self._legacy_path)
        if kind is None:  # no old store (or none that can be opened)
            return None
        if kind == '':
            # Not a format dbm knows: what a kill mid-write under gdbm/ndbm can leave.
            aside = f'{self._legacy_path}.unreadable-{int(time.time())}'
            for file in _files(self._legacy_path, _DBM_SUFFIXES):
                os.replace(file, aside + file[len(self._legacy_path):])
            self.recovered_from = aside
            return None
        with dbm.open(self._legacy_path, 'r') as old:
            keys = [key.decode('utf-8') if isinstance(key, bytes) else key for key in old.keys()]
        if self._module_name in keys:
            self.legacy_discarded = True
            return None
        return keys

    # -- per-post --------------------------------------------------------------

    def seen(self, post, refresh=True, identity=None, by_identity=False):
        """Was this post recorded? With `refresh`, also keep it alive: an item
        its feed keeps serving must never expire and be re-announced.

        `identity` is what the entry is known by apart from its text (its
        link). With `by_identity`, a post whose entry was posted before counts
        as seen although its text has changed. Without it the text decides, as
        it always did; the identity is still kept alive, and noted for a post
        recorded before identities existed, so that the setting can be turned
        on later without everything in the feed counting as new.
        """
        keys = [post_key(post)]
        if identity:
            keys.append(identity_key(post[0], identity))
        recorded = [self._db.get(key) for key in keys]
        by_text = recorded[0] is not None
        result = by_text or (by_identity and identity is not None and recorded[-1] is not None)
        if not result:
            return False
        if not refresh:
            # Not "this run may write" (debug mode): look, do not touch.
            return True
        now = time.time()
        for key, at in zip(keys, recorded):
            # Seen one way and not the other: note the missing one. Seen long
            # ago, or in the future (the clock stepped back): keep it alive.
            if at is None or now - at > _REFRESH_INTERVAL or at > now:
                self._db[key] = now
        return True

    def record(self, post, identity=None):
        """Mark a post as sent. Durable on return, whether or not close() follows."""
        now = time.time()
        self._db[post_key(post)] = now
        if identity:
            self._db[identity_key(post[0], identity)] = now

    def complete_first_run(self):
        """Call once a first-run seed has recorded everything. Until then the
        next open is still a first run, so a kill mid-seed cannot turn the
        unseeded remainder into a flood of 'new' posts."""
        self._db[_SEEDED] = time.time()

    # -- retention -------------------------------------------------------------

    def _prune(self):
        now = time.time()
        last = self._db.get(_PRUNED_AT)
        # A last sweep in the future means the clock stepped back: sweep now.
        if last is not None and 0 <= now - last < _PRUNE_INTERVAL:
            return
        try:
            cursor = self._connection.execute("DELETE FROM history WHERE key LIKE 'post:%' AND value < ?",
                                              (now - self._retention,))
            self.pruned = cursor.rowcount
            self._db[_PRUNED_AT] = now
        except Exception as e:
            # Best effort: a sweep that fails must not stop the module from
            # posting. The caller logs it; it is retried next open.
            self.prune_error = f'{type(e).__name__}: {e}'

    # -- lifecycle -------------------------------------------------------------

    def close(self):
        self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
