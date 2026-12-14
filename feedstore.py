"""The feed posts matterfeed sent, kept so that they can be searched (#434).

matterfeed writes; MatterBot and the MCP server read, through the `feedsearch`
command module. The post history (feedhistory) cannot serve for this: it keeps
a digest of each post, not the post, because its job is to stop reposts.

A post is kept only when it mentions something a search can find: a CVE
identifier or an ATT&CK technique. Each run's posts are written in one
transaction, which also deletes the posts older than the retention period.

Posts of a feed module that logs in to its source are not kept, unless the
operator names the module in Modules.feedstore_private: the store is searched
by everyone who can run the command, and such a module can post what only the
operator's own account can see. A module says it logs in with `LOGS_IN = True`
in its defaults.py. That file is read, never settings.py: a settings.py copied
from an older defaults.py would not have the line, and would turn the
exclusion off without anyone choosing to.

Stdlib only, like feedutils and cmdutils, so it runs under the test runner.
"""

import ast
import hashlib
import os
import re
import sqlite3
import time
from pathlib import Path

DEFAULT_DAYS = 365
# How long a writer waits for another one. Well inside the 60 seconds a feed
# module's run may take (Modules.timeout).
_BUSY_SECONDS = 10

# Anywhere in a post: in its title, its description or its link.
_CVE_RE = re.compile(r'\bCVE-(\d{4})-(\d{4,8})\b', re.IGNORECASE)
# Upper case only: a lower-case t and four digits is far more often something
# else, and ATT&CK writes its identifiers in upper case.
_TECHNIQUE_RE = re.compile(r'\bT(\d{4})(?:\.(\d{3}))?\b')
_MARKDOWN_LINK_RE = re.compile(r'\]\((https?://[^)\s]+)\)')
_BARE_URL_RE = re.compile(r'https?://[^\s)\]>]+')

_SCHEMA = (
    'CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, module TEXT NOT NULL, '
    'digest TEXT NOT NULL, ts REAL NOT NULL, link TEXT, text TEXT NOT NULL, UNIQUE (module, digest))',
    'CREATE INDEX IF NOT EXISTS posts_ts ON posts (ts)',
    'CREATE TABLE IF NOT EXISTS mentions (value TEXT NOT NULL, post INTEGER NOT NULL, '
    'PRIMARY KEY (value, post)) WITHOUT ROWID',
    'CREATE INDEX IF NOT EXISTS mentions_post ON mentions (post)',
)

# What MatterBot and the MCP server read with; see configure().
_configured = {'path': None, 'days': DEFAULT_DAYS}


class Unavailable(Exception):
    """The store cannot be searched. `reason` is 'off', 'empty' or 'unreadable'."""

    def __init__(self, reason, detail=''):
        super().__init__(f'{reason}: {detail}' if detail else reason)
        self.reason = reason


def settings(modules_config):
    """(path or None, days, private modules) from a `Modules:` config block.

    No `feedstore` key, or an empty one, is no store: an install that upgrades
    does not start writing a new file that its operator did not ask for.
    """
    modules_config = modules_config or {}
    path = modules_config.get('feedstore') or None
    try:
        days = int(modules_config.get('feedstore_days', DEFAULT_DAYS))
    except (TypeError, ValueError):
        days = DEFAULT_DAYS
    if days < 1:
        days = DEFAULT_DAYS
    private = modules_config.get('feedstore_private') or ()
    if isinstance(private, str):
        private = (private,)
    return path, days, frozenset(private)


def configure(modules_config):
    """Point search() at the store a `Modules:` block names. Called once at start."""
    path, days, _private = settings(modules_config)
    _configured.update(path=path, days=days)


def configured_days():
    return _configured['days']


def mentions(text):
    """The CVE identifiers and ATT&CK techniques in a post, normalised.

    A sub-technique also counts as a mention of its technique, so that a
    search for T1059 finds a post about T1059.001.
    """
    found = set()
    for year, number in _CVE_RE.findall(text or ''):
        found.add(f'CVE-{year}-{number}')
    for technique, sub in _TECHNIQUE_RE.findall(text or ''):
        found.add(f'T{technique}')
        if sub:
            found.add(f'T{technique}.{sub}')
    return found


def link_of(text, identity=None):
    """The entry's link: the identity feedutils gave the post, or its first link."""
    if isinstance(identity, str) and identity.startswith(('http://', 'https://')):
        return identity
    match = _MARKDOWN_LINK_RE.search(text or '')
    if match:
        return match.group(1)
    match = _BARE_URL_RE.search(text or '')
    return match.group(0) if match else None


def logs_in(module_dir):
    """Whether the feed module's defaults.py says `LOGS_IN = True`.

    Read without running it. settings.py is read only for a module that has no
    defaults.py, as matterfeed does. A file that cannot be read or parsed counts
    as logging in: not keeping a module's posts is the safe mistake.
    """
    source = Path(module_dir, 'defaults.py')
    if not source.exists():
        source = Path(module_dir, 'settings.py')
    try:
        tree = ast.parse(source.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return False
    except (OSError, SyntaxError, ValueError):
        return True
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == 'LOGS_IN' for target in node.targets):
            return isinstance(node.value, ast.Constant) and node.value.value is True
    return False


def _create(path):
    if not os.path.exists(path):
        # A module the operator named in Modules.feedstore_private can post
        # what only the operator's account can see.
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))


def record(path, module, posts, days, now=None):
    """Keep the posts one run of `module` sent; returns how many were new.

    `posts` is (text, link) pairs. A post the store already has keeps the time
    it was first sent; a post that mentions nothing is not kept. Raises on a
    store that cannot be written: the caller logs it and goes on.
    """
    rows = {}
    for text, link in posts:
        text = str(text)
        found = mentions(text)
        if found:
            rows.setdefault(hashlib.sha256(text.encode('utf-8')).hexdigest(), (text, link, found))
    if not rows:
        return 0
    now = time.time() if now is None else now
    _create(path)
    db = sqlite3.connect(path, timeout=_BUSY_SECONDS, isolation_level=None)
    try:
        for statement in _SCHEMA:
            db.execute(statement)
        db.execute('BEGIN IMMEDIATE')
        try:
            added = 0
            for digest, (text, link, found) in rows.items():
                cursor = db.execute(
                    'INSERT OR IGNORE INTO posts (module, digest, ts, link, text) VALUES (?, ?, ?, ?, ?)',
                    (module, digest, now, link, text))
                if cursor.rowcount:
                    added += 1
                    db.executemany('INSERT OR IGNORE INTO mentions (value, post) VALUES (?, ?)',
                                   [(value, cursor.lastrowid) for value in sorted(found)])
            cutoff = now - days * 86400
            db.execute('DELETE FROM mentions WHERE post IN (SELECT id FROM posts WHERE ts < ?)', (cutoff,))
            db.execute('DELETE FROM posts WHERE ts < ?', (cutoff,))
            db.execute('COMMIT')
        except BaseException:
            try:
                db.execute('ROLLBACK')
            except sqlite3.Error:
                pass   # the error being raised says more
            raise
    finally:
        db.close()
    return added


def search(value, limit=10, now=None, path=None, days=None):
    """The newest posts that mention `value`, and how many there are: (posts, total).

    `value` is a normalised CVE identifier or ATT&CK technique. Each post is a
    dict with module, ts, link and text. Raises Unavailable when there is no
    store to search.
    """
    path = path or _configured['path']
    days = days or _configured['days']
    if not path:
        raise Unavailable('off')
    if not os.path.exists(path):
        raise Unavailable('empty')
    cutoff = (time.time() if now is None else now) - days * 86400
    try:
        # Read-only: the bot and the MCP server never write here, and a reader
        # must not create the file in the place matterfeed expects it.
        db = sqlite3.connect(f'{Path(path).resolve().as_uri()}?mode=ro', uri=True, timeout=_BUSY_SECONDS)
    except sqlite3.Error as e:
        raise Unavailable('unreadable', f'{path}: {type(e).__name__}: {e}') from e
    try:
        where = 'FROM mentions JOIN posts ON posts.id = mentions.post WHERE mentions.value = ? AND posts.ts >= ?'
        total = db.execute(f'SELECT COUNT(*) {where}', (value, cutoff)).fetchone()[0]
        rows = db.execute(f'SELECT posts.module, posts.ts, posts.link, posts.text {where} '
                          'ORDER BY posts.ts DESC, posts.id DESC LIMIT ?', (value, cutoff, limit)).fetchall()
    except sqlite3.DatabaseError as e:
        if isinstance(e, sqlite3.OperationalError) and 'no such table' in str(e):
            return [], 0
        raise Unavailable('unreadable', f'{path}: {type(e).__name__}: {e}') from e
    finally:
        db.close()
    return [{'module': m, 'ts': ts, 'link': link, 'text': text} for m, ts, link, text in rows], total
