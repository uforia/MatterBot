"""The feed posts matterfeed sent, kept so that they can be searched (#434, #437).

matterfeed writes; MatterBot and the MCP server read, through the `feedsearch`
command module. The post history (feedhistory) cannot serve for this: it keeps
a digest of each post, not the post, because its job is to stop reposts.

A post is kept when it mentions something a search can find: a CVE identifier
or an ATT&CK technique. Each run's posts are written in one transaction, which
also deletes the posts older than the retention period.

For a feed module the operator names in Modules.feedstore_articles, every post
with a link is kept for a while longer, and its article is queued. matterfeed
reads the queue after posting (see feedarticles) and keeps the indicators the
article publishes in `found`, next to the post's own `mentions`. A post that
then mentions nothing and has nothing found is deleted again.

Posts of a feed module that logs in to its source are not kept, unless the
operator names the module in Modules.feedstore_private: the store is searched
by everyone who can run the command, and such a module can post what only the
operator's own account can see. A module says it logs in with `LOGS_IN = True`
in its defaults.py. That file is read, never settings.py: a settings.py copied
from an older defaults.py would not have the line, and would turn the
exclusion off without anyone choosing to. The articles of such a module are
never read, nor those of a module that posts from leak sites (`LEAK_SITE =
True`), whose text the attackers write.

Stdlib only, like feedutils and cmdutils, so it runs under the test runner.
"""

import ast
import collections
import hashlib
import ipaddress
import os
import re
import sqlite3
import time
import urllib.parse
from pathlib import Path

DEFAULT_DAYS = 365
# How long a writer waits for another one. Well inside the 60 seconds a feed
# module's run may take (Modules.timeout).
_BUSY_SECONDS = 10
# An article that could not be read is tried again after these many seconds,
# then given up; its post stays searchable by what it mentions itself.
RETRY_AFTER = (3600, 6 * 3600)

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
    # The articles still to read: one row a post, gone once read or given up.
    'CREATE TABLE IF NOT EXISTS articles (post INTEGER PRIMARY KEY, link TEXT NOT NULL, '
    'due REAL NOT NULL, tries INTEGER NOT NULL DEFAULT 0)',
    'CREATE INDEX IF NOT EXISTS articles_due ON articles (due)',
    # What an article published, apart from what its post mentions.
    'CREATE TABLE IF NOT EXISTS found (value TEXT NOT NULL, post INTEGER NOT NULL, '
    'PRIMARY KEY (value, post)) WITHOUT ROWID',
    'CREATE INDEX IF NOT EXISTS found_post ON found (post)',
)
_POST_TABLES = ('mentions', 'found')

Settings = collections.namedtuple('Settings', 'path days private articles')

# What MatterBot and the MCP server read with; see configure().
_configured = {'path': None, 'days': DEFAULT_DAYS}


class Unavailable(Exception):
    """The store cannot be searched. `reason` is 'off', 'empty' or 'unreadable'."""

    def __init__(self, reason, detail=''):
        super().__init__(f'{reason}: {detail}' if detail else reason)
        self.reason = reason


def _names(value):
    if isinstance(value, str):
        value = (value,)
    return frozenset(value or ())


def settings(modules_config):
    """The Settings a `Modules:` config block asks for.

    No `feedstore` key, or an empty one, is no store (path None): an install
    that upgrades does not start writing a new file that its operator did not
    ask for.
    """
    modules_config = modules_config or {}
    try:
        days = int(modules_config.get('feedstore_days', DEFAULT_DAYS))
    except (TypeError, ValueError):
        days = DEFAULT_DAYS
    if days < 1:
        days = DEFAULT_DAYS
    return Settings(modules_config.get('feedstore') or None, days,
                    _names(modules_config.get('feedstore_private')),
                    _names(modules_config.get('feedstore_articles')))


def configure(modules_config):
    """Point search() at the store a `Modules:` block names. Called once at start."""
    chosen = settings(modules_config)
    _configured.update(path=chosen.path, days=chosen.days)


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



def canonical(value, kind):
    """The form the store keeps a value in, so that a search finds it however it was written.

    `kind` is cmdutils' name for it. An IPv6 address in its short lowercase form,
    a URL with its scheme and host in lowercase (urlsplit lowercases the scheme);
    cmdutils.classify() already gives the other kinds one form.
    """
    if kind == 'ipv6':
        try:
            return ipaddress.ip_address(value).compressed
        except ValueError:
            return value
    if kind == 'url':
        try:
            parts = urllib.parse.urlsplit(value)
        except ValueError:
            return value
        userinfo, at, hostport = parts.netloc.rpartition('@')
        return urllib.parse.urlunsplit((parts.scheme, userinfo + at + hostport.lower(),
                                        parts.path, parts.query, parts.fragment))
    return value


def link_of(text, identity=None):
    """The entry's link: the identity feedutils gave the post, or its first link."""
    if isinstance(identity, str) and identity.startswith(('http://', 'https://')):
        return identity
    match = _MARKDOWN_LINK_RE.search(text or '')
    if match:
        return match.group(1)
    match = _BARE_URL_RE.search(text or '')
    return match.group(0) if match else None


def declares(module_dir, name):
    """Whether the feed module's defaults.py says `<name> = True`.

    Read without running it. settings.py is read only for a module that has no
    defaults.py, as matterfeed does. A file that cannot be read or parsed counts
    as saying it: not keeping a module's posts, or not reading its articles, is
    the safe mistake.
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
                isinstance(target, ast.Name) and target.id == name for target in node.targets):
            return isinstance(node.value, ast.Constant) and node.value.value is True
    return False


def logs_in(module_dir):
    return declares(module_dir, 'LOGS_IN')


def _create(path):
    if not os.path.exists(path):
        # A module the operator named in Modules.feedstore_private can post
        # what only the operator's account can see.
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))


def _write(path, work):
    """Run work(db) in one write transaction; returns what it returns. Raises on a store that cannot be written."""
    _create(path)
    db = sqlite3.connect(path, timeout=_BUSY_SECONDS, isolation_level=None)
    try:
        for statement in _SCHEMA:
            db.execute(statement)
        db.execute('BEGIN IMMEDIATE')
        try:
            result = work(db)
            db.execute('COMMIT')
            return result
        except BaseException:
            try:
                db.execute('ROLLBACK')
            except sqlite3.Error:
                pass   # the error being raised says more
            raise
    finally:
        db.close()


def _drop_if_empty(db, post):
    """Delete a post that mentions nothing and had nothing found, with its queue entry."""
    db.execute('DELETE FROM posts WHERE id = ? AND NOT EXISTS (SELECT 1 FROM mentions WHERE post = ?) '
               'AND NOT EXISTS (SELECT 1 FROM found WHERE post = ?) '
               'AND NOT EXISTS (SELECT 1 FROM articles WHERE post = ?)', (post, post, post, post))


def record(path, module, posts, days, now=None, articles=False):
    """Keep the posts one run of `module` sent; returns how many were new.

    `posts` is (text, link) pairs. A post the store already has keeps the time
    it was first sent; a post that mentions nothing is not kept, unless
    `articles` is set and it has a link, in which case its article is queued.
    Raises on a store that cannot be written: the caller logs it and goes on.
    """
    rows = {}
    for text, link in posts:
        text = str(text)
        found = mentions(text)
        queue = articles and isinstance(link, str) and link.startswith(('http://', 'https://'))
        if found or queue:
            rows.setdefault(hashlib.sha256(text.encode('utf-8')).hexdigest(), (text, link, found, queue))
    if not rows:
        return 0
    now = time.time() if now is None else now

    def work(db):
        added = 0
        for digest, (text, link, found, queue) in rows.items():
            cursor = db.execute(
                'INSERT OR IGNORE INTO posts (module, digest, ts, link, text) VALUES (?, ?, ?, ?, ?)',
                (module, digest, now, link, text))
            if not cursor.rowcount:
                continue
            added += 1
            post = cursor.lastrowid
            db.executemany('INSERT OR IGNORE INTO mentions (value, post) VALUES (?, ?)',
                           [(value, post) for value in sorted(found)])
            if queue:
                db.execute('INSERT OR IGNORE INTO articles (post, link, due) VALUES (?, ?, ?)', (post, link, now))
        cutoff = now - days * 86400
        for table in _POST_TABLES + ('articles',):
            db.execute(f'DELETE FROM {table} WHERE post IN (SELECT id FROM posts WHERE ts < ?)', (cutoff,))
        db.execute('DELETE FROM posts WHERE ts < ?', (cutoff,))
        return added

    return _write(path, work)


def due_articles(path, limit, now=None):
    """[(post, link)] of the queued articles whose turn it is, oldest first. [] without a store."""
    if not os.path.exists(path):
        return []
    now = time.time() if now is None else now
    db = sqlite3.connect(path, timeout=_BUSY_SECONDS)
    try:
        return db.execute('SELECT post, link FROM articles WHERE due <= ? ORDER BY due, post LIMIT ?',
                          (now, limit)).fetchall()
    except sqlite3.OperationalError as e:
        if 'no such table' in str(e):
            return []
        raise
    finally:
        db.close()


def article_read(path, post, values):
    """Keep what the article of `post` published (an iterable of values); returns how many."""
    values = set(values)
    for value in list(values):
        if re.fullmatch(r'T\d{4}\.\d{3}', value):
            values.add(value.split('.')[0])

    def work(db):
        db.execute('DELETE FROM articles WHERE post = ?', (post,))
        if not db.execute('SELECT 1 FROM posts WHERE id = ?', (post,)).fetchone():
            return 0   # deleted meanwhile, by its age
        db.executemany('INSERT OR IGNORE INTO found (value, post) VALUES (?, ?)',
                       [(value, post) for value in sorted(values)])
        _drop_if_empty(db, post)
        return len(values)

    return _write(path, work)


def article_failed(path, post, now=None, retry=True):
    """The article of `post` could not be read. True when it is given up."""
    now = time.time() if now is None else now

    def work(db):
        row = db.execute('SELECT tries FROM articles WHERE post = ?', (post,)).fetchone()
        tries = (row[0] if row else 0) + 1
        if retry and row and tries <= len(RETRY_AFTER):
            db.execute('UPDATE articles SET tries = ?, due = ? WHERE post = ?',
                       (tries, now + RETRY_AFTER[tries - 1], post))
            return False
        db.execute('DELETE FROM articles WHERE post = ?', (post,))
        _drop_if_empty(db, post)
        return True

    return _write(path, work)


def search(value, limit=10, now=None, path=None, days=None):
    """The newest posts that mention `value`, and how many there are: (posts, total).

    `value` is a normalised indicator (cmdutils.classify()). Each post is a
    dict with module, ts, link, text and origin: 'post' when the post itself
    names the value, 'article' when only its article does. Raises Unavailable
    when there is no store to search.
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
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        # A store written before #437 has no `found` until matterfeed next writes.
        sources = [f"SELECT post, '{origin}' AS origin FROM {table} WHERE value = ?"
                   for table, origin in (('mentions', 'post'), ('found', 'article')) if table in tables]
        if 'posts' not in tables or not sources:
            return [], 0
        hits = ' UNION ALL '.join(sources)
        where = f'FROM ({hits}) AS hits JOIN posts ON posts.id = hits.post WHERE posts.ts >= ?'
        arguments = [value] * len(sources) + [cutoff]
        total = db.execute(f'SELECT COUNT(DISTINCT posts.id) {where}', arguments).fetchone()[0]
        # 'post' sorts after 'article': MAX() says 'post' when both name it.
        rows = db.execute(f'SELECT posts.module, posts.ts, posts.link, posts.text, MAX(hits.origin) {where} '
                          'GROUP BY posts.id ORDER BY posts.ts DESC, posts.id DESC LIMIT ?',
                          arguments + [limit]).fetchall()
    except sqlite3.DatabaseError as e:
        raise Unavailable('unreadable', f'{path}: {type(e).__name__}: {e}') from e
    finally:
        db.close()
    return [{'module': m, 'ts': ts, 'link': link, 'text': text, 'origin': origin}
            for m, ts, link, text, origin in rows], total
