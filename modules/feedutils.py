#!/usr/bin/env python3

import importlib
import importlib.util
import json
import time
import os
import re
import sqlite3
import urllib.parse
from collections import namedtuple
from types import SimpleNamespace

_STRIPCHARS = '`\\[\\]\'\"'
_DESCRIPTION_RX = re.compile('[%s]' % _STRIPCHARS)


# A feed module's query() may return either the original plain list of posts,
# or a FeedResult carrying BOTH the posts it collected AND the per-source
# errors it hit. The second form lets a module report partial failures (e.g.
# "one of my five feeds returned a 403") to the main loop, which logs them
# centrally, instead of the module having to choose between swallowing the
# error silently or raising and discarding every post it already collected.
#
# `errors` is a list of (source, message) pairs -- source is whatever
# identifies the failing input (a feed URL, a section name), message a short
# human-readable string.
FeedResult = namedtuple('FeedResult', ['items', 'errors'])


UNKNOWN_SOURCE = '<unknown source>'


# C0/C1 controls and the Unicode line separators.
_CONTROL_RX = re.compile('[\x00-\x1f\x7f-\x9f\u2028\u2029]+')


def one_line(text):
    """str(text) with control characters blanked, so it cannot break out of a log line."""
    return _CONTROL_RX.sub(' ', str(text))


def normalise_errors(errors):
    """Coerce a module's `errors` into a list of (source, message) string pairs.

    Every module hand-builds its own error list, so one of them will eventually
    append a bare string, or a 3-tuple, or None. The main loop unpacks these
    entries -- and it does so *after* the module's posts have already been
    collected, so an unpackable entry used to take the whole run down with it
    and discard every post the module had gathered.

    Reporting an error must never be able to destroy the posts that the same
    run succeeded in fetching. So a malformed entry is repaired here rather than
    raised on: whatever it holds is kept as the message, under an unknown source,
    where an operator will still see it.
    """
    if not errors:
        return []
    normalised = []
    for entry in errors:
        if isinstance(entry, (tuple, list)) and len(entry) == 2:
            source, message = entry
        elif isinstance(entry, (tuple, list)):
            # Wrong arity: keep everything, rather than silently dropping a field.
            source, message = UNKNOWN_SOURCE, ', '.join(str(part) for part in entry)
        else:
            source, message = UNKNOWN_SOURCE, entry
        # Both halves can carry text a remote server chose (an exception
        # message quoting a header) and both are written to the log.
        normalised.append((one_line(source), one_line(message)))
    return normalised


def result(items=None, errors=None):
    """Build a FeedResult from collected posts and (source, message) errors."""
    return FeedResult(list(items) if items else [], normalise_errors(errors))


def split_result(value):
    """Normalise a query() return value into a (items, errors) pair.

    Accepts the legacy contract (a plain list, or None) -- for which errors is
    always empty -- as well as a FeedResult. This is what the main loop calls
    so that both old and migrated modules go through one code path.

    Errors are normalised here too, not only in result(): a module can build a
    FeedResult directly, and the caller unpacks these pairs, so the guarantee
    has to hold at the boundary the caller actually reads from.
    """
    if isinstance(value, FeedResult):
        items = list(value.items) if value.items else []
        return items, normalise_errors(value.errors)
    if value is None:
        return [], []
    return list(value), []


# --- Mentions -------------------------------------------------------------
#
# A post's text is mostly somebody else's: a feed's titles and descriptions.
# Mattermost notifies people for `@channel`, `@all`, `@here` and `@<username>`
# wherever they stand in a post, so a feed entry titled "@channel ..." pinged
# everyone in the channel. The main loop passes every post through
# render_mentions(), which takes that meaning away from every `@` in it.
#
# A module that does want to notify says so with mention(): the marker it
# returns is the only thing render_mentions() turns into a working mention.
# The marker holds a value made up when this file is loaded, so text from a
# feed cannot contain one.
_MENTION_KEY = os.urandom(8).hex()
_MENTION_OPEN, _MENTION_CLOSE = '\ue000', '\ue001'
_MARKER_RX = re.compile('%s%s:([A-Za-z0-9._-]{1,64})%s' % (_MENTION_OPEN, _MENTION_KEY, _MENTION_CLOSE))
# An `@` that starts a mention: not inside a word (an e-mail address) and not
# after a slash (https://medium.com/@name), followed by a name.
_AT_RX = re.compile(r'(?<![\w/])@(?=\w)')
_ZERO_WIDTH_SPACE = '\u200b'


def mention(name):
    """A mention the module itself wants in its post: mention('all') notifies the channel.

    Put the result in the post's text where `@all` would stand. Never build it
    from text a feed supplied.
    """
    name = str(name).lstrip('@')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', name):
        raise ValueError(f'not a name that can be mentioned: {name!r}')
    return f'{_MENTION_OPEN}{_MENTION_KEY}:{name}{_MENTION_CLOSE}'


def render_mentions(text):
    """`text` as it is posted: every `@` of the feed made harmless, every mention() made real."""
    text = _AT_RX.sub('@' + _ZERO_WIDTH_SPACE, str(text))
    text = _MARKER_RX.sub(lambda match: '@' + match.group(1), text)
    # What is left of these two characters did not come from mention().
    return text.replace(_MENTION_OPEN, '').replace(_MENTION_CLOSE, '')


class FeedFetchError(Exception):
    """A feed could not be fetched, or what came back was not a feed."""


_MAX_REASON = 200


_UNCHANGED_NOTE = 'The feed has not changed since you last checked'


def unchanged(feed):
    """Whether a feedparser result is the answer "not changed since you last asked".

    The status alone does not say it. For a feed behind a redirect, feedparser
    reports the status of the redirect (301, 302) and not the 304 that came
    after it: http://krebsonsecurity.com/feed/ answers 301, then 304, and the
    result says 301. feedparser does leave a note on every such result, in
    `debug_message`, so that is read too.
    """
    if feed.get('status') == 304:
        return True
    note = feed.get('debug_message')
    return isinstance(note, str) and note.startswith(_UNCHANGED_NOTE)


def fetch_failure(feed):
    """Return a short reason if a feedparser result is a failed fetch, else None.

    feedparser.parse() never raises when the fetch itself fails. A 403, a 404,
    a refused connection and a DNS failure all return an ordinary result with
    no entries, which a module then reads as "nothing new". This tells those
    apart from a feed that is genuinely empty.

    Only a result with no entries can be a failure: whatever did arrive is
    kept. And `bozo` alone is not one -- feedparser sets it for harmless things
    too (a declared encoding that does not match the bytes) -- so an empty
    result is a failure only when the server answered with an error status, or
    feedparser could not recognise the response as any feed format at all.
    """
    if feed.get('entries'):
        return None
    status = feed.get('status')
    if unchanged(feed):
        # "Not changed since you last asked": the answer to a conditional
        # request, and it has no body to recognise as a feed.
        return None
    if isinstance(status, int) and status >= 400:
        return f"HTTP {status}"
    if feed.get('version'):
        return None
    cause = feed.get('bozo_exception')
    if cause is None:
        return "response is not a feed"
    # Built from what the server sent (a Content-Type value, a redirect
    # target), so a line break in it would let a feed server write log lines.
    return one_line(f"{type(cause).__name__}: {cause}")[:_MAX_REASON]


# --- Conditional requests ---------------------------------------------------
#
# Most feeds change a few times a day and are asked every ten minutes. A server
# that sends an ETag or a Last-Modified header answers "304 Not Modified",
# without the feed, when it is given that value back. parse() does so when the
# main loop has named a file to keep the values in (remember_fetches_in);
# without one, every request is a plain one, as before.
#
# An unchanged feed comes back with no entries, which a module reads as
# "nothing new". Two things depend on a feed being read in full now and then:
# the post history forgets a post it has not seen in a feed for 90 days, and a
# module's first run records what the feed serves. So a feed is asked in full
# again when the last full answer is FULL_FETCH_EVERY seconds old.
FULL_FETCH_EVERY = 6 * 3600
_FORGET_AFTER = 30 * 86400
_fetch_file = None


def remember_fetches_in(path):
    """Keep each feed's ETag and Last-Modified in `path` (JSON) and ask conditionally. None switches it off."""
    global _fetch_file
    _fetch_file = path


def _fetches():
    try:
        with open(_fetch_file, encoding='utf-8') as f:
            known = json.load(f)
        return known if isinstance(known, dict) else {}
    except (OSError, ValueError):
        return {}


def _remember(known, now):
    """Written whole, or not at all. A file that cannot be written costs the saving, nothing else."""
    try:
        known = {url: entry for url, entry in known.items()
                 if isinstance(entry, dict) and now - entry.get('full', 0) < _FORGET_AFTER}
        temporary = f'{_fetch_file}.{os.getpid()}.new'
        with open(temporary, 'w', encoding='utf-8') as f:
            json.dump(known, f)
        os.replace(temporary, _fetch_file)
    except OSError:
        pass


def parse(source, **kwargs):
    """feedparser.parse(), except that a failed fetch raises FeedFetchError.

    Use this instead of calling feedparser directly. In a module that collects
    per-source errors, the existing `except Exception as e: errors.append(...)`
    picks the failure up; in a module that does not, it reaches the main loop,
    which logs it and counts the module as failed.

    The reason never repeats the URL: the caller already knows which source it
    asked for, and a feed URL can carry a token.

    A feed that has not changed since it was last read comes back with no
    entries (see "Conditional requests" above).
    """
    import feedparser  # imported lazily so feedutils stays importable without it (stdlib-only test runner)
    remembering = bool(_fetch_file) and isinstance(source, str) and source.startswith(('http://', 'https://'))
    known, now = (_fetches() if remembering else {}), time.time()
    last = known.get(source) if isinstance(known.get(source), dict) else {}
    conditional = bool(last.get('etag') or last.get('modified')) and 0 <= now - last.get('full', 0) < FULL_FETCH_EVERY
    if conditional and 'etag' not in kwargs and 'modified' not in kwargs:
        feed = feedparser.parse(source, etag=last.get('etag'), modified=last.get('modified'), **kwargs)
    else:
        feed = feedparser.parse(source, **kwargs)
    reason = fetch_failure(feed)
    status = feed.get('status')
    if (reason == "response is not a feed" and conditional and not feed.get('bozo')
            and isinstance(status, int) and 300 <= status < 400):
        # Asked "only if changed", answered through a redirect with nothing at
        # all: unchanged, even where feedparser's note is missing or reworded.
        reason = None
        feed['debug_message'] = _UNCHANGED_NOTE
    if reason:
        raise FeedFetchError(reason)
    if remembering and not unchanged(feed):
        etag, modified = feed.get('etag'), feed.get('modified')
        if isinstance(etag, str) or isinstance(modified, str):
            known[source] = {'etag': etag if isinstance(etag, str) else None,
                             'modified': modified if isinstance(modified, str) else None, 'full': now}
        else:
            known.pop(source, None)
        _remember(known, now)
    return feed


def load_settings(settings=None, defaults_module='defaults', overrides_module='settings'):
    if settings:
        return SimpleNamespace(**settings)

    defaults = importlib.import_module(defaults_module)
    try:
        overrides = importlib.import_module(overrides_module)
    except ImportError:
        return defaults

    defaults.__dict__.update({k: v for k, v in vars(overrides).items() if not k.startswith('__')})
    return defaults


_MODULE_DEFAULTS = {}


def _defaults_path(module):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), module, 'defaults.py')


def module_default(module, name):
    """A value from another feed module's defaults.py, e.g. opencve's ADVISORYTHRESHOLD.

    Read by file path and kept for the life of the process. The alternative,
    putting the modules dir on sys.path to `from opencve.defaults import ...`,
    leaves some 200 module directories importable by name for good, modules/socket
    among them.
    """
    if module not in _MODULE_DEFAULTS:
        path = _defaults_path(module)
        spec = importlib.util.spec_from_file_location(f'_feed_defaults_{module}', path)
        if not spec or spec.loader is None:
            raise ImportError(f'Could not load {path}')
        defaults = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(defaults)
        _MODULE_DEFAULTS[module] = defaults
    return getattr(_MODULE_DEFAULTS[module], name)


# The CVSS score an advisory must reach before the advisory feeds (fortinet,
# siemens, sonicwall, sploitus, veeam, zerodayinitiative) post it, for when
# modules/opencve, which sets it, is not there. Keep it equal to opencve's
# shipped ADVISORYTHRESHOLD.
ADVISORYTHRESHOLD = 7.0


def advisory_threshold():
    """opencve's ADVISORYTHRESHOLD; ADVISORYTHRESHOLD above when modules/opencve has no defaults.py.

    The README's way to switch a feed off is to move its directory away, and
    OpenCVE needs an instance of your own, so modules/opencve is often gone.
    That must not take the advisory feeds down with it: they failed with
    "No such file or directory: .../modules/opencve/defaults.py".

    Only a missing file falls back. A defaults.py that is there but cannot be
    read, or no longer sets the value, still raises.
    """
    if not os.path.exists(_defaults_path('opencve')):
        return ADVISORYTHRESHOLD
    return module_default('opencve', 'ADVISORYTHRESHOLD')


AGENT = 'MatterBot RSS Automation 1.0'


# A fragment of 2 to 30 characters, five times or more in a row.
_REPEATED = re.compile(r'(.{2,30}?)\1{4,}', re.S)


def translated(original, translation):
    """`translation` of a feed's text, or `original` when the translation is broken.

    A translation model that is broken or does not match its library does not
    fail: it returns text, often one fragment repeated until it runs out
    ("mainstremainstre..."). Posted, that is noise; and because a post is known
    by its text, every entry of the feed goes out again with it. A translation
    far longer than its original, or with a fragment repeated that the original
    has not got, is taken for broken, and the original is posted instead.
    """
    original = str(original)
    if not isinstance(translation, str) or not translation.strip():
        return original
    if len(translation) > 3 * len(original) + 50:
        return original
    if _REPEATED.search(translation) and not _REPEATED.search(original):
        return original
    return translation


def link_text(title):
    """A feed's title as the text of a Markdown link: on one line, its brackets not ending the link.

    Nothing else is touched, so a title without a line break or a bracket is
    posted as it always was and is not taken for a new post.
    """
    return re.sub(r'([\\\[\]])', r'\\\1', re.sub(r'[\r\n\t]+', ' ', str(title)))


def link_target(link, base=''):
    """A feed's link as the target of a Markdown link, or '' when it is not an http(s) address.

    A link without a host (`/posts/one/`) is read against `base`, the feed's own address.
    """
    link = str(link).strip()
    if not link:
        return ''
    if base:
        link = urllib.parse.urljoin(base, link)
    if not link.lower().startswith(('http://', 'https://')):
        return ''
    return link.replace(' ', '%20').replace('(', '%28').replace(')', '%29').replace('<', '%3C').replace('>', '%3E')


class IdentifiedPost(str):
    """A post's text that also says which entry it is about (`identity`, the entry's link).

    It is a string wherever a post's text is used. The main loop reads the
    identity so that it can tell an entry whose text was edited from a new one
    (Modules.edited_posts in config.yaml).
    """
    identity = None
    group = None
    line = None
    heading = None


def identified(content, identity):
    post = IdentifiedPost(content)
    post.identity = str(identity) if identity else None
    return post


def grouped(content, group, line, identity=None, heading=None):
    """A post that goes out with the other new posts of its source that share `group`.

    `group` is what the entries have in common (a CVE); `line` is this entry's
    line in the group post, under a heading that names the group: `heading`
    when the module gives one (what the entries share, said once), otherwise
    the group itself. The main loop
    groups only the posts that are new, after the post history: each entry is
    still recorded by its own text, and one that is the only new entry of its
    group in a cycle is posted as `content`, as it always was.
    """
    post = identified(content, identity)
    post.group = str(group) if group else None
    post.line = str(line) if line else None
    post.heading = str(heading) if heading else None
    return post


def rss_post(name, entry, describe=True, base=''):
    """The post for one entry of a feed, or None for an entry without a link.

    `<NAME>: [<title>](<link>)`, and the start of the description as a quote.
    """
    target = link_target(entry.get('link', ''), base)
    if not target:
        return None
    content = f"{name}: [{link_text(entry.get('title') or target)}]({target})"
    if describe and len(entry.get('description', '')):
        content += '\n>' + clean_description(entry.description) + '\n'
    return identified(content, target)


def rss_query(settings):
    """query() for a module that posts the newest entries of one or more RSS or Atom feeds.

    Most feed modules are this and nothing else, so it lives here once. Read
    from the module's settings: NAME, CHANNELS, ENTRIES (how many entries of a
    feed to look at), and URL or URLS.

    With URL, a feed that cannot be fetched raises and the main loop counts
    the module as failed. With URLS, each feed that fails is reported next to
    the posts of the feeds that worked (see FeedResult).
    """
    def posts(url):
        feed = parse(url, agent=AGENT)
        found = []
        for entry in feed.entries[:settings.ENTRIES]:
            content = rss_post(settings.NAME, entry, base=url)
            if content is not None:
                found.extend([channel, content] for channel in settings.CHANNELS)
        return found

    if not hasattr(settings, 'URLS'):
        return posts(settings.URL)
    items, errors = [], []
    for url in settings.URLS:
        try:
            items.extend(posts(url))
        except Exception as e:
            errors.append((url, str(e)))
    return result(items, errors)


def clean_description(description, max_length=400):
    import bs4  # imported lazily so feedutils stays importable without bs4 (e.g. under the stdlib-only test runner)
    text = _DESCRIPTION_RX.sub('', bs4.BeautifulSoup(description, 'lxml').get_text("\n"))
    text = text.strip().replace('\n', '. ')
    if len(text) > max_length:
        return text[:max_length - 4] + ' ...'
    return text


SEEN_RETENTION_DAYS = 90
_DAY = 86400


def seen_path(module_file, history):
    """Where a module's Seen store is: next to its feed.py, named after its HISTORY setting.

    `history.cache` gives `history.seen`. The old file of that name was a
    shelve; this one is not, so it gets a name of its own and the old file is
    left where it is.
    """
    name = str(history)
    if not os.path.isabs(name):
        name = os.path.join(os.path.dirname(os.path.abspath(module_file)), name)
    return os.path.splitext(name)[0] + '.seen'


class Seen:
    """What a feed module has posted before, for a module that builds a post from several rows.

    matterfeed remembers whole posts (feedhistory). A module that puts the new
    rows of a source in one table needs to know which rows are new, and that
    is what this keeps: one line per row, in an SQLite file, written the
    moment it is recorded. A module run is killed outright on a timeout, so
    nothing may wait for a close().

        history = feedutils.Seen(feedutils.seen_path(__file__, settings.HISTORY))
        if not history.seen(row):
            ...post the row...
            history.record(row)

    The first run with a new file posts nothing: seen() records every row it is
    asked about and says it was seen. A module that starts on a new file would
    otherwise post everything its source serves at that moment. `first_run`
    says so. The run counts as the first until it has been asked about a row,
    so a run that could not reach its source does not use it up.

    A row not asked about for `retention_days` is forgotten.
    """

    def __init__(self, path, retention_days=SEEN_RETENTION_DAYS, now=time.time):
        self._now = now
        self._retention = retention_days * _DAY
        self._db = sqlite3.connect(str(path), isolation_level=None, timeout=30)
        # WAL with synchronous NORMAL: a write survives the process being killed
        # without a sync to disk for every row, which a first run of thousands needs.
        self._db.execute('PRAGMA journal_mode=WAL')
        self._db.execute('PRAGMA synchronous=NORMAL')
        self._db.execute('CREATE TABLE IF NOT EXISTS seen (item TEXT PRIMARY KEY, at REAL NOT NULL) WITHOUT ROWID')
        self._db.execute('CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value REAL NOT NULL) WITHOUT ROWID')
        self.first_run = self._meta('seeded') is None
        if not self.first_run:
            self._prune()

    def __bool__(self):
        return True

    @staticmethod
    def _key(item):
        return json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)

    def _meta(self, name):
        row = self._db.execute('SELECT value FROM meta WHERE name = ?', (name,)).fetchone()
        return row[0] if row else None

    def _set_meta(self, name, value):
        self._db.execute('INSERT OR REPLACE INTO meta (name, value) VALUES (?, ?)', (name, value))

    def _prune(self):
        now = self._now()
        if now - (self._meta('pruned_at') or 0) < _DAY:
            return
        self._db.execute('DELETE FROM seen WHERE at < ?', (now - self._retention,))
        self._set_meta('pruned_at', now)

    def seen(self, item):
        """Was this row posted before. On the first run: yes, and it is recorded."""
        key, now = self._key(item), self._now()
        if self.first_run:
            if self._meta('seeded') is None:
                self._set_meta('seeded', now)
                self._set_meta('pruned_at', now)
            self._db.execute('INSERT OR REPLACE INTO seen (item, at) VALUES (?, ?)', (key, now))
            return True
        row = self._db.execute('SELECT at FROM seen WHERE item = ?', (key,)).fetchone()
        if row is None:
            return False
        if now - row[0] >= _DAY:
            # Still served by the source: keep it from being forgotten.
            self._db.execute('UPDATE seen SET at = ? WHERE item = ?', (now, key))
        return True

    def record(self, item):
        self._db.execute('INSERT OR REPLACE INTO seen (item, at) VALUES (?, ?)', (self._key(item), self._now()))

    def close(self):
        self._db.close()
