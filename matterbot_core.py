#!/usr/bin/env python3

"""The parts of MatterBot that do not need Mattermost.

Loading the command modules, running one, and cleaning up what it returns used
to live inside matterbot.py's MattermostManager, which logs in to Mattermost in
its constructor and reads a module-level `options` that only exists under
__main__. Nothing else could load a command module, and none of that logic could
be imported by the dependency-free test runner.

This module takes its inputs as arguments and imports the standard library and
matterbot_structured (which needs nothing installed either),
so the bot, the AI analyst, the tests and any other front end can share it.
`commands/cmdutils.py` is imported lazily, after the command directory's parent
is on sys.path, because that is where it is found.
"""

import asyncio
import concurrent.futures
import fnmatch
import importlib
import logging
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

import matterbot_structured

log = logging.getLogger('MatterBot')


# --- Loading the command modules ---------------------------------------------

DEFAULT_WORKING_REACTION = 'eyes'
_REACTION_RX = re.compile(r'[a-z0-9_+-]{1,64}')


def working_reaction(setting=DEFAULT_WORKING_REACTION):
    """Matterbot.working_reaction as the name of an emoji, or '' for no reaction.

    `:eyes:` and `eyes` are the same. False, None, '' and anything that is not
    the name of an emoji switch it off.
    """
    if setting is True:
        return DEFAULT_WORKING_REACTION
    if not isinstance(setting, str):
        return ''
    name = setting.strip().strip(':').lower()
    return name if _REACTION_RX.fullmatch(name) else ''


def acknowledge(driver, user_id, post_id, setting=DEFAULT_WORKING_REACTION, logger=None):
    """Put the working reaction on the message that asked. True when it was put.

    It tells whoever asked that the bot has the question and is working on it:
    a lookup can take a while, and the AI analyst longer. Whatever goes wrong
    here is logged and nothing more; the answer does not depend on it.
    """
    name = working_reaction(setting)
    if not name or not post_id:
        return False
    try:
        driver.reactions.create_reaction(options={'user_id': user_id, 'post_id': post_id, 'emoji_name': name})
        return True
    except Exception as error:
        reason = ''.join(c if c.isprintable() else ' ' for c in f'{type(error).__name__}: {error}')[:200]
        (logger or logging.getLogger('MatterBot')).warning('Could not react to %s with :%s: (%s)', post_id, name, reason)
        return False


def prepare_import_path(commanddir):
    """Make the command modules importable. Returns (directory, package prefix).

    The PARENT of the command directory goes on sys.path so modules import as
    `<dirname>.<command>.command`. The fully-qualified dotted path avoids name
    collisions with installed PyPI packages that share a directory name:
    `dfir-unfurl[all]` installs a top-level `unfurl` package, and
    `commands/unfurl/` would otherwise resolve `import unfurl.command` against
    the installed distribution, which has no `command` submodule. The same
    applies to commands/holehe/ and the holehe package.
    """
    modulepath = Path(commanddir).expanduser().resolve()
    if str(modulepath.parent) not in sys.path:
        sys.path.insert(0, str(modulepath.parent))
    # Some modules rely on the command directory itself being on sys.path for
    # sibling imports. Appended, never inserted at the front: see
    # tests/test_import_path_safety.py.
    if str(modulepath) not in sys.path:
        sys.path.append(str(modulepath))
    return str(modulepath), modulepath.name


def _cmdutils():
    from commands import cmdutils
    return cmdutils


def _command_dirs(modulepath):
    """Yield (module name, files in its directory, the directory) for every command module."""
    for root, _dirs, files in os.walk(modulepath):
        for _ in fnmatch.filter(files, "command.py"):
            yield root.split('/')[-1].lower(), files, root


def _import_parts(prefix, module_name, files, root, failed):
    """(command, defaults, settings or None) of a command module, or None if one cannot be imported.

    A package it needs that is not installed, a syntax error, an error in its
    import-time code: that module is skipped and the rest load. Why goes in
    `failed` ({module: reason}) and in the log, on one line with its path.
    """
    parts = ['command', 'defaults'] + (['settings'] if 'settings.py' in files else [])
    loaded = []
    for part in parts:
        try:
            loaded.append(importlib.import_module(f"{prefix}.{module_name}.{part}"))
        except Exception as e:
            reason = ' '.join(f"{type(e).__name__}: {e}".split())[:300]
            if failed is not None:
                failed[module_name] = reason
            log.error(f"Skipping command module {module_name}: {os.path.join(root, part + '.py')} cannot be "
                      f"imported: {reason}")
            return None
    return loaded + [None] * (3 - len(loaded))


def discover_commands(commanddir, commands=None, only=None, failed=None):
    """First pass: register every command module that is not already known.

    `commands` is the registry restored from bindmap.json, or None for an empty
    one. An entry that is already there keeps its binds and channels: that file
    is where an operator's `!bind` changes are kept. A module seen for the first
    time gets them from its defaults.py, overridden by its settings.py.

    The entries added here carry no `process` and no `help`, so the registry can
    still be written to bindmap.json as it is. resolve_commands() adds those.

    `only` is a collection of module names. When given, every other module is
    left alone: not registered and not imported, so its import-time code does
    not run and its dependencies need not be installed.

    `failed` is a dict that gets the modules which could not be imported, with
    why (see _import_parts()).
    """
    commands = {} if commands is None else commands
    modulepath, prefix = prepare_import_path(commanddir)
    cmdutils = _cmdutils()
    for module_name, files, root in _command_dirs(modulepath):
        if only is not None and module_name not in only:
            continue
        parts = _import_parts(prefix, module_name, files, root, failed)
        if parts is None:
            # An entry restored from the bindmap stays for now, so that the
            # operator's binds are written back; resolve_commands() drops it.
            continue
        module, defaults, overridesettings = parts
        if module_name in commands:
            continue
        module.settings.BINDS = None
        module.settings.CHANS = None
        if hasattr(defaults, 'BINDS'):
            module.settings.BINDS = defaults.BINDS
        if hasattr(defaults, 'CHANS'):
            module.settings.CHANS = defaults.CHANS
        if overridesettings is not None:
            if hasattr(overridesettings, 'BINDS'):
                module.settings.BINDS = overridesettings.BINDS
            if hasattr(overridesettings, 'CHANS'):
                module.settings.CHANS = overridesettings.CHANS
        if not isinstance(module.settings.BINDS, list) or not isinstance(module.settings.CHANS, list):
            log.error(f"Skipping command module {module_name}: BINDS and CHANS must both be lists")
            continue
        # The (optional) indicator-type filter is declared on the command's
        # process() via @cmdutils.handles(...) -- on the handler, so it can't
        # drift from what the code looks up. Absent or unusable -> "accepts
        # anything" (cmdutils.accepts).
        declared = getattr(getattr(module, 'process', None), 'accepts', None)
        # The AI opt-in is declared the same way, with @cmdutils.aitool on
        # process(), and for the same reason: "this lookup is safe to hand to a
        # model" is a claim about what the code does, so it belongs against the
        # code and not in a config file. Default off -- a new, paid or free-text
        # module is never silently reachable by a model. An operator narrows
        # further, but only downwards, via AI.modules / AI.blocked_modules.
        aitool = getattr(getattr(module, 'process', None), 'aitool', False)
        commands[module_name] = {
            'binds': module.settings.BINDS,
            'chans': module.settings.CHANS,
            'accepts': cmdutils.normalise_accepts(declared),
            'aitool': bool(aitool),
            # An optional window after the indicator (@cmdutils.takes_window).
            'window': bool(getattr(getattr(module, 'process', None), 'window', False)),
        }
    return commands


def resolve_commands(commanddir, commands, failed=None):
    """Second pass: attach each module's handler and help to its registry entry.

    Returns the names of the entries that were dropped because no loadable
    module stands behind them (removed, renamed, or skipped at load). A module
    that cannot be imported is dropped too, and kept in `failed` instead.
    """
    modulepath, prefix = prepare_import_path(commanddir)
    cmdutils = _cmdutils()
    failed = {} if failed is None else failed
    for module_name, files, root in _command_dirs(modulepath):
        if module_name not in commands:
            continue
        parts = None if module_name in failed else _import_parts(prefix, module_name, files, root, failed)
        if parts is None:
            del commands[module_name]
            continue
        module, defaults, overridesettings = parts
        HELP = {'DEFAULT': {'desc': 'No help available.'}}
        ratelimit = getattr(defaults, 'RATELIMIT', None)
        cache_seconds = getattr(defaults, 'CACHE_SECONDS', None)
        if hasattr(defaults, 'HELP'):
            HELP = defaults.HELP
        if overridesettings is not None:
            if hasattr(overridesettings, 'HELP'):
                HELP = overridesettings.HELP
            # The operator's plan decides the limits, not the module's author.
            ratelimit = getattr(overridesettings, 'RATELIMIT', ratelimit)
            cache_seconds = getattr(overridesettings, 'CACHE_SECONDS', cache_seconds)
        process = getattr(module, 'process', None)
        if not callable(process):
            log.error(f"Skipping command module {module_name}: process is missing or not callable")
            del commands[module_name]
            continue
        commands[module_name]['process'] = process
        commands[module_name]['help'] = HELP
        commands[module_name]['ratelimit'] = normalise_ratelimit(ratelimit, module_name)
        commands[module_name]['cache_seconds'] = normalise_cache_seconds(cache_seconds, module_name)
        # Entries restored from the bindmap carry whatever the version that
        # saved them knew; what the code declares wins.
        commands[module_name].update(cmdutils.declared(process))
    stale = cmdutils.drop_unloaded(commands)
    if failed and not commands:
        # Not one module: something they all need is missing, such as a
        # package, and a bot without commands should not look as if it runs.
        first = sorted(failed)[0]
        raise RuntimeError(f"No command module could be loaded: all {len(failed)} that were tried failed to "
                           f"import, for example {first}: {failed[first]}")
    return stale


def load_commands(commanddir, commands=None, only=None, failed=None):
    """Both passes in one call. Returns (registry, names of dropped entries).

    `failed` gets the modules that could not be imported, with why.
    """
    failed = {} if failed is None else failed
    commands = discover_commands(commanddir, commands, only, failed)
    stale = resolve_commands(commanddir, commands, failed)
    return commands, stale


def command_settings(commanddir, module_name):
    """The settings a loaded command module runs with, as {name: value}.

    Its defaults.py overridden by its settings.py, as command.py merged them.
    None for a module that was not loaded: nothing is imported here.
    """
    _modulepath, prefix = prepare_import_path(commanddir)
    module = sys.modules.get(f"{prefix}.{module_name}.command")
    settings = getattr(module, 'settings', None)
    try:
        return dict(vars(settings))
    except TypeError:
        return None


def quota_from_config(modules_config):
    """The Quota a `Modules:` config block asks for, or None if it is switched off."""
    modules_config = modules_config or {}
    statefile = modules_config.get('statefile', 'matterbot-state.db')
    if not statefile:
        return None
    return Quota(statefile, cache_seconds=modules_config.get('cache_seconds', 900))


def binds_of(commands):
    """Every bind of every loaded command, sorted, without duplicates."""
    return sorted({bind for entry in commands.values() for bind in entry['binds']})


def tool_registry(commands):
    """The registry in the shape ai_analyst.build_tool_definitions wants."""
    return {
        name: {
            'binds': entry.get('binds'),
            # A module whose first word is a subcommand declares its AI types
            # separately (cmdutils.ai_accepts); dispatch never sees them.
            'accepts': entry.get('ai_accepts') or entry.get('accepts'),
            'help': entry.get('help'),
            'aitool': entry.get('aitool'),
            'window': entry.get('window'),
        }
        for name, entry in commands.items()
    }


# --- Quotas and the lookup cache ----------------------------------------------

# RATELIMIT = {'per_minute': 4, 'per_day': 500} in a module's defaults.py or
# settings.py. Each window slides: "per day" is any 24 hours, which never allows
# more than an API that resets at midnight does.
WINDOWS = {'per_minute': 60, 'per_hour': 3600, 'per_day': 86400}
_WINDOW_NAMES = {'per_minute': 'minute', 'per_hour': 'hour', 'per_day': 'day'}
_LONGEST_WINDOW = max(WINDOWS.values())


def normalise_ratelimit(value, module='?'):
    """A module's RATELIMIT as {window: calls}, or None for "no limit".

    `keys` multiplies every limit: a module that rotates between several API
    keys declares the limit of one key and how many it has. A declaration that
    cannot be read is reported, because silently running without the limit the
    operator asked for is the failure this exists to prevent.
    """
    if value is None:
        return None
    if not isinstance(value, dict):
        log.error(f"Ignoring RATELIMIT of command module {module}: it must be a dict")
        return None
    keys = value.get('keys', 1)
    if isinstance(keys, bool) or not isinstance(keys, int) or keys < 1:
        log.error(f"Ignoring RATELIMIT 'keys' of command module {module}: it must be a whole number, 1 or more")
        keys = 1
    limits = {}
    for name, limit in value.items():
        if name == 'keys':
            continue
        if name not in WINDOWS or isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            log.error(f"Ignoring RATELIMIT entry {name!r} of command module {module}: "
                      f"use {', '.join(WINDOWS)} with a whole number, 1 or more")
            continue
        limits[name] = limit * keys
    return limits or None


def normalise_cache_seconds(value, module='?'):
    """A module's CACHE_SECONDS as a number, or None for "use the default"."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        log.error(f"Ignoring CACHE_SECONDS of command module {module}: it must be a number, 0 or more")
        return None
    return value


def _duration(seconds):
    seconds = max(1, int(seconds + 0.999))
    if seconds < 120:
        return f'{seconds} seconds'
    if seconds < 7200:
        return f'{(seconds + 59) // 60} minutes'
    return f'{(seconds + 3599) // 3600} hours'


class QuotaExceeded(Exception):
    """A call that was not made, because a limit says so. str() is for the caller."""

    def __init__(self, module, retry_after, limit=None, window=None, key=None, shared=False):
        self.module = module
        self.retry_after = retry_after
        self.limit = limit
        self.window = window
        self.key = key
        # Which limit said no: the module's own, a key's budget, the part of a
        # module's limit that keys may use between them, or the API itself.
        self.scope = 'key' if key else 'share' if shared else 'module' if window else 'api'
        if key:
            why = f'the budget of key `{key}`, {limit} calls per {_WINDOW_NAMES[window]}, is used up'
        elif shared:
            why = (f'MCP clients may use {limit} of its calls per {_WINDOW_NAMES[window]} between them, '
                   'and those are used up')
        elif window:
            why = f'its limit of {limit} calls per {_WINDOW_NAMES[window]} is used up'
        else:
            why = 'the API behind it is rate limiting requests'
        super().__init__(f'The `{module}` lookup was not run: {why}. '
                         f'Try again in {_duration(retry_after)}.')


def worth_caching(text):
    """Whether a module's text is a result, as opposed to a notice.

    "Not configured", "an error occurred", "no data found": a module says these
    in a line or two of prose, never in a table. Keeping one for a quarter of
    an hour would turn a passing failure into a lasting one, so only text that
    is long or tabular is kept.
    """
    return bool(text) and (len(text) > 400 or '|' in text)


class Quota(object):
    """Call counters and cached results, in one SQLite file.

    The file is what makes them shared: the bot and the MCP server are separate
    processes that spend the same API keys, and a counter in each one's memory
    would let them spend the limit twice.

    Every method fails open. A counter file that cannot be written must not
    take the lookups down with it; the error is logged instead.
    """

    def __init__(self, path, cache_seconds=900, clock=time.time):
        self.path = str(path)
        self.cache_seconds = cache_seconds
        self.clock = clock
        self._complained = None
        if not os.path.exists(self.path):
            try:
                # The cache holds the indicators people looked up.
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
            except OSError:
                pass   # reported by the first operation that needs the file

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            db.execute('CREATE TABLE IF NOT EXISTS calls (module TEXT NOT NULL, ts REAL NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS calls_module_ts ON calls (module, ts)')
            db.execute('CREATE TABLE IF NOT EXISTS blocked (module TEXT PRIMARY KEY, until REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS cache (module TEXT NOT NULL, query TEXT NOT NULL, '
                       'text TEXT NOT NULL, ts REAL NOT NULL, PRIMARY KEY (module, query))')
            # Calls made with an MCP key, next to `calls`: who made them.
            db.execute('CREATE TABLE IF NOT EXISTS key_calls (key TEXT NOT NULL, module TEXT NOT NULL, ts REAL NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS key_calls_key_ts ON key_calls (key, ts)')
            db.execute('CREATE INDEX IF NOT EXISTS key_calls_module_ts ON key_calls (module, ts)')
        except BaseException:
            db.close()
            raise
        return db

    def _complain(self, what):
        # At most once a minute: every command passes through here.
        now = time.monotonic()
        if self._complained is None or now - self._complained >= 60:
            self._complained = now
            log.exception(f"Quota store {self.path}: {what} failed; carrying on without it")

    def acquire(self, module, limits, budget=None):
        """Count one call to `module`, or raise QuotaExceeded.

        Checked and counted in one transaction, so that two processes cannot
        both take the last call. A refused call is not counted, against the
        module or against the key.

        `budget` is given for a call made with an MCP key:
        {'key': name, 'limits': {'per_hour': 60, ...}, 'share': 0.5}. The key's
        own limits count its calls to every module together. `share` is the
        part of each of the module's limits that all keys together may use, so
        that MCP clients cannot leave nothing for the people in the channel.
        """
        now = self.clock()
        try:
            db = self._connect()
        except sqlite3.Error:
            return self._complain('opening')
        try:
            if not limits and not budget:
                row = db.execute('SELECT until FROM blocked WHERE module = ?', (module,)).fetchone()
                if row and row[0] > now:
                    raise QuotaExceeded(module, row[0] - now)
                return
            limits = limits or {}
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('SELECT until FROM blocked WHERE module = ?', (module,)).fetchone()
                if row and row[0] > now:
                    raise QuotaExceeded(module, row[0] - now)
                for window, limit in limits.items():
                    span = WINDOWS[window]
                    # The time of the limit-th most recent call in the window:
                    # when it leaves the window, there is room again.
                    row = db.execute(
                        'SELECT ts FROM calls WHERE module = ? AND ts > ? ORDER BY ts DESC LIMIT 1 OFFSET ?',
                        (module, now - span, limit - 1)).fetchone()
                    if row:
                        raise QuotaExceeded(module, row[0] + span - now, limit, window)
                if budget:
                    self._check_budget(db, module, limits, budget, now)
                    db.execute('DELETE FROM key_calls WHERE ts <= ?', (now - _LONGEST_WINDOW,))
                    db.execute('INSERT INTO key_calls (key, module, ts) VALUES (?, ?, ?)',
                               (budget['key'], module, now))
                if limits:
                    db.execute('DELETE FROM calls WHERE module = ? AND ts <= ?', (module, now - _LONGEST_WINDOW))
                    db.execute('INSERT INTO calls (module, ts) VALUES (?, ?)', (module, now))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        except sqlite3.Error:
            self._complain('counting a call')
        finally:
            db.close()

    @staticmethod
    def _check_budget(db, module, limits, budget, now):
        for window, limit in (budget.get('limits') or {}).items():
            span = WINDOWS[window]
            row = db.execute(
                'SELECT ts FROM key_calls WHERE key = ? AND ts > ? ORDER BY ts DESC LIMIT 1 OFFSET ?',
                (budget['key'], now - span, limit - 1)).fetchone()
            if row:
                raise QuotaExceeded(module, row[0] + span - now, limit, window, key=budget['key'])
        share = budget.get('share')
        if share is None or share >= 1:
            return
        for window, limit in limits.items():
            span, allowed = WINDOWS[window], max(1, int(limit * share))
            row = db.execute(
                'SELECT ts FROM key_calls WHERE module = ? AND ts > ? ORDER BY ts DESC LIMIT 1 OFFSET ?',
                (module, now - span, allowed - 1)).fetchone()
            if row:
                raise QuotaExceeded(module, row[0] + span - now, allowed, window, shared=True)

    def block(self, module, retry_after=None):
        """Stop calling `module` for a while: its API said the limit is reached."""
        seconds = 60 if retry_after is None else min(max(float(retry_after), 1), _LONGEST_WINDOW)
        try:
            db = self._connect()
            try:
                db.execute('INSERT INTO blocked (module, until) VALUES (?, ?) '
                           'ON CONFLICT(module) DO UPDATE SET until = excluded.until',
                           (module, self.clock() + seconds))
            finally:
                db.close()
        except sqlite3.Error:
            self._complain('blocking a module')
        return seconds

    def cache_get(self, module, query, ttl):
        """(text, age in seconds) of a result no older than `ttl`, or None."""
        if not ttl:
            return None
        now = self.clock()
        try:
            db = self._connect()
            try:
                row = db.execute('SELECT text, ts FROM cache WHERE module = ? AND query = ?',
                                 (module, query)).fetchone()
            finally:
                db.close()
        except sqlite3.Error:
            return self._complain('reading the cache')
        if not row or now - row[1] > ttl or now < row[1]:
            return None
        return row[0], now - row[1]

    def cache_put(self, module, query, text):
        now = self.clock()
        try:
            db = self._connect()
            try:
                db.execute('INSERT INTO cache (module, query, text, ts) VALUES (?, ?, ?, ?) '
                           'ON CONFLICT(module, query) DO UPDATE SET text = excluded.text, ts = excluded.ts',
                           (module, query, text, now))
                db.execute('DELETE FROM cache WHERE ts <= ?', (now - _LONGEST_WINDOW,))
            finally:
                db.close()
        except sqlite3.Error:
            self._complain('writing the cache')


# --- Running a command module ------------------------------------------------

def unclassified_reply(value, command, types_human):
    """What `command` answers when cmdutils.classify() cannot type its argument.

    The argument is what the user typed, as it was typed: shown in a code span it
    cannot leave (no backtick, no line break), so it cannot post a mention or a link.
    """
    shown = ' '.join(str(value).replace('`', '').split()) or '-'
    return f"`{shown}` doesn't look like {types_human}, so I didn't query anything for `{command}`."


def result_text(result):
    """The text of a module result, without its uploads."""
    texts = [m['text'] for m in (result or {}).get('messages', []) if m.get('text')]
    return '\n\n'.join(texts)


class CommandRunner(object):
    """Runs the (synchronous) command handlers off the asyncio event loop.

    A bounded thread pool, so a handler cannot block the loop. Lower `workers`
    to 1 if a module turns out not to be thread-safe; raise it for more
    parallelism.
    """

    def __init__(self, workers=8, timeout=30, quota=None, commands=None):
        self.workers = workers
        self.timeout = timeout
        self.executor = self._new_executor()
        # Both optional. With no Quota there are no limits and no cache; with no
        # registry there is nowhere to read a module's limits from.
        self.quota = quota
        self.commands = commands

    def _new_executor(self):
        return concurrent.futures.ThreadPoolExecutor(
            max_workers=self.workers,
            thread_name_prefix='mb-cmd',
        )

    def recycle(self):
        """Replace the pool after a timeout.

        A Python thread cannot be killed: the handler that timed out keeps its
        thread until it returns. A fresh pool keeps the remaining workers from
        being used up by handlers that never do.
        """
        old_executor = self.executor
        self.executor = self._new_executor()
        old_executor.shutdown(wait=False, cancel_futures=True)
        log.warning("Recycled command executor after a command timeout")

    def _settings(self, module):
        """(limits, cache lifetime in seconds) for a module."""
        entry = (self.commands or {}).get(module) or {}
        ttl = entry.get('cache_seconds')
        if ttl is None and self.quota:
            ttl = self.quota.cache_seconds
        return entry.get('ratelimit'), ttl or 0

    @staticmethod
    def _cache_key(params):
        """What a result is filed under, or None if the call is not a plain lookup.

        One argument, normalised the way the analyst and the MCP server
        normalise theirs, so `@crtsh Example[.]com` in a channel and a later
        lookup of example.com by a model find each other.
        """
        if len(params) != 1 or not isinstance(params[0], str):
            return None
        return _cmdutils().classify(params[0])[0]

    async def run(self, process, command, channame, username, params, files, conn, module=None,
                  budget=None):
        """Run a handler and return its result dict.

        A structured result (matterbot_structured) is rendered here, so what is
        returned always has the legacy 'messages' shape; one that cannot be
        rendered raises MalformedResponse.

        No timeout here: the caller's asyncio.timeout bounds the wall-clock
        duration, and this await is the yield point that lets it fire.

        With `module` named and a Quota attached, the call is counted against
        the module's limits first and raises QuotaExceeded when they are used
        up; a result worth keeping is filed in the cache. A call is never
        ANSWERED from the cache here: this is the path a person's own command
        takes, and they asked for a lookup, not for what someone else got
        earlier. run_outcome() is the path that reads the cache.
        """
        loop = asyncio.get_running_loop()
        metered = bool(self.quota and module)
        limits, ttl = self._settings(module) if metered else (None, 0)
        if metered:
            await loop.run_in_executor(None, self.quota.acquire, module, limits, budget)
        try:
            result = await loop.run_in_executor(
                self.executor, process, command, channame, username, params, files, conn)
        except Exception as error:
            if metered and isinstance(error, _cmdutils().RateLimited):
                seconds = await loop.run_in_executor(None, self.quota.block, module, error.retry_after)
                log.warning(f"module {module} was rate limited by its API; not calling it for {seconds:.0f}s")
                raise QuotaExceeded(module, seconds) from None
            raise
        # Every caller gets the legacy shape: the channel, the analyst, the MCP
        # server and the cache below read 'messages' and nothing else.
        result = matterbot_structured.to_legacy(result)
        if metered and ttl and not files:
            key, text = self._cache_key(params), result_text(result)
            if key and worth_caching(text):
                # Sanitised before it is written: the file must not hold a key
                # that a module left in a URL.
                await loop.run_in_executor(
                    None, self.quota.cache_put, module, key, sanitize_tool_output(text))
        return result

    async def run_text(self, module, process, command, channame, username, params,
                       conn=None, origin='ai'):
        """Run a handler for a caller that wants text. Never raises, never leaks.

        The text goes to a model, or to a client outside this process. An
        exception string can carry a key-bearing URL (#285), so it goes to the
        log and nowhere else. What IS returned still has to pass through
        sanitize_tool_output(): the success path is not covered by #286.
        """
        text, _status = await self.run_outcome(
            module, process, command, channame, username, params, conn=conn, origin=origin)
        return text

    async def run_outcome(self, module, process, command, channame, username, params,
                          conn=None, origin='ai', budget=None):
        """run_text(), with how it went: (text, status).

        `budget` is an MCP key's, see Quota.acquire(). A cached answer is
        returned before it is looked at: what costs nothing is not budgeted.

        status is 'ok', 'empty' (the module had nothing to say), 'cached',
        'limited' (not run: a limit is used up), 'timeout' or 'error'.
        """
        if self.quota:
            _limits, ttl = self._settings(module)
            key = self._cache_key(params) if ttl else None
            if key:
                loop = asyncio.get_running_loop()
                hit = await loop.run_in_executor(None, self.quota.cache_get, module, key, ttl)
                if hit:
                    text, age = hit
                    log.info(f"{origin}: module {module} answered from the cache ({age:.0f}s old)")
                    return f'{text}\n\n_(result from {_duration(age)} ago)_', 'cached'
        try:
            async with asyncio.timeout(self.timeout):
                result = await self.run(process, command, channame, username, params, [], conn,
                                        module=module, budget=budget)
        except QuotaExceeded as refused:
            log.warning(f"{origin}: module {module} not run for user={username}: "
                        f"{refused.scope} limit"
                        f"{' per ' + _WINDOW_NAMES[refused.window] if refused.window else ''}, "
                        f"retry in {refused.retry_after:.0f}s")
            return str(refused), 'limited'
        except asyncio.TimeoutError:
            self.recycle()
            log.warning(f"{origin}: module {module} timed out for user={username}")
            return f"The {module} lookup timed out.", 'timeout'
        except Exception:
            log.exception(f"{origin}: module {module} raised")
            return f"The {module} lookup failed with an internal error.", 'error'
        text = result_text(result)
        return text, 'ok' if text else 'empty'


# --- Cleaning up module output -----------------------------------------------

REDACTED = '<redacted>'

# Credentials in a URL query string -- the exact shape #285/#286 found in
# botscout/proxycheck/mwdb, and the shape a module's SUCCESS output can carry too
# (a "source" link, a cited API URL).
_QUERY_CRED_RE = re.compile(
    r'(?i)([?&](?:api[-_]?key|apikey|key|token|access[-_]?token|auth|secret|password|passwd|pwd)=)'
    r'([^\s&"\'<>]+)'
)
# Labelled secrets anywhere in the text. Deliberately does NOT include a bare
# "key", which appears constantly in legitimate module output ("Key | Value").
_LABELLED_CRED_RE = re.compile(
    r'(?i)\b(api[-_]?key|apikey|access[-_]?token|token|secret|password|passwd)\b(\s*[:=]\s*)'
    r'([^\s"\'<>]{6,})'
)
_BEARER_RE = re.compile(r'(?i)\b(bearer)\s+([A-Za-z0-9._\-]{8,})')
# ai_analyst's handle() interpolates module output raw into a
# <untrusted_tool_result source=... query=...>...</untrusted_tool_result>
# wrapper. Attacker-controlled text (WHOIS fields, filenames, page content)
# can contain a literal closing tag followed by a forged <system>/<user>/
# <assistant> block, escaping the wrapper and injecting an apparent new
# conversation turn. Neutralize both here -- the one chokepoint every module
# result passes through on every path (_prepare_output) -- rather than at the
# interpolation site in handle(), so the redaction contract stays single-
# sourced and cannot be bypassed by a future call site that forgets it.
_CLOSING_DELIM_RE = re.compile(r'(?i)</\s*untrusted_tool_result\s*>')
_FORGED_ROLE_OPEN_RE = re.compile(r'(?i)<(system|user|assistant)\b')
# In prompt tool mode (see PROMPT_TOOLS_INSTRUCTIONS) tool results travel inside
# <tool_response> and the model answers with <tool_call>. Module output that
# carries those tags could close its own wrapper or pose as a call the model
# made, so they are defanged like the wrapper's own closing tag.
_FORGED_TOOL_TAG_RE = re.compile(r'(?i)</?\s*(?:tool_call|tool_response|tools)\b')


def _defang_tag(match):
    # Insert a zero-width space right after the opening `<` -- invisible to a
    # human or model reading the text, but it stops the string from being
    # recognisable as real tag syntax once it lands inside the wrapper.
    whole = match.group(0)
    return '<​' + whole[1:]


def sanitize_tool_output(text):
    """Strip credentials out of module output before it leaves this process.

    Do NOT rely on the modules for this, and do NOT rely on #286: that fixed the
    exception text of three modules, while a module's *success* output can carry
    a key-bearing source URL just as easily. And unlike an @-command -- whose
    output only ever reaches a Mattermost channel -- the AI ships this text to a
    third-party LLM endpoint. Redact once, here, on the way out.
    """
    if not text:
        return text
    out = _QUERY_CRED_RE.sub(lambda m: f'{m.group(1)}{REDACTED}', text)
    out = _LABELLED_CRED_RE.sub(lambda m: f'{m.group(1)}{m.group(2)}{REDACTED}', out)
    out = _BEARER_RE.sub(lambda m: f'{m.group(1)} {REDACTED}', out)
    out = _CLOSING_DELIM_RE.sub(_defang_tag, out)
    out = _FORGED_ROLE_OPEN_RE.sub(_defang_tag, out)
    out = _FORGED_TOOL_TAG_RE.sub(_defang_tag, out)
    return out
