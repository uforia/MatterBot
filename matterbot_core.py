#!/usr/bin/env python3

"""The parts of MatterBot that do not need Mattermost.

Loading the command modules, running one, and cleaning up what it returns used
to live inside matterbot.py's MattermostManager, which logs in to Mattermost in
its constructor and reads a module-level `options` that only exists under
__main__. Nothing else could load a command module, and none of that logic could
be imported by the dependency-free test runner.

This module takes its inputs as arguments and imports the standard library only,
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
import sys
from pathlib import Path

log = logging.getLogger('MatterBot')


# --- Loading the command modules ---------------------------------------------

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
    """Yield (module name, files in its directory) for every command module."""
    for root, _dirs, files in os.walk(modulepath):
        for _ in fnmatch.filter(files, "command.py"):
            yield root.split('/')[-1].lower(), files


def discover_commands(commanddir, commands=None, only=None):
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
    """
    commands = {} if commands is None else commands
    modulepath, prefix = prepare_import_path(commanddir)
    cmdutils = _cmdutils()
    for module_name, files in _command_dirs(modulepath):
        if only is not None and module_name not in only:
            continue
        module = importlib.import_module(f"{prefix}.{module_name}.command")
        if module_name in commands:
            continue
        module.settings.BINDS = None
        module.settings.CHANS = None
        defaults = importlib.import_module(f"{prefix}.{module_name}.defaults")
        if hasattr(defaults, 'BINDS'):
            module.settings.BINDS = defaults.BINDS
        if hasattr(defaults, 'CHANS'):
            module.settings.CHANS = defaults.CHANS
        if 'settings.py' in files:
            overridesettings = importlib.import_module(f"{prefix}.{module_name}.settings")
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
        }
    return commands


def resolve_commands(commanddir, commands):
    """Second pass: attach each module's handler and help to its registry entry.

    Returns the names of the entries that were dropped because no loadable
    module stands behind them (removed, renamed, or skipped at load).
    """
    modulepath, prefix = prepare_import_path(commanddir)
    cmdutils = _cmdutils()
    for module_name, files in _command_dirs(modulepath):
        if module_name not in commands:
            continue
        module = importlib.import_module(f"{prefix}.{module_name}.command")
        defaults = importlib.import_module(f"{prefix}.{module_name}.defaults")
        HELP = {'DEFAULT': {'desc': 'No help available.'}}
        if hasattr(defaults, 'HELP'):
            HELP = defaults.HELP
        if 'settings.py' in files:
            overridesettings = importlib.import_module(f"{prefix}.{module_name}.settings")
            if hasattr(overridesettings, 'HELP'):
                HELP = overridesettings.HELP
        process = getattr(module, 'process', None)
        if not callable(process):
            log.error(f"Skipping command module {module_name}: process is missing or not callable")
            del commands[module_name]
            continue
        commands[module_name]['process'] = process
        commands[module_name]['help'] = HELP
        # Entries restored from the bindmap carry whatever the version that
        # saved them knew; what the code declares wins.
        commands[module_name].update(cmdutils.declared(process))
    return cmdutils.drop_unloaded(commands)


def load_commands(commanddir, commands=None, only=None):
    """Both passes in one call. Returns (registry, names of dropped entries)."""
    commands = discover_commands(commanddir, commands, only)
    stale = resolve_commands(commanddir, commands)
    return commands, stale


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
        }
        for name, entry in commands.items()
    }


# --- Running a command module ------------------------------------------------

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

    def __init__(self, workers=8, timeout=30):
        self.workers = workers
        self.timeout = timeout
        self.executor = self._new_executor()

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

    async def run(self, process, command, channame, username, params, files, conn):
        """Run a handler and return its result dict.

        No timeout here: the caller's asyncio.timeout bounds the wall-clock
        duration, and this await is the yield point that lets it fire.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self.executor, process, command, channame, username, params, files, conn)

    async def run_text(self, module, process, command, channame, username, params,
                       conn=None, origin='ai'):
        """Run a handler for a caller that wants text. Never raises, never leaks.

        The text goes to a model, or to a client outside this process. An
        exception string can carry a key-bearing URL (#285), so it goes to the
        log and nowhere else. What IS returned still has to pass through
        sanitize_tool_output(): the success path is not covered by #286.
        """
        try:
            async with asyncio.timeout(self.timeout):
                result = await self.run(process, command, channame, username, params, [], conn)
        except asyncio.TimeoutError:
            self.recycle()
            log.warning(f"{origin}: module {module} timed out for user={username}")
            return f"The {module} lookup timed out."
        except Exception:
            log.exception(f"{origin}: module {module} raised")
            return f"The {module} lookup failed with an internal error."
        return result_text(result)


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
