#!/usr/bin/env python3

"""What a bot admin does with the command modules as a set.

Two things. Binding a group of modules to a channel in one go (`!bind free`,
`!unbind paid`), with the groups the MCP keys already have. And the overview
of what is not ready to use (`!map status`): a setting that still holds the
placeholder from defaults.py, a module bound to a channel the bot is not in.

Standard library only. matterbot.py cannot be imported by the CI runner, so the
logic lives here and matterbot.py hands it what only Mattermost knows.
"""

import re
from collections import namedtuple

import matterbot_keys

# The groups a key can hold are the groups a channel can be given: `all`, and
# `paid` or `free` for what the operator did or did not list in MCP.paid_modules.
GROUPS = matterbot_keys.GROUPS
ALIASES = {'*': 'all'}

ADMIN_HINT = ('*Bot admins: `!bind` and `!unbind` take module names or a group (`all`, `free`, `paid`). '
              '`!map status`, in a direct message to me, shows which modules are not ready to use.*')


# --- Groups: `!bind free`, `!unbind paid shodan` --------------------------------

def select(names, commands, paid=()):
    """What a list of module names and groups stands for.

    Returns (modules, unknown, empty): the loaded modules that were meant,
    sorted; the words that are neither a module nor a group; and the groups
    that hold no module right now. As on a key, a group's word always means
    the group.
    """
    paid = set(paid or ())
    modules, unknown, empty = set(), [], []
    for name in names:
        word = str(name).lower()
        word = ALIASES.get(word, word)
        if word in GROUPS:
            members = [module for module in commands if matterbot_keys.allows({word}, module, paid)]
            modules.update(members)
            if not members and word not in empty:
                empty.append(word)
        elif word in commands:
            modules.add(word)
        elif word not in unknown:
            unknown.append(word)
    return sorted(modules), unknown, empty


def rebind(commands, channel, names, enable, paid=()):
    """Bind the named modules and groups to a channel, or unbind them.

    Changes the `chans` of the entries in `commands`. Returns what happened:
    {'changed': [...], 'unchanged': [...], 'unknown': [...], 'empty': [...]}.
    """
    modules, unknown, empty = select(names, commands, paid)
    changed, unchanged = [], []
    for module in modules:
        chans = commands[module].setdefault('chans', [])
        if enable == (channel in chans):
            unchanged.append(module)
            continue
        if enable:
            chans.append(channel)
        else:
            chans.remove(channel)
        changed.append(module)
    return {'changed': changed, 'unchanged': unchanged, 'unknown': unknown, 'empty': empty}


def _names(words):
    return '`' + '`, `'.join(_plain(word) for word in words) + '`' + (f' ({len(words)})' if len(words) > 3 else '')


def _error_cell(text):
    """An error message, on one line and safe inside `code` in a table."""
    return ' '.join(str(text).split()).replace('`', "'").replace('|', '/')[:200] or '?'


def _plain(word):
    """A word that came from a person or a settings file, safe inside `code` in a table."""
    return re.sub(r'[`|\s]', '', str(word))[:80] or '?'


def rebind_text(outcome, enable, channel):
    """The answer to a `!bind` or `!unbind`, as one message. `channel` is its display name."""
    channel = _plain(channel)
    lines = []
    if outcome['changed']:
        lines.append((f'Now available in the `{channel}` channel: ' if enable
                      else f'Removed from the `{channel}` channel: ') + _names(outcome['changed']) + '.')
    if outcome['unchanged']:
        lines.append(('Already available there: ' if enable else 'Was not available there: ')
                     + _names(outcome['unchanged']) + '.')
    for group in outcome['empty']:
        lines.append(f'The group `{group}` holds no module'
                     + (': nothing is listed in `MCP.paid_modules` in the configuration.'
                        if group == 'paid' else '.'))
    if outcome['unknown']:
        lines.append(f"Not loaded: {_names(outcome['unknown'])}. `!map` lists the modules; "
                     "the groups are `all`, `free` and `paid`.")
    return '\n'.join(lines) or 'Name the modules or a group: `all`, `free` or `paid`.'


# --- Status: `!map status` -------------------------------------------------------

# `'<your-api-key-here>'`, or a value with such a part in it:
# `'https://<your-docspell-hostname>/api/v1'`. Not an HTML tag or comment.
_PLACEHOLDER_RE = re.compile(r'<(?![!/])[^<>\n]+>')
# Settings that hold a credential: with no value, the module runs without one.
_CREDENTIALS = frozenset({'key', 'apikey', 'api_key', 'token', 'secret', 'password', 'passwd'})
# Not configuration: the help text is full of `<ip address>`.
_NOT_SETTINGS = frozenset({'HELP', 'BINDS', 'CHANS'})
_MAX_DEPTH = 6


def _is_placeholder(value):
    return bool(_PLACEHOLDER_RE.fullmatch(value.strip())) or '<your' in value.lower()


def _leaves(value, path, depth=0):
    """(path, value) for every string, None and empty list in a setting. A list
    does not add to the path: `key: [a, b]` is one setting."""
    if value is None or isinstance(value, str):
        yield path, value
    elif depth >= _MAX_DEPTH:
        return
    elif isinstance(value, dict):
        for name, item in value.items():
            yield from _leaves(item, path + (str(name),), depth + 1)
    elif isinstance(value, (list, tuple)):
        if not value:
            yield path, None
        for item in value:
            yield from _leaves(item, path, depth + 1)


def unset_settings(settings):
    """The settings of one module that hold no value of the operator's yet.

    `settings` is what the module runs with: {name: value}, its defaults.py
    overridden by its settings.py. Returns (placeholders, empty) as lists of
    names such as `APIURL.shodan.key`: those still at the `<...>` placeholder,
    and the credentials that are None or ''. Names only, never a value.
    """
    placeholders, empty = [], []
    for name, value in (settings or {}).items():
        if name.startswith('_') or name in _NOT_SETTINGS:
            continue
        for path, leaf in _leaves(value, (name,)):
            label = '.'.join(path)
            if leaf and _is_placeholder(leaf):
                if label not in placeholders:
                    placeholders.append(label)
            elif not leaf and path[-1].lower() in _CREDENTIALS and label not in empty:
                empty.append(label)
    # A list of keys with a placeholder left in it is not an empty setting.
    return placeholders, [label for label in empty if label not in placeholders]


class Status(namedtuple('Status', 'module group placeholders empty channels missing')):
    """How one module stands. `missing` is the channels it is bound to that the
    bot is not in; `channels` is all of them."""
    __slots__ = ()

    @property
    def reachable(self):
        return any(channel == 'any' or channel not in self.missing for channel in self.channels)

    @property
    def attention(self):
        return bool(self.placeholders or self.missing or not self.reachable)


def module_status(commands, settings_of, joined=None, paid=()):
    """A Status for every loaded module, by name.

    `settings_of(module)` gives the settings it runs with, or None. `joined` is
    the names of the channels the bot is in, or None if that could not be
    asked: then no channel is called missing.
    """
    paid = set(paid or ())
    rows = []
    for module in sorted(commands):
        channels = list(commands[module].get('chans') or [])
        missing = [] if joined is None else [c for c in channels if c != 'any' and c not in joined]
        placeholders, empty = unset_settings(settings_of(module))
        rows.append(Status(module, 'paid' if module in paid else 'free', placeholders, empty, channels, missing))
    return rows


def _settings_cell(row):
    parts = []
    if row.placeholders:
        parts.append('to fill in: ' + ', '.join(f'`{_plain(name)}`' for name in row.placeholders))
    if row.empty:
        parts.append('no value: ' + ', '.join(f'`{_plain(name)}`' for name in row.empty))
    return '; '.join(parts) or 'ready'


def _channels_cell(row):
    if not row.channels:
        return 'none'
    return ', '.join(f'`{_plain(channel)}`' + (' (I am not in it)' if channel in row.missing else '')
                     for channel in row.channels)


def _where(row):
    return 'bound to ' + _channels_cell(row) if row.channels else 'bound to no channel'


def status_result(rows, names=(), failed=None):
    """The overview as a structured result: the channel shows it as a card.

    With no `names`: the modules that need attention. With names or groups
    (`all`, `shodan free`): those modules, whatever their state. `failed` is
    {module: why} for the modules that could not be imported
    (matterbot_core.load_commands()): always attention, shown when no names or
    `all` are given, or when they are named.
    """
    failed = dict(failed or {})
    head = []
    if names:
        modules, unknown, _empty = select(names, {row.module: None for row in rows},
                                          [row.module for row in rows if row.group == 'paid'])
        shown = [row for row in rows if row.module in modules]
        everything = any(ALIASES.get(str(name).lower(), str(name).lower()) == 'all' for name in names)
        broken = sorted(failed) if everything else [name for name in unknown if name in failed]
        unknown = [name for name in unknown if name not in failed]
        if unknown:
            head.append(f"Not loaded: {_names(unknown)}.")
        head.append('Every module.' if everything else 'The modules you named.')
    else:
        shown = [row for row in rows if row.attention]
        broken = sorted(failed)
        head.append('The modules that need attention.' if shown or broken else 'Nothing needs attention.')
    placeholders = sum(1 for row in rows if row.placeholders)
    unreachable = sum(1 for row in rows if not row.reachable)
    counts = [('Loaded', len(rows))]
    if failed:
        counts.append(('Could not be imported', len(failed)))
    counts += [('With a setting to fill in', placeholders), ('Usable in no channel', unreachable)]
    responses = [{
        'preamble': ' '.join(head),
        'records': [{'fields': [{'name': name, 'value': str(count)} for name, count in counts]}],
        'render': 'kv',
        'tone': 'warning' if failed or placeholders or unreachable else 'good',
    }]
    if broken:
        responses.append({
            'paragraph': f'Could not be imported ({len(broken)})',
            'preamble': 'A package they need is missing, or their code has an error. The bot log has the file.',
            # The error is shown as data: in a code span it cannot leave, cut to one line.
            'records': [{'fields': [{'name': _plain(name), 'value': _error_cell(failed[name])} for name in broken]}],
            'render': 'kv',
            'tone': 'danger',
        })
    if shown:
        responses.append({
            'paragraph': (f'Modules ({len(shown)})' if names else f'Needs attention ({len(shown)})'),
            'records': [{'fields': [{'name': _plain(row.module), 'stixtype': 'x-mb:markdown',
                                     'value': f'{row.group} · {_settings_cell(row)} · {_where(row)}'}
                                    for row in shown]}],
            'render': 'kv',
            **({} if names else {'tone': 'warning'}),
        })
    if not names:
        keyless = [row.module for row in rows if row.empty and not row.attention]
        if keyless:
            responses.append({
                'paragraph': f'Running without a key ({len(keyless)})',
                'preamble': 'Not every module needs one: ' + ', '.join(f'`{_plain(m)}`' for m in keyless) + '.',
            })
    responses.append({'raw_markdown': 'Settings go in `commands/<module>/settings.py`, followed by a restart. '
                                      'Channels are set with `!bind` and `!unbind`. `!map status all` lists every '
                                      'module, `!map status <module|group> ...` the ones you name.'})
    return {'source': 'Module status', 'responses': responses}
