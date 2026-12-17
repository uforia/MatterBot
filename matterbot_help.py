"""What `!help` and `!map` answer, as a structured result, so the channel shows it as a card.

matterbot_structured renders it the way it renders a module's lookup: the
channel gets a card, or with `Matterbot.cards: False` the Markdown text. Built
here from plain values, so it is tested without a Mattermost connection:
matterbot.py hands in the modules a user may use where they asked, and the
commands that are no module (the AI analyst, `@seen`, `@mcp`).

The bot reads a post word by word, and with `Matterbot.recursion` on it reads
its own. So every command and bind here sits in a code span, and only first or
last in it: then its word carries a backtick and is no command. In
`!help @x sub`, `@x` would be a word of its own.
"""

import re

TITLE = 'MatterBot help'
# What Mattermost allows in a channel's name (its URL), not its display name.
CHANNEL_NAME = re.compile(r'[a-z0-9_-]+')
# The bind most lookup modules share. The overview names it once, with how many
# sources it reaches, instead of under every module.
EVERY_SOURCE = '@ioc'


def _span(command):
    return '`' + str(command).replace('`', '') + '`'


def _spans(commands):
    return ' '.join(_span(command) for command in commands)


def _markdown(name, value):
    return {'name': name, 'value': value, 'stixtype': 'x-mb:markdown'}


def overview(modules, help_cmd='!help', map_cmd='!map', ai=None, seen=None, mcp=None):
    """`!help` alone: what to type first, then every module here with its binds.

    modules is {module: [its binds]} for the modules this user may use where
    they asked. ai, seen and mcp are the commands that are no module, or None
    where they do not work for this user.
    """
    every = sorted(module for module, binds in modules.items() if EVERY_SOURCE in binds)
    start = []
    if every:
        # Up to: an indicator goes only to the modules that know its kind.
        name = f'Ask up to {len(every)} sources at once' if len(every) > 1 else 'Look up an indicator'
        start.append({'name': name, 'value': f'{EVERY_SOURCE} <indicator>'})
    if ai:
        start.append({'name': 'Ask the AI analyst', 'value': f'{ai} <question>'})
    if seen:
        start.append({'name': 'Looked up before?', 'value': f'{seen} <indicator>'})
    start.append({'name': 'How a command works', 'value': f'{help_cmd} <command>'})
    start.append({'name': 'What each module does', 'value': map_cmd})
    if mcp:
        start.append({'name': 'MCP keys', 'value': mcp})
    responses = [{
        'paragraph': 'Start here',
        'preamble': 'What you can use here.',
        'records': [{'fields': start}],
        'render': 'kv',
    }]
    listed = []
    for module in sorted(modules):
        # In the order the module gives them: its own name first, as a rule.
        binds = list(dict.fromkeys(modules[module]))
        # Under its module, @ioc would be on most of the rows. Unless it is all the module has.
        own = [bind for bind in binds if bind != EVERY_SOURCE] or binds
        if own:
            listed.append(_markdown(module, _spans(own)))
    if listed:
        responses.append({
            'paragraph': f"Modules here ({len(listed)})",
            'preamble': 'Other channels can have other modules.',
            'records': [{'fields': listed}],
            'render': 'kv',
        })
    else:
        responses.append({'paragraph': 'Modules here', 'preamble': 'No module is bound here.'})
    return {'source': TITLE, 'responses': responses}


def module_map(available, unbound=None, channel=None, admin_hint=None, help_cmd='!help'):
    """`!map`: every module here, with its binds and what it does.

    available is {module: {'binds': [...], 'help': HELP}} for the modules this
    user may use here; unbound, for a bot admin, the ones that are not bound
    here. channel is the channel's name, None in a direct message: as
    `~name`, Mattermost makes it a link to the channel, and it holds no space,
    so no word of it is a command.
    admin_hint is what a bot admin is told about `!bind`, None for anyone else.
    """
    if not channel:
        source = 'Modules in this direct message'
    elif CHANNEL_NAME.fullmatch(channel):
        source = f'Modules in ~{channel}'
    else:
        source = f'Modules in {_span(channel)}'
    first = {'paragraph': f'Available here ({len(available)})' if available else 'Available here',
             'preamble': f'{_span(help_cmd + " @command")} shows how one is used. '
                         'Other channels can have other modules.'}
    if available:
        first.update(records=[{'fields': _map_rows(available)}], render='kv')
    else:
        first['raw_markdown'] = 'No module is bound here.'
    responses = [first]
    if unbound:
        responses.append({'paragraph': f'Not bound here ({len(unbound)})',
                          'records': [{'fields': _map_rows(unbound)}], 'render': 'kv'})
    if admin_hint:
        responses.append({'raw_markdown': admin_hint})
    return {'source': source, 'responses': responses}


def _map_rows(modules):
    """A row a module: its name, then its binds and its description."""
    rows = []
    for module in sorted(modules):
        entry = (modules[module].get('help') or {}).get('DEFAULT') or {}
        parts = [_spans(dict.fromkeys(modules[module].get('binds') or ())), entry.get('desc') or '']
        rows.append(_markdown(module, ' · '.join(part for part in parts if part)))
    return rows


def command_help(params, modules, builtins=(), help_cmd='!help'):
    """`!help @command [subcommand]`: every module the command reaches, in one post.

    params are the words after `!help`, lower-cased. modules is {module:
    {'binds': [...], 'help': HELP}} for the modules this user may use here
    that have one of them as a bind. builtins is [(the word asked for, its
    Markdown help)] for the commands that are no module; that help is built and
    tested where the command lives. None when nothing matched: the bot then
    says nothing, as before.
    """
    asked = set()
    responses = []
    for command, text in builtins:
        if text:
            asked.add(command)
            responses.append({'raw_markdown': text})
    for module in sorted(modules):
        binds = list(modules[module].get('binds') or ())
        bind = next((word for word in params if word in binds), None)
        if bind is None:
            continue
        sections = _module_sections(module, bind, binds, modules[module].get('help') or {}, params, help_cmd)
        if sections:
            asked.add(bind)
            responses.extend(sections)
    if not responses:
        return None
    named = ', '.join(_span(word) for word in dict.fromkeys(params) if word in asked)
    return {'source': f'Help for {named}', 'responses': responses}


def _usage(bind, args, subcommand=None, binds=()):
    """How the command is typed: the bind asked for, the subcommand, the module's arguments.

    A module that starts its arguments with one of its own binds (`@grayhat
    <keyword>`) would show two binds in a row; the usage has its bind already.
    """
    words = str(args or '').split(maxsplit=1)
    if words and words[0].lower() in binds:
        args = words[1] if len(words) > 1 else ''
    return ' '.join(str(part) for part in (bind, subcommand, args) if part)


def _module_sections(module, bind, binds, help_, params, help_cmd):
    """A module's help as card sections: what it does, how to type it, its subcommands.

    `!help @greynoise riot` asks for a subcommand: then a section for each
    subcommand asked for, and nothing about the rest of the module.
    """
    subcommands = [name for name in help_ if name != 'DEFAULT']
    chosen = [name for name in subcommands if name in params]
    if chosen:
        return [_section(f'{module} {name}', (help_[name] or {}).get('desc'),
                         [{'name': 'Usage', 'value': _usage(bind, (help_[name] or {}).get('args'), name, binds)}])
                for name in chosen]
    entry = help_.get('DEFAULT')
    if not entry:
        return []
    fields = [{'name': 'Usage', 'value': _usage(bind, entry.get('args'), binds=binds)}]
    others = sorted(set(binds) - {bind})
    if others:
        fields.append(_markdown('Other binds', _spans(others)))
    sections = [_section(module, entry.get('desc'), fields)]
    if subcommands:
        lines = [f"- {_span(_usage(bind, (help_[name] or {}).get('args'), name, binds))}" for name in subcommands]
        # Not `!help @x sub` in one span: split into words, @x would be a command of its own.
        lines.append(f'\nAdd one to {_span(f"{help_cmd} {bind}")} to see what it does.')
        sections.append({'paragraph': f'{module} subcommands', 'raw_markdown': '\n'.join(lines)})
    return sections


def _section(title, text, fields):
    section = {'paragraph': title, 'records': [{'fields': fields}], 'render': 'kv'}
    if text:
        section['raw_markdown'] = text
    return section
