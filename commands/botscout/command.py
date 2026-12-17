#!/usr/bin/env python3
"""What the reply shows.

One record: the verdict, and how often BotScout saw the value as each kind in a
group; `tone` danger for a listed one.
"""

from commands import cmdutils
import ipaddress
import re
import requests
import urllib.parse

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

log = logging.getLogger('MatterBot')
_pkg = __package__ or Path(__file__).parent.name
def _load(module_name):
    try:
        return import_module(f".{module_name}", package=_pkg)
    except ModuleNotFoundError:
        try:
            return import_module(module_name)
        except ModuleNotFoundError:
            return None
_defaults = _load("defaults")
_settings = _load("settings")
_settings_dict = {
    k: v
    for mod in (_defaults, _settings)
    if mod
    for k, v in vars(mod).items()
    if not k.startswith("__")
}
settings = SimpleNamespace(**_settings_dict)
### Loader end, actual module functionality starts here

FIELDS = {
    'ip': 'IP Address',
    'mail': 'E-mail Address',
    'name': 'Name / Text',
}


def _read(body):
    """BotScout's answer as (verdict, [(kind, hits)]).

    The verdict is 'y', 'n', or None when the answer is not one: an empty body,
    or a message, which starts with "!". The three shapes BotScout answers in:

        Y|ALL|8|IP                      all=    count, then what it was seen as
        Y|IP|8                          ip=, mail=, name=
        Y|MULTI|IP|1|MAIL|948|NAME|0    multi
    """
    fields = [field.strip() for field in body.split('|')]
    verdict = fields[0].lower()
    if verdict not in ('y', 'n'):
        return None, []
    kind, rest = (fields[1].lower() if len(fields) > 1 else ''), fields[2:]
    if kind == 'all':
        pairs = [(rest[i + 1], rest[i]) for i in range(0, len(rest) - 1, 2)]
    elif kind == 'multi':
        pairs = [(rest[i], rest[i + 1]) for i in range(0, len(rest) - 1, 2)]
    else:
        pairs = [(kind, rest[0])] if rest else []
    return verdict, [(FIELDS.get(seen.lower(), seen), hits) for seen, hits in pairs]


def _specific(query):
    """The parameter that asks BotScout about this one kind of value."""
    if '@' in query:
        return 'mail'
    try:
        ipaddress.ip_address(query)
        return 'ip'
    except ValueError:
        return 'name'


def _ask(url, query, headers):
    key = settings.APIURL['botscout']['key']
    address = url + urllib.parse.quote(query, safe='@') + (f"&key={urllib.parse.quote(str(key))}" if key else '')
    with requests.get(address, headers=headers, timeout=(10, 30)) as response:
        return response.status_code, response.content.decode('utf-8', 'replace').strip()


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _card(query, verdict, seen):
    fields = [{'name': 'Verdict', 'value': 'Listed as a bot' if verdict == 'y' else 'Not listed'}]
    # How often BotScout saw the value, as each kind of value it was seen as. A field's name is
    # Markdown, so only a kind this module names is one; any other kind is data.
    fields += [{'name': kind, 'value': str(hits), 'group': 'Times Seen'} if kind in FIELDS.values()
               else {'name': 'Other', 'value': f"{kind}: {hits}", 'group': 'Times Seen'} for kind, hits in seen]
    section = {'preamble': f"BotScout for `{_cell(query)}`:", 'records': [{'fields': fields}]}
    if verdict == 'y':
        section['tone'] = 'danger'
    return {'source': 'BotScout', 'responses': [section]}


@cmdutils.ai_accepts(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    regex = re.compile('[`\n\r\'"]')
    headers = {
        'User-Agent': 'MatterBot integration for BotScout v1.0',
    }
    query = regex.sub('', str(params[0])).strip() if params else ''
    if not query:
        return _reply('Give `@botscout` an IP address, an e-mail address or a name.')
    try:
        url = settings.APIURL['botscout']['url']
        status, body = _ask(url, query, headers)
        if status == 200 and not body and url.endswith('all='):
            # `all=` answers some values with an empty body that the parameter for
            # their own kind does answer (seen for an e-mail address), so ask that.
            status, body = _ask(url[:-len('all=')] + _specific(query) + '=', query, headers)
        if status != 200:
            return _reply(f"BotScout did not answer the lookup (HTTP {status}).")
        verdict, seen = _read(body)
        if verdict is None:
            # Neither Y nor N is not "safe": say what came back and give no verdict.
            reason = f"it said: `{_cell(body[:200])}`" if body else 'its answer was empty'
            return _reply(f"BotScout gave no verdict for `{_cell(query)}`: {reason}.")
        return _card(query, verdict, seen)
    except Exception:
        # Never interpolate str(e) into a channel message: for this module the
        # API key is in the request URL, and an HTTP error's string carries that
        # URL, so str(e) leaks the key into the channel. The traceback is logged
        # server-side; the channel gets a flat, credential-free line.
        log.exception("botscout module error")
        return _reply('The BotScout lookup failed; see the bot log for details.')
