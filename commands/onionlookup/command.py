#!/usr/bin/env python3

from commands import cmdutils
import collections
import datetime
import re
import requests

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

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


@cmdutils.handles(cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.ai_accepts(cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = params[0].replace('[', '').replace(']', '').replace('hxxp','http').replace('https://','').replace('http://','')
        stripchars = r'\[\]\n\r\'\"|'
        regex = re.compile('[%s]' % stripchars)
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'User-Agent': 'MatterBot integration for Onion-Lookup API v1.0',
        }
        try:
            messages = []
            if params.endswith('.onion'):
                with requests.get(settings.APIURL['onionlookup']['url']+f"{params}", headers=headers, timeout=(10, 30)) as response:
                    if response.status_code in (400,401,402,403,):
                        messages.append({'text': "Failed Onion-Lookup, check address validity or try again later ..."})
                    if response.status_code in (200,):
                        json_response = response.json()
                        if isinstance(json_response, list):
                            if 404 in json_response:
                                messages.append({'text': f"Onion domain `{params}` not found!"})
                        else:
                            fields = collections.OrderedDict({
                                'first_seen': 'First Seen',
                                'last_seen': 'Last Seen',
                                'languages': 'Languages',
                                'tags': 'Metadata',
                                'titles': 'Page Titles',
                            })
                            message = f"| Onion-Lookup Results | `{params}` |\n"
                            message += "| :- | :- |\n"
                            for field in fields:
                                if field in json_response:
                                    if field in ('tags',):
                                        tagcollection = collections.OrderedDict()
                                        for tagentry in json_response[field]:
                                            tagtype = str(tagentry).split(':')[0]
                                            # A tag without '=' used to raise, and lose the whole result.
                                            tag = regex.sub('',str(tagentry).split('=', 1)[-1].replace('"','').replace('-',' ').title())
                                            if tagtype not in tagcollection:
                                                tagcollection[tagtype] = []
                                            if tag not in tagcollection[tagtype]:
                                                tagcollection[tagtype].append(tag)
                                        for tagtype in tagcollection:
                                            message += f"| **Tag**: `{_cell(tagtype.title())}` | "
                                            message += "`"+"`, `".join(_cell(tag) for tag in tagcollection[tagtype])+"`"
                                            message += " |\n"
                                    else:
                                        if field in ('first_seen', 'last_seen'):
                                            try:
                                                datetime_object = datetime.datetime.strptime(json_response[field], "%Y-%m-%d")
                                                result = datetime_object.strftime("%B %d, %Y")
                                            except (TypeError, ValueError):
                                                # Not a date as expected: shown as the API sent it, in a code span.
                                                result = '`'+_cell(json_response[field])+'`'
                                        elif field in ('titles',):
                                            result = '`'+'`, `'.join(_cell(title) for title in json_response[field])+'`'
                                        elif field in ('languages',):
                                            # A flag for a two-letter language code; any other text in a code span.
                                            result = ' '.join([':flag-'+_+':' if re.fullmatch('[a-z]{2}', str(_)) else '`'+_cell(_)+'`'
                                                               for _ in json_response[field]]).replace('flag-en','flag-england')
                                        else:
                                            result = json_response[field]
                                        if len(result):
                                            message += f"| **{fields[field]}** "
                                            message += f"| {regex.sub('',result)} |\n"
                            message += "\n\n"
                            messages.append({'text': message.strip()})
        except Exception:
            log.exception("onionlookup module error")
            messages.append({'text': 'The onion lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}