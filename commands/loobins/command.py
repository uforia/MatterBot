#!/usr/bin/env python3

import collections
import json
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


def _code(value):
    """A value from the API in a code span; nothing for an empty one, as `` is no code span."""
    text = _cell(value).strip()
    return f"`{text}`" if text else ''


def process(command, channel, username, params, files, conn):
    messages = []
    try:
        if len(params):
            stripchars = ' `\n\r\'\"'
            regex = re.compile('[%s]' % stripchars)
            headers = {
                'Content-Type': settings.CONTENTTYPE,
            }
            query = params[0]
            if query == 'rebuildcache' or not Path(settings.CACHE).is_file():
                with requests.get(settings.APIURL['loobins']['url'], headers=headers, timeout=(10, 30)) as response:
                    json_response = response.json()
                    if len(json_response):
                        with open(settings.CACHE, mode='w') as f:
                            cache = json.dumps(json_response)
                            f.write(cache)
                            message = "LOOBINS cache rebuilt."
                            messages.append({'text': message})
            if Path(settings.CACHE).is_file() and len(query)>=4:
                with open(settings.CACHE,'r') as f:
                    loobins = json.load(f)
                results = []
                query = query.lower()
                for loobin in loobins:
                    found = False
                    if query in loobin['name'].lower() or \
                        query in loobin['full_description'].lower() or \
                        query in ' '.join(loobin['paths']):
                        found = True
                    if found:
                        name = loobin['name'].replace('\n','. ').replace('|','-').replace('\\','')
                        description = loobin['short_description'].replace('\n','. ').replace('|','-').replace('\\','')
                        timestamp = loobin['created']
                        slug = name.lower().replace(' ','_').replace('(','_').replace(')','_')
                        # A link only to a page name; else the row has none.
                        url = "https://loobins.io/binaries/%s" % (slug,) if re.fullmatch(r'[\w.+-]+', slug) else ''
                        results.append(collections.OrderedDict({
                            'Name': name,
                            'Description': description,
                            'Updated': timestamp,
                            'Details': url,
                        }))
                if len(results):
                    message =  '**LOOBINS** search results for: `%s`\n' % (query,)
                    message += '\n| **Name** | **Description** | **Updated** | **Details** |'
                    message += '\n| :- | :- | -: | :- |'
                    for result in results:
                        link = f"[Link]({result['Details']})" if result['Details'] else '-'
                        message += f"\n| {_code(result['Name'])} | {_code(result['Description'])} | {_code(result['Updated'])} | {link} |"
                    message += '\n\n'
                    messages.append({'text': message})
    except Exception:
        log.exception("loobins module error")
        messages.append({'text': 'The LOOBINS lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
