#!/usr/bin/env python3

from commands import cmdutils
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

@cmdutils.ai_accepts(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # Methods to query the current API account info (credits etc.)
    stripchars = '`\n\r\'\"'
    regex = re.compile('[%s]' % stripchars)
    messages = []
    headers = {
        'User-Agent': 'MatterBot integration for BotScout v1.0',
    }
    if len(params):
        query = regex.sub('',params[0])
        try:
            url = settings.APIURL['botscout']['url']+f"{query}"
            if settings.APIURL['botscout']['key']:
                url += f"&key={settings.APIURL['botscout']['key']}"
            with requests.get(url, headers=headers, timeout=(10, 30)) as response:
                if response.status_code in (200,):
                    message = f"| BotScout results | `{query}` |\n"
                    message += "| :- | -: |\n"
                    responsefields = response.content.split(b'|')
                    verdict = responsefields[0].decode('utf-8').lower()
                    message += "| **Verdict** "
                    message += "| `Bot / Malicious` :red_circle: |\n" if verdict == 'y' else "| `Safe / Unknown` :large_green_circle: |\n"
                    results = responsefields[2:]
                    count = 0
                    fieldmap = {
                        'ip': 'IP Address',
                        'mail': 'E-mail Address',
                        'name': 'Name / Text',
                    }
                    while count<len(results):
                        type = results[count+1].decode('utf-8').lower()
                        if type in fieldmap:
                            type = fieldmap[type]
                        hits = results[count].decode('utf-8')
                        message += f"| **Seen As** | `{type}` |\n"
                        message += f"| **Detected** | `{hits}` times |\n"
                        count += 2
                    message += "\n\n"
                    messages.append({'text': message})
                else:
                    messages.append({'text': 'An error occurred querying the BotScout API:\nError: `%s`' % (response.content,)})
        except Exception:
            # Never interpolate str(e) into a channel message: for this module the
            # API key is in the request URL, and an HTTP error's string carries that
            # URL, so str(e) leaks the key into the channel. The traceback is logged
            # server-side above; the channel gets a flat, credential-free line.
            log.exception("botscout module error")
            messages.append({'text': 'The BotScout lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}
