#!/usr/bin/env python3

from commands import cmdutils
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

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _code(value):
    """A value from the API in a code span; nothing for an empty one, as `` is no code span."""
    text = _cell(value).strip()
    return f"`{text}`" if text else ''


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        try:
            messages = []
            ip = params[0]
            if not re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$", ip) and \
               not re.search(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))", ip):
                return
            else:
                with requests.get(settings.APIURL['iplocation']['url']+urllib.parse.quote(ip, safe=':'), timeout=(10, 30)) as response:
                    data = response.json()
                    message = f'**IPLocation lookup for {ip}**\n\n'
                    fieldmap = {
                        'ip': 'IP Address',
                        'country_code2': 'Country',
                        'isp': 'ISP',
                    }
                    for field in fieldmap:
                        message += f'| {fieldmap[field]} '
                    message += '|\n'
                    for field in fieldmap:
                        if field in ('ip','country_code2'):
                            message += '| -: '
                        else:
                            message += '| :- '
                    message += '|\n'
                    for field in fieldmap:
                        value = data[field]
                        if field == 'country_code2' and re.fullmatch(r'[A-Za-z]{2}', str(value)):
                            message += f'| :flag-{value}: '
                        else:
                            message += f'| {_code(value)} '
                    message += '|\n'
                    message += '\n\n'
                    messages.append({'text': message})
        except Exception:
            log.exception("iplocation module error")
            messages.append({'text': 'The IPLocation lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}