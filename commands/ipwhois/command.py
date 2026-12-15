#!/usr/bin/env python3

import logging
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
from commands import cmdutils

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

# IPv4 only: the module validates with a v4 regex and does not handle IPv6.

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

@cmdutils.handles(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = params[0].replace('[.]','.')
        try:
            data = None
            if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$", params):
                data = params.split(':')[0]
            if data:
                with requests.get(settings.APIURL['ipwhois']['url'] + data, timeout=(10, 30)) as response:
                    json_response = response.json()
                    message = 'IPWHOIS lookup for `%s`' % (data,)
                    if 'success' in json_response:
                        if json_response['success'] is not True:
                            return {'messages': [
                                {'text': 'IPWHOIS errored out while searching for `%s`' % (params,)}
                            ]}
                        if 'connection' in json_response:
                            if 'isp' in json_response['connection']:
                                message += ' | ISP: `' + _cell(json_response['connection']['isp']) + '`'
                            if 'asn' in json_response['connection']:
                                asn = json_response['connection']['asn']
                                if asn != 0:
                                    message += ', ASN `' + _cell(asn) + '`'
                        if 'city' in json_response:
                            message += ' | Geo: `' + _cell(json_response['city']) + '`'
                        if 'country' in json_response:
                            message += ', `' + _cell(json_response['country']) + '`'
                        if 'flag' in json_response:
                            # Only a flag: two regional indicator symbols, nothing else.
                            if re.fullmatch('[\U0001F1E6-\U0001F1FF]{2}', str(json_response['flag'].get('emoji', ''))):
                                message += ' ' + json_response['flag']['emoji']
                        if 'continent' in json_response:
                                message += ', `' + _cell(json_response['continent']) + '`'
                        return {'messages': [
                            {'text': message.strip()},
                        ]}
        except Exception:
            # Exceptions have no .message in Python 3: this used to raise again. Their
            # text stays in the log, as in the other modules.
            log.exception("ipwhois module error")
            return {'messages': [
                {'text': 'The IPWHOIS lookup failed; see the bot log for details.'},
            ]}
