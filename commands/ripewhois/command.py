#!/usr/bin/env python3

import re
import logging
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
from commands import cmdutils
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
log = logging.getLogger('MatterBot')


def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


@cmdutils.handles(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = params[0].replace('[', '').replace(']', '').replace('hxxp','http')
        headers = {
            'Content-Type': settings.CONTENTTYPE,
        }
        try:
            data = None
            if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$", params):
                data = params.split(':')[0]
            if data:
                with requests.get(settings.APIURL['ripewhois']['url'] + data, timeout=(10, 30)) as response:
                    json_response = response.json()
                    message = 'RIPE WHOIS lookup for `%s`' % (params,)
                    if 'status' in json_response:
                        if json_response['status'] == 'error':
                            return {'messages': [
                                {'text': 'RIPE WHOIS errored out while searching for `%s`' % (params,)}
                            ]}
                    if 'data' in json_response:
                        data = json_response['data']
                        orgs = set()
                        ranges = set()
                        countries = set()
                        for subtree in ['records', 'irr_records']:
                            if subtree in data:
                                records = data[subtree]
                                for record in records:
                                    for entry in record:
                                        key = entry['key']
                                        values = entry['value']
                                        if key == 'inetnum' or key == 'NetRange':
                                            values = values.split(', ')
                                            for value in values:
                                                ranges.add(value)
                                        if key == 'descr' or key == 'OrgName' or key == 'netname':
                                            values = values.split(', ')
                                            for value in values:
                                                orgs.add(value)
                                        if key == 'country':
                                            values = values.split(', ')
                                            for value in values:
                                                # A flag only for a two-letter country code.
                                                flag = ' :flag-' + value.lower() + ':' if re.fullmatch('[A-Za-z]{2}', value) else ''
                                                countries.add('`' + _cell(value) + '`' + flag)
                        orgs = orgs if len(orgs) > 0 else ["Unknown"]
                        ranges = ranges if len(ranges) > 0 else ["Unknown"]
                        countries = countries if len(countries) > 0 else ["`Unknown`"]
                        message += ' | Orgs: `' + '`, `'.join(_cell(org) for org in sorted(orgs)) + '`'
                        message += ' | CIDR: `' + '`, `'.join(_cell(cidr) for cidr in sorted(ranges)) + '`'
                        message += ' | Geo: ' + ', '.join(sorted(countries))
                        return {'messages': [
                            {'text': message.strip()}
                        ]}
        except Exception:
            log.exception("ripewhois module error")
            return {'messages': [
                {'text': 'The RIPE WHOIS lookup failed; see the bot log for details.'}
            ]}
