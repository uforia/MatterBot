#!/usr/bin/env python3

import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging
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

# IP addresses are IPv4 only: the module validates them with a v4 regex, not IPv6.
@cmdutils.handles(cmdutils.IP, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        messages = []
        params = params[0].replace('[', '').replace(']', '').replace('hxxp','http')
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'Auth-Key': settings.APIURL['threatfox']['key'],
        }
        message = 'ThreatFox search for `%s`:\n' % (params,)
        try:
            data = None
            hash_algo = None
            if re.search(r"^[A-Fa-f0-9]{32}$", params):
                hash_algo = 'md5_hash'
            elif re.search(r"^[A-Fa-f0-9]{40}$", params):
                hash_algo = 'sha1_hash'
            elif re.search(r"^[A-Fa-f0-9]{64}$", params):
                hash_algo = 'sha256_hash'
            elif re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$", params):
                data = {
                    'query': 'search_ioc',
                    'search_term': params.split(':')[0],
                }
            if hash_algo:
                data = {
                    'query': 'search_hash',
                    'hash': params,
                }
            if data:
                with requests.post(settings.APIURL['threatfox']['url'], json=data, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
                    if response.status_code in (401,):
                        message = "Incorrect ThreatFox API key or not configured!"
                    else:
                        json_response = response.json()
                        if json_response['query_status'] == 'ok':
                            if 'data' in json_response:
                                data = json_response['data']
                                for sample in data:
                                    id = sample['id']
                                    ioc = sample['ioc']
                                    threat = sample['threat_type_desc']
                                    malware_printable = sample['malware_printable']
                                    message += '- Threat: `%s`: `%s`' % (malware_printable, threat)
                                    if 'tags' in sample:
                                        if sample['tags']:
                                            tags = sample['tags']
                                            tags = '`, `'.join(tags) if isinstance(tags,list) else '`' + tags + '`'
                                            message += ' | Tags: `' + tags + '`'
                                    threatfox_reference = 'https://threatfox.abuse.ch/ioc/%s' % (id,)
                                    message += ' | Reference: [ThreatFox ID %s](%s)' % (id, threatfox_reference)
                                    message += '\n'
                                if len(data)>0:
                                    messages.append({'text': message.strip()})
        except Exception:
            log.exception("threatfox module error")
            messages.append({'text': 'The ThreatFox lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}
