#!/usr/bin/env python3

from commands import cmdutils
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

def _refusal(name, response):
    """What to say when the API did not answer 200, or None when it did.

    The API's own message is passed on: it is what tells an operator what to do
    ("Your API key is incompatible with API v2. Please regenerate it ...").
    """
    status = response.status_code
    if status == 200:
        return None
    try:
        body = response.json()
    except Exception:
        body = None
    if isinstance(body, dict):
        body = body.get('message') or body.get('error')
    said = re.sub(r'[`\r\n|]', ' ', body).strip()[:200] if isinstance(body, str) else ''
    said = f": `{said}`" if said else '.'
    if status in (401, 403):
        return f"{name} refused the API key (HTTP {status}){said}"
    if status == 429:
        return f"{name} is rate-limiting this key (HTTP 429){said}"
    return f"{name} did not answer the lookup (HTTP {status}){said}"


def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # Methods to query the current API account info (credits etc.)
    messages = []
    querytypes = ['IPv4','IPv6','hostname','md5','sha1','sha256','url']
    stripchars = '`\\[\\]\n\r\'\"'
    regex = re.compile('[%s]' % stripchars)
    try:
        if len(params)>0:
            query = regex.sub('',params[0].lower())
            endpoints = None
            if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$", query):
                endpoints = {
                    'host': 'search/terms',
                }
                querytype = 'host'
            elif re.search(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))", query):
                endpoints = {
                    'host': 'search/terms',
                }
                querytype = 'host'
            elif re.search(r"^(((?!\-))(xn\-\-)?[a-z0-9\-_]{0,61}[a-z0-9]{1,1}\.)*(xn\-\-)?([a-z0-9\-]{1,61}|[a-z0-9\-]{1,30})\.[a-z]{2,}$", query):
                endpoints = {
                    'domain': 'search/terms',
                }
                querytype = 'domain'
            elif 'http' in query:
                endpoints = {
                    'url': 'search/terms',
                }
                querytype = 'http'
            elif re.search(r"^[A-Fa-f0-9]{32}$", query):
                endpoints = {
                    'hash': 'search/hash',
                    'similar_to': 'search/terms',
                    'context': 'search/terms',
                }
                querytype = 'hash'
            elif re.search(r"^[A-Fa-f0-9]{40}$", query):
                endpoints = {
                    'hash': 'search/hash',
                    'similar_to': 'search/terms',
                    'context': 'search/terms',
                }
                querytype = 'hash'
            elif re.search(r"^[A-Fa-f0-9]{64}$", query):
                endpoints = {
                    'hash': 'search/hash',
                    'similar_to': 'search/terms',
                    'context': 'search/terms',
                    'imphash': 'search/terms',
                    'authentihash': 'search/terms',
                }
                querytype = 'hash'
            elif re.search(r"((\d*):(\w*):(\w*)|(\d*):(\w*)\+(\w*):(\w*))", query):
                endpoints = {
                    'ssdeep': 'search/terms',
                }
                querytype = 'ssdeep'
            else:
                endpoints = {
                    'vx_family': 'search/terms',
                }
                querytype = 'family'
            key = settings.APIURL['hybridanalysis']['key']
            if not key or str(key).startswith('<'):
                messages.append({'text': 'Hybrid-Analysis is not configured. Set `key` in `settings.py` (https://www.hybrid-analysis.com/).'})
                endpoints = None
            if endpoints:
                headers = {
                    'User-Agent': 'VxApi CLI Connector',
                    'api-key': '%s' % settings.APIURL['hybridanalysis']['key'],
                }
                for endpoint in endpoints:
                    data = {endpoint:query}
                    APIENDPOINT = settings.APIURL['hybridanalysis']['url']+endpoints[endpoint]
                    with requests.post(APIENDPOINT, data=data, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
                        message = ''
                        refusal = _refusal('Hybrid-Analysis', response)
                        if refusal:
                            # Every search that follows would be refused the same way.
                            messages.append({'text': refusal})
                            break
                        json_response = response.json()
                        if len(json_response):
                            count = 0
                            # Deal with /search/hash output
                            if endpoints[endpoint] == 'search/hash' and isinstance(json_response, list):
                                for entry in json_response:
                                    count += 1
                                    message = '| Hybrid-Analysis `%s` Result %s | `%s` |' % (endpoint, count,query)
                                    message += '\n| -: | :- |'
                                    singlefields = {
                                        'submit_name': 'Filename',
                                        'verdict': 'Verdict',
                                        'analysis_start_time': 'Submitted at',
                                        'type': 'Filetype',
                                        'size': 'Filesize',
                                        'md5': 'MD5 hash',
                                        'sha1': 'SHA1 hash',
                                        'sha256': 'SHA256 hash',
                                        'ssdeep': 'SSDEEP hash',
                                        'imphash': 'Imphash',
                                        'authentihash': 'Authentihash',
                                        'vx_family': 'Malware family',
                                    }
                                    multifields = {
                                        'tags': 'Tags',
                                        'domains': 'Domains',
                                        'compromised_hosts': 'Compromised hosts',
                                        'hosts': 'Hosts',
                                        'extracted_files': 'Extracted files',
                                        'processes': 'Processes',
                                        'mitre_attcks': 'MITRE ATT&CK TTPs',
                                        'signatures': 'Signatures',
                                    }
                                    for singlefield in singlefields:
                                        if singlefield in entry:
                                            value = entry[singlefield]
                                            if value:
                                                message += '\n| %s | `%s` |' % (singlefields[singlefield], _cell(entry[singlefield]))
                                    for multifield in multifields:
                                        if multifield in entry:
                                            value = entry[multifield]
                                            if value:
                                                # Multifield is a string
                                                # Value is a list, possibly containing dictionaries
                                                values = set()
                                                for item in value:
                                                    if isinstance(item,str):
                                                        values.add(item)
                                                    if isinstance(item,dict):
                                                        for key in item.keys():
                                                            if key in multifields:
                                                                values.add(value[item][key])
                                                if len(values):
                                                    message += '\n| %s | `%s` |' % (multifield, '`, `'.join(_cell(v) for v in sorted(values, key=str)))
                                    message += '\n\n'
                                    messages.append({'text': message})
                            # Deal with /search/terms output
                            if endpoints[endpoint] == 'search/terms' and isinstance(json_response, dict):
                                if 'result' in json_response:
                                    for entry in json_response['result']:
                                        count += 1
                                        # Only display the first five results for now
                                        if count>3:
                                            messages.append({
                                                'text': 'More than 3 results ('+str(len(json_response['result']))+'), attaching complete JSON.',
                                                'uploads': [
                                                    {'filename': 'hybridanalysis-'+querytype+'-'+datetime.datetime.now().strftime('%Y%m%dT%H%M%S')+'.json', 'bytes': response.content}
                                                ]
                                                })
                                            break
                                        message = '| Hybrid-Analysis `%s` Result %s | `%s` |' % (endpoint, count,query)
                                        message += '\n| -: | :- |'
                                        singlefields = {
                                            'submit_name': 'Submitted Name',
                                            'verdict': 'Verdict',
                                            'analysis_start_time': 'Submitted at',
                                            'sha256': 'SHA256 hash',
                                            'vx_family': 'Malware family',
                                        }
                                        for singlefield in singlefields:
                                            if singlefield in entry:
                                                value = entry[singlefield]
                                                if value:
                                                    message += '\n| %s | `%s` |' % (singlefields[singlefield], _cell(entry[singlefield]))
                                        message += '\n\n'
                                        messages.append({'text': message})
    except Exception:
        log.exception("hybridanalysis module error")
        messages.append({'text': 'The Hybrid-Analysis lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
