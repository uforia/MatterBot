#!/usr/bin/env python3

from commands import cmdutils
import datetime
import random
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


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # Methods to query the current API account info (credits etc.)
    messages = []
    querytypes = ['domain','host','subdomains']
    stripchars = '`\\[\\]\n\r\'\"'
    regex = re.compile('[%s]' % stripchars)
    try:
        if len(params)>0:
            message = ''
            query = regex.sub('',params[0].lower())
            endpoints = None
            if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$", query):
                endpoints = ['host/']
            elif re.search(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))", query):
                endpoints = ['host/']
            elif re.search(r"^(((?!\-))(xn\-\-)?[a-z0-9\-_]{0,61}[a-z0-9]{1,1}\.)*(xn\-\-)?([a-z0-9\-]{1,61}|[a-z0-9\-]{1,30})\.[a-z]{2,}$", query):
                endpoints = ['domain/', 'api/subdomains/']
            elif 'http' in query:
                query = query.split('://')[1].split('/')[0]
                endpoints = ['domain/', 'api/subdomains/']
            keys = settings.APIURL['leakix']['key']
            keys = [keys] if isinstance(keys, str) else list(keys or [])
            keys = [key for key in keys if key and not str(key).startswith('<')]
            if endpoints and not keys:
                messages.append({'text': 'LeakIX is not configured. Set `key` in `settings.py` (https://leakix.net/).'})
                endpoints = None
            if endpoints:
                headers = {
                    'accept': settings.CONTENTTYPE,
                    'api-key': '%s' % random.choice(keys),
                }
                for endpoint in endpoints:
                    query = urllib.parse.quote_plus(query.encode())
                    APIENDPOINT = settings.APIURL['leakix']['url']+endpoint+query
                    with requests.get(APIENDPOINT,headers=headers, timeout=(10, 30), allow_redirects=False) as response:
                        if response.status_code in (204, 404):
                            continue    # nothing known
                        refusal = _refusal('LeakIX', response)
                        if refusal:
                            # The other lookup would be refused the same way.
                            messages.append({'text': refusal})
                            break
                        json_response = response.json()
                        querytype = endpoint.strip('/')
                        if json_response:
                            if 'subdomains' in APIENDPOINT:
                                count = 0
                                if isinstance(json_response, list):
                                    count = 0
                                    fieldnames = {
                                        'subdomain': 'Subdomain',
                                        'distinct_ips': 'Unique IPs',
                                        'last_seen': 'Last Seen',
                                    }
                                    title = True
                                    if title:
                                        message = '| **LeakIX `%s` lookup** |' % (query,)
                                        for fieldname in fieldnames:
                                            message += ' **%s** |' % (fieldnames[fieldname])
                                        message += '\n'
                                        message += '| -: |'
                                        message += ':- |'*(len(fieldnames))
                                        title = False
                                    for subdomain in json_response:
                                        if not isinstance(subdomain, dict):
                                            continue
                                        count += 1
                                        if count>10:
                                            message += '\n\nOnly showing first 10 records - check JSON for complete output.'
                                            messages.append({'text': message, 'uploads': [
                                                {'filename': 'LeakIX-'+querytype+'-'+datetime.datetime.now().strftime('%Y%m%d')+'.json', 'bytes': response.content}
                                            ]})
                                            break
                                        else:
                                            message += '\n| **Result** `%s` | ' % (count,)
                                            for fieldname in fieldnames:
                                                value = subdomain.get(fieldname, '-')
                                                message += '`%s` |' % (_cell(value),)
                                if count>0 and count<=10:
                                    message += '\n\n'
                                    messages.append({'text': message})
                            if not isinstance(json_response, dict):
                                continue
                            if 'Services' in json_response:
                                if json_response['Services']:
                                    fieldnames = {
                                        'host': 'Hostname',
                                        'ip': 'IP',
                                        'reverse': 'Reverse',
                                        'protocol': 'Protocol',
                                        'port': 'Port',
                                        'leak': 'Vulnerable',
                                        'summary': 'Content',
                                    }
                                    count = 0
                                    title = True
                                    for service in json_response['Services']:
                                        if 'leak' in service:
                                            if len(service['leak']['severity'])>0:
                                                count += 1
                                                if title:
                                                    message = '| **LeakIX `%s` lookup** |' % (query,)
                                                    for fieldname in fieldnames:
                                                        message += ' **%s** |' % (fieldnames[fieldname])
                                                    message += '\n'
                                                    message += '| -: |'
                                                    message += ':- |'*(len(fieldnames))
                                                    title = False
                                                message += '\n| **Result** `%s` | ' % (count,)
                                                for fieldname in fieldnames:
                                                    value = service[fieldname]
                                                    if len(service[fieldname])>0:
                                                        if fieldname == 'leak':
                                                            value = service['leak']['severity'].title()
                                                        if fieldname == 'protocol':
                                                            value = value.upper()
                                                            if 'ssl' in service:
                                                                if 'enabled' in service['ssl']:
                                                                    if service['ssl']['enabled']:
                                                                        value += ' (SSL/TLS)'
                                                        if fieldname == 'summary':
                                                            value = regex.sub(' ',value)
                                                            if len(value)>60:
                                                                value = value[:60] + ' [...]'
                                                        if not len(value)>0:
                                                            value = '-'
                                                        message += '`%s` |' % (_cell(value),)
                                        message += '\n'
                                        if count>=10:
                                            message += '\n\nOnly showing first 10 records - check JSON for complete output.'
                                            messages.append({'text': message, 'uploads': [
                                                {'filename': 'LeakIX-'+querytype+'-'+datetime.datetime.now().strftime('%Y%m%d')+'.json', 'bytes': response.content}
                                            ]})
                                            break
                                    if count>0 and count<=10:
                                        message += '\n\n'
                                        messages.append({'text': message})
                            if 'Leaks' in json_response:
                                if json_response['Leaks']:
                                    fieldnames = {
                                        'host': 'Hostname',
                                        'ip': 'IP',
                                        'reverse': 'Reverse',
                                        'protocol': 'Protocol',
                                        'port': 'Port',
                                        'leak': 'Vulnerable',
                                        'summary': 'Content',
                                    }
                                    count = 0
                                    title = True
                                    for leak in json_response['Leaks']:
                                        count += 1
                                        if title:
                                            message = '| **LeakIX `%s` lookup** |' % (query,)
                                            for fieldname in fieldnames:
                                                message += ' **%s** |' % (fieldnames[fieldname])
                                            message += '\n'
                                            message += '| -: |'
                                            message += ':- |'*(len(fieldnames))
                                            title = False
                                        for event in leak['events']:
                                            line = ''
                                            for fieldname in fieldnames:
                                                if len(event[fieldname])>0:
                                                    value = event[fieldname]
                                                    if fieldname == 'leak':
                                                        value = event['leak']['severity'].title()
                                                        if not len(value):
                                                            value = '-'
                                                    if fieldname == 'protocol':
                                                        value = value.upper()
                                                        if 'ssl' in event:
                                                            if 'enabled' in event['ssl']:
                                                                if event['ssl']['enabled']:
                                                                    value += ' (SSL/TLS)'
                                                    if fieldname == 'summary':
                                                        value = regex.sub(' ',value)
                                                        if len(value)>60:
                                                            value = value[:60] + ' [...]'
                                                else:
                                                    value = '-'
                                                line += '`%s` |' % (_cell(value),)
                                            if line not in message:
                                                message += '\n| **Result** `'+str(count)+'` | '+line
                                        if count>=settings.LEAKLIMIT:
                                            message += '\n\nOnly showing first '+str(settings.LEAKLIMIT)+' records - check JSON for complete output.'
                                            messages.append({'text': message, 'uploads': [
                                                {'filename': 'LeakIX-'+querytype+'-'+datetime.datetime.now().strftime('%Y%m%d')+'.json', 'bytes': response.content}
                                            ]})
                                            break
                                    if count>0 and count<settings.LEAKLIMIT:
                                        message += '\n\n'
                                        messages.append({'text': message})
    except Exception:
        log.exception("leakix module error")
        messages.append({'text': 'The LeakIX lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
