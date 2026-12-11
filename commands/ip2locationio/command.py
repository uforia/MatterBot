#!/usr/bin/env python3

import collections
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

# The code goes into a :flag-xx: emoji outside any code span, so only two letters pass.
_COUNTRY_CODE_RE = re.compile(r'^[A-Za-z]{2}$')

def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

def _table(title, query, rows):
    if not rows:
        return ""
    return f"| {title} | `{query}` |\n| :- | -: |\n" + rows + "\n\n"

@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': [{'text': 'You must specify an IP address!'}]}
    query, querytype = cmdutils.classify(params[0])
    if querytype not in (cmdutils.IP, cmdutils.IPV6):
        return {'messages': [{'text': 'You must specify an IP address!'}]}
    headers = {
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for IP2Location.io v1.0',
    }
    # The key goes in a header rather than the URL, so it never ends up in a logged request URL.
    if settings.APIURL['ip2locationio'].get('key'):
        headers['Authorization'] = f"Bearer {settings.APIURL['ip2locationio']['key']}"
    try:
        apiurl = settings.APIURL['ip2locationio']['url']
        with requests.get(apiurl, params={'ip': query}, headers=headers, timeout=(10, 30)) as response:
            try:
                json_response = response.json()
            except ValueError:
                json_response = {}
            if response.status_code != 200 or 'error' in json_response:
                if response.status_code == 429:
                    text = 'IP2Location.io lookup limit reached; set an API key or try again later ...'
                else:
                    text = 'Failed IP2Location.io lookup, check address validity or try again later ...'
                messages.append({'text': text})
                return {'messages': messages}
        message = f"**IP2Location.io for:** `{query}`\n\n"

        rows = ""
        country_code = str(json_response.get('country_code') or '')
        if country_code:
            flag = f":flag-{country_code.lower()}: " if _COUNTRY_CODE_RE.match(country_code) else ""
            rows += f"| **Country** | {flag}`{_cell(json_response.get('country_name') or '')}` |\n"
        locationfields = collections.OrderedDict({
            'region_name': 'Region',
            'city_name': 'City',
            'zip_code': 'Postal Code',
            'time_zone': 'UTC Offset',
        })
        for locationfield in locationfields:
            if json_response.get(locationfield) not in (None, '', '-'):
                rows += f"| **{locationfields[locationfield]}** | `{_cell(json_response[locationfield])}` |\n"
        if json_response.get('latitude') is not None and json_response.get('longitude') is not None:
            rows += f"| **Coordinates** | `{_cell(json_response['latitude'])}, {_cell(json_response['longitude'])}` |\n"
        message += _table('Location Information', query, rows)

        rows = ""
        if json_response.get('asn') not in (None, '', '-'):
            rows += f"| **ASN** | `AS{_cell(json_response['asn'])}` |\n"
        networkfields = collections.OrderedDict({
            'as': 'Organisation',
            'isp': 'ISP',
            'domain': 'Domain',
            'usage_type': 'Usage Type',
        })
        for networkfield in networkfields:
            if json_response.get(networkfield) not in (None, '', '-'):
                rows += f"| **{networkfields[networkfield]}** | `{_cell(json_response[networkfield])}` |\n"
        message += _table('Network Information', query, rows)

        # The free plan returns a single is_proxy flag. Paid plans add a proxy
        # object with the individual flags, which are shown when present.
        rows = ""
        if 'is_proxy' in json_response:
            result = ":exclamation:" if json_response['is_proxy'] else ":heavy_minus_sign:"
            rows += f"| **Proxy** | {result} |\n"
        proxy = json_response.get('proxy') or {}
        if isinstance(proxy, dict):
            detectionfields = collections.OrderedDict({
                'is_vpn': 'VPN',
                'is_tor': 'TOR',
                'is_data_center': 'Data Center',
                'is_public_proxy': 'Public Proxy',
                'is_web_proxy': 'Web Proxy',
                'is_residential_proxy': 'Residential Proxy',
            })
            for detectionfield in detectionfields:
                if detectionfield in proxy:
                    result = ":exclamation:" if proxy[detectionfield] else ":heavy_minus_sign:"
                    rows += f"| **{detectionfields[detectionfield]}** | {result} |\n"
            if proxy.get('proxy_type') not in (None, '', '-'):
                rows += f"| **Proxy Type** | `{_cell(proxy['proxy_type'])}` |\n"
        message += _table('Detection Information', query, rows)

        message += "Data from [IP2Location.io](https://www.ip2location.io)\n"
        messages.append({'text': message})
    except Exception:
        # Never interpolate the exception into the channel: with a key set, it may carry the request.
        log.exception("ip2locationio module error")
        messages.append({'text': 'The IP2Location.io lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
