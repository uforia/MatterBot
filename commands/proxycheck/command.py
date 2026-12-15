#!/usr/bin/env python3

from commands import cmdutils
import collections
import datetime
import ipaddress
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

def _same_address(one, other):
    try:
        return ipaddress.ip_address(one) == ipaddress.ip_address(other)
    except ValueError:
        return False


def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # Methods to query the current API account info (credits etc.)
    stripchars = r'\[\]\n\r\'\"|'
    regex = re.compile('[%s]' % stripchars)
    messages = []
    headers = {
        #'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for ProxyCheck v1.0',
    }
    if len(params):
        query = params[0].lower().replace('[','').replace(']','')
        try:
            if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$", query) or \
               re.search(r"^((?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?:(?::[0-9A-Fa-f]{1,4}){1,6})|:(?:(?::[0-9A-Fa-f]{1,4}){1,6}))$", query):
                querytype = 'ips'
            elif re.search(r"(^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$)", query):
                querytype = 'email'
            else:
                querytype = None
                messages.append({'text': 'You must specify an IP address or email address!'})
            if querytype:
                # The value goes in the path. v3 does not read `ips` from a POST body: it
                # then answers about the address the request came from, the bot's own.
                if querytype == 'ips':
                    query = query.split(':')[0] if query.count(':') == 1 else query    # 192.0.2.1:8080
                apiurl = settings.APIURL['proxycheck']['url'] + urllib.parse.quote(query, safe='@:')
                if settings.APIURL['proxycheck'].get('key'):
                    apiurl += f"?key={urllib.parse.quote(str(settings.APIURL['proxycheck']['key']))}"
                with requests.get(apiurl, headers=headers, timeout=(10, 30)) as response:
                    if response.status_code != 200:
                        try:
                            said = response.json().get('message')
                        except Exception:
                            said = None
                        said = f": `{_cell(regex.sub(' ', str(said))[:200])}`" if said else '.'
                        messages.append({'text': f"ProxyCheck did not answer the lookup (HTTP {response.status_code}){said}"})
                    if response.status_code in (200,):
                        json_response = response.json()
                        if not isinstance(json_response, dict):
                            json_response = {}
                        if query not in json_response:
                            # ProxyCheck may write an IPv6 address another way than it was typed.
                            for name in json_response:
                                if _same_address(name, query):
                                    json_response[query] = json_response[name]
                                    break
                        if not isinstance(json_response.get(query), dict):
                            messages.append({'text': f"ProxyCheck answered, but not about `{query}`."})
                        else:
                            message = f"**ProxyCheck for:** `{query}`\n"
                            if 'last_updated' in json_response[query]:
                                datetime_object = datetime.datetime.strptime(json_response[query]['last_updated'], "%Y-%m-%dT%H:%M:%SZ")
                                result = datetime_object.strftime("%B %d, %Y at %H:%M:%S UTC")
                                message += f"**Last updated:** `{result}`\n"
                            message += "\n"
                            if 'network' in json_response[query]:
                                networkfields = collections.OrderedDict({
                                    'type': 'Host Type',
                                    'hostname': 'Hostname',
                                    'range': 'CIDR',
                                    'asn': 'ASN',
                                    'organisation': 'Organisation',
                                    'provider': 'ISP',
                                })
                                message += f"| Network Information | `{query}` |\n"
                                message += "| :- | -: |\n"
                                for networkfield in networkfields:
                                    if json_response[query]['network'].get(networkfield) is not None:
                                        result = f"`{_cell(json_response[query]['network'][networkfield])}`"
                                        message += f"| **{networkfields[networkfield]}** | {result} |\n"
                                message += "\n\n"
                            if 'location' in json_response[query]:
                                locationfields = collections.OrderedDict({
                                    'city_name': 'City',
                                    'region_name': 'Region',
                                    'postal_code': 'ZIP code',
                                    'country_code': 'Country',
                                    'latitude': 'GPS',
                                    'longitude': 'GPS',
                                    'timezone': 'Timezone',
                                })
                                message += f"| Location Information | `{query}` |\n"
                                message += "| :- | -: |\n"
                                for locationfield in locationfields:
                                    result = None
                                    if json_response[query]['location'].get(locationfield) is not None:
                                        if locationfield in ('country_code',):
                                            code = str(json_response[query]['location'][locationfield])
                                            # A flag only for a two-letter country code.
                                            result = f":flag-{code.lower()}:" if re.fullmatch('[A-Za-z]{2}', code) else f"`{_cell(code)}`"
                                        elif locationfield in ('latitude',):
                                            result = None
                                        elif locationfield in ('longitude',):
                                            latitude = json_response[query]['location']['latitude']
                                            longitude = json_response[query]['location']['longitude']
                                            # A map link only for two numbers.
                                            if all(re.fullmatch(r'-?\d+(\.\d+)?', str(n)) for n in (latitude, longitude)):
                                                result = f"[OpenStreetMap](https://www.openstreetmap.org/?mlat={latitude}&mlon={longitude}&zoom=12)"
                                            else:
                                                result = f"`{_cell(latitude)}`, `{_cell(longitude)}`"
                                        else:
                                            result = f"`{_cell(json_response[query]['location'][locationfield])}`"
                                        if result:
                                            message += f"| **{locationfields[locationfield]}** | {result} |\n"
                                message += "\n\n"
                            if 'detections' in json_response[query]:
                                detectionfields = {
                                    'proxy': 'Proxy',
                                    'vpn': 'VPN',
                                    'compromised': 'Compromised',
                                    'scraper': 'Scraper',
                                    'tor': 'TOR',
                                    'hosting': 'Hosting',
                                    'anonymous': 'Anonymous',
                                    'disposable': 'Disposable',
                                    'risk': 'Risk Score',
                                }
                                message += f"| Detection Information | `{query}` |\n"
                                message += "| :- | -: |\n"
                                for detectionfield in detectionfields:
                                    result = None
                                    if detectionfield in json_response[query]['detections']:
                                        if detectionfield not in ('risk',):
                                            if json_response[query]['detections'][detectionfield]:
                                                result = ":exclamation:"
                                            else:
                                                result = ":heavy_minus_sign:"
                                        else:
                                            risk = json_response[query]['detections'][detectionfield]
                                            if risk<33:
                                                result = ":white_check_mark:"
                                            if risk>=33 and risk<75:
                                                result = ":warning:"
                                            if risk>=75:
                                                result = ":x:"
                                    if result:
                                        message += f"| **{detectionfields[detectionfield]}** | {result} |\n"
                                message += "\n\n"
                            if len(message):
                                messages.append({'text': message})
        except Exception:
            # Never interpolate str(e) into a channel message: for this module the
            # API key is in the request URL, and an HTTP error's string carries that
            # URL, so str(e) leaks the key into the channel. The traceback is logged
            # server-side above; the channel gets a flat, credential-free line.
            log.exception("proxycheck module error")
            messages.append({'text': 'The ProxyCheck lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}
