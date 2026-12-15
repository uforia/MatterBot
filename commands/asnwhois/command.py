#!/usr/bin/env python3

from commands import cmdutils
import logging
import re
import requests

log = logging.getLogger('MatterBot')

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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


@cmdutils.ai_accepts(cmdutils.ASN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = params[0]
        try:
            data = None
            # `AS15169` as well as `15169`: the first is how an AS number is
            # written, and what the AI analyst sends.
            number = re.sub(r"(?i)^AS", "", params)
            if re.search(r"^[0-9]+$", number):
                data = number
            if data:
                headers = {
                    'Content-Type': settings.CONTENTTYPE,
                    'User-Agent': 'MatterBot integration for ASNWHOIS v0.1'
                }
                url = settings.APIURL['asnwhois']['url']+f"{data}"
                with requests.get(settings.APIURL['asnwhois']['url']+f"{data}", headers=headers, timeout=(10, 30)) as response:
                    json_response = response.json()
                    message = 'ASN WHOIS lookup for `%s`: ' % (data,)
                    if 'data' in json_response:
                        if json_response['data']['asn'] is None:
                            return {'messages': [
                                {'text': 'ASN `%s` does not exist.' % (data,)}
                            ]}
                        else:
                            jsondata = json_response['data']['asn']
                            name = jsondata['asnName']
                            source = jsondata['source']
                            country = jsondata['country']['iso']
                            peers = str(jsondata['asnDegree']['peer'])
                            providers = str(jsondata['asnDegree']['provider'])
                            lat = str(jsondata['latitude'])
                            long = str(jsondata['longitude'])
                            gpsurl = settings.APIURL['osmdata']['url']+f"lat={lat}&lon={long}&format=json"
                            with requests.get(gpsurl, headers=headers, timeout=(10, 30)) as response:
                                json_response = response.json()
                                if 'display_name' in json_response:
                                    address = json_response['display_name']
                                else:
                                    address = 'unknown'
                            # A flag only for a two-letter country code.
                            flag = ' :flag-'+country.lower()+':' if re.fullmatch('[A-Za-z]{2}', str(country)) else ''
                            message += ('Name: `'+_cell(name)+'`, Address: `'+_cell(address)+'`, Latitude/Longitude: `'+_cell(lat)+'`/`'+_cell(long)+'`'
                                        + flag+', Peers/Providers: `'+_cell(peers)+'`/`'+_cell(providers)+'`, Source: `'+_cell(source)+'`')
                            return {'messages': [
                                {'text': message.strip()},
                            ]}
        except Exception:
            log.exception("asnwhois module error")
            return {'messages': [
                {'text': 'The ASN WHOIS lookup failed; see the bot log for details.'}
            ]}
