#!/usr/bin/env python3

import requests
import urllib.parse
import re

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

def isMac (address): # Check if param is valid mac addr format
    patterns = [
        r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$',   # 00:11:22:33:44:55 or 00-11-22-33-44-55
        r'^([0-9A-Fa-f]{2}\.){5}([0-9A-Fa-f]{2})$',     # 00.11.22.33.44.55
        r'^[0-9A-Fa-f]{12}$',                           # 001122334455
        r'^([0-9A-Fa-f]{4}\.){2}([0-9A-Fa-f]{4})$',     # 0011.2233.4455
    ]
    for pattern in patterns:
        if re.match(pattern, address):
            return True
    return False

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def process(command, channel, username, params, files, conn):

    if not params:
        return {'messages': [{'text': "No parameters provided."}]}
    address = params[0]

    try:
        messages = []
        if not isMac(address):
            return messages.append({'text': f"`{address}` is not a valid address format"})
        api_url = f"{settings.APIURL['macvendors']['url']}{urllib.parse.quote(address)}"         # API URL for fetching data
        response = requests.get(api_url, timeout=(10, 30))
        if response.status_code == 200:
            messages.append({'text': f"Vendor: `{_cell(response.text)}`"})
        else:
            messages.append({'text': "Vendor not found"})
    except requests.exceptions.RequestException:
        if response.status_code == 429:
            messages.append({'text': "Rate limit exceeded."})
        else:    
            # Handle HTTP request errors
            log.exception("macvendors module error")
            messages.append({'text': 'The MACVendors lookup failed; see the bot log for details.'})
    except Exception:
        # Catch other unexpected errors
        log.exception("macvendors module error")
        messages.append({'text': 'The MACVendors lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}