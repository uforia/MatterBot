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


def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):

    if not params:

        return {'messages': [{'text': "No parameters provided."}]}
    
    param = params[0]
    
    try:
        messages = []

        # API URL for fetching data
        api_url = f"{settings.APIURL['ipinfo']['url']}{param}?token={settings.APIURL['ipinfo']['key']}"

        # Request headers
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'User-Agent': 'MatterBot integration for ipinfo v0.1',
        }

        # Request data from the API
        response = requests.get(api_url, timeout=(10, 30))

        #  Ensure we raise an error for bad status codes
        response.raise_for_status()

        # Assign response to variable
        json_response = response.json()

        # Parse and process the data
        unique_common_names = set()
        
        message = ""

        ip_address = json_response.get('ip', 'Unknown IP')
        city = json_response.get('city', 'Unknown City')
        region = json_response.get('region', 'Unknown Region')
        country = str(json_response.get('country', 'Unknown Country')).lower()
        # A flag only for a two-letter country code; any other text stays in a code span.
        flag = f":flag-{country}:" if re.fullmatch(r'[a-z]{2}', country) else f"`{_cell(country)}`"
        location = json_response.get('loc', 'Unknown Location')
        org = json_response.get('org', 'Unknown Organization')
        postal_code = json_response.get('postal', 'Unknown Postal Code')
        timezone = json_response.get('timezone', 'Unknown Timezone')

        # Create a Markdown formatted table with the information
        message += f"Here are the IPInfo results for: {param}\n\n\n"
        message += (
            "| IP Address      | City            | Region          | Country         | GPS Coordinates | Organization    | Postal Code     | Timezone        |\n"
            "|-----------------|-----------------|-----------------|-----------------|-----------------|-----------------|-----------------|-----------------|\n"
            f"| `{_cell(ip_address)}`    | `{_cell(city)}`          | `{_cell(region)}`        | {flag} | `{_cell(location)}`      "
            f"| `{_cell(org)}`           | `{_cell(postal_code)}`   | `{_cell(timezone)}`     |"
        )
        if message:
            messages.append({'text': message.strip()})
        else:
            messages.append({'text': f"No IPinfo data found for `{param}`."})

    except requests.exceptions.RequestException:
        # Handle HTTP request errors
        log.exception("ipinfo module error")
        messages.append({'text': 'The ipinfo lookup failed; see the bot log for details.'})
    except Exception:
        # Catch other unexpected errors
        log.exception("ipinfo module error")
        messages.append({'text': 'The ipinfo lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}