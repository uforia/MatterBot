#!/usr/bin/env python3
"""What the reply shows.

One record with the vendor; the address shown as `00:11:22:33:44:55`, however
it was typed.
"""

import requests
import urllib.parse
import re

import logging
from commands import cmdutils

log = logging.getLogger('MatterBot')

settings = cmdutils.load_settings(__package__, __file__)

_SOURCE = 'MACVendors'
_MAC = [re.compile(pattern) for pattern in (
    r'([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}',  # 00:11:22:33:44:55 or 00-11-22-33-44-55
    r'([0-9A-Fa-f]{2}\.){5}[0-9A-Fa-f]{2}',    # 00.11.22.33.44.55
    r'[0-9A-Fa-f]{12}',                        # 001122334455
    r'([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}',    # 0011.2233.4455
)]


def _cell(value):
    """A value from the input or the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _address(value):
    """The MAC address as 00:11:22:33:44:55, or None for a value that is not one."""
    if not any(pattern.fullmatch(value) for pattern in _MAC):
        return None
    digits = re.sub(r'[^0-9A-Fa-f]', '', value).upper()
    return ':'.join(digits[i:i + 2] for i in range(0, 12, 2))


def process(command, channel, username, params, files, conn):
    value = str(params[0]).strip() if params else ''
    if not value:
        return _reply('Give `@mac` a MAC address, such as `00:00:5E:00:53:01`.')
    address = _address(value)
    if not address:
        return _reply(f"MACVendors: `{_cell(value)}` is not a MAC address.")
    shown = f"`{_cell(address)}`"
    try:
        with requests.get(settings.APIURL['macvendors']['url'] + urllib.parse.quote(address), timeout=(10, 30)) as response:
            status, vendor = response.status_code, response.text.strip()
        if status == 404:
            return _reply(f"macvendors.com does not know the vendor of {shown}.")
        if status == 429:
            return _reply('macvendors.com: rate-limited (HTTP 429). Its free API takes about one request a second.')
        if status != 200:
            return _reply(f"macvendors.com answered HTTP {status} to the lookup of {shown}.")
        if not vendor:
            return _reply(f"macvendors.com sent no vendor for {shown}.")
        return {'source': _SOURCE, 'responses': [{'preamble': f"macvendors.com for {shown}:",
                                                  'records': [{'fields': [{'name': 'Vendor', 'value': vendor}]}]}]}
    except Exception:
        log.exception("macvendors module error")
        return _reply('The MACVendors lookup failed; see the bot log for details.')
