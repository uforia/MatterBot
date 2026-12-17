#!/usr/bin/env python3
"""What the reply shows.

One record: the country with its flag, the ISP and the IP version; a value that
is no address left to geolookup under the binds they share.
"""

from commands import cmdutils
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

_SOURCE = 'IPLocation'
# The binds of this module's own: `@geo` and `@geolookup` are geolookup's too, which takes a latitude and longitude.
_OWN_BINDS = ('@iplocation', '@il')


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _known(value):
    """A value as IPLocation.net sends it, or None for its placeholders: '', '-'."""
    return str(value).strip() if value not in (None, '') and str(value).strip() not in ('', '-') else None


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    value = str(params[0]).strip() if params else ''
    query, itype = cmdutils.classify(value)
    if itype not in (cmdutils.IP, cmdutils.IPV6):
        if str(command).lower() in _OWN_BINDS:
            return _reply(f"IPLocation: `{_cell(value)}` is not an IP address." if value else 'Give `@iplocation` an IP address.')
        # Through `@geo`, a value that is no address is geolookup's to answer.
        return {'messages': []}
    shown = f"`{_cell(query)}`"
    try:
        with requests.get(settings.APIURL['iplocation']['url'] + urllib.parse.quote(query, safe=':'), timeout=(10, 30)) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status != 200:
            return _reply(f"IPLocation.net answered HTTP {status} to the lookup of {shown}.")
        if not isinstance(answer, dict):
            return _reply(f"IPLocation.net sent no JSON for {shown}.")
        # It answers HTTP 200 for an error too, with the error in response_code and response_message.
        if str(answer.get('response_code')) != '200':
            message = _known(answer.get('response_message')) or f"response code {answer.get('response_code')}"
            return _reply(f"IPLocation.net: `{_cell(message)}` for {shown}.")
        fields = []
        code, country = _known(answer.get('country_code2')), _known(answer.get('country_name'))
        if code or country:
            fields.append(cmdutils.country_field(code or '', country))
        for name, key in (('ISP', 'isp'), ('IP Version', 'ip_version')):
            if _known(answer.get(key)):
                fields.append({'name': name, 'value': _known(answer.get(key))})
        if not fields:
            return _reply(f"IPLocation.net has no location for {shown}.")
        return {'source': _SOURCE, 'responses': [{'preamble': f"IPLocation.net for {shown}:", 'records': [{'fields': fields}]}]}
    except Exception:
        log.exception("iplocation module error")
        return _reply('The IPLocation lookup failed; see the bot log for details.')
