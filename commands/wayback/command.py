#!/usr/bin/env python3

import datetime
import re
import requests
import urllib.parse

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


# URL only: the module gates on '://', so bare domains are not accepted.
@cmdutils.handles(cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # Methods to query the current API account info (credits etc.)
    stripchars = '`\n\r\'\"'
    regex = re.compile('[%s]' % stripchars)
    messages = []
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for Wayback Machine v1.0',
    }
    try:
        if len(params):
            # A URL as it is written in a report: hxxp://example[.]com/a
            query = regex.sub('', params[0]).replace('[.]', '.').replace('[:]', ':').replace('[://]', '://')
            query = re.sub(r'^hxxp', 'http', query, flags=re.IGNORECASE)
            if '://' in query:
                try:
                    parts = urllib.parse.urlsplit(query)
                    valid = parts.scheme.lower() in ('http', 'https') and bool(parts.hostname)
                except ValueError:
                    valid = False
                if valid:
                    # The Wayback Machine keeps pages: a path, a query, a port and an IP address are all fine.
                    # Encoded, or a `&` in the URL's own query ends the `url` parameter.
                    encoded = urllib.parse.quote(query, safe='')
                    session = requests.Session()
                    url = settings.APIURL['wayback']['url']+encoded
                    with session.get(url=url, headers=headers, timeout=(10, 30)) as response:
                        if response.status_code in (200,):
                            json_response = response.json()
                            if 'archived_snapshots' in json_response:
                                if len(json_response['archived_snapshots']):
                                    closest = json_response['archived_snapshots']['closest']
                                    status = closest['status']
                                    available = ":large_green_circle:" if closest['available'] else ":red_circle:"
                                    url = closest['url']
                                    rawtimestamp = closest['timestamp']
                                    timestamp = datetime.datetime.strptime(rawtimestamp, "%Y%m%d%H%M%S").strftime("%B %d, %Y at %H:%M:%S UTC")
                                    message = f"| Wayback Machine result | `{query}` |\n"
                                    message += "| :- | -: |\n"
                                    message += f"| **Available** | {available} |\n"
                                    message += f"| **HTTP Status** | `{_cell(status)}` |\n"
                                    message += f"| **Newest Snapshot Time** | `{timestamp}` |\n"
                                    # A link only for a plain web address; anything else in a code span.
                                    if re.fullmatch(r'https?://[^\s()\[\]<>`|]+', str(url)):
                                        message += f"| **Newest Snapshot Link** | [Wayback Machine]({url}) |\n"
                                    else:
                                        message += f"| **Newest Snapshot Link** | `{_cell(url)}` |\n"
                                    url = settings.APIURL['wayback']['cdx']+encoded
                                    with session.get(url=url, headers=headers, timeout=(10, 30)) as response:
                                        if response.status_code in (200,):
                                            cdxlist = [line for line in response.content.split(b'\n') if line.strip()]
                                            snapshotcount = len(cdxlist)
                                            oldestentry = cdxlist[0] if cdxlist else b''
                                            cdxfields = oldestentry.split(b' ')
                                        # The oldest row only for a line whose second field is a timestamp: anything
                                        # else failed the whole lookup, the newest snapshot with it.
                                        if response.status_code in (200,) and len(cdxfields) > 1 and re.fullmatch(rb'\d{14}', cdxfields[1]):
                                            rawtimestamp = cdxfields[1].decode('utf-8')
                                            timestamp = datetime.datetime.strptime(rawtimestamp, "%Y%m%d%H%M%S").strftime("%B %d, %Y at %H:%M:%S UTC")
                                            url = f"http://web.archive.org/web/{rawtimestamp}/{query}"
                                            message += f"| **Oldest Snapshot Time** | `{timestamp}` |\n"
                                            message += f"| **Oldest Snapshot Link** | [Wayback Machine]({url}) |\n"
                                            message += f"| **Number Of Snapshots** | {snapshotcount} |\n"
                                    message += "\n\n"
                                    messages.append({'text': message})
                                else:
                                    messages.append({'text': f"URL `{query}` is not present in the archive.org's Wayback Machine."})
                else:
                    messages.append({'text': f"URL `{query}` is not valid for archive.org's Wayback Machine."})
    except Exception:
        log.exception("wayback module error")
        messages.append({'text': 'The Wayback Machine lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}