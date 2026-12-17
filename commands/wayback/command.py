#!/usr/bin/env python3
"""What the reply shows.

One record, its newest and oldest snapshots in groups; a link only for a plain
web address.
"""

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
 
_MARKDOWN = 'x-mb:markdown'
# A link only for a plain web address; anything else is shown as text.
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')


def _when(stamp):
    return datetime.datetime.strptime(stamp, "%Y%m%d%H%M%S").strftime("%B %d, %Y at %H:%M:%S UTC")


def _link(url, group):
    if _LINK_RE.fullmatch(str(url)):
        return {'name': 'Link', 'value': f"[Wayback Machine]({url})", 'stixtype': _MARKDOWN, 'group': group}
    return {'name': 'Link', 'value': str(url), 'group': group}


def _snapshots(session, headers, encoded):
    """The CDX list of snapshots, a line each, oldest first; an empty list when it cannot be read."""
    with session.get(url=settings.APIURL['wayback']['cdx'] + encoded, headers=headers, timeout=(10, 30)) as response:
        if response.status_code != 200:
            return []
        return [line for line in response.content.split(b'\n') if line.strip()]


def _section(query, closest, snapshots):
    newest = [{'name': 'Time', 'value': _when(closest['timestamp']), 'group': 'Newest Snapshot'},
              _link(closest['url'], 'Newest Snapshot')]
    oldest, count = [], []
    first = snapshots[0].split(b' ') if snapshots else []
    # The oldest only for a line whose second field is a timestamp: anything else would fail the whole lookup.
    if len(first) > 1 and re.fullmatch(rb'\d{14}', first[1]):
        stamp = first[1].decode('ascii')
        oldest = [{'name': 'Time', 'value': _when(stamp), 'group': 'Oldest Snapshot'},
                  _link(f"http://web.archive.org/web/{stamp}/{query}", 'Oldest Snapshot')]
        count = [{'name': 'Snapshots', 'value': str(len(snapshots))}]
    fields = [{'name': 'Available', 'value': 'Yes' if closest.get('available') else 'No'},
              {'name': 'HTTP Status', 'value': str(closest.get('status'))}] + count + newest + oldest
    return {'preamble': f"Wayback Machine result for `{query}`:", 'records': [{'fields': fields}]}


def _not_found(text):
    return {'messages': [{'text': text}]}


# URL only: the module gates on '://', so bare domains are not accepted.
@cmdutils.handles(cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for Wayback Machine v1.0',
    }
    # A URL as it is written in a report: hxxp://example[.]com/a. No backtick, quote or line break.
    query = re.sub('[`\n\r\'"]', '', params[0]).replace('[.]', '.').replace('[:]', ':').replace('[://]', '://')
    query = re.sub(r'^hxxp', 'http', query, flags=re.IGNORECASE)
    if '://' not in query:
        return {'messages': []}
    try:
        parts = urllib.parse.urlsplit(query)
        valid = parts.scheme.lower() in ('http', 'https') and bool(parts.hostname)
    except ValueError:
        valid = False
    if not valid:
        return _not_found(f"URL `{query}` is not valid for archive.org's Wayback Machine.")
    try:
        # The Wayback Machine keeps pages: a path, a query, a port and an IP address are all fine.
        # Encoded, or a `&` in the URL's own query ends the `url` parameter.
        encoded = urllib.parse.quote(query, safe='')
        session = requests.Session()
        with session.get(url=settings.APIURL['wayback']['url'] + encoded, headers=headers, timeout=(10, 30)) as response:
            if response.status_code != 200:
                return _not_found(f"The Wayback Machine answered HTTP {response.status_code}.")
            answer = response.json()
        snapshots = answer.get('archived_snapshots') if isinstance(answer, dict) else None
        if not isinstance(snapshots, dict):
            return _not_found(f"The Wayback Machine sent no list of snapshots for `{query}`.")
        if not snapshots:
            return _not_found(f"URL `{query}` is not present in the archive.org's Wayback Machine.")
        section = _section(query, snapshots['closest'], _snapshots(session, headers, encoded))
    except Exception:
        log.exception("wayback module error")
        return _not_found('The Wayback Machine lookup failed; see the bot log for details.')
    return {'source': 'Wayback Machine', 'responses': [section]}
