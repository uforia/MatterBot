#!/usr/bin/env python3
"""What the reply shows.

The IOCs that match as a table, newest first, at most `LIMIT`; only those that
match in the attached JSON.
"""

from commands import cmdutils
import datetime
import json
import re
import requests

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

_SOURCE = 'TweetFeed'
_MARKDOWN = 'x-mb:markdown'
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
# The STIX types the renderer defangs: matterbot_formatting.defang_ioc().
_STIX = {'url': 'url', 'domain': 'domain-name', 'ip': 'ipv4-addr'}
# The period is the end of the configured URL: /v1/today, /v1/week or /v1/month.
_PERIODS = {'today': ' of today', 'week': ' of the last 7 days', 'month': ' of the last 30 days'}


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _period():
    return _PERIODS.get(str(settings.APIURL['tweetfeed']['url']).rstrip('/').rsplit('/', 1)[-1], '')


def _needle(params):
    """What to search for: an indicator as cmdutils.classify() writes it (refanged), else the text as typed."""
    text = ' '.join(str(param) for param in params).strip()
    query, itype = cmdutils.classify(text)
    return query if itype else text


def _tags(entry):
    return [str(tag) for tag in entry.get('tags') or [] if tag] if isinstance(entry.get('tags'), list) else []


def _matches(entry, needle):
    needle = needle.lower()
    return needle in str(entry.get('value') or '').lower() or needle in ' '.join(_tags(entry)).lower()


def _row(entry):
    tweet = str(entry.get('tweet') or '')
    return {'fields': [
        {'name': 'Date', 'value': str(entry.get('date') or '-')},
        {'name': 'User', 'value': str(entry.get('user') or '-')},
        {'name': 'Type', 'value': str(entry.get('type') or '-')},
        dict({'name': 'Value', 'value': str(entry.get('value') or '-')},
             **({'stixtype': _STIX[entry.get('type')]} if entry.get('type') in _STIX else {})),
        {'name': 'Tags', 'value': ', '.join(_tags(entry)) or '-'},
        {'name': 'Tweet', 'value': f"[Link]({tweet})", 'stixtype': _MARKDOWN} if _LINK_RE.fullmatch(tweet)
        else {'name': 'Tweet', 'value': tweet or '-'},
    ]}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    needle = _needle(params)
    if len(needle) < 4:
        return _reply('Give `@tweetfeed` at least four characters to search for: an IP address, a domain, a URL, a hash or a tag.')
    shown = f"`{_cell(needle)}`"
    try:
        with requests.get(settings.APIURL['tweetfeed']['url'], headers={'Accept': 'application/json'}, timeout=(10, 30)) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status != 200:
            return _reply(f"TweetFeed answered HTTP {status} to the search for {shown}.")
        if not isinstance(answer, list):
            return _reply(f"TweetFeed sent no list of IOCs for the search for {shown}.")
        found = [entry for entry in answer if isinstance(entry, dict) and _matches(entry, needle)]
        if not found:
            return _reply(f"TweetFeed has no IOC{_period()} matching {shown}.")
        found.sort(key=lambda entry: str(entry.get('date') or ''), reverse=True)
        limit = max(1, int(settings.LIMIT))
        section = {'preamble': f"TweetFeed IOCs{_period()} matching {shown}:", 'render': 'table',
                   'records': [_row(entry) for entry in found[:limit]]}
        result = {'source': _SOURCE, 'responses': [section]}
        if len(found) > limit:
            section['raw_markdown'] = f"_The newest {limit} of {len(found)} are shown; all {len(found)} are in the attached JSON._"
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            result['uploads'] = [{'filename': f"tweetfeed-{stamp}.json", 'bytes': json.dumps(found, indent=1).encode()}]
        return result
    except Exception:
        log.exception("tweetfeed module error")
        return _reply('The Tweetfeed lookup failed; see the bot log for details.')
