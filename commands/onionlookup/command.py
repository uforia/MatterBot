#!/usr/bin/env python3
"""What the reply shows.

One record in two groups (Seen, Content); its recorded answers in
`tests/fixtures/onionlookup/`, see below.
"""

from commands import cmdutils
import collections
import datetime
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

# An onion address, v3 (56 characters) or v2 (16), maybe under a subdomain: the lookup is by the address.
_ONION_RE = re.compile(r'(?:[a-z0-9-]+\.)*([a-z2-7]{56}|[a-z2-7]{16})\.onion')
# A tag is `type:name="value"`; the type names a field, so it has to be a plain word.
_TAG_TYPE_RE = re.compile(r'[a-z0-9_-]{1,40}')


def _day(value):
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%d").strftime("%B %d, %Y")
    except (TypeError, ValueError):
        return str(value)


def _listed(values, limit, separator=', '):
    shown = separator.join(str(value) for value in values[:limit])
    return shown + (f" and {len(values) - limit} more" if len(values) > limit else '')


def _tags(tags):
    """{type: [value, ...]} for tags like `infoleak:automatic-detection="whois-tool"`, each value once."""
    found = collections.OrderedDict()
    for tag in tags:
        kind, value = str(tag).split(':')[0], str(tag).split('=', 1)[-1].strip().strip('"').replace('-', ' ').title()
        if value and value not in found.setdefault(kind, []):
            found[kind].append(value)
    return found


def _fields(answer):
    fields = [{'name': label, 'value': _day(answer[key]), 'group': 'Seen'}
              for key, label in (('first_seen', 'First Seen'), ('last_seen', 'Last Seen')) if answer.get(key)]
    languages = answer.get('languages')
    if isinstance(languages, list) and languages:
        fields.append({'name': 'Languages', 'value': ', '.join(str(language) for language in languages), 'group': 'Content'})
    tags = answer.get('tags')
    for kind, values in (_tags(tags) if isinstance(tags, list) else {}).items():
        name = f'{kind.title()} Tags' if _TAG_TYPE_RE.fullmatch(kind) else 'Tags'
        fields.append({'name': name, 'value': ', '.join(values), 'group': 'Content'})
    titles = answer.get('titles')
    if isinstance(titles, list) and titles:
        limit = int(getattr(settings, 'MAX_TITLES', 10))
        # A title may hold a comma itself.
        fields.append({'name': 'Page Titles', 'value': _listed(titles, limit, ' · '), 'group': 'Content'})
    return fields


@cmdutils.handles(cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.ai_accepts(cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return None
    address = params[0].replace('[', '').replace(']', '').replace('hxxp', 'http')
    address = re.sub(r'^https?://', '', address, flags=re.IGNORECASE).split('/')[0].split(':')[0].lower()
    match = _ONION_RE.fullmatch(address)
    if not match:
        # Not an onion address: `@ioc` asks this module about every domain, and it has nothing to say.
        return {'messages': []}
    onion = match.group(1) + '.onion'
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for Onion-Lookup API v1.0',
    }
    try:
        with requests.get(settings.APIURL['onionlookup']['url'] + onion, headers=headers, timeout=(10, 30)) as response:
            if response.status_code != 200:
                return {'messages': [{'text': "Failed Onion-Lookup, check address validity or try again later ..."}]}
            answer = response.json()
        if isinstance(answer, list) and 404 in answer:
            return {'messages': [{'text': f"Onion domain `{onion}` not found!"}]}
        fields = _fields(answer) if isinstance(answer, dict) else []
        if not fields:
            return {'messages': [{'text': f'Onion-Lookup has no data for `{onion}`.'}]}
        return {'source': 'Onion-Lookup', 'responses': [{'preamble': f'Lookup of `{onion}`:', 'records': [{'fields': fields}]}]}
    except Exception:
        log.exception("onionlookup module error")
        return {'messages': [{'text': 'The onion lookup failed; see the bot log for details.'}]}
