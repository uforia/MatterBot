#!/usr/bin/env python3
"""What the reply shows.

One section per matching entry (at most `MAX_ENTRIES`), its Samples and Links
in groups; detection rules and resources as links, not downloads.
"""

import json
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

_MARKDOWN = 'x-mb:markdown'
# A link only for a plain web address; anything else is shown as text.
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
_HASHES = {32: 'MD5', 40: 'SHA1', 64: 'SHA256'}
_NAMES = ('Filename', 'OriginalFilename', 'InternalName')


def _cell(value):
    """Text the module writes into its own Markdown: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _kind(query):
    if re.fullmatch(r'[A-Fa-f0-9]+', query) and len(query) in _HASHES:
        return _HASHES[len(query)]
    return 'File'


def _samples(entry):
    return [sample for sample in entry.get('KnownVulnerableSamples') or [] if isinstance(sample, dict)]


def _sample_hashes(sample, kind):
    """A sample's hashes of one kind: its own, its Authentihash and its Rich PE header hash."""
    values = [sample.get(kind)] + [sample[sub].get(kind) for sub in ('Authentihash', 'RichPEHeaderHash')
                                   if isinstance(sample.get(sub), dict)]
    return {str(value).lower() for value in values if value}


def _matches(entry, query, kind):
    wanted = query.lower()
    if kind != 'File':
        return any(wanted in _sample_hashes(sample, kind) for sample in _samples(entry))
    # Tags is a list of file names: comparing the name to the list itself never matched.
    names = {str(tag).lower() for tag in entry.get('Tags') or [] if tag}
    names |= {str(sample.get(name)).lower() for sample in _samples(entry) for name in _NAMES if sample.get(name)}
    return wanted in names


def _values(entry, *path):
    """Every non-empty value at `path` in the entry's samples, a list flattened, each once, in order."""
    seen = []
    for sample in _samples(entry):
        value = sample
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
        if isinstance(value, dict):  # Authentihash and RichPEHeaderHash: one value per algorithm
            value = list(value.values())
        for item in value if isinstance(value, list) else [value]:
            if item not in (None, '') and str(item) not in seen:
                seen.append(str(item))
    return seen


def _links(pairs):
    """Markdown links for (text, url) pairs whose url is a plain web address; None when there are none."""
    links = [f"[{text}]({url})" for text, url in pairs if _LINK_RE.fullmatch(str(url))]
    return ', '.join(links) or None


def _section(entry, query, kind, number, total):
    commands = entry.get('Commands') if isinstance(entry.get('Commands'), dict) else {}
    cves = entry.get('CVE') if isinstance(entry.get('CVE'), list) else [entry.get('CVE')]
    verified = {'true': 'Yes', 'false': 'No'}.get(str(entry.get('Verified')).lower())
    fields = []
    for name, value in (('Category', entry.get('Category')), ('CVE', ', '.join(str(cve) for cve in cves if cve)),
                        ('Use Case', commands.get('Usecase')), ('Command', commands.get('Command')),
                        ('Description', commands.get('Description')), ('MITRE ATT&CK', entry.get('MitreID')),
                        ('Created', entry.get('Created')), ('Verified', verified)):
        if value not in (None, ''):
            fields.append({'name': name, 'value': str(value)})
    for name, path, stixtype in (('File Names', ('Filename',), None),
                                 ('SHA256', ('SHA256',), 'file:hashes.SHA-256'),
                                 ('SHA1', ('SHA1',), 'file:hashes.SHA-1'),
                                 ('MD5', ('MD5',), 'file:hashes.MD5'),
                                 ('Authentihash', ('Authentihash',), None),
                                 ('Rich PE Header Hash', ('RichPEHeaderHash',), None),
                                 ('Imports', ('Imports',), None),
                                 ('Imported Functions', ('ImportedFunctions',), None)):
        values = _values(entry, *path)
        if values:
            field = {'name': name, 'value': ', '.join(values), 'group': 'Samples'}
            if stixtype and len(values) == 1:
                field['stixtype'] = stixtype
            fields.append(field)
    # The rule's type is the link's text, so only its letters: `yara_signature` reads "Yara Signature".
    detection = _links((re.sub(r'[^A-Za-z0-9 ]', '', str(item.get('type', '')).replace('_', ' ')).title().strip() or 'Rule',
                        item.get('value'))
                       for item in entry.get('Detection') or [] if isinstance(item, dict))
    resources = _links((urllib.parse.urlsplit(str(url)).hostname or 'link', url) for url in entry.get('Resources') or [])
    for name, value in (('Detection', detection), ('Resources', resources)):
        if value:
            fields.append({'name': name, 'value': value, 'stixtype': _MARKDOWN, 'group': 'Links'})
    if not fields:
        fields = [{'name': 'Entry', 'value': str(entry.get('Id') or 'no details')}]
    shown = f"`{_cell(query)}`" if kind == 'File' else f"`{query}`"
    count = f", entry {number} of {total}" if total > 1 else ''
    return {'preamble': f"Bootloaders entry for {shown} ({kind}{count}):", 'records': [{'fields': fields}]}


def _download():
    """The list from bootloaders.io, or a reply saying why there is none."""
    with requests.get(settings.APIURL['bootloaders']['url'], headers={'Content-Type': settings.CONTENTTYPE},
                      timeout=(10, 30)) as response:
        if response.status_code != 200:
            return None, f"Bootloaders could not fetch its list (HTTP {response.status_code})."
        try:
            entries = response.json()
        except ValueError:
            return None, 'Bootloaders could not read its list: the answer is not JSON.'
    if not isinstance(entries, list) or not any(isinstance(entry, dict) for entry in entries):
        return None, 'Bootloaders could not read its list: it holds no entries.'
    with open(settings.CACHE, mode='w') as f:
        json.dump(entries, f)
    return entries, None


def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    query = str(params[0]).strip()
    try:
        if query == 'rebuildcache' or not Path(settings.CACHE).is_file():
            entries, failure = _download()
            if failure:
                return {'messages': [{'text': failure}]}
            if query == 'rebuildcache':
                return {'messages': [{'text': f"Bootloaders cache rebuilt: {len(entries)} entries."}]}
        else:
            with open(settings.CACHE) as f:
                entries = json.load(f)
        if not isinstance(entries, list):
            return {'messages': [{'text': 'The Bootloaders cache holds no list of entries; `@bootloaders rebuildcache` fetches it again.'}]}
        kind = _kind(query)
        found = [entry for entry in entries if isinstance(entry, dict) and _matches(entry, query, kind)]
        if not found:
            return {'messages': []}
        limit = max(1, int(getattr(settings, 'MAX_ENTRIES', 5)))
        responses = [_section(entry, query, kind, number, len(found)) for number, entry in enumerate(found[:limit], 1)]
        if len(found) > limit:
            responses[-1]['raw_markdown'] = f"_…and {len(found) - limit} more entries, not shown._"
        return {'source': 'Bootloaders', 'responses': responses}
    except Exception:
        log.exception("bootloaders module error")
        return {'messages': [{'text': 'The Bootloaders lookup failed; see the bot log for details.'}]}
