#!/usr/bin/env python3
"""What the reply shows.

A section per actor, its MITRE ATT&CK TTPs from AttackMatrix in a group;
malware families as a table; a sample attached as a zip.
"""

from commands import cmdutils
import base64
import concurrent.futures
import re
import requests
from concurrent.futures import ThreadPoolExecutor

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

_HASHES = {32: ('MD5', 'file:hashes.MD5'), 64: ('SHA256', 'file:hashes.SHA-256')}
# The subtrees of an AttackMatrix group, in the order they are shown.
_SUBTREES = ('Malwares', 'Tools', 'Techniques', 'Mitigations', 'Matrices')


def _cell(value):
    """Text the module writes into its own Markdown: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _strings(values):
    return [value for value in values if isinstance(value, str) and value.strip()]


def _get(url, headers):
    """The JSON answer of one request; None when it is not JSON."""
    with requests.get(url, headers=headers, timeout=(10, 30)) as response:
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, None


def _sample(value, headers):
    name, stixtype = _HASHES[len(value)]
    status, answer = _get(f"{settings.APIURL['malpedia']['url']}get/sample/{value}/zip", headers)
    answer = answer if isinstance(answer, dict) else {}
    if isinstance(answer.get('zipped'), str):
        try:
            zipped = base64.b64decode(answer['zipped'].encode(), validate=True)
        except ValueError:
            return {'messages': [{'text': f"Malpedia sent a sample for `{value}` that could not be read."}]}
        return {'source': 'Malpedia', 'uploads': [{'filename': f"{value}.zip", 'bytes': zipped}],
                'responses': [{'preamble': f"Malpedia sample for `{value}`, attached as a zip:",
                               'records': [{'fields': [{'name': name, 'value': value, 'stixtype': stixtype}]}]}]}
    detail = answer.get('detail')
    if isinstance(detail, str) and 'not found' in detail.lower():
        return {'messages': [{'text': f"Malpedia has no sample `{value}`."}]}
    if detail is not None:
        return {'messages': [{'text': f"Malpedia hash search for `{value}`: `{_cell(detail)}`"}]}
    return {'messages': [{'text': f"Malpedia sent no sample or reason for `{value}` (HTTP {status})."}]}


def _groups(actors):
    """The TTPs AttackMatrix knows for each MITRE group id among the actors' names: {id: {subtree: [text]}}."""
    ids = sorted({name for actor in actors for name in actor['names'] if re.fullmatch(r'G\d{4}', name)})

    def fetch(group):
        try:
            # Not the Malpedia headers: they carry its token, and this is another host.
            _, answer = _get(settings.APIURL['mitre']['url'] + 'Actors/' + group, {'Content-Type': settings.CONTENTTYPE})
        except Exception:
            return group, None
        return group, answer

    found = {}
    if not ids:
        return found
    pool = ThreadPoolExecutor(max_workers=min(len(ids), 6))
    try:
        futures = [pool.submit(fetch, group) for group in ids]
        done, _ = concurrent.futures.wait(futures, timeout=25)
        for future in done:
            group, answer = future.result()
            if not isinstance(answer, dict):
                continue
            found[group] = {}
            for subtree in _SUBTREES:
                items = answer.get(subtree) if isinstance(answer.get(subtree), dict) else {}
                entries = []
                for code in sorted(items, key=str):
                    names = items[code].get('name') if isinstance(items[code], dict) else None
                    names = ' '.join(_strings(names if isinstance(names, list) else [names]))
                    entries.append(f"{code}: {names}" if names else str(code))
                if entries:
                    found[group][subtree] = entries
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return found


def _actor_sections(actors, value):
    groups = _groups(actors)
    sections = []
    for actor in actors:
        common = actor['names'][0]
        synonyms = sorted({name for name in actor['names'][1:] if name != common}, key=str.lower)
        ids = [name for name in synonyms if re.fullmatch(r'G\d{4}', name)]
        fields = [{'name': 'Actor', 'value': common}]
        if synonyms:
            fields.append({'name': 'Synonyms', 'value': ', '.join(synonyms)})
        for group in ids:
            for subtree, entries in groups.get(group, {}).items():
                fields.append({'name': subtree, 'value': ', '.join(entries), 'group': f"MITRE ATT&CK {group}"})
        section = {'records': [{'fields': fields}]}
        if not sections:
            section['preamble'] = f"Malpedia actor search for `{value}`:"
        sections.append(section)
    return sections


def _search(value, headers):
    def fetch(path):
        return _get(f"{settings.APIURL['malpedia']['url']}find/{path}/{value}", headers)[1]

    pool = ThreadPoolExecutor(max_workers=2)
    try:
        futures = [pool.submit(fetch, 'actor'), pool.submit(fetch, 'family')]
        done, _ = concurrent.futures.wait(futures, timeout=25)
        actors, families = (future.result() if future in done else None for future in futures)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    # A list is an answer. An object is Malpedia saying why there is none: {"detail": "Invalid token."}.
    refused = [answer['detail'] for answer in (actors, families) if isinstance(answer, dict) and 'detail' in answer]
    if refused:
        return {'messages': [{'text': f"Malpedia name search for `{value}`: `{_cell(refused[0])}`"}]}
    if not isinstance(actors, list) and not isinstance(families, list):
        return {'messages': [{'text': f"Malpedia sent no list of actors or families for `{value}`."}]}
    actors = [{'names': _strings([actor.get('common_name')] + list(actor.get('synonyms') or []))}
              for actor in actors or [] if isinstance(actor, dict)]
    actors = [actor for actor in actors if actor['names']]
    families = [_strings([family.get('name')] + list(family.get('alt_names') or []))
                for family in families or [] if isinstance(family, dict)]
    families = [names for names in families if names]
    sections = _actor_sections(actors, value)
    if families:
        sections.append({'preamble': f"Malpedia malware search for `{value}`:", 'render': 'table', 'records': [
            {'fields': [{'name': 'Family', 'value': names[0]},
                        {'name': 'Also Known As', 'value': ', '.join(sorted(names[1:], key=str.lower)) or '-'}]}
            for names in families]})
    if not sections:
        return {'messages': [{'text': f"Malpedia has no actor or malware family for `{value}`."}]}
    return {'source': 'Malpedia', 'responses': sections}


@cmdutils.ai_accepts(cmdutils.MD5, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    value = str(params[0]).replace('[.]', '.')
    headers = {'Content-Type': settings.CONTENTTYPE}
    # Only a real key is sent: the actor and family searches need none, and
    # Malpedia refuses every request that carries a token it does not know.
    key = settings.APIURL['malpedia']['key']
    if key and not str(key).startswith('<'):
        headers['Authorization'] = 'apitoken %s' % (key,)
    try:
        if re.fullmatch(r'[A-Fa-f0-9]+', value) and len(value) in _HASHES:
            return _sample(value, headers)
        if re.fullmatch(r'[A-Za-z0-9]+', value):
            return _search(value, headers)
        return {'messages': []}
    except Exception:
        log.exception("malpedia module error")
        return {'messages': [{'text': 'The Malpedia lookup for `%s` failed; see the bot log for details.' % (_cell(value),)}]}
