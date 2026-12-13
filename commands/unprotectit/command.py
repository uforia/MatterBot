#!/usr/bin/env python3

import io
import json
import logging
import os
import re
import requests
import tarfile
import unicodedata

log = logging.getLogger('MatterBot')

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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

# The site's API is gone (https://unprotect.it/api answers 404). The project
# keeps what the site shows in a public repository, one folder per entry:
#
#   Techniques/<name>/info.yaml, description.txt
#   Techniques/<name>/Snippets/<language>_<author>/info.yaml, description.txt, code.txt
#   Rules/<name>/info.yaml, rule.txt
#
# The cache is built from one download of that repository as an archive.
_BUILD_FAILED = 'Building the Unprotect.it cache failed; see the bot log for details.'
_MAX_FILE = 1024 * 1024           # one file of the archive
_MAX_ARCHIVE = 64 * 1024 * 1024   # the download
_WANTED = ('info.yaml', 'description.txt', 'code.txt', 'rule.txt')
# The file extension of an upload, by the language or rule type the entry names.
_EXTENSIONS = {
    'c++': 'cpp', 'c': 'c', 'c#': 'cs', 'python': 'py', 'delphi': 'pas', 'golang': 'go', 'go': 'go',
    'assembly': 'asm', 'masm': 'asm', 'fasm32': 'asm', 'powershell': 'ps1', 'bash': 'sh', 'cmd': 'bat',
    'rust': 'rs', 'yara': 'yar', 'capa': 'yml', 'sigma': 'yml',
}


def _yaml(text):
    # Imported here: only a cache build needs PyYAML.
    import yaml
    return yaml.safe_load(text)


def _slug(name):
    """The name as the site spells it in a technique's address: "Hell's Gate" is hells-gate."""
    text = unicodedata.normalize('NFKD', str(name)).encode('ascii', 'ignore').decode('ascii').lower()
    return re.sub(r'[-\s]+', '-', re.sub(r'[^\w\s-]', '', text)).strip('-_')


def _filename(text):
    return re.sub(r'[^a-z0-9._+#-]+', '_', str(text).lower()).strip('_') or 'entry'


def _strings(value):
    """A YAML value as a list of strings: the files hold a string, a list of them, or nothing."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, (str, int, float))]
    return []


def _read_archive(blob):
    """{path inside the repository: text} for the files the cache is built from."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as archive:
        for member in archive:
            # The first part is the archive's own folder, "ContributeV2-main".
            parts = tuple(member.name.split('/')[1:])
            if not member.isfile() or member.size > _MAX_FILE or not parts or parts[-1] not in _WANTED:
                continue
            files[parts] = archive.extractfile(member).read().decode('utf-8', 'replace')
    return files


def build_entries(files, load=_yaml):
    """The cache, from {path: text}. `load` turns the text of an info.yaml into a dict.

    An entry that cannot be read is skipped: one bad file must not cost the rest.
    """
    cache = {'techniques': {}, 'snippets': {}, 'detection_rules': {}}

    def info(folder):
        try:
            data = load(files.get(folder + ('info.yaml',), ''))
        except Exception:
            log.warning(f"unprotectit: skipping {'/'.join(folder)}: its info.yaml cannot be read")
            return None
        return data if isinstance(data, dict) else None

    for folder in sorted({path[:-1] for path in files}):
        data = info(folder)
        if data is None:
            continue
        entry = '/'.join(folder[1:])
        if len(folder) == 2 and folder[0] == 'Techniques':
            name = str(data.get('name') or folder[1])
            cache['techniques'][entry] = {
                'id': entry, 'name': name, 'key': _slug(name),
                'description': files.get(folder + ('description.txt',), ''),
                'tags': ', '.join(_strings(data.get('tags'))),
                'categories': ', '.join(_strings(data.get('categories'))),
            }
        elif len(folder) == 4 and folder[0] == 'Techniques' and folder[2] == 'Snippets':
            code = files.get(folder + ('code.txt',), '')
            if not code:
                continue
            language = str(data.get('language') or 'text')
            cache['snippets'][entry] = {
                'id': entry, 'name': folder[3], 'technique': str(data.get('associated_technique') or folder[1]),
                'plain_code': code, 'description': files.get(folder + ('description.txt',), ''),
                'language': {'label': language, 'code_class': _EXTENSIONS.get(language.lower(), 'txt')},
            }
        elif len(folder) == 2 and folder[0] == 'Rules':
            rule = files.get(folder + ('rule.txt',), '')
            if not rule:
                continue
            kind = str(data.get('type') or 'rule')
            cache['detection_rules'][entry] = {
                'id': entry, 'name': str(data.get('name') or folder[1]), 'rule': rule,
                'type': {'name': kind, 'syntax_lang': _EXTENSIONS.get(kind.lower(), 'txt')},
            }
    return {category: entries for category, entries in cache.items() if entries}


def buildcache(messages):
    try:
        url = settings.APIURL['unprotectit']['archive']
        with requests.get(url, headers={'User-Agent': 'MatterBot Unprotect.it module'}, timeout=(10, 60),
                          stream=True) as response:
            if response.status_code != 200:
                log.error(f"unprotectit cache-build error: {url} answered HTTP {response.status_code}")
                return _BUILD_FAILED
            blob = b''
            for chunk in response.iter_content(chunk_size=65536):
                blob += chunk
                if len(blob) > _MAX_ARCHIVE:
                    log.error(f"unprotectit cache-build error: {url} is larger than {_MAX_ARCHIVE} bytes")
                    return _BUILD_FAILED
        cache = build_entries(_read_archive(blob))
        if not cache.get('techniques'):
            log.error("unprotectit cache-build error: the archive holds no technique")
            return _BUILD_FAILED
        # Written whole or not at all: a failed rebuild keeps the cache from before.
        temporary = settings.CACHE + '.new'
        with open(temporary, mode='w') as f:
            f.write(json.dumps(cache))
        os.replace(temporary, settings.CACHE)
        message = "**Unprotect.it Cache Rebuilt**:\n\n"
        message += '| Category | Entries |\n'
        message += '| :- | -: |\n'
        for category in sorted(cache.keys()):
            message += '| '+category.replace('_',' ').title()+' | '+str(len(cache[category]))+' |\n'
        message += '\n'
        return message
    except Exception:
        log.exception("unprotectit cache-build error")
        return _BUILD_FAILED


# The fields of an entry that a search reads, per category.
_SEARCHED = {
    'techniques': ('name', 'description', 'tags', 'categories'),
    'detection_rules': ('name', 'rule'),
    'snippets': ('technique', 'plain_code', 'description'),
}


def _matches(entry, fields, words):
    """Whether every word is somewhere in the entry (a logical AND search)."""
    text = ' '.join(str(entry.get(field) or '') for field in fields).lower()
    return all(word.lower() in text for word in words)


def _cell(value):
    """Text from the cache, made safe for a table cell."""
    return re.sub(r'[`|\s]+', ' ', str(value)).strip()


def _summary(description):
    text = _cell(description)
    return text.split('. ')[0] + '...' if len(text) > 400 else text


def process(command, channel, username, params, files, conn):
    if len(params):
        messages = []
        if not os.path.isfile(settings.CACHE) or params[0] == 'rebuildcache':
            messages.append({'text': buildcache(messages)})
            # Nothing to search: the build failed and there is no cache from
            # before, or a rebuild is all that was asked for.
            if not os.path.isfile(settings.CACHE) or params == ['rebuildcache']:
                return {'messages': messages}
        try:
            with open(settings.CACHE, mode='r') as f:
                cache = json.loads(f.read())
            words = [param for param in params if param != 'rebuildcache']
            site = settings.APIURL['unprotectit']['url'].replace('/api', '').rstrip('/')
            shown = '`, `'.join(_cell(word) for word in words)
            rows = []
            for entry in cache.get('techniques', {}).values():
                if _matches(entry, _SEARCHED['techniques'], words):
                    # An older cache, built from the API, has the site's id as the label.
                    label = _cell(entry.get('unprotect_id') or entry.get('name')).replace('[', '(').replace(']', ')')
                    key = str(entry.get('key') or '')
                    link = f'[{label}]({site}/technique/{key}/)' if re.fullmatch(r'[a-z0-9_-]+', key) else label
                    rows.append(f"| {link} | {_summary(entry.get('description'))} |")
            uploads = []
            for entry in cache.get('detection_rules', {}).values():
                if _matches(entry, _SEARCHED['detection_rules'], words):
                    kind = entry.get('type') if isinstance(entry.get('type'), dict) else {}
                    name = _filename(f"{entry.get('name')}-{kind.get('name')}")
                    uploads.append({'filename': f"unprotectit-{name}.{_filename(kind.get('syntax_lang') or 'txt')}",
                                    'bytes': str(entry.get('rule') or '').encode()})
            for entry in cache.get('snippets', {}).values():
                if _matches(entry, _SEARCHED['snippets'], words):
                    language = entry.get('language') if isinstance(entry.get('language'), dict) else {}
                    # "<technique>-<language>_<author>"; an older cache has only the id and the language.
                    name = _filename(f"{entry.get('technique') or entry.get('id')}-{entry.get('name') or language.get('label')}")
                    uploads.append({'filename': f"unprotectit-snippet-{name}.{_filename(language.get('code_class') or 'txt')}",
                                    'bytes': str(entry.get('plain_code') or '').encode()})
            if rows:
                message = f'Unprotect.it results for `{shown}`:\n\n'
                message += '| Technique | Description |\n| :- | :- |\n'
                message += '\n'.join(rows) + '\n\n'
                messages.append({'text': message})
            for start in range(0, len(uploads), 10):
                messages.append({'text': f'Unprotect.it Related Downloads for `{shown}`',
                                 'uploads': uploads[start:start + 10]})
            return {'messages': messages}
        except Exception:
            log.exception("unprotectit module error")
            messages.append({'text': 'The Unprotect.it lookup failed; see the bot log for details.'})
            return {'messages': messages}
