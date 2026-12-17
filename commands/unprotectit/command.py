#!/usr/bin/env python3
"""What the reply shows.

The techniques that match as a table, at most `MAX_TECHNIQUES`, a page linked
only for a key that is a slug; the matching detection rules and code snippets
as uploads, which pass 10 and go on posts of their own; a cache rebuild said in
the reply's note.
"""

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
_MARKDOWN = 'x-mb:markdown'
# A technique's page is linked only when its key is a slug and the site a plain web address.
_KEY_RE = re.compile(r'[a-z0-9_-]+')
_SITE_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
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


def buildcache():
    """Build the cache from one download of the archive: {category: number of entries}, or None when it failed (logged).

    Written whole or not at all: a failed rebuild keeps the cache from before.
    """
    try:
        url = settings.APIURL['unprotectit']['archive']
        with requests.get(url, headers={'User-Agent': 'MatterBot Unprotect.it module'}, timeout=(10, 60),
                          stream=True) as response:
            if response.status_code != 200:
                log.error(f"unprotectit cache-build error: {url} answered HTTP {response.status_code}")
                return None
            blob = b''
            for chunk in response.iter_content(chunk_size=65536):
                blob += chunk
                if len(blob) > _MAX_ARCHIVE:
                    log.error(f"unprotectit cache-build error: {url} is larger than {_MAX_ARCHIVE} bytes")
                    return None
        cache = build_entries(_read_archive(blob))
        if not cache.get('techniques'):
            log.error("unprotectit cache-build error: the archive holds no technique")
            return None
        temporary = settings.CACHE + '.new'
        with open(temporary, mode='w') as f:
            f.write(json.dumps(cache))
        os.replace(temporary, settings.CACHE)
        return {category: len(entries) for category, entries in cache.items()}
    except Exception:
        log.exception("unprotectit cache-build error")
        return None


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
    """A word of the search, made safe for a code span."""
    return re.sub(r'[`|\s]+', ' ', str(value)).strip()


def _text(text):
    return {'messages': [{'text': text}]}


def _summary(description):
    """The description on one line; past 400 characters, its first sentence."""
    text = ' '.join(str(description or '').split())
    if len(text) <= 400:
        return text
    first = text.split('. ')[0]
    return (first if len(first) <= 400 else first[:399].rstrip()) + '…'


def _many(count, what):
    return f"{count} {what}{'' if count == 1 else 's'}"


def _counts(counts):
    return ', '.join(_many(counts[category], what) for category, what in
                     (('techniques', 'technique'), ('snippets', 'code snippet'), ('detection_rules', 'detection rule'))
                     if category in counts)


def _technique(entry, site):
    # An older cache, built from the API, has the site's id as the label.
    label = str(entry.get('unprotect_id') or entry.get('name') or '')
    key = str(entry.get('key') or '')
    link = site and _KEY_RE.fullmatch(key)
    return {'fields': [
        {'name': 'Technique', 'value': label or '-'},
        {'name': 'Description', 'value': _summary(entry.get('description')) or '-'},
        {'name': 'Page', 'value': f"[{key}]({site}/technique/{key}/)" if link else '-',
         **({'stixtype': _MARKDOWN} if link else {})}]}


def _files(cache, words):
    """The matching detection rules and code snippets, as uploads: (uploads, rules, snippets)."""
    rules, snippets = [], []
    for entry in cache.get('detection_rules', {}).values():
        if _matches(entry, _SEARCHED['detection_rules'], words):
            kind = entry.get('type') if isinstance(entry.get('type'), dict) else {}
            name = _filename(f"{entry.get('name')}-{kind.get('name')}")
            rules.append({'filename': f"unprotectit-{name}.{_filename(kind.get('syntax_lang') or 'txt')}",
                          'bytes': str(entry.get('rule') or '').encode()})
    for entry in cache.get('snippets', {}).values():
        if _matches(entry, _SEARCHED['snippets'], words):
            language = entry.get('language') if isinstance(entry.get('language'), dict) else {}
            # "<technique>-<language>_<author>"; an older cache has only the id and the language.
            name = _filename(f"{entry.get('technique') or entry.get('id')}-{entry.get('name') or language.get('label')}")
            snippets.append({'filename': f"unprotectit-snippet-{name}.{_filename(language.get('code_class') or 'txt')}",
                             'bytes': str(entry.get('plain_code') or '').encode()})
    return rules + snippets, len(rules), len(snippets)


def _result(cache, words, notes):
    shown = ', '.join(f"`{_cell(word)}`" for word in words)
    site = str(settings.APIURL['unprotectit']['url']).replace('/api', '').rstrip('/')
    site = site if _SITE_RE.fullmatch(site) else ''
    rows = [_technique(entry, site) for entry in cache.get('techniques', {}).values()
            if _matches(entry, _SEARCHED['techniques'], words)]
    uploads, rules, snippets = _files(cache, words)
    if not rows and not uploads:
        return _text('\n\n'.join(notes + [f"Unprotect.it has nothing for {shown}."]))
    limit = max(1, int(getattr(settings, 'MAX_TECHNIQUES', 20)))
    section = {'preamble': f"Unprotect.it results for {shown}:"}
    lines = []
    if rows:
        section.update(render='table', records=rows[:limit])
        if len(rows) > limit:
            lines.append(f"_{limit} of {len(rows)} techniques are shown; another word narrows the search._")
    else:
        lines.append('_No technique matches._')
    if uploads:
        lines.append(f"_Attached: {' and '.join(_many(n, what) for n, what in ((rules, 'detection rule'), (snippets, 'code snippet')) if n)}._")
    section['raw_markdown'] = '\n\n'.join(lines + notes)
    return {'source': 'Unprotect.it', 'responses': [section], 'uploads': uploads}


def process(command, channel, username, params, files, conn):
    if not params:
        return _text("Give `@upi` one or more words to search the Unprotect project for, or `rebuildcache`.")
    words = [param for param in params if param != 'rebuildcache']
    notes = []
    if not os.path.isfile(settings.CACHE) or params[0] == 'rebuildcache':
        counts = buildcache()
        if counts is None:
            # Nothing to search: the build failed and there is no cache from before, or a rebuild is all that was asked for.
            if not os.path.isfile(settings.CACHE) or not words:
                return _text(_BUILD_FAILED)
            notes.append(f"_{_BUILD_FAILED} These results are from the cache from before._")
        elif not words:
            return _text(f"Unprotect.it cache rebuilt: {_counts(counts)}.")
        elif params[0] == 'rebuildcache':
            notes.append(f"_Unprotect.it cache rebuilt: {_counts(counts)}._")
    try:
        with open(settings.CACHE, mode='r') as f:
            cache = json.loads(f.read())
        return _result(cache, words, notes)
    except Exception:
        log.exception("unprotectit module error")
        return _text('The Unprotect.it lookup failed; see the bot log for details.')
