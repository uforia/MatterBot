#!/usr/bin/env python3
"""What the reply shows.

A module moved from a vendor library to `requests` so the harness can drive it;
the kind of record chosen by the `type` in the answer; an id from the answer
checked before it goes into the next request's path.
"""

from commands import cmdutils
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

# The hashes MWDB finds an object by: MD5, SHA1, SHA256, SHA512.
_HASH_RE = re.compile(r'^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}|[A-Fa-f0-9]{128})$')
# An object's id, as MWDB answers it. It goes into the next request's path.
# Matched whole (fullmatch): `$` also matches before a final line break, and the id comes from the answer.
_ID_RE = re.compile(r'^[a-f0-9]{64}$')
# The `type` of an object, and the endpoint that has the whole of it.
_ENDPOINTS = {'file': 'file', 'static_config': 'config', 'text_blob': 'blob'}


class _Failed(Exception):
    """A lookup that got no usable answer. str() is the reply, written here."""


def _text(text):
    return {'messages': [{'text': text}]}


def _headers():
    return {
        'Authorization': f"Bearer {settings.APIURL['mwdb']['key']}",
        'Accept': settings.CONTENTTYPE,
    }


def _fetch(path, params=None):
    """The JSON object at `path`, or None if MWDB has no such object."""
    url = settings.APIURL['mwdb']['url'] + path
    with requests.get(url, headers=_headers(), params=params, timeout=(10, 30),
                      allow_redirects=False) as response:
        if response.status_code == 404:
            return None
        if response.status_code in (401, 403):
            raise _Failed('MWDB did not accept the API key, or the key may not do this lookup.')
        if response.status_code == 429:
            raise _Failed('MWDB lookup limit reached, try again later ...')
        if response.status_code != 200:
            raise _Failed('Failed MWDB lookup, try again later ...')
        answer = response.json()
    if not isinstance(answer, dict):
        raise _Failed('Failed MWDB lookup, try again later ...')
    return answer


def _tags(value):
    """`[{'tag': 'a'}, {'tag': 'b'}]` as `a, b`."""
    if not isinstance(value, list):
        return None
    return ', '.join(str(tag['tag']) for tag in value if isinstance(tag, dict) and tag.get('tag')) or None


def _parents(value, with_tags=False):
    """The ids of an object's parents, each followed by its tags if asked."""
    if not isinstance(value, list):
        return None
    parents = []
    for parent in value:
        if not isinstance(parent, dict) or not parent.get('id'):
            continue
        tags = _tags(parent.get('tags')) if with_tags else None
        parents.append(f"{parent['id']} ({tags})" if tags else str(parent['id']))
    return '; '.join(parents) or None


def _fields(*pairs):
    return {'fields': [{'name': name, 'value': value} for name, value in pairs]}


def _file_record(data):
    return _fields(
        ('Filename', data.get('file_name')),
        ('Size', data.get('file_size')),
        ('Filetype', data.get('file_type')),
        ('Submitted', data.get('upload_time')),
        ('Tags', _tags(data.get('tags'))),
        ('MD5', data.get('md5')),
        ('SHA1', data.get('sha1')),
        ('SHA256', data.get('sha256')),
        ('SSDEEP', data.get('ssdeep')),
    )


def _config_record(data):
    return _fields(
        ('Type', data.get('config_type')),
        ('Malware Family', data.get('family')),
        ('Submitted', data.get('upload_time')),
        ('Tags', _tags(data.get('tags'))),
        ('Parents', _parents(data.get('parents'))),
    )


def _blob_record(data):
    return _fields(
        ('Name', data.get('blob_name')),
        ('Type', data.get('blob_type')),
        ('Size', data.get('blob_size')),
        ('Submitted', data.get('upload_time')),
        ('Tags', _tags(data.get('tags'))),
        ('Parents', _parents(data.get('parents'), with_tags=True)),
    )


_SECTIONS = {
    'file': ('File', _file_record),
    'static_config': ('Config', _config_record),
    'text_blob': ('Text blob', _blob_record),
}


def _download(ident):
    """The sample as a ZIP upload, or None: not every key may download."""
    url = settings.APIURL['mwdb']['url'] + f'file/{ident}/download/zip'
    try:
        with requests.get(url, headers=_headers(), timeout=(10, 30), allow_redirects=False) as response:
            if response.status_code != 200:
                return None
            return {'filename': f'mwdb-{ident}.zip', 'bytes': response.content}
    except Exception:
        log.exception("mwdb module: the sample download failed")
        return None


def _lookup_hash(value):
    """The object with this hash, as a structured result. None if MWDB has none."""
    value = value.lower()
    # Only a file is found by its MD5, SHA1 or SHA512. A SHA256 is also the id
    # of a config or a text blob, so that asks what kind of object it is first.
    by_id = len(value) == 64
    data = _fetch(f'object/{value}' if by_id else f'file/{value}')
    if data is None:
        return None
    kind, ident = data.get('type'), data.get('id')
    if kind not in _ENDPOINTS or not isinstance(ident, str) or not _ID_RE.fullmatch(ident):
        raise _Failed('Failed MWDB lookup, try again later ...')
    if by_id:
        data = _fetch(f'{_ENDPOINTS[kind]}/{ident}') or data
    paragraph, record = _SECTIONS[kind]
    result = {'source': 'MWDB', 'responses': [
        {'paragraph': paragraph, 'preamble': f'Lookup of `{value}`:', 'records': [record(data)]},
    ]}
    if kind == 'file':
        upload = _download(ident)
        if upload:
            result['responses'].append({'preamble': f"Sample attached: `{upload['filename']}`"})
            result['uploads'] = [upload]
    return result


def _blob_parents(blobs):
    """Add its parents to every blob of a search answer; the list has none."""
    def parents(blob):
        ident = blob.get('id')
        if not isinstance(ident, str) or not _ID_RE.fullmatch(ident):
            return None
        try:
            return (_fetch(f'object/{ident}') or {}).get('parents')
        except Exception:
            return None

    pool = ThreadPoolExecutor(max_workers=min(len(blobs), 6))
    try:
        futures = {pool.submit(parents, blob): blob for blob in blobs}
        done, _not_done = concurrent.futures.wait(list(futures), timeout=25)
        for future in done:
            futures[future]['parents'] = future.result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _search_blobs(words):
    """The text blobs that hold any of `words`. None if there is none."""
    # A phrase: several words, or one with a character the query language reads.
    phrase = ' '.join(word.replace('"', '').replace('\\', '') for word in words).strip()
    if not phrase:
        return None
    answer = _fetch('blob', params={'query': f'multi:"{phrase}"'})
    if answer is None:
        return None
    blobs = answer.get('blobs')
    if not isinstance(blobs, list):
        raise _Failed('Failed MWDB lookup, try again later ...')
    blobs = [blob for blob in blobs if isinstance(blob, dict)]
    if not blobs:
        return None
    _blob_parents(blobs)
    shown = phrase.replace('`', '')
    return {'source': 'MWDB', 'responses': [{
        'paragraph': 'Text blobs',
        'preamble': f'Text blobs that hold `{shown}`:',
        'records': [_blob_record(blob) for blob in blobs],
        'render': 'table',
    }]}


@cmdutils.ai_accepts(cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    words = [_.replace('[', '').replace(']', '') for _ in params]
    mode = words[0] if words[0] in ('blob', 'hash') else None
    if mode:
        words = words[1:]
        if not words:
            return _text(f"MWDB Error: please specify what `{mode}` to search for!")
    if not settings.APIURL['mwdb']['key']:
        return _text('Error: the MWDB module requires a valid API key.')
    try:
        # One hash is looked up as an object. Anything else is searched for in
        # the text blobs: several words, a word that is no hash, or `blob <text>`.
        if mode != 'blob' and len(words) == 1 and _HASH_RE.match(words[0]):
            result = _lookup_hash(words[0])
        else:
            result = _search_blobs(words)
        # The module shares the @ioc bind with many others, and stays silent
        # when it has nothing to add.
        return result or {'messages': []}
    except _Failed as failed:
        return _text(str(failed))
    except Exception:
        # Never the exception's text: an HTTP error's string carries the request
        # URL. The traceback is in the log; the channel gets a flat line.
        log.exception("mwdb module error")
        return _text('The MWDB lookup failed; see the bot log for details.')
