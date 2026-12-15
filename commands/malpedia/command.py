#!/usr/bin/env python3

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

def _cell(value):
    """Text from the API, made safe for a code span."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


@cmdutils.ai_accepts(cmdutils.MD5, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = params[0].replace('[.]','.')
        headers = {
            'Content-Type': settings.CONTENTTYPE,
        }
        # Only a real key is sent: the actor and family searches need none, and
        # Malpedia refuses every request that carries a token it does not know.
        key = settings.APIURL['malpedia']['key']
        if key and not str(key).startswith('<'):
            headers['Authorization'] = 'apitoken %s' % (key,)
        try:
            hash_algo = None
            bytes = None
            filename = None
            text = None
            messages = []
            if re.search(r"^[A-Fa-f0-9]{32}$", params):
                hash_algo = 'md5'
            elif re.search(r"^[A-Fa-f0-9]{64}$", params):
                hash_algo = 'sha256'
            if hash_algo:
                apipath = 'get/sample/%s/zip' % (params,)
                uploads = None
                with requests.get(settings.APIURL['malpedia']['url'] + apipath, headers=headers, timeout=(10, 30)) as response:
                    json_response = response.json()
                    if not isinstance(json_response, dict):
                        json_response = {}
                    if 'detail' in json_response:
                        # You don't have a registered account/API key to get samples!
                        detail = str(json_response['detail'])
                        if 'not found' not in detail.lower():
                            text = 'Malpedia hash search for `%s`: `%s`' % (params, _cell(detail))
                    elif 'zipped' in json_response:
                        # We found a sample!
                        filename = params
                        bytes = base64.b64decode(json_response['zipped'].encode())
                        text = 'Malpedia hash search for `%s`:\n' % (params,)
                        if filename and bytes:
                            uploads = [{'filename': filename, 'bytes': bytes}]
                if text:
                    messages.append({'text': text, 'uploads': uploads})
            if re.search(r"^[A-Za-z0-9]+$", params):
                def _fetch_malpedia(apipath):
                    with requests.get(settings.APIURL['malpedia']['url'] + apipath, headers=headers, timeout=(10, 30)) as response:
                        return response.json()

                pool = ThreadPoolExecutor(max_workers=2)
                try:
                    actors_fut = pool.submit(_fetch_malpedia, 'find/actor/%s' % (params,))
                    families_fut = pool.submit(_fetch_malpedia, 'find/family/%s' % (params,))
                    done, _ = concurrent.futures.wait(
                        (actors_fut, families_fut), timeout=25,
                    )
                    actors = actors_fut.result() if actors_fut in done else None
                    families = families_fut.result() if families_fut in done else None
                finally:
                    pool.shutdown(wait=False, cancel_futures=True)
                # A list is an answer. An object is Malpedia saying why there is
                # none: {"detail": "Invalid token."}.
                refused = [answer['detail'] for answer in (actors, families)
                           if isinstance(answer, dict) and 'detail' in answer]
                if refused:
                    messages.append({'text': 'Malpedia name search for `%s`: `%s`' % (params, _cell(refused[0]))})
                actors = [actor for actor in actors if isinstance(actor, dict)] if isinstance(actors, list) else None
                families = [family for family in families if isinstance(family, dict)] if isinstance(families, list) else None
                if actors:
                    items = {}
                    subtrees = ('Malwares', 'Matrices', 'Mitigations', 'Techniques', 'Tools')
                    for subtree in subtrees:
                        items[subtree] = set()
                    text = 'Malpedia actor search for `%s`:' % (params,)
                    mitre_lookups = []
                    for actor in actors:
                        actornames = [name for name in [actor.get('common_name')] + list(actor.get('synonyms') or [])
                                      if isinstance(name, str)]
                        if not actornames:
                            continue
                        # Now find the common tools this actor uses
                        text += '\n**Actor names/synonyms**: `' + '`, `'.join(_cell(name) for name in sorted(actornames, key=str.lower)) + '`'
                        for actorname in actornames:
                            if re.search(r"^G[0-9]{4}$", actorname):
                                mitre_lookups.append(actorname)
                    if mitre_lookups:
                        def _fetch_mitre(actorname):
                            try:
                                # Not `headers`: that carries the Malpedia token, and this is another host.
                                with requests.get(settings.APIURL['mitre']['url'] + 'Actors/' + actorname,
                                                  headers={'Content-Type': settings.CONTENTTYPE}, timeout=(10, 30)) as response:
                                    return response.json()
                            except Exception:
                                return None

                        pool = ThreadPoolExecutor(max_workers=min(len(mitre_lookups), 6))
                        try:
                            futures = [pool.submit(_fetch_mitre, name) for name in mitre_lookups]
                            done, _ = concurrent.futures.wait(futures, timeout=25)
                            for fut in done:
                                mitre = fut.result()
                                if not mitre:
                                    continue
                                for subtree in subtrees:
                                    if subtree in mitre and len(mitre[subtree])>0:
                                        for mitrecode in sorted(mitre[subtree], key=str.lower):
                                            name = ' '.join(mitre[subtree][mitrecode]['name'])
                                            mitreid = mitrecode
                                            items[subtree].add((mitreid, name))
                        finally:
                            pool.shutdown(wait=False, cancel_futures=True)
                    text += '\n'
                    if '**Actor names/synonyms**' in text:
                        messages.append({'text': text})
                    for subtree in subtrees:
                        if len(items[subtree])>0:
                            text = '**Associated** `'+subtree+'` **TTPs for** `%s`:' % (params,)
                            text += '\n\n'
                            text += '| Name(s) |\n'
                            text += '|:- |\n'
                            text += '| '
                            for mitreid, name in sorted(items[subtree]):
                                # A MITRE ID in bold only when it is one; every name in a code span.
                                shown = '**'+mitreid+'**' if re.fullmatch(r'[A-Z]{1,2}\d{4}(\.\d{3})?', str(mitreid)) else '`'+_cell(mitreid)+'`'
                                text += shown+': `'+_cell(name)+'`, '
                            text = text[:-2]
                            text += ' |\n'
                            text += '\n\n'
                            messages.append({'text': text})
                if families:
                    text = 'Malpedia malware search for `%s`:' % (params,)
                    for family in families:
                        malwarenames = [name for name in [family.get('name')] + list(family.get('alt_names') or [])
                                        if isinstance(name, str)]
                        if not malwarenames:
                            continue
                        entry = '`, `'.join(_cell(name) for name in sorted(malwarenames, key=str.lower))
                        text += '\n**Malware family**: `' + entry + '`'
                    if '**Malware family**' in text:
                        messages.append({'text': text})
        except Exception:
            log.exception("malpedia module error")
            messages.append({'text': 'The Malpedia lookup for `%s` failed; see the bot log for details.' % (_cell(params),)})
        finally:
            return {'messages': messages}
