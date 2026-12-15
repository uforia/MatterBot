#!/usr/bin/env python3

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

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def process(command, channel, username, params, files, conn):
    messages = []
    try:
        if len(params):
            stripchars = ' `\n\r\'\"'
            regex = re.compile('[%s]' % stripchars)
            headers = {
                'Content-Type': settings.CONTENTTYPE,
            }
            query = params[0]
            if query == 'rebuildcache' or not Path(settings.CACHE).is_file():
                with requests.get(settings.APIURL['lolbas']['url'], headers=headers, timeout=(10, 30)) as response:
                    json_response = response.json()
                    if len(json_response):
                        with open(settings.CACHE, mode='w') as f:
                            cache = json.dumps(json_response)
                            f.write(cache)
                            message = "LOLBAS cache rebuilt."
                            messages.append({'text': message})
            if Path(settings.CACHE).is_file():
                with open(settings.CACHE,'r') as f:
                    lolbass = json.load(f)
                fields = [
                    'Commands',
                    'Full_Path',
                    'Resources',
                ]
                for lolbas in lolbass:
                    found = False
                    filename = query.lower()
                    if filename == lolbas['Name'].lower():
                        uploads = []
                        description = lolbas['Description']
                        message =  '\n| **LOLBAS** | `%s` |' % (_cell(filename),)
                        message += '\n| :- | :- |'
                        message += '\n| **Description** | `%s` |' % (_cell(description),)
                        for field in fields:
                            if field == 'Commands':
                                count = 0
                                for command in lolbas['Commands']:
                                    count += 1
                                    cmd = command['Command']
                                    usecase = command['Usecase']
                                    privs = command['Privileges']
                                    mitreid = command['MitreID']
                                    message += '\n| **Command** #%d | `%s`: `%s` |' % (count,_cell(cmd),_cell(usecase))
                                    message += '\n| **Context** #%d | MitreID: `%s` - Privileges: `%s` |' % (count,_cell(mitreid),_cell(privs))
                            if field == 'Full_Path':
                                count = 0
                                full_paths = set()
                                for full_path in lolbas['Full_Path']:
                                    count += 1
                                    full_paths.add(full_path['Path'])
                                message += '\n| **Full Paths** | %d: `%s` |' % (count,'`, `'.join(_cell(p) for p in sorted(full_paths, key=str)))
                            if field == 'Resources':
                                count = 0
                                urls = set()
                                for resource in lolbas['Resources']:
                                    count += 1
                                    url = resource['Link']
                                    # A link only for a plain web address; any other text in a code span.
                                    urls.add('[%s](%s)' % (url,url) if re.fullmatch(r'https?://[^\s()\[\]<>`|]+', str(url)) else '`%s`' % _cell(url))
                                message += '\n| **URLs** | %d: %s |' % (count,', '.join(sorted(urls)))
                        if 'Detection' in lolbas:
                            urls = set()
                            detections = set()
                            iocs = set()
                            for detection in lolbas['Detection']:
                                for type in detection:
                                    detections.add(type)
                                    if 'http' in detection[type]:
                                        urls.add(detection[type])
                                    else:
                                        iocs.add(detection[type])
                            try:
                                for url in urls:
                                    with requests.get(url, headers=headers, timeout=(10, 30)) as response:
                                        uploads.append({'filename': Path(url).name, 'bytes': response.content})
                            except:
                                pass
                        if len(detections):
                            message += '\n| **Detections** | `%s`, `%s` |' % ('`, `'.join(_cell(d) for d in sorted(detections, key=str)),
                                                                          '`, `'.join(_cell(i) for i in sorted(iocs, key=str)))
                        if len(uploads):
                            messages.append({'text': message, 'uploads': uploads})
                        else:
                            messages.append({'text': message})
    except Exception:
        log.exception("lolbas module error")
        messages.append({'text': 'The LOLBAS lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
