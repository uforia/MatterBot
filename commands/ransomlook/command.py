#!/usr/bin/env python3

import base64
import collections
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

class _Unanswered(Exception):
    """RansomLook answered with something other than 200."""


def _answer(endpoint, headers):
    """The API's answer, or _Unanswered: an error page is HTML and has no JSON to read."""
    response = requests.get(url=endpoint, headers=headers, timeout=(10, 30))
    if response.status_code != 200:
        raise _Unanswered(response.status_code)
    return response


def _matches(query, names):
    """The names that contain the query; the one that equals it, if there is one."""
    if not isinstance(names, list):
        return []
    wanted = query.lower()
    found = [name for name in names if isinstance(name, str) and wanted in name.lower()]
    exact = [name for name in found if name.lower() == wanted]
    return exact or found


def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def process(command, channel, username, params, files, conn):
    stripchars = r'\|\`\r\n\'\"'
    regex = re.compile('[%s]' % stripchars)
    messages = []
    headers = {
        'accept': 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'MatterBot RansomLook.io API integration',
    }
    try:
        query = None
        querytype = None
        limit = None
        messages = []
        uploads = []
        if len(params)>0:
            querytypes = (
                'group',
                'groups',
                'market',
                'markets',
                'posts',
            )
            querytype = params[0].lower()
            if querytype not in querytypes:
                messages.append({'text': 'Please specify one of `%s`!' % '`, `'.join(querytypes)})
            if len(params)>1:
                query = params[1:]
                try:
                    if isinstance(int(query[-1]),int):
                        limit = int(query[-1])
                        query = query[:-1]
                except ValueError:
                    limit = int(settings.LIMIT)
                query = ' '.join(query)
            else:
                limit = int(settings.LIMIT)
        if querytype:
            if querytype == 'group':
                if query:
                    endpoint = settings.APIURL['ransomlook']['url']+'groups'
                    with _answer(endpoint, headers) as response:
                        json_response = response.json()
                        candidates = _matches(query, json_response)
                        if not candidates:
                            messages.append({'text': f"No group matches `{query}`. `@ransomlook groups` lists them all."})
                        elif len(candidates)>1:
                            message = 'Please be more specific, as multiple groups match your query: `%s`' % '`, `'.join(_cell(candidate) for candidate in candidates)
                            messages.append({'text': message})
                        else:
                            endpoint = settings.APIURL['ransomlook']['url']+f"group/{candidates[0]}"
                            with _answer(endpoint, headers) as response:
                                groupinfo = response.json()[0]
                                if len(response.json())>1:
                                    posts = response.json()[1]
                                if len(groupinfo):
                                    message = f"**Ransomlook Group Information for `{query}`**\n"
                                    message += '\n\n'
                                    meta = groupinfo['meta'] if groupinfo['meta'] else 'N/A'
                                    message += f"**Description:** `{_cell(meta)}`\n\n"
                                    if 'locations' in groupinfo:
                                        locations = groupinfo['locations']
                                        fields = collections.OrderedDict({
                                            'fqdn': 'FQDN',
                                            'title': 'Title',
                                            'available': 'Active',
                                            'updated': 'Last Update',
                                        })
                                        for field in fields:
                                            message += f"| {fields[field]} "
                                        message += '|\n'
                                        for field in fields:
                                            if field in ('fqdn', 'title'):
                                                message += "| :- "
                                            else:
                                                message += "| -: "
                                        message += '|\n'
                                        for location in locations:
                                            for field in fields:
                                                if field in location:
                                                    if field in ('available',):
                                                        value = 'Yes' if location[field] else 'No'
                                                    else:
                                                        value = location[field]
                                                        if value:
                                                            value = '`'+_cell(value)+'`'
                                                        else:
                                                            value = ' - '
                                                    message += f"| {value} "
                                            message += '|\n'
                                            if len(uploads)<10:
                                                if location.get('screen'):
                                                    # Named after the group that was looked up; it was the last name in the list.
                                                    filename = candidates[0]+'-'+str(location.get('fqdn'))+'-'+str(location.get('lastscrape')).split(' ')[0]+'.png'
                                                    png = base64.b64decode(location['screen'])
                                                    uploads.append({'filename': filename, 'bytes': png})
                                        message += "\n\n"
                                        if len(posts):
                                            count = 1
                                            fields = collections.OrderedDict({
                                                'post_title': 'Title',
                                                'description': 'Description',
                                                'discovered': 'Timestamp',
                                            })
                                            for field in fields:
                                                message += f"| {fields[field]} "
                                            message += '|\n'
                                            for field in fields:
                                                if field in ('post_title', 'description'):
                                                    message += "| :- "
                                                else:
                                                    message += "| -: "
                                            message += '|\n'
                                            for post in posts:
                                                if count > limit:
                                                    break
                                                for field in fields:
                                                    if field in post:
                                                        value = _cell(post[field])
                                                        value = '`'+value+'`' if len(value) else 'Unavailable'
                                                        message += f"| {value} "
                                                    else:
                                                        message += '| - '
                                                count += 1
                                                message += '|\n'
                                if len(uploads):
                                    messages.append({'text': message, 'uploads': uploads})
                                else:
                                    messages.append({'text': message})
                else:
                    message = 'Please specify a (partial) group name to query!'
                    messages.append({'text': message})
            if querytype == 'groups':
                endpoint = settings.APIURL['ransomlook']['url']+'groups'
                with _answer(endpoint, headers) as response:
                    json_response = response.json()
                    if len(json_response):
                        count = 1
                        message = '**Ransomlook Groups List**\n\n'
                        message += '| Group ' * settings.WIDTH + '|\n'
                        message += '| :- ' * settings.WIDTH + '|\n'
                        for group in sorted(json_response):
                            message += f"| `{_cell(group)}` "
                            if not count % settings.WIDTH:
                                message += '|\n'
                            count += 1
                        message += '\n\n'
                        messages.append({'text': message})
            if querytype == 'market':
                if query:
                    endpoint = settings.APIURL['ransomlook']['url']+'markets'
                    with _answer(endpoint, headers) as response:
                        json_response = response.json()
                        candidates = _matches(query, json_response)
                        if not candidates:
                            messages.append({'text': f"No market matches `{query}`. `@ransomlook markets` lists them all."})
                        elif len(candidates)>1:
                            message = 'Please be more specific, as multiple markets match your query: `%s`' % '`, `'.join(_cell(candidate) for candidate in candidates)
                            messages.append({'text': message})
                        else:
                            endpoint = settings.APIURL['ransomlook']['url']+f"market/{candidates[0]}"
                            with _answer(endpoint, headers) as response:
                                marketinfo = response.json()[0]
                                if len(response.json())>1:
                                    posts = response.json()[1]
                                if len(marketinfo):
                                    message = f"**Ransomlook Market Information for `{query}`**\n"
                                    message += '\n\n'
                                    meta = marketinfo['meta'] if marketinfo['meta'] else 'N/A'
                                    message += f"**Description:** `{_cell(meta)}`\n\n"
                                    if 'locations' in marketinfo:
                                        locations = marketinfo['locations']
                                        fields = collections.OrderedDict({
                                            'fqdn': 'FQDN',
                                            'title': 'Title',
                                            'available': 'Active',
                                            'updated': 'Last Update',
                                        })
                                        for field in fields:
                                            message += f"| {fields[field]} "
                                        message += '|\n'
                                        for field in fields:
                                            if field in ('fqdn', 'title'):
                                                message += "| :- "
                                            else:
                                                message += "| -: "
                                        message += '|\n'
                                        for location in locations:
                                            for field in fields:
                                                if field in location:
                                                    if field in ('available',):
                                                        value = 'Yes' if location[field] else 'No'
                                                    else:
                                                        value = location[field]
                                                        if value:
                                                            value = '`'+_cell(value)+'`'
                                                        else:
                                                            value = ' - '
                                                    message += f"| {value} "
                                            message += '|\n'
                                            if len(uploads)<10:
                                                if location.get('screen'):
                                                    # Named after the market that was looked up; it was the last name in the list.
                                                    filename = candidates[0]+'-'+str(location.get('fqdn'))+'-'+str(location.get('lastscrape')).split(' ')[0]+'.png'
                                                    png = base64.b64decode(location['screen'])
                                                    uploads.append({'filename': filename, 'bytes': png})
                                        message += "\n\n"
                                        if len(posts):
                                            count = 1
                                            fields = collections.OrderedDict({
                                                'post_title': 'Title',
                                                'description': 'Description',
                                                'discovered': 'Timestamp',
                                            })
                                            for field in fields:
                                                message += f"| {fields[field]} "
                                            message += '|\n'
                                            for field in fields:
                                                if field in ('post_title', 'description'):
                                                    message += "| :- "
                                                else:
                                                    message += "| -: "
                                            message += '|\n'
                                            for post in posts:
                                                if count > limit:
                                                    break
                                                for field in fields:
                                                    if field in post:
                                                        value = _cell(post[field])
                                                        value = '`'+value+'`' if len(value) else 'Unavailable'
                                                        message += f"| {value} "
                                                    else:
                                                        message += '| - '
                                                count += 1
                                                message += '|\n'
                                if len(uploads):
                                    messages.append({'text': message, 'uploads': uploads})
                                else:
                                    messages.append({'text': message})
                else:
                    message = 'Please specify a (partial) market name to query!'
                    messages.append({'text': message})
            if querytype == 'markets':
                endpoint = settings.APIURL['ransomlook']['url']+'markets'
                with _answer(endpoint, headers) as response:
                    json_response = response.json()
                    if len(json_response):
                        count = 1
                        message = '**Ransomlook Markets List**\n\n'
                        message += '| Market ' * settings.WIDTH + '|\n'
                        message += '| :- ' * settings.WIDTH + '|\n'
                        for market in sorted(json_response):
                            message += f"| `{_cell(market)}` "
                            if not count % settings.WIDTH:
                                message += '|\n'
                            count += 1
                        message += '\n\n'
                        messages.append({'text': message})
            if querytype == 'posts':
                endpoint = settings.APIURL['ransomlook']['url']+f"recent/{limit}"
                filter = None
                if query:
                    filter = query
                with _answer(endpoint, headers) as response:
                    json_response = response.json()
                    if len(json_response):
                        count = 1
                        if filter:
                            message = f"**Ransomlook Posts matching `{filter}`** - Last `{limit}` entries\n\n"
                        else:
                            message = f"**Ransomlook Posts** - Last `{limit}` entries\n\n"
                        fields = collections.OrderedDict({
                            'discovered': 'Timestamp',
                            'group_name': 'Group',
                            'post_title': 'Title',
                            'description': 'Description',
                            'screen': 'Screenshot',
                        })
                        for field in fields:
                            message += f"| {fields[field]} "
                        message += '|\n'
                        message += "| :- " * len(fields) + "|\n"
                        count = 1
                        content = False
                        for post in json_response:
                            messageline = ""
                            if count < limit:
                                for field in fields:
                                    value = None
                                    if field in post:
                                        if post[field]:
                                            if field == 'screen':
                                                # A link only for a plain path; its text in a code span, so that
                                                # no ']' in it (or '%5D' unquoted) can end the link text.
                                                if re.fullmatch(r'[\w./%+=~-]+', str(post[field])):
                                                    url = settings.APIURL['ransomlook']['url'].replace('/api','')+post[field]
                                                    desc = urllib.parse.unquote_plus(post[field].split('/')[-1])
                                                    value = f"[`{_cell(desc)}`]({url})"
                                                else:
                                                    value = '`'+_cell(post[field])+'`'
                                            else:
                                                value = regex.sub(' ', urllib.parse.unquote_plus(post[field].replace('`','')))
                                            if len(value)>400:
                                                value = value[:396] + ' ...'
                                        else:
                                            value = 'N/A'
                                    else:
                                        value = 'N/A'
                                    if field in ('discovered', 'group_name', 'post_title', 'description'):
                                        value = '`'+value+'`'
                                    messageline += f"| {value} "
                            else:
                                break
                            messageline += '|\n'
                            if filter:
                                if filter.lower() in messageline.lower():
                                    message += messageline
                                    content = True
                            else:
                                message += messageline
                                content = True
                            count += 1
                        message += '\n\n'
                        if content:
                            messages.append({'text': message})
        else:
            messages.append({'text': f"RansomLook module does not understand type/query: {querytype}/{query}"})
    except _Unanswered as e:
        messages.append({'text': f"RansomLook did not answer the lookup (HTTP {e.args[0]})."})
    except Exception:
        log.exception("ransomlook module error")
        messages.append({'text': 'The RansomLook lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
