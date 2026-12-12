#!/usr/bin/env python3

import re
from datetime import datetime, timezone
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

MAX_QUERY = 200
FAILED = 'Failed 4plebs search, try again later ...'
NO_RESULTS = {'error': 'No results found.'}
# Board names and post numbers go into a bare link, so they must be plain ASCII.
_BOARD_RE = re.compile(r'[a-z0-9]{1,10}')
_NUMBER_RE = re.compile(r'[0-9]{1,20}')

def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    value = str(value)
    return value if _NUMBER_RE.fullmatch(value) else None

def _boards():
    boards = settings.BOARDS if isinstance(settings.BOARDS, (list, tuple)) else []
    return [board for board in boards if isinstance(board, str) and _BOARD_RE.fullmatch(board)]

def _excerpt(comment, query):
    """At most EXCERPT characters of the comment on one line, from just before the first search term found."""
    text = ' '.join(_cell(comment).split())
    size = settings.EXCERPT
    if len(text) <= size:
        return text
    start = 0
    for term in re.findall(r'[^\s"|]+', query):
        found = None if term.startswith('-') else re.search(re.escape(term), text, re.IGNORECASE)
        if found:
            start = max(0, min(found.start() - size // 4, len(text) - size))
            break
    return ('…' if start else '') + text[start:start + size] + ('…' if start + size < len(text) else '')

def _row(post, boards, query):
    """One table row for a post, or None when the post is not an object."""
    if not isinstance(post, dict):
        return None
    when = '-'
    timestamp = _number(post.get('timestamp'))
    if timestamp:
        try:
            when = datetime.fromtimestamp(int(timestamp), timezone.utc).strftime('%Y-%m-%d %H:%M')
        except (OverflowError, OSError, ValueError):
            pass
    comment = post.get('comment')
    excerpt = _excerpt(comment, query) if isinstance(comment, str) else ''
    excerpt = f'`{excerpt}`' if excerpt else '-'
    board = post.get('board')
    board = board.get('shortname') if isinstance(board, dict) else None
    num, thread, subnum = (_number(post.get(field)) for field in ('num', 'thread_num', 'subnum'))
    link = '-'
    if board in boards and num and thread:
        anchor = num if subnum in (None, '0') else f'{num}_{subnum}'
        link = f"{settings.APIURL['fourplebs']['archive']}{board}/thread/{thread}/#{anchor}"
    return f"| {when} | {excerpt} | {link} |\n"

def process(command, channel, username, params, files, conn):
    messages = []
    query = ' '.join(params).strip() if params else ''
    if not query:
        return {'messages': [{'text': 'You must specify text to search the 4plebs archive for, for example `@4plebs mattermost`!'}]}
    if len(query) > MAX_QUERY:
        return {'messages': [{'text': f'That search text is too long (at most {MAX_QUERY} characters).'}]}
    boards = _boards()
    if not boards:
        return {'messages': [{'text': 'No 4plebs boards to search: set BOARDS to board short names such as `pol`.'}]}
    where = ', '.join(f'/{board}/' for board in boards)
    shown = _cell(query)
    headers = {
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for 4plebs v1.0 (+https://github.com/uforia/MatterBot)',
    }
    try:
        search = {'boards': '.'.join(boards), 'text': query, 'order': 'desc'}
        with requests.get(settings.APIURL['fourplebs']['url'], params=search, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
            if response.status_code == 429:
                seconds = _number(response.headers.get('Retry-After'))
                wait = f'in {seconds} seconds' if seconds else 'later'
                messages.append({'text': f'4plebs search limit reached (a few searches a minute), try again {wait} ...'})
                return {'messages': messages}
            # 4plebs documents "no results" as HTTP 500; the live API answers it with 200.
            if response.status_code not in (200, 500):
                log.warning(f"4plebs search answered HTTP {response.status_code}")
                messages.append({'text': FAILED})
                return {'messages': messages}
            status, json_response = response.status_code, response.json()
        if json_response == NO_RESULTS:
            messages.append({'text': f'No posts in the 4plebs archive of 4chan {where} contain: `{shown}`'})
            return {'messages': messages}
        page = json_response.get('0') if isinstance(json_response, dict) else None
        posts = page.get('posts') if isinstance(page, dict) else None
        # Only the API's own "No results found." answer may say that nothing was found.
        if status != 200 or not isinstance(posts, list):
            if status != 200:
                log.warning(f"4plebs search answered HTTP {status}")
            messages.append({'text': FAILED})
            return {'messages': messages}
        rows = [row for row in (_row(post, boards, query) for post in posts) if row][:settings.LIMIT]
        if not rows:
            messages.append({'text': FAILED})
            return {'messages': messages}
        meta = json_response.get('meta')
        total = _number(meta.get('total_found')) if isinstance(meta, dict) else None
        message = f"**4plebs archive search of 4chan {where} for:** `{shown}`\n\n"
        message += f"Posts found: {total}, the newest {len(rows)} shown.\n\n" if total else f"The newest {len(rows)} posts found.\n\n"
        message += "| Date (UTC) | Excerpt | Post |\n"
        message += "| :- | :- | :- |\n"
        message += ''.join(rows)
        messages.append({'text': message})
    except Exception:
        log.exception("fourplebs module error")
        messages.append({'text': 'The 4plebs search failed; see the bot log for details.'})
    return {'messages': messages}
