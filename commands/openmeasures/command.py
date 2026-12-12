#!/usr/bin/env python3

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

# Search term: 1-200 printable chars, reject control chars.
QUERY_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,200}$')
# The sites the API takes, one per request (its `site` parameter is an enum).
ALLOWED_SITES = {
    '4chan', '8kun', 'bitchute_comment', 'bitchute_video', 'bluesky', 'fediverse', 'gab', 'gettr',
    'kiwifarms', 'lbry_comment', 'lbry_video', 'mewe', 'minds', 'ok', 'parler', 'poal',
    'rumble_comment', 'rumble_video', 'rutube_comment', 'rutube_video', 'telegram', 'tiktok_comment',
    'tiktok_video', 'truth_social', 'vk', 'whatsapp', 'win', 'wimkin',
}
_FREE_TIER = '_Without a key, Open Measures only serves posts older than about six months._'


def _normalize_query(raw):
    if not raw:
        return None
    q = raw.strip()
    if not q:
        return None
    return q if QUERY_RE.match(q) else None


def _normalize_sites(raw):
    """The configured sites the API knows, in the order given and each once."""
    parts = [p.strip().lower() for p in str(raw or '').split(',') if p.strip()]
    return list(dict.fromkeys(p for p in parts if p in ALLOWED_SITES))


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _trim(value, n):
    s = str(value or '')
    return s if len(s) <= n else s[:n - 1].rstrip() + '…'


def _when(value):
    # Telegram and Gettr give seconds since 1970, the others a date string.
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value or '')


def _hits(payload):
    """(posts, how many the site has, the field with the date, the field with the text); None when it is not an answer."""
    inner = payload.get('hits') if isinstance(payload, dict) else None
    if not isinstance(inner, dict) or not isinstance(inner.get('hits'), list):
        return None
    total = inner.get('total')
    if isinstance(total, dict):
        total = total.get('value')
    if not isinstance(total, int) or isinstance(total, bool):
        total = len(inner['hits'])
    return inner['hits'], total, payload.get('created_key'), payload.get('content_key')


def _format(query, answers, keyed):
    """`answers` is [(site, posts, total, date field, text field)], in the order the sites were asked."""
    sites = ', '.join(site for site, *_ in answers)
    shown = sum(len(posts) for _, posts, *_ in answers)
    if not shown:
        lines = [f"Open Measures: no results for `{_cell(query)}` (sites: `{_cell(sites)}`)."]
    else:
        total = sum(total for _, _, total, *_ in answers)
        lines = [f"Open Measures results for `{_cell(query)}` on `{_cell(sites)}` — showing {shown} of {total}:", '']
        number = 0
        for site, posts, _, created_key, content_key in answers:
            for post in posts:
                source = post.get('_source') if isinstance(post, dict) else None
                if not isinstance(source, dict):
                    continue
                number += 1
                when = _when(source.get(created_key)) if isinstance(created_key, str) else ''
                text = source.get(content_key) if isinstance(content_key, str) else ''
                url = source.get('url') or source.get('link') or ''
                lines.append(f"**{number}. `{_cell(site)}`** · `{_cell(when) or '?'}`")
                if text:
                    # Wrap in inline-code so upstream post text can't inject
                    # @-mentions or markdown links via the blockquote.
                    lines.append(f"> `{_trim(_cell(text), 300)}`")
                if url and isinstance(url, str):
                    # Defanged and in a code span: a fringe domain is not auto-linked in the channel.
                    lines.append(f"  ↳ `{_cell(url.replace('http://', 'hxxp://').replace('https://', 'hxxps://'))}`")
                lines.append('')
    if not keyed:
        lines.extend(['' if lines[-1] else None, _FREE_TIER])
    return '\n'.join(line for line in lines if line is not None).rstrip()


def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': "Usage: `@openmeasures <search term>`."}]}

    raw = ' '.join(params)
    query = _normalize_query(raw)
    if not query:
        return {'messages': [{'text': "Open Measures: query rejected (1-200 printable chars)."}]}

    cfg = getattr(settings, 'APIURL', {}).get('openmeasures', {})
    base = (cfg.get('url') or '').rstrip('/') + '/'
    key = cfg.get('key') or ''
    keyed = bool(key) and not key.startswith('<')
    sites = _normalize_sites(getattr(settings, 'DEFAULT_SITES', '')) or ['telegram']
    max_results = int(getattr(settings, 'MAX_RESULTS', 8))
    max_chars = int(getattr(settings, 'MAX_OUTPUT_CHARS', 8000))
    # The API takes one site per request, so the results are shared between the sites.
    per_site = max(1, max_results // len(sites))

    headers = {
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot Open Measures module',
    }
    if keyed:
        headers['X-API-KEY'] = key

    answers = []
    for site in sites:
        try:
            resp = requests.get(
                base + 'content',
                params={'term': query, 'site': site, 'limit': per_site, 'sortdesc': 'true'},
                headers=headers,
                allow_redirects=False,
                timeout=(10, 30),
            )
        except requests.RequestException:
            log.exception("openmeasures request failed")
            return {'messages': [{'text': 'The Open Measures lookup failed; see the bot log for details.'}]}

        if resp.status_code == 401 or resp.status_code == 403:
            return {'messages': [{'text': 'Open Measures: authentication failed — clear `key` for free tier or set a valid paid key.'}]}
        if resp.status_code == 429:
            return {'messages': [{'text': 'Open Measures: rate-limited (HTTP 429). Free tier is ~39 req/day per source IP.'}]}
        if resp.status_code != 200:
            return {'messages': [{'text': f"Open Measures returned HTTP {resp.status_code}."}]}

        try:
            payload = resp.json()
        except ValueError:
            log.exception("openmeasures returned non-JSON")
            return {'messages': [{'text': 'Open Measures returned a non-JSON response.'}]}

        found = _hits(payload)
        if found is None:
            return {'messages': [{'text': f"Open Measures: unrecognised response shape for `{_cell(query)}`."}]}
        answers.append((site, found[0][:per_site]) + found[1:])

    text = _format(query, answers, keyed)
    if len(text) > max_chars:
        text = text[:max_chars - 32].rsplit('\n', 1)[0] + '\n_…output truncated._'
    return {'messages': [{'text': text}]}
