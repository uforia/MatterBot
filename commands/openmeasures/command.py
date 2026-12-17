#!/usr/bin/env python3
"""What the reply shows.

A request per site, all at once, its posts as a list (site, date in UTC when
the site gives a time zone, text on one line, address typed `url` so it is
defanged); a site that fails, or has not answered within `DEADLINE` seconds, is
a note, and costs only its own posts.
"""

import concurrent.futures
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
    s = ' '.join(str(value or '').split())
    return s if len(s) <= n else s[:n - 1].rstrip() + '…'


def _text(text):
    return {'messages': [{'text': text}]}


def _when(value):
    """A post's date as YYYY-MM-DD HH:MM UTC: Telegram and Gettr give seconds since 1970, the others an ISO date."""
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            when = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
        elif isinstance(value, str) and value.strip():
            when = datetime.datetime.fromisoformat(value.strip())
            if not when.tzinfo:
                # No time zone given: the time as sent, without claiming it is UTC.
                return when.strftime('%Y-%m-%d %H:%M')
            when = when.astimezone(datetime.timezone.utc)
        else:
            return ''
        return when.strftime('%Y-%m-%d %H:%M UTC')
    except (OverflowError, OSError, ValueError):
        return str(value)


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


def _record(site, post, created_key, content_key):
    """One record for a post, or None when it has no _source."""
    source = post.get('_source') if isinstance(post, dict) else None
    if not isinstance(source, dict):
        return None
    when = _when(source.get(created_key)) if isinstance(created_key, str) else ''
    text = source.get(content_key) if isinstance(content_key, str) else ''
    url = source.get('url') or source.get('link')
    return {'fields': [
        {'name': 'Site', 'value': site},
        {'name': 'Date', 'value': when or '-'},
        {'name': 'Post', 'value': _trim(text, 300) or '-'},
        # Typed, so the renderer defangs it: a fringe domain is not auto-linked in the channel.
        {'name': 'URL', 'value': url, 'stixtype': 'url'} if isinstance(url, str) and url.strip() else {'name': 'URL', 'value': '-'}]}


def _sites(names):
    return ', '.join(f'`{_cell(name)}`' for name in names)


def _result(query, answers, failed, keyed):
    """`answers` is [(site, posts, total, date field, text field)], in the order the sites were asked."""
    records = [record for site, posts, _, created_key, content_key in answers for record in
               (_record(site, post, created_key, content_key) for post in posts) if record]
    notes = [f"_No answer from {_sites([site])}: {why}._" for site, why in failed]
    if not keyed:
        notes.append(_FREE_TIER)
    asked = _sites(site for site, *_ in answers)
    if not records:
        return _text('\n\n'.join([f"Open Measures: no results for `{_cell(query)}` on {asked}."] + notes))
    total = sum(total for _, _, total, *_ in answers)
    return {'source': 'Open Measures', 'responses': [{
        'preamble': f"Results for `{_cell(query)}` on {asked}:", 'render': 'list', 'records': records,
        'raw_markdown': '\n\n'.join([f"_{len(records)} of the {total} posts found are shown._"] + notes)}]}


def _ask(base, headers, query, site, limit, timeout):
    """One site's answer: ('posts', (posts, total, date field, text field)), ('auth', None), ('limited', None) or ('failed', why)."""
    try:
        resp = requests.get(
            base + 'content',
            params={'term': query, 'site': site, 'limit': limit, 'sortdesc': 'true'},
            headers=headers,
            allow_redirects=False,
            timeout=timeout,
        )
    except requests.RequestException:
        log.exception(f"openmeasures request for {site} failed")
        return 'failed', 'the request failed (see the bot log)'
    if resp.status_code in (401, 403):
        return 'auth', None
    if resp.status_code == 429:
        return 'limited', None
    if resp.status_code != 200:
        return 'failed', f"HTTP {resp.status_code}"
    try:
        found = _hits(resp.json())
    except ValueError:
        log.warning(f"openmeasures: the answer for {site} is not JSON")
        found = None
    if found is None:
        return 'failed', 'an answer the module cannot read'
    return 'posts', (found[0][:limit],) + found[1:]


def _ask_all(sites, ask, deadline):
    """{site: its answer from ask(site)}, in the order of `sites`; a site that has not answered by the deadline has failed."""
    # All at once: asked one after another, one slow site held the others up past MatterBot's command timeout.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(sites))
    try:
        futures = {site: pool.submit(ask, site) for site in sites}
        concurrent.futures.wait(futures.values(), timeout=max(0, deadline))
    finally:
        # A site still answering is not waited for.
        pool.shutdown(wait=False, cancel_futures=True)
    return {site: future.result() if future.done() else ('failed', f"timed out after {deadline:g} seconds")
            for site, future in futures.items()}


def process(command, channel, username, params, files, conn):
    if not params:
        return _text("Usage: `@openmeasures <search term>`.")

    raw = ' '.join(params)
    query = _normalize_query(raw)
    if not query:
        return _text("Open Measures: query rejected (1-200 printable chars).")

    cfg = getattr(settings, 'APIURL', {}).get('openmeasures', {})
    base = (cfg.get('url') or '').rstrip('/') + '/'
    key = cfg.get('key') or ''
    keyed = bool(key) and not key.startswith('<')
    sites = _normalize_sites(getattr(settings, 'DEFAULT_SITES', '')) or ['telegram']
    max_results = int(getattr(settings, 'MAX_RESULTS', 8))
    # The API takes one site per request, so the results are shared between the sites.
    per_site = max(1, max_results // len(sites))

    headers = {
        'Accept': 'application/json',
        'User-Agent': 'MatterBot Open Measures module',
    }
    if keyed:
        headers['X-API-KEY'] = key

    deadline = float(getattr(settings, 'DEADLINE', 20))
    outcomes = _ask_all(sites, lambda site: _ask(base, headers, query, site, per_site, (10, max(1.0, deadline))), deadline)
    if any(kind == 'auth' for kind, _ in outcomes.values()):
        return _text('Open Measures: authentication failed — clear `key` for free tier or set a valid paid key.')
    # A site that fails costs only its own results.
    answers = [(site,) + value for site, (kind, value) in outcomes.items() if kind == 'posts']
    if not answers and any(kind == 'limited' for kind, _ in outcomes.values()):
        return _text('Open Measures: rate-limited (HTTP 429). Free tier is ~39 req/day per source IP.')
    failed = [(site, 'rate-limited (HTTP 429)' if kind == 'limited' else value)
              for site, (kind, value) in outcomes.items() if kind != 'posts']

    if not answers:
        return _text(f"Open Measures: no answer for `{_cell(query)}`. " + '; '.join(f"{site}: {why}" for site, why in failed) + '.')
    try:
        return _result(query, answers, failed, keyed)
    except Exception:
        log.exception("openmeasures: the answer could not be read")
        return _text('The Open Measures lookup failed; see the bot log for details.')
