#!/usr/bin/env python3
"""What the reply shows.

`adversaries`, `abilities`, `operations` and `agents`: a table of at most
`MAX_RECORDS` rows; `abilities <tactic>` lists only that tactic's abilities
(Caldera's API filters nothing, so the module does). `adversary`, `ability` and
`operation`: the record, with an adversary's abilities in order (at most 10),
an ability's platforms and executors, and an operation's planner and number of
agents.
"""

import logging
import re
from urllib.parse import quote, urlparse
import requests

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

log = logging.getLogger('MatterBot')

# Caldera identifiers (adversary/ability/operation/agent) are UUID-style:
# either 36-char hyphenated UUID or a slug of [a-zA-Z0-9_-]{1,64}. Either
# way, anchored alphanumeric+hyphen/underscore, bounded length.
ID_RE = re.compile(r'^[a-zA-Z0-9_-]{1,64}$')
# Tactic filter (e.g. 'discovery', 'collection') — lowercase alpha only.
TACTIC_RE = re.compile(r'^[a-z][a-z-]{1,30}$')
_STRIP_RE = re.compile('[`|\n\r\'"]')
_SOURCE = 'Caldera'
_ORDERING = 10
_FAILED = 'The Caldera request failed; see the bot log for details.'

# What each subcommand asks for. A list's columns are (field, header, width).
SUBCOMMANDS = {
    'adversaries': {'path': 'adversaries', 'label': 'adversaries', 'columns': [
        ('name', 'Name', 30), ('adversary_id', 'ID', 40), ('description', 'Description', 60)]},
    'adversary': {'path': 'adversaries/{id}', 'label': 'adversary'},
    'abilities': {'path': 'abilities', 'label': 'abilities', 'columns': [
        ('name', 'Name', 30), ('ability_id', 'ID', 40), ('tactic', 'Tactic', 15), ('technique_id', 'MITRE', 12)]},
    'ability': {'path': 'abilities/{id}', 'label': 'ability'},
    'operations': {'path': 'operations', 'label': 'operations', 'columns': [
        ('name', 'Name', 30), ('id', 'ID', 36), ('state', 'State', 15), ('start', 'Started', 24)]},
    'operation': {'path': 'operations/{id}', 'label': 'operation'},
    'agents': {'path': 'agents', 'label': 'agents', 'columns': [
        ('paw', 'PAW', 16), ('host', 'Host', 30), ('platform', 'Platform', 12), ('contact', 'Contact', 15),
        ('last_seen', 'Last seen', 24)]},
}


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _normalize_id(raw):
    if not raw:
        return None
    q = raw.strip()
    return q if ID_RE.match(q) else None


def _normalize_tactic(raw):
    if not raw:
        return None
    q = raw.strip().lower()
    return q if TACTIC_RE.match(q) else None


def _trim(value, n):
    s = '' if value is None else str(value)
    return s if len(s) <= n else s[:n - 1].rstrip() + '…'


def _setting(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _joined(value, most=3):
    if not isinstance(value, list):
        return value
    return ', '.join(str(item) for item in value[:most]) + (', …' if len(value) > most else '')


def _fields(pairs):
    """Fields for the values Caldera gave, in order; one it left empty is left out."""
    return [{'name': name, 'value': value} for name, value in pairs if value not in (None, '', [])]


def _list(sub, records, tactic):
    what = SUBCOMMANDS[sub]['label'] + (' of tactic `%s`' % tactic if tactic else '')
    records = [record for record in records if isinstance(record, dict)]
    if tactic:
        # Caldera's API lists every ability: it reads no filter but sort, include and exclude.
        records = [record for record in records if str(record.get('tactic') or '').lower() == tactic]
    if not records:
        return _text('Caldera has no %s.' % what)
    most = _setting('MAX_RECORDS', 12)
    rows = [{'fields': [{'name': header, 'value': _trim(_joined(record.get(key)), width)}
                        for key, header, width in SUBCOMMANDS[sub]['columns']]} for record in records[:most]]
    shown = '' if len(records) <= most else '; the first %d' % most
    return {'source': _SOURCE, 'responses': [{
        'preamble': 'Caldera %s: %d%s.' % (what, len(records), shown), 'records': rows, 'render': 'table'}]}


def _adversary(record):
    ordering = record.get('atomic_ordering') if isinstance(record.get('atomic_ordering'), list) else []
    tags = record.get('tags') if isinstance(record.get('tags'), list) else []
    responses = [{'records': [{'fields': _fields((
        ('Adversary', record.get('name')),
        ('ID', record.get('adversary_id')),
        ('Description', _trim(record.get('description'), 200)),
        ('Objective', record.get('objective')),
        ('Tags', ', '.join(str(tag) for tag in tags[:15])),
        ('Abilities', len(ordering)),
    ))}], 'render': 'kv'}]
    if ordering:
        shown = '' if len(ordering) <= _ORDERING else ', the first %d' % _ORDERING
        responses.append({'paragraph': 'Abilities in order (%d%s)' % (len(ordering), shown), 'render': 'table',
                          'records': [{'fields': [{'name': 'Step', 'value': step}, {'name': 'Ability ID', 'value': ability}]}
                                      for step, ability in enumerate(ordering[:_ORDERING], 1)]})
    return responses


def _ability(record):
    executors = [executor for executor in record.get('executors') or () if isinstance(executor, dict)] \
        if isinstance(record.get('executors'), list) else []
    platforms = sorted({str(executor['platform']) for executor in executors if executor.get('platform')})
    names = sorted({str(executor['name']) for executor in executors if executor.get('name')})
    return [{'records': [{'fields': _fields((
        ('Ability', record.get('name')),
        ('ID', record.get('ability_id')),
        ('Tactic', record.get('tactic')),
        ('MITRE technique', record.get('technique_id')),
        ('Technique', record.get('technique_name')),
        ('Description', _trim(record.get('description'), 240)),
        ('Platforms', ', '.join(platforms[:8])),
        ('Executors', ', '.join(names[:8])),
        ('Privilege', record.get('privilege')),
    ))}], 'render': 'kv'}]


def _operation(record):
    adversary, planner = record.get('adversary'), record.get('planner')
    agents, chain = record.get('host_group'), record.get('chain')
    return [{'records': [{'fields': _fields((
        ('Operation', record.get('name')),
        ('ID', record.get('id')),
        ('State', record.get('state')),
        ('Adversary', adversary.get('name') if isinstance(adversary, dict) else adversary),
        ('Planner', planner.get('name') if isinstance(planner, dict) else planner),
        ('Started', record.get('start')),
        ('Agent group', record.get('group')),
        ('Agents', len(agents) if isinstance(agents, list) else None),
        ('Links run', len(chain) if isinstance(chain, list) else None),
    ))}], 'render': 'kv'}]


_DETAILS = {'adversary': _adversary, 'ability': _ability, 'operation': _operation}


def _ask(base, path, key):
    """(status, the answer or None)."""
    headers = {'KEY': key, 'Accept': settings.CONTENTTYPE, 'User-Agent': 'MatterBot Caldera module'}
    with requests.get(base + path, headers=headers, allow_redirects=False, timeout=(10, 30),
                      verify=bool(getattr(settings, 'VERIFY_TLS', True))) as response:
        if response.status_code != 200:
            return response.status_code, None
        return 200, response.json()


def process(command, channel, username, params, files, conn):
    sub = params[0].strip().lower() if params else ''
    if sub not in SUBCOMMANDS:
        cmds = ', '.join(f"`{k}`" for k in SUBCOMMANDS)
        return _text(f"Usage: `@caldera <subcommand> [id]`. Subcommands: {cmds}")

    cfg = getattr(settings, 'APIURL', {}).get('caldera', {})
    key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    # Exact-hostname check (not substring) — refuses the placeholder URL
    # without false-matching things like `caldera.example.com.evil.tld`.
    hostname = (urlparse(base).hostname or '').lower()
    if not isinstance(key, str) or not key or key.startswith('<') or hostname in ('', 'caldera.example.com'):
        return _text('Caldera is not configured. Set `url` (your Caldera v2 API endpoint) and `key` in `settings.py`.')

    label, path, target, tactic = SUBCOMMANDS[sub]['label'], SUBCOMMANDS[sub]['path'], None, None
    if '{id}' in path:
        if len(params) < 2:
            return _text(f"Usage: `@caldera {sub} <id>` ({label})")
        target = _normalize_id(params[1])
        if not target:
            return _text(f"caldera {sub}: `{_plain(params[1])}` is not a valid ID (alnum + `_-`, 1-64 chars).")
        path = path.replace('{id}', quote(target, safe=''))
    elif sub == 'abilities' and len(params) >= 2:
        tactic = _normalize_tactic(params[1])
        if not tactic:
            return _text(f"caldera abilities: `{_plain(params[1])}` is not a tactic (letters and `-`), such as `discovery`.")

    try:
        status, payload = _ask(base, path, key)
    except requests.RequestException:
        log.exception("caldera request failed")
        return _text(_FAILED)
    except ValueError:
        log.exception("caldera returned non-JSON")
        return _text('Caldera returned a non-JSON response.')
    if status in (401, 403):
        return _text('Caldera: authentication failed — check `key`.')
    if status == 404:
        return _text(f"Caldera has no {label} `{target}`." if target else f"Caldera answered HTTP 404 for `{path}`.")
    if status != 200:
        return _text(f"Caldera returned HTTP {int(status)}.")

    if sub in _DETAILS:
        # Detail returns either the record directly or wrapped under data.
        record = payload.get('data') if isinstance(payload, dict) and isinstance(payload.get('data'), dict) else payload
        if not isinstance(record, dict):
            return _text(f"Caldera: unrecognised response shape for `{sub}`.")
        responses = _DETAILS[sub](record)
        responses[0]['preamble'] = f"Caldera {label} `{target}`:"
        return {'source': _SOURCE, 'responses': responses}
    # Caldera v2 returns either a top-level list or {data: [...]} — tolerate both.
    records = payload if isinstance(payload, list) else (payload.get('data') if isinstance(payload, dict) else None)
    if not isinstance(records, list):
        return _text(f"Caldera: unrecognised response shape for `{sub}`.")
    return _list(sub, records, tactic)
