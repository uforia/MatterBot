#!/usr/bin/env python3
"""What the reply shows.

One record for the threat info, `tone` warning when the honeypots saw the
address; the per-day history as a table with a link under it.
"""

import ipaddress
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging
from commands import cmdutils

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

# IP-only validator — HoneyDB endpoints accept IPv4/IPv6 addresses, no CIDR.
def _normalize_ip(raw):
    if not raw:
        return None
    q = raw.strip().lower()
    q = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    q = re.sub(r'^(?:https?|hxxps?)://', '', q)
    q = q.split('/', 1)[0]
    if '%' in q:
        return None     # an IPv6 zone (fe80::1%eth0) is any text, a backtick too, and no address on the internet
    try:
        return str(ipaddress.ip_address(q))
    except ValueError:
        return None


_MARKDOWN = 'x-mb:markdown'


def _listed(values, limit):
    """`22, 23, …(+3)`: a list from the API, at most `limit` of it; anything else as it is."""
    if not isinstance(values, list):
        return str(values or '')
    shown = ', '.join(str(value) for value in values[:limit])
    return shown + (f", …(+{len(values) - limit})" if len(values) > limit else '')


def _report(ip):
    # `ip` passed ipaddress: nothing in it can leave the link.
    return f"[HoneyDB IP report](https://honeydb.io/explore/{ip})"


def _threat_info(ip, data):
    """The /threat-info/{ip} answer as one record. HoneyDB answers with an object or a one-element list."""
    if isinstance(data, list):
        data = data[0] if data else None
    if not isinstance(data, dict):
        return None
    fields = [
        {'name': 'Hits', 'value': str(data.get('count', '?'))},
        {'name': 'Last Seen', 'value': str(data.get('last_seen', '?'))},
    ]
    for key, name in (('ports', 'Ports'), ('services', 'Services')):
        if data.get(key):
            fields.append({'name': name, 'value': _listed(data[key], 50)})
    fields.append({'name': 'Report', 'value': _report(ip), 'stixtype': _MARKDOWN})
    section = {'preamble': f"HoneyDB threat-info for `{ip}`:", 'records': [{'fields': fields}]}
    # Seen by HoneyDB's honeypots. The count as a number or as text.
    if str(data.get('count', '')).isdigit() and int(data['count']) > 0:
        section['tone'] = 'warning'
    return section


def _history(ip, data, max_rows):
    """The /ip-history/{ip} answer, a record per day, as a table."""
    if not isinstance(data, list):
        return None
    total = len(data)
    days = [day for day in data[:max_rows] if isinstance(day, dict)]
    if not days:
        return None
    records = [{'fields': [
        {'name': 'Date', 'value': str(day.get('date', '?'))},
        {'name': 'Count', 'value': str(day.get('count', '?'))},
        {'name': 'Ports', 'value': _listed(day.get('ports'), 20) or '—'},
        {'name': 'Services', 'value': _listed(day.get('services'), 20) or '—'},
    ]} for day in days]
    note = f"_…truncated; {total - max_rows} earlier day(s) not shown._\n" if total > max_rows else ''
    return {'preamble': f"HoneyDB IP history for `{ip}`, {len(days)} of {total} record{'s' if total != 1 else ''}:",
            'records': records, 'render': 'table', 'raw_markdown': f"{note}Reference: {_report(ip)}"}


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    # Subcommand parsing: `<ip>` or `history <ip>` or `<ip> history`.
    args = [p for p in params if p]
    mode = 'threat-info'
    if args and args[0].lower() in ('history', 'hist', 'iphistory'):
        mode = 'history'
        args = args[1:]
    elif len(args) >= 2 and args[1].lower() in ('history', 'hist'):
        mode = 'history'
        args = [args[0]]

    if not args:
        return {'messages': messages}

    ip = _normalize_ip(args[0])
    if not ip:
        # Silent no-op on shape mismatch — convention shared with the rest of
        # the TI modules so `@ioc <hash>` doesn't spam rejections.
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('honeydb', {})
    api_id = cfg.get('id') or ''
    api_key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_history = int(getattr(settings, 'MAX_HISTORY_ROWS', 30))

    if not api_id or not api_key or api_id.startswith('<') or api_key.startswith('<'):
        return {'messages': [{'text': 'HoneyDB is not configured. Set `id` and `key` in `settings.py` (free at https://honeydb.io/).'}]}

    endpoint = 'ip-history' if mode == 'history' else 'threat-info'
    url = base + endpoint + '/' + requests.utils.quote(ip, safe='')

    headers = {
        'X-HoneyDb-ApiId': api_id,
        'X-HoneyDb-ApiKey': api_key,
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot HoneyDB module',
    }

    try:
        resp = requests.get(
            url,
            headers=headers,
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        log.exception("honeydb request failed")
        return {'messages': [{'text': 'The HoneyDB lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401:
        return {'messages': [{'text': 'HoneyDB: authentication failed — check `id`/`key`.'}]}
    if resp.status_code == 403:
        return {'messages': [{'text': 'HoneyDB: forbidden (rate-limited, or account not authorised for this query?).'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"HoneyDB: no `{mode}` records for `{ip}`."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"HoneyDB returned HTTP {resp.status_code} for `{mode}`."}]}

    try:
        data = resp.json()
    except ValueError:
        log.exception("honeydb response was not valid JSON")
        return {'messages': [{'text': 'HoneyDB returned a non-JSON response.'}]}

    section = _history(ip, data, max_history) if mode == 'history' else _threat_info(ip, data)
    if not section:
        return {'messages': [{'text': f"HoneyDB: no `{mode}` records for `{ip}`."}]}
    return {'source': 'HoneyDB', 'responses': [section]}
