#!/usr/bin/env python3
"""What the reply shows.

Several records as a table, newest first, one line each in the card; a note on
the records left out.
"""

import datetime
import ipaddress
import json
import re
import requests
from requests.auth import HTTPBasicAuth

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

# RFC-1123 hostname. Up to 253 chars total, 2-63 char TLD.
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)


def _is_ip_or_net(value):
    # Not with an IPv6 zone (fe80::1%eth0): ipaddress takes any text after the %, a backtick too.
    try:
        return '%' not in value and bool(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return False


def _validate_query(raw):
    """Normalize and classify the operator input. Returns (normalized, kind) or (None, reason)."""
    if not raw:
        return None, 'empty input'
    q = raw.strip().lower()
    # Restore common defang forms before checking.
    q = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    q = re.sub(r'^(?:https?|hxxps?)://', '', q)
    # Check IP/CIDR first — must happen before any path-stripping because CIDR uses '/'.
    if _is_ip_or_net(q):
        return q, 'IP/CIDR'
    # Strip URL path (anything after the host) before the hostname check.
    q = q.split('/', 1)[0]
    if HOSTNAME_RE.fullmatch(q):
        return q, 'domain'
    return None, 'must be a domain, IPv4/IPv6 address, or CIDR (rejected)'


def _fmt_ts(ts):
    try:
        return datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    except (ValueError, TypeError, OSError, OverflowError):
        return '?'


def _joined(value):
    """One value, or a list of them (the Passive DNS Common Output Format allows both)."""
    return ', '.join(str(item) for item in value) if isinstance(value, list) else str(value)


def _when(record):
    value = record.get('time_last') or record.get('time_first') or 0
    try:
        return int(value)
    except (ValueError, TypeError):
        return 0


def _records(text):
    """The answer's records, one JSON object per line; a line that is not a record is left out."""
    records = []
    for line in text.splitlines():
        try:
            record = json.loads(line) if line.strip() else None
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and record.get('rrname'):
            records.append(record)
    return sorted(records, key=_when, reverse=True)


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.CIDR, cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    raw = params[0]
    query, kind = _validate_query(raw)
    if not query:
        # Silent no-op on shape mismatch — matches the urlhaus / malwarebazaar /
        # threatfox convention so an `@ioc <hash>` fan-out doesn't spam the
        # channel with rejection notices from every TI module.
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('circlpdns', {})
    user = cfg.get('user') or ''
    key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_rows = int(getattr(settings, 'MAX_ROWS', 50))

    if not user or not key or user.startswith('<') or key.startswith('<'):
        return {'messages': [{'text': 'CIRCL Passive DNS is not configured. Set `user` and `key` in `settings.py` (https://www.circl.lu/services/passive-dns/).'}]}

    url = base + requests.utils.quote(query, safe='')
    try:
        resp = requests.get(
            url,
            auth=HTTPBasicAuth(user, key),
            headers={
                'User-Agent': 'MatterBot CIRCL pDNS module',
                'Accept': 'application/x-ndjson, application/json',
            },
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        log.exception("circlpdns request failed")
        return {'messages': [{'text': 'The CIRCL Passive DNS lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401:
        return {'messages': [{'text': 'CIRCL Passive DNS: authentication failed — check `user`/`key`.'}]}
    if resp.status_code == 403:
        return {'messages': [{'text': 'CIRCL Passive DNS: forbidden (account not authorised for this query type?).'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"CIRCL Passive DNS: no records for `{query}`."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"CIRCL Passive DNS returned HTTP {resp.status_code}."}]}

    rows = _records(resp.text)
    if not rows:
        return {'messages': [{'text': f"CIRCL Passive DNS: no records for `{query}`."}]}
    total = len(rows)
    # CIRCL sends each record the other way round from DNS: the value in `rrname`, the name it belongs
    # to in `rdata` (an A record for example.com: rrname 192.0.2.10, rdata example.com). Seen for a
    # domain and an address query, in A, AAAA, NS, MX, SOA, HTTPS and PTR records (2026-12-15).
    records = [{'fields': [
        {'name': 'First Seen', 'value': _fmt_ts(record.get('time_first'))},
        {'name': 'Last Seen', 'value': _fmt_ts(record.get('time_last'))},
        {'name': 'Type', 'value': str(record.get('rrtype', '?'))},
        {'name': 'Name', 'value': _joined(record.get('rdata', ''))},
        {'name': 'Data', 'value': _joined(record['rrname'])},
    ]} for record in rows[:max_rows]]
    section = {'preamble': f"CIRCL Passive DNS for `{query}` ({kind}), {len(records)} of {total} record{'s' if total != 1 else ''}, newest first:",
               'records': records, 'render': 'table'}
    if total > max_rows:
        section['raw_markdown'] = f"_…truncated; {total - max_rows} more record(s) not shown._"
    return {'source': 'CIRCL Passive DNS', 'responses': [section]}
