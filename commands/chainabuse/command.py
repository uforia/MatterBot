#!/usr/bin/env python3
"""What the reply shows.

The address's reports summed up in a card (count, categories, chains), the
newest reports as a table.
"""

import re
import requests
from requests.auth import HTTPBasicAuth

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

# Reject bare hex hashes (MD5/SHA1/SHA256) so an `@ioc <hash>` fan-out doesn't
# burn ChainAbuse quota on inputs that can't possibly be crypto addresses.
HASH_BARE_RE = re.compile(r'^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$')
# ETH-style: 0x + 40 hex (case-insensitive). Normalise to lowercase on the way
# out because the API doesn't honour EIP-55 checksum casing for queries anyway.
ETH_ADDR_RE = re.compile(r'^0x[a-fA-F0-9]{40}$')
# Catch-all for BTC, SOL, TRX, LTC, DOGE, etc. — strict alnum, 26-62 chars.
GENERIC_ADDR_RE = re.compile(r'^[a-zA-Z0-9]{26,62}$')


def _normalize_addr(raw):
    if not raw:
        return None
    q = raw.strip()
    if HASH_BARE_RE.match(q):
        return None  # bare hex hash — definitely not a crypto address
    if ETH_ADDR_RE.match(q):
        return q.lower()
    if GENERIC_ADDR_RE.match(q):
        return q
    return None


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _trim_desc(text, cap):
    if not text:
        return ''
    text = ' '.join(str(text).split())
    if len(text) <= cap:
        return text
    return text[:cap - 1].rstrip() + '…'


def _format(addr, payload, max_reports, max_desc):
    """The card for ChainAbuse's /v0/reports answer: {"reports": [...], "count": n}."""
    if not isinstance(payload, dict):
        return None
    reports = payload.get('reports')
    if not isinstance(reports, list):
        reports = payload.get('results')
    if not isinstance(reports, list):
        return None
    reports = [report for report in reports if isinstance(report, dict)]
    count = payload.get('count')
    if not isinstance(count, int) or isinstance(count, bool) or count < len(reports):
        count = len(reports)
    if not count:
        return f"ChainAbuse: no reports found for `{addr}`."

    categories, chains = {}, set()
    for report in reports:
        category = report.get('scamCategory') or report.get('category') or 'unknown'
        categories[category] = categories.get(category, 0) + 1
        for address in report.get('addresses') or []:
            if isinstance(address, dict) and address.get('chain'):
                chains.add(str(address['chain']))
    ranked = sorted(categories.items(), key=lambda kv: kv[1], reverse=True)
    fields = [{'name': 'Reports', 'value': count}]
    if ranked:
        fields.append({'name': 'Categories', 'value': ', '.join(f"{name} ({n})" for name, n in ranked[:10])})
    if chains:
        fields.append({'name': 'Chains', 'value': ', '.join(sorted(chains))})
    fields.append({'name': 'Reference', 'stixtype': 'x-mb:markdown',
                   'value': f"[ChainAbuse address page](https://www.chainabuse.com/address/{addr})"})
    shown = ' (the newest of them)' if count > len(reports) else ''
    sections = [{'preamble': f"ChainAbuse reports for `{addr}`{shown}:", 'records': [{'fields': fields}], 'tone': 'danger'}]
    if reports:
        listed = reports[:max_reports]
        sections.append({'paragraph': f"Recent reports ({len(listed)} of {count})", 'render': 'table', 'records': [{'fields': [
            {'name': 'Category', 'value': report.get('scamCategory') or report.get('category') or 'unknown'},
            {'name': 'Created', 'value': report.get('createdAt') or report.get('created_at') or '-'},
            {'name': 'Trusted', 'value': 'yes' if report.get('trusted') is True else 'no'},
            {'name': 'Description', 'value': _trim_desc(report.get('description'), max_desc) or '-'},
        ]} for report in listed]})
    return {'source': 'ChainAbuse', 'responses': sections}


def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    raw = params[0]
    addr = _normalize_addr(raw)
    if not addr:
        # Silent no-op on shape mismatch (matches other TI modules under @ioc).
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('chainabuse', {})
    key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_reports = int(getattr(settings, 'MAX_REPORTS', 5))
    max_desc = int(getattr(settings, 'MAX_DESC_CHARS', 300))

    if not key or key.startswith('<'):
        return {'messages': [{'text': 'ChainAbuse is not configured. Set `key` in `settings.py` (free registration at https://www.chainabuse.com/).'}]}

    url = base + 'reports'
    try:
        resp = requests.get(
            url,
            params={'address': addr, 'perPage': min(50, max(max_reports, 5)),
                    'orderByField': 'CREATED_AT', 'orderByDirection': 'DESC'},
            auth=HTTPBasicAuth(key, ''),
            headers={
                'Accept': settings.CONTENTTYPE,
                'User-Agent': 'MatterBot ChainAbuse module',
            },
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        log.exception("chainabuse request failed")
        return {'messages': [{'text': 'The ChainAbuse lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401 or resp.status_code == 403:
        return {'messages': [{'text': 'ChainAbuse: authentication failed — check API key.'}]}
    if resp.status_code == 429:
        return {'messages': [{'text': 'ChainAbuse: rate-limited (HTTP 429). Try again later.'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"ChainAbuse: no reports found for `{addr}`."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"ChainAbuse returned HTTP {resp.status_code}."}]}

    try:
        payload = resp.json()
    except ValueError:
        log.exception("chainabuse returned non-JSON")
        return {'messages': [{'text': 'ChainAbuse returned a non-JSON response.'}]}

    result = _format(addr, payload, max_reports, max_desc)
    if not result:
        return {'messages': [{'text': f"ChainAbuse: unrecognised response shape for `{addr}`."}]}
    if isinstance(result, str):
        return {'messages': [{'text': result}]}
    return result
