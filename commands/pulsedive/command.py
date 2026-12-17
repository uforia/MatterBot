#!/usr/bin/env python3
"""What the reply shows.

The indicator as a card (its dates, risk and risk factors), `tone` from its
risk; threats and feeds as tables.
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

HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
MD5_RE = re.compile(r'^[A-Fa-f0-9]{32}$')
SHA1_RE = re.compile(r'^[A-Fa-f0-9]{40}$')
SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')


def _is_ip(value):
    # Not with an IPv6 zone (fe80::1%eth0): that is any text, a backtick too, and no address on the internet.
    try:
        return '%' not in value and bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def _classify(raw):
    """Return (normalized_value, indicator_type) or (None, None).

    Indicator types follow PulseDive's vocabulary: 'ip', 'ipv6', 'domain',
    'url', 'sha256', 'sha1', 'md5'.
    """
    if not raw:
        return None, None
    q = raw.strip()
    # Hash check uses the raw token (case-insensitive).
    if SHA256_RE.match(q):
        return q.lower(), 'sha256'
    if SHA1_RE.match(q):
        return q.lower(), 'sha1'
    if MD5_RE.match(q):
        return q.lower(), 'md5'
    # URL — keep scheme intact for PulseDive; restore hxxp defang.
    norm = q.lower().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    if re.match(r'^hxxps?://', norm):
        norm = norm.replace('hxxps://', 'https://', 1).replace('hxxp://', 'http://', 1)
    if norm.startswith(('http://', 'https://')):
        return norm, 'url'
    # IP / domain.
    if _is_ip(norm):
        try:
            return norm, 'ipv6' if isinstance(ipaddress.ip_address(norm), ipaddress.IPv6Address) else 'ip'
        except ValueError:
            return None, None
    if HOSTNAME_RE.match(norm):
        return norm, 'domain'
    return None, None


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


_TONES = {'critical': 'danger', 'high': 'danger', 'medium': 'warning'}


def _items(payload, key):
    value = payload.get(key)
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _table(title, items, limit, columns, what):
    shown = items[:limit]
    section = {'paragraph': f"{title} ({len(shown)} of {len(items)})", 'render': 'table',
               'records': [{'fields': [{'name': name, 'value': read(item) or '-'} for name, read in columns]} for item in shown]}
    if len(items) > limit:
        section['raw_markdown'] = f"_…{len(items) - limit} more {what}(s) not shown._"
    return section


def _format(indicator, indicator_type, payload, max_threats, max_feeds):
    """The card for Pulsedive's indicator, a not-found text, or None when the answer is not one."""
    if not isinstance(payload, dict):
        return None
    # "Not found": Pulsedive answers {"error": "Indicator not found."}.
    err = payload.get('error')
    if err and not payload.get('iid'):
        return f"PulseDive: `{_cell(indicator)}` not found in the dataset (`{_cell(err)}`)."

    detected_type = payload.get('type')
    fields = [{'name': 'Type', 'value': f"{detected_type} (queried as {indicator_type})"
               if detected_type and detected_type != indicator_type else detected_type or indicator_type}]
    risk = payload.get('risk_recommended') or payload.get('risk')
    for name, value in (('Risk', risk), ('Manual risk', payload.get('manualrisk') or payload.get('risk_manual')),
                        ('Added', payload.get('stamp_added')), ('Last seen', payload.get('stamp_seen')),
                        ('Last updated', payload.get('stamp_updated'))):
        if value:
            fields.append({'name': name, 'value': value})
    factors = [str(factor.get('description')) for factor in _items(payload, 'riskfactors') if factor.get('description')]
    if factors:
        fields.append({'name': 'Risk factors', 'value': ', '.join(factors)})
    iid = payload.get('iid')
    if iid:
        # A link only for Pulsedive's numeric indicator ID; anything else as data.
        if re.fullmatch(r'[0-9]+', str(iid)):
            fields.append({'name': 'Reference', 'stixtype': 'x-mb:markdown',
                           'value': f"[PulseDive indicator {iid}](https://pulsedive.com/indicator/?iid={iid})"})
        else:
            fields.append({'name': 'Reference', 'value': iid})
    section = {'preamble': f"PulseDive lookup for `{_cell(indicator)}`:", 'records': [{'fields': fields}]}
    tone = _TONES.get(str(risk).lower())
    if tone:
        section['tone'] = tone
    sections = [section]
    threats, feeds = _items(payload, 'threats'), _items(payload, 'feeds')
    if threats:
        sections.append(_table('Threats', threats, max_threats, (
            ('Name', lambda t: t.get('name')), ('Category', lambda t: t.get('category')), ('Risk', lambda t: t.get('risk'))), 'threat'))
    if feeds:
        sections.append(_table('Feeds', feeds, max_feeds, (
            ('Name', lambda f: f.get('name')), ('Organization', lambda f: f.get('organization') or f.get('org'))), 'feed'))
    return {'source': 'PulseDive', 'responses': sections}


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    raw = params[0]
    indicator, indicator_type = _classify(raw)
    if not indicator:
        # Silent no-op on shape mismatch (matches the rest of the TI modules).
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('pulsedive', {})
    key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_threats = int(getattr(settings, 'MAX_THREATS', 12))
    max_feeds = int(getattr(settings, 'MAX_FEEDS', 12))

    if not key or key.startswith('<'):
        return {'messages': [{'text': 'PulseDive is not configured. Set `key` in `settings.py` (https://pulsedive.com/).'}]}

    # The documented lookup by value (https://docs.pulsedive.com/); it does not queue a new scan.
    url = base + 'indicator.php'
    try:
        resp = requests.get(
            url,
            params={'indicator': indicator, 'pretty': '1', 'key': key},
            headers={
                'Accept': settings.CONTENTTYPE,
                'User-Agent': 'MatterBot PulseDive module',
            },
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        # Note: the apikey is in the query string. Don't echo the URL.
        log.exception("pulsedive request failed")
        return {'messages': [{'text': 'The PulseDive lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401 or resp.status_code == 403:
        return {'messages': [{'text': 'PulseDive: authentication failed — check `key`.'}]}
    if resp.status_code == 429:
        return {'messages': [{'text': 'PulseDive: rate-limited (HTTP 429). Free tier limits apply.'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"PulseDive: no record for `{_cell(indicator)}`."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"PulseDive returned HTTP {resp.status_code}."}]}

    try:
        payload = resp.json()
    except ValueError:
        log.exception("pulsedive returned non-JSON")
        return {'messages': [{'text': 'PulseDive returned a non-JSON response.'}]}

    result = _format(indicator, indicator_type, payload, max_threats, max_feeds)
    if not result:
        return {'messages': [{'text': f"PulseDive: unrecognised response shape for `{_cell(indicator)}`."}]}
    if isinstance(result, str):
        return {'messages': [{'text': result}]}
    return result
