#!/usr/bin/env python3
"""What the reply shows.

One record from whichever of its known field names the answer uses; no `tone`,
as ThreatRip's severity words are not documented.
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
    """Return (normalized, type, label) or (None, None, None).

    Type strings follow ThreatRip's documented vocabulary: 'ip', 'domain',
    'url', 'hash' (the API typically dispatches MD5/SHA1/SHA256 from a
    single hash endpoint).
    """
    if not raw:
        return None, None, None
    q = raw.strip()
    if SHA256_RE.fullmatch(q):
        return q.lower(), 'hash', 'SHA256'
    if SHA1_RE.fullmatch(q):
        return q.lower(), 'hash', 'SHA1'
    if MD5_RE.fullmatch(q):
        return q.lower(), 'hash', 'MD5'

    norm = q.lower().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    if re.match(r'^hxxps?://', norm):
        norm = norm.replace('hxxps://', 'https://', 1).replace('hxxp://', 'http://', 1)
    if norm.startswith(('http://', 'https://')):
        return norm, 'url', 'URL'

    if _is_ip(norm):
        return norm, 'ip', 'IP'
    norm = norm.split('/', 1)[0]
    if HOSTNAME_RE.fullmatch(norm):
        return norm, 'domain', 'domain'
    return None, None, None


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _trim(value, n):
    s = '' if value is None else str(value)
    return s if len(s) <= n else s[:n - 1].rstrip() + '…'


def _extract_record(payload):
    """ThreatRip wraps the record differently across endpoints — accept the
    common shapes (direct, `data`, `result`, single-element list)."""
    if not isinstance(payload, dict):
        if isinstance(payload, list) and payload:
            first = payload[0]
            return first if isinstance(first, dict) else None
        return None
    for key in ('data', 'result', 'record', 'indicator'):
        v = payload.get(key)
        if isinstance(v, dict):
            return v
        if isinstance(v, list) and v and isinstance(v[0], dict):
            return v[0]
    # Already the record itself.
    return payload


def _first(record, *keys):
    """The value of the first of `keys` the record has one for: 0 is a value, an empty text or list is not."""
    for key in keys:
        if record.get(key) not in (None, '', [], {}):
            return record[key]
    return None


def _joined(value):
    """A list from the API, at most five of it; anything else as it is."""
    return ', '.join(str(item) for item in value[:5]) if isinstance(value, list) else value


def _section(query, label, payload, max_tags):
    record = _extract_record(payload)
    if not isinstance(record, dict):
        return None
    score = _first(record, 'score', 'risk_score', 'risk')
    if isinstance(score, dict):
        score = _first(score, 'value', 'score')
    rows = [
        ('Severity', _first(record, 'severity', 'verdict', 'classification')),
        ('Risk Score', score),
        ('First Seen', _first(record, 'first_seen', 'firstSeen', 'seen_first')),
        ('Last Seen', _first(record, 'last_seen', 'lastSeen', 'seen_last')),
        ('Actor', _joined(_first(record, 'actor', 'threat_actor', 'attributed_actor'))),
        ('Campaign', _joined(_first(record, 'campaign', 'campaigns'))),
        ('Malware', _joined(_first(record, 'malware', 'malware_family', 'family'))),
    ]
    tags = _first(record, 'tags', 'labels')
    if isinstance(tags, list):
        tag_str = ', '.join(str(tag) for tag in tags[:max_tags])
        if len(tags) > max_tags:
            tag_str += f", …(+{len(tags) - max_tags})"
        rows.append(('Tags', tag_str))
    fields = [{'name': name, 'value': _trim(value, 200)} for name, value in rows if value is not None]
    if not fields:
        return None
    # _cell() takes out backticks and line breaks: a URL is checked for its scheme only.
    return {'preamble': f"ThreatRip record for `{_cell(query)}` ({label}):", 'records': [{'fields': fields}]}


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    query, ttype, label = _classify(params[0])
    if not query:
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('threatrip', {})
    url_pattern = cfg.get('url_pattern') or 'https://api.threat.rip/v1/{type}/{value}'
    key = cfg.get('key') or ''
    max_tags = int(getattr(settings, 'MAX_TAGS', 15))

    if not key or key.startswith('<'):
        return {'messages': [{'text': 'ThreatRip is not configured. Set `key` in `settings.py` (https://www.threat.rip/).'}]}

    # Two-step substitution so a stray brace in `value` (after urlencoding it
    # shouldn't be possible, but defence-in-depth) cannot consume the `{type}`
    # placeholder. Type comes from the trusted SUBCOMMANDS-style vocabulary,
    # value is urlencoded before substitution.
    url = url_pattern.replace('{type}', ttype).replace('{value}', requests.utils.quote(query, safe=''))

    headers = {
        'Authorization': f'Bearer {key}',
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot ThreatRip module',
    }

    try:
        resp = requests.get(url, headers=headers, allow_redirects=False, timeout=(10, 30))
    except requests.RequestException:
        log.exception("threatrip request failed")
        return {'messages': [{'text': 'The ThreatRip lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401 or resp.status_code == 403:
        return {'messages': [{'text': 'ThreatRip: authentication failed — check `key`.'}]}
    if resp.status_code == 429:
        return {'messages': [{'text': 'ThreatRip: rate-limited (HTTP 429).'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"ThreatRip: no record for `{_cell(query)}` ({label})."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"ThreatRip returned HTTP {resp.status_code}."}]}

    try:
        payload = resp.json()
    except ValueError:
        log.exception("threatrip returned non-JSON")
        return {'messages': [{'text': 'ThreatRip returned a non-JSON response.'}]}

    section = _section(query, label, payload, max_tags)
    if not section:
        return {'messages': [{'text': f"ThreatRip: unrecognised response shape for `{_cell(query)}`."}]}
    return {'source': 'ThreatRip', 'responses': [section]}
