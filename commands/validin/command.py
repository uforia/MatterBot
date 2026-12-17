#!/usr/bin/env python3
"""What the reply shows.

A table per record type in the documented order, NX last, the latest first (at
most `MAX_RECORDS_PER_TYPE`), times as dates, addresses and names typed by
their shape; the name only when it is not the value asked about.
"""

from commands import cmdutils
import datetime
import ipaddress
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

HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)


def _classify(raw):
    if not raw:
        return None, None
    q = raw.strip()
    q = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    q = re.sub(r'^(?:https?|hxxps?)://', '', q)
    q = q.split('/', 1)[0]
    try:
        # Not with an IPv6 zone (fe80::1%eth0): that is any text, a backtick too, and no address on the internet.
        if '%' not in q and ipaddress.ip_address(q):
            return q, 'ip'
    except ValueError:
        pass
    if HOSTNAME_RE.match(q.lower()):
        return q.lower(), 'domain'
    return None, None


def _cell(value):
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _text(text):
    return {'messages': [{'text': text}]}


# The types https://docs.validin.com/reference/getdnshistory lists, in that order; any other after them, NX last.
_ORDER = ('A', 'AAAA', 'NS', 'NS_FOR', 'WAYWARD_NS')


def _when(value):
    """A time Validin gives in seconds since 1970 (its default), as a date; any other value as it is."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime('%Y-%m-%d')
        except (OverflowError, OSError, ValueError):
            pass
    return value if value not in (None, '') else '-'


def _by_shape(value):
    """The stixtype of a name or an address, so the renderer defangs it."""
    try:
        return f"ipv{ipaddress.ip_address(str(value)).version}-addr"
    except ValueError:
        return 'domain-name' if HOSTNAME_RE.match(str(value)) else None


def _field(name, value, stixtype):
    field = {'name': name, 'value': value if value not in (None, '') else '-'}
    if stixtype and value not in (None, ''):
        field['stixtype'] = stixtype
    return field


def _record(item, named):
    value = item.get('value')
    fields = [_field('Name', item.get('key'), _by_shape(item.get('key')))] if named else []
    return {'fields': fields + [
        _field('Value', value, _by_shape(value)),
        {'name': 'First Seen', 'value': _when(item.get('first_seen'))},
        {'name': 'Last Seen', 'value': _when(item.get('last_seen'))}]}


def _last_seen(item):
    seen = item.get('last_seen')
    return seen if isinstance(seen, (int, float)) and not isinstance(seen, bool) else 0


def _format(target, target_kind, payload, max_per_type):
    """The card for Validin's answer, or None when it has no records."""
    buckets = payload.get('records') if isinstance(payload, dict) else None
    if not isinstance(buckets, dict):
        return None
    kinds = [k for k in _ORDER if k in buckets] + sorted(k for k in buckets if k not in _ORDER and k != 'NX')
    sections = []
    for rtype in kinds + (['NX'] if 'NX' in buckets else []):
        entries = buckets.get(rtype)
        entries = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
        if not entries:
            continue
        # The name only when it is not the value asked about (a subdomain, or the name pointing at an address).
        named = any(e.get('key') != target for e in entries)
        shown = sorted(entries, key=_last_seen, reverse=True)[:max_per_type]
        section = {'paragraph': f"`{_cell(rtype)}` ({len(shown)} of {len(entries)}), the latest first", 'render': 'table',
                   'records': [_record(e, named) for e in shown]}
        if len(entries) > max_per_type:
            section['raw_markdown'] = f"_…{len(entries) - max_per_type} more `{_cell(rtype)}` record(s) not shown._"
        sections.append(section)
    if not sections:
        return None
    if payload.get('limited') is True:
        sections[-1]['raw_markdown'] = '\n\n'.join(filter(None, [
            sections[-1].get('raw_markdown'), '_Validin cut the answer off at its limit: there are more records._']))
    head = {'preamble': f"Validin DNS history for `{_cell(target)}` ({target_kind}):"}
    return {'source': 'Validin', 'responses': [head] + sections}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}

    target, kind = _classify(params[0])
    if not target:
        return {'messages': []}

    cfg = getattr(settings, 'APIURL', {}).get('validin', {})
    token = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_per_type = int(getattr(settings, 'MAX_RECORDS_PER_TYPE', 8))

    if not token or token.startswith('<'):
        return _text('Validin is not configured. Set `key` in `settings.py` (https://app.validin.com/).')

    # https://docs.validin.com/reference/getdnshistory and getip_dnshistory: /domain/dns/history/<domain>, /ip/dns/history/<ip>
    url = base + f"{kind}/dns/history/" + requests.utils.quote(target, safe='')
    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot Validin module',
    }

    try:
        resp = requests.get(url, headers=headers, allow_redirects=False, timeout=(10, 30))
    except requests.RequestException:
        log.exception("validin request failed")
        return _text('The Validin lookup failed; see the bot log for details.')

    if resp.status_code in (401, 403):
        # Validin answers 403 to a key it does not take and to a value it does not, with the reason in `error`.
        try:
            error = resp.json().get('error')
        except (ValueError, AttributeError):
            error = None
        why = f": `{_cell(str(error)[:200])}`" if isinstance(error, str) and error.strip() else ' — check the bearer token.'
        return _text(f"Validin refused the lookup (HTTP {resp.status_code}){why}")
    if resp.status_code == 429:
        return _text('Validin: rate-limited (HTTP 429). Try again later.')
    if resp.status_code == 404:
        return _text(f"Validin: no DNS history for `{_cell(target)}` ({kind}).")
    if resp.status_code != 200:
        return _text(f"Validin returned HTTP {resp.status_code}.")

    try:
        payload = resp.json()
    except ValueError:
        log.warning("validin: the answer is not JSON")
        return _text('Validin returned a non-JSON response.')

    try:
        result = _format(target, kind, payload, max_per_type)
    except Exception:
        log.exception("validin: the answer could not be read")
        return _text('The Validin lookup failed; see the bot log for details.')
    return result or _text(f"Validin: no DNS history records for `{_cell(target)}`.")
