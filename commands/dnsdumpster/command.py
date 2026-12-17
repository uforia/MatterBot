#!/usr/bin/env python3
"""What the reply shows.

A table per record type (A, CNAME, MX, NS) with a row per address (host,
address, PTR, AS, range, country; names and addresses typed), at most
`MAX_ROWS` rows each; DNSDumpster's JSON as an upload.
"""

from commands import cmdutils
import datetime
import ipaddress
import re
import requests
import urllib.parse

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

# The DNSDumpster API as documented at https://dnsdumpster.com/developer/.
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
_STRIP_RE = re.compile('[`|\n\r\'"]')
TYPES = ('a', 'cname', 'mx', 'ns')
_USAGE = ('DNSDumpster: give a domain, and optionally record types (`%s`), as `@dnsdumpster example.com a, mx`.'
          % ('`, `'.join(TYPES),))


class _Refused(Exception):
    """DNSDumpster answered, but not with what was asked for. The text is for the channel."""


def _plain(value, limit=60):
    """A value from DNSDumpster as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _domain(raw):
    value = raw.strip().replace('[.]', '.').replace('(.)', '.')
    value = re.sub(r'^(?:https?|hxxps?)://', '', value).split('/', 1)[0].rstrip('.').lower()
    return value if HOSTNAME_RE.match(value) else None


def _limit():
    try:
        return max(1, int(getattr(settings, 'MAX_ROWS', 25)))
    except (TypeError, ValueError):
        return 25


def _ask(domain):
    key = settings.APIURL['dnsdumpster']['key']
    headers = {'Accept': settings.CONTENTTYPE, 'X-API-Key': key, 'User-Agent': 'MatterBot integration for dnsdumpster v1.0'}
    # No redirects: `requests` would send the X-API-Key header on to another host.
    response = requests.get(settings.APIURL['dnsdumpster']['url'] + urllib.parse.quote(domain, safe=''),
                            headers=headers, timeout=(10, 30), allow_redirects=False)
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if response.status_code != 200:
        raw = (answer.get('error') or answer.get('message') or '') if isinstance(answer, dict) else ''
        error = _plain(str(raw).strip().rstrip('.'), 200)
        said = ': `%s`' % (error,) if error else ''
        if response.status_code == 400:
            raise _Refused('DNSDumpster does not take `%s` as a domain%s.' % (_plain(domain, 260), said))
        if response.status_code in (401, 403):
            raise _Refused('DNSDumpster refused the key%s. Check `key` in `settings.py`.' % (said,))
        if response.status_code == 429:
            raise _Refused('DNSDumpster says the rate limit is reached%s.' % (said,))
        raise _Refused('DNSDumpster answered with HTTP %s%s.' % (response.status_code, said))
    if not isinstance(answer, dict):
        raise _Refused('DNSDumpster answered with something that is not a JSON object.')
    return answer, response


def _text(value):
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return ''
    return ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())


def _typed(name, value, stixtype):
    return {'name': name, 'value': value, 'stixtype': stixtype} if value else {'name': name, 'value': '-'}


def _row(host, ip):
    address = _text(ip.get('ip'))
    try:
        address_type = 'ipv4-addr' if ipaddress.ip_address(address).version == 4 else 'ipv6-addr'
    except ValueError:
        address_type = None
    ptr, asn = _text(ip.get('ptr')), _text(ip.get('asn'))
    country = _text(ip.get('country'))
    code = _text(ip.get('country_code'))
    return {'fields': [
        _typed('Host', host, 'domain-name'),
        {'name': 'IP Address', 'value': address, 'stixtype': address_type} if address_type
        else {'name': 'IP Address', 'value': address or '-'},
        _typed('PTR', ptr, 'domain-name'),
        {'name': 'ASN', 'value': 'AS' + asn if asn.isdigit() else asn or '-'},
        {'name': 'AS Name', 'value': _text(ip.get('asn_name')) or '-'},
        {'name': 'Range', 'value': _text(ip.get('asn_range')) or '-'},
        cmdutils.country_field(code, country or None) if code else {'name': 'Country', 'value': country or '-'},
    ]}


def _rows(records):
    """A row per address of each record: a name with two addresses is two rows."""
    rows = []
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        host = _text(record.get('host'))
        ips = [ip for ip in record.get('ips') or [] if isinstance(ip, dict)] if isinstance(record.get('ips'), list) else []
        rows += [_row(host, ip) for ip in ips] or [_row(host, {})]
    return rows


@cmdutils.ai_accepts(cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': _USAGE}]}
    domain = _domain(params[0])
    if not domain:
        return {'messages': [{'text': 'DNSDumpster: `%s` is not a domain.' % (_plain(params[0]),)}]}
    asked = [word.strip(',').lower() for word in ' '.join(params[1:]).replace(',', ' ').split()]
    wrong = [word for word in asked if word not in TYPES]
    if wrong:
        return {'messages': [{'text': 'DNSDumpster: no such record type `%s`; choose from `%s`.'
                                      % (_plain(wrong[0], 20), '`, `'.join(TYPES))}]}
    types = [kind for kind in TYPES if kind in asked] or list(TYPES)
    key = settings.APIURL['dnsdumpster'].get('key')
    if not key or str(key).startswith('<'):
        return {'messages': [{'text': 'DNSDumpster is not configured. Set `key` in `settings.py` (https://dnsdumpster.com/).'}]}
    try:
        answer, response = _ask(domain)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("dnsdumpster module error")
        return {'messages': [{'text': 'The DNSDumpster lookup failed; see the bot log for details.'}]}
    sections, empty, most = [], [], _limit()
    quoted = _plain(domain, 260)
    for kind in types:
        rows = _rows(answer.get(kind))
        if not rows:
            empty.append(kind.upper())
            continue
        shown = rows[:most]
        section = {'paragraph': '%s records (%s)' % (kind.upper(), len(rows) if len(shown) == len(rows)
                                                      else '%d of %d' % (len(shown), len(rows))),
                   'render': 'table', 'records': shown}
        notes = ['_The JSON file has the rest._'] if len(rows) > len(shown) else []
        total = answer.get('total_a_recs') if kind == 'a' else None
        found = len([record for record in answer.get('a') if isinstance(record, dict)]) if kind == 'a' else 0
        if isinstance(total, int) and not isinstance(total, bool) and total > found:
            notes.append('_DNSDumpster knows %d A records in all; this answer has %d._' % (total, found))
        if notes:
            section['raw_markdown'] = '\n'.join(notes)
        sections.append(section)
    if not sections:
        return {'messages': [{'text': 'DNSDumpster has no %s records for `%s`.' % (', '.join(empty), quoted)}]}
    sections.insert(0, {'preamble': 'DNSDumpster records for `%s`, a row per address:' % (quoted,)})
    if empty:
        sections.append({'preamble': 'No %s records.' % (', '.join(empty),)})
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'source': 'DNSDumpster', 'responses': sections,
            'uploads': [{'filename': 'dnsdumpster-%s-%s.json' % (domain, stamp), 'bytes': response.content}]}
