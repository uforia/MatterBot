#!/usr/bin/env python3
"""What the reply shows.

ThreatBook's Community IP report for an IP address: ThreatBook's verdicts
(judgements, at most `MAX_JUDGMENTS`), whether it whitelists the address,
when it was first and last seen, its country, place, carrier and AS, and a
link to its page, in green when whitelisted; then its open ports (service and
product) and the certificates found on it (subject, issuer, validity, status,
SHA-256), at most `MAX_PORTS` and `MAX_CERTIFICATES` rows. The Community API
takes IP addresses only. Under `@ioc`, an empty command gets no reply.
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

_SOURCE = 'ThreatBook'
_FAILED = 'The ThreatBook lookup failed; see the bot log for details.'
_MARKDOWN = 'x-mb:markdown'
# `@ioc` asks every lookup module: an empty command gets no reply there.
_SHARED_BIND = '@ioc'
_USAGE = 'Usage: `@threatbook <IP address>`. ThreatBook\'s Community API takes IP addresses only.'
# What a certificate's `status` means (https://docs.threatbook.io/api-reference/enrichment/ip-report-v1).
_CERTIFICATE_STATUS = {'0': 'normal', '1': 'expired', '2': 'invalid', '3': 'self-signed'}
_HOST_RE = re.compile(r'(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}')
_STRIP_RE = re.compile('[`|\n\r\'"]')


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _setting(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _address(raw):
    """The IP address asked about, or None: `[.]` read as `.`, and an IPv6 zone (`%…`) refused."""
    text = str(raw).strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    if '%' in text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _dict(value):
    return value if isinstance(value, dict) else {}


def _strings(value):
    """A value as a list of strings: a list's scalars, or the value itself; nothing for an object or an empty value."""
    values = value if isinstance(value, list) else [value]
    return [str(item) for item in values
            if item not in (None, '') and not isinstance(item, (dict, list, bool))]


def _capped(values, most):
    return ', '.join(values[:most]) + (f' (+{len(values) - most})' if len(values) > most else '')


def _report(address, data):
    """The address's record: verdicts, whitelist, dates, location, carrier and AS, and a link to its page."""
    summary, basic, asn = _dict(data.get('summary')), _dict(data.get('basic')), _dict(data.get('asn'))
    location = _dict(basic.get('location'))
    fields = [{'name': 'IP', 'value': str(address), 'stixtype': f'ipv{address.version}-addr'}]
    judgements = _strings(summary.get('judgements'))
    fields.append({'name': 'Judgements', 'value': _capped(judgements, _setting('MAX_JUDGMENTS', 10)) or 'none'})
    if isinstance(summary.get('whitelist'), bool):
        fields.append({'name': 'Whitelisted', 'value': 'yes' if summary['whitelist'] else 'no'})
    for key, name in (('first_seen', 'First seen'), ('last_seen', 'Last seen')):
        if _strings(summary.get(key)):
            fields.append({'name': name, 'value': _strings(summary[key])[0]})
    country, code = _strings(location.get('country')), _strings(location.get('country_code'))
    if country or code:
        fields.append(cmdutils.country_field((code or country)[0], (country or code)[0]))
    place = ', '.join(_strings([location.get('city'), location.get('province')]))
    if place:
        fields.append({'name': 'Place', 'value': place})
    if _strings(basic.get('carrier')):
        fields.append({'name': 'Carrier', 'value': _strings(basic['carrier'])[0]})
    number = _count(asn.get('number'))
    owner = ' '.join(([f'AS{number}'] if number is not None else []) + _strings(asn.get('info'))[:1])
    if owner:
        fields.append({'name': 'AS', 'value': owner})
    fields.append({'name': 'ThreatBook', 'stixtype': _MARKDOWN,
                   'value': f'[IP report](https://x.threatbook.com/v5/ip/{address})'})
    section = {'preamble': f'ThreatBook Community IP report for `{address}`:', 'render': 'kv', 'records': [{'fields': fields}]}
    if summary.get('whitelist') is True:
        section['tone'] = 'good'
    return section


def _ports(ports):
    rows = []
    for item in ports:
        product = ' '.join(_strings([item.get('product'), item.get('version')]))
        rows.append({'fields': [{'name': 'Port', 'value': (_strings(item.get('port')) or [''])[0]},
                                {'name': 'Service', 'value': (_strings(item.get('module')) or [''])[0]},
                                {'name': 'Product', 'value': product}]})
    return rows


def _certificate_row(item):
    cert = _dict(item.get('digital_certificate'))
    subject = (_strings(cert.get('subject')) or [''])[0]
    subject_field = {'name': 'Subject', 'value': subject}
    if _HOST_RE.fullmatch(subject):
        subject_field['stixtype'] = 'domain-name'
    status = (_strings(cert.get('status_desc')) or [_CERTIFICATE_STATUS.get(str(cert.get('status')), '')])[0]
    if cert.get('revoked') is True:
        status = ', '.join(part for part in (status, 'revoked') if part)
    valid = ' to '.join(_strings([cert.get('begin') or cert.get('start'), cert.get('end')]))
    return {'fields': [
        {'name': 'Port', 'value': (_strings(item.get('port')) or [''])[0]},
        subject_field,
        {'name': 'Issuer', 'value': (_strings(cert.get('issuer')) or [''])[0]},
        {'name': 'Valid', 'value': valid},
        {'name': 'Status', 'value': status},
        {'name': 'SHA-256', 'value': (_strings(cert.get('sha256')) or [''])[0]},
    ]}


def _table(heading, rows, most):
    shown = rows[:most]
    count = f'{len(shown)} of {len(rows)}' if len(rows) > len(shown) else str(len(rows))
    return {'paragraph': f'{heading} ({count})', 'render': 'table', 'records': shown}


def _reply(address, data):
    responses = [_report(address, data)]
    ports = [item for item in data.get('ports') or () if isinstance(item, dict)] if isinstance(data.get('ports'), list) else []
    if ports:
        responses.append(_table('Open ports', _ports(ports), _setting('MAX_PORTS', 20)))
    certificates = [item for item in data.get('cas') or () if isinstance(item, dict)] if isinstance(data.get('cas'), list) else []
    if certificates:
        responses.append(_table('Certificates', [_certificate_row(item) for item in certificates],
                                _setting('MAX_CERTIFICATES', 10)))
    return {'source': _SOURCE, 'responses': responses}


def _refused(payload):
    """ThreatBook's own reason when its answer carries a response code other than 200, or None."""
    code = _count(payload.get('response_code')) if isinstance(payload, dict) else None
    if code is None or code == 200:
        return None
    return _text(f"ThreatBook refused the lookup: `{_plain(payload.get('msg') or 'no reason given', 160)}` (code {code}).")


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    quiet = command == _SHARED_BIND
    address = _address(params[0]) if params else None
    if address is None:
        return {'messages': []} if quiet else _text(_USAGE)

    cfg = getattr(settings, 'APIURL', {}).get('threatbook', {})
    key = cfg.get('key') or ''
    base = (cfg.get('url') or 'https://api.threatbook.io/v1/community/').rstrip('/') + '/'
    if not isinstance(key, str) or not key or key.startswith('<'):
        return _text('ThreatBook is not configured. Set `key` in `settings.py` (free tier at https://threatbook.io/).')

    try:
        # ThreatBook documents the IP report as a POST with the key and the address in the query string.
        resp = requests.post(base + 'ip', params={'apikey': key, 'resource': str(address)},
                             headers={'Accept': settings.CONTENTTYPE, 'User-Agent': 'MatterBot ThreatBook module'},
                             allow_redirects=False, timeout=(10, 30))
    except requests.RequestException as error:
        # A request error's text may hold the URL, and with it the key: only its class is logged.
        log.warning("threatbook request failed: %s", type(error).__name__)
        return _text(_FAILED)
    status = resp.status_code
    try:
        payload = resp.json()
    except ValueError:
        payload = None

    refused = _refused(payload)
    if refused:
        return refused
    if status in (401, 403):
        return _text('ThreatBook: authentication failed — check the API key and the access IP bound to it.')
    if status == 429:
        return _text('ThreatBook: rate-limited or over quota (HTTP 429); the free tier has 50 IP reports a day.')
    if status != 200:
        return _text(f"ThreatBook returned HTTP {int(status)}.")
    if not isinstance(payload, dict) or not isinstance(payload.get('data'), dict):
        return _text('ThreatBook: unrecognised response shape.')
    try:
        return _reply(address, payload['data'])
    except Exception:
        log.exception("threatbook reply failed")
        return _text(_FAILED)
