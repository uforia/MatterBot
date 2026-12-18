#!/usr/bin/env python3
"""What the reply shows.

A host as a field/value record (an address's PTR names, network, AS and
anonymity labels; a domain's addresses, name servers, registrar and dates;
names and addresses typed), its ports and the indicators of compromise Netlas
holds as tables, `tone` danger for any indicator; `whois` as a field/value
record, for an address the narrowest network it is in; Netlas's JSON as
uploads.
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

# The Netlas API as documented at https://docs.netlas.io/api-reference/.
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
_STRIP_RE = re.compile('[`|\n\r\'"]')
MAX_ROWS = 10       # IoC records, name servers and contact addresses
_USAGE = 'Netlas: give an IP address or a domain, as `@netlas [host|whois] <IP|domain>`.'
_ANONYMITY = (('tor', 'Tor exit node'), ('vpn', 'VPN'), ('proxy', 'Proxy'))
# A WHOIS search returns a few default fields only; these are the ones the record shows.
_WHOIS_FIELDS = {'ip': 'ip,abuse,net,asn',
                 'domain': 'domain,registrar,registrant,created_date,updated_date,expiration_date,name_servers,status,dnssec'}


class _Refused(Exception):
    """Netlas answered, but not with what was asked for. The text is for the channel."""


def _key():
    key = settings.APIURL['netlas'].get('key') or ''
    return key if not str(key).startswith('<') else ''


def _plain(value, limit=60):
    """A value from Netlas as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _target(raw):
    """(the IP address or domain in what was typed, 'ip' or 'domain'), or (None, None)."""
    value = raw.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    value = re.sub(r'^(?:https?|hxxps?)://', '', value).split('/', 1)[0]
    if '%' in value:
        # An IPv6 zone names an interface on one machine, and ipaddress keeps any text after
        # the % (a backtick, a mention): refused, as cmdutils.classify() refuses it.
        return None, None
    try:
        return str(ipaddress.ip_address(value)), 'ip'
    except ValueError:
        pass
    if HOSTNAME_RE.match(value.lower()):
        return value.lower(), 'domain'
    return None, None


def _said(response):
    """What Netlas said was wrong, as a code span, or ''."""
    try:
        answer = response.json()
    except ValueError:
        return ''
    if not isinstance(answer, dict):
        return ''
    text = _plain(str(answer.get('detail') or answer.get('title') or '').strip().rstrip('.'), 200)
    return ': `%s`' % (text,) if text else ''


def _get(path, what, params=None):
    """(the answer, the response), or (None, the response) when Netlas has no record."""
    url = settings.APIURL['netlas']['url'].rstrip('/') + '/' + path
    headers = {'Authorization': 'Bearer %s' % (_key(),), 'Accept': settings.CONTENTTYPE,
               'User-Agent': 'MatterBot Netlas module'}
    response = requests.get(url, params=params, headers=headers, allow_redirects=False, timeout=(10, 30))
    if response.status_code == 404:
        return None, response
    if response.status_code != 200:
        said = _said(response)
        if response.status_code == 401:
            raise _Refused('Netlas refused the key%s. Check `key` in `settings.py`.' % (said,))
        if response.status_code == 402:
            raise _Refused('Netlas says this account has no Netlas Coins left%s.' % (said,))
        if response.status_code == 403:
            raise _Refused('Netlas does not allow %s with this account%s.' % (what, said))
        if response.status_code == 429:
            raise _Refused('Netlas says the request limit of this account is reached%s.' % (said,))
        raise _Refused('Netlas answered %s with HTTP %s%s.' % (what, response.status_code, said))
    try:
        answer = response.json()
    except ValueError:
        raise _Refused('Netlas answered %s with something that is not JSON.' % (what,))
    if not isinstance(answer, dict):
        raise _Refused('Netlas answered %s with something other than a record.' % (what,))
    return answer, response


def _upload(kind, response):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': 'netlas-%s-%s.json' % (kind, stamp), 'bytes': response.content}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _dicts(values):
    return [value for value in values if isinstance(value, dict)] if isinstance(values, list) else []


def _strings(values):
    """The text values in a list, or the value itself when it is one."""
    values = values if isinstance(values, list) else [values]
    return [str(value) for value in values if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip()]


def _limit(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _typed_ip(name, value):
    field = {'name': name, 'value': str(value)}
    try:
        field['stixtype'] = 'ipv4-addr' if ipaddress.ip_address(str(value)).version == 4 else 'ipv6-addr'
    except ValueError:
        pass
    return field


def _add(fields, name, values, stixtype=None):
    """A field per value; nothing for no value."""
    for value in values:
        field = {'name': name, 'value': value}
        if stixtype:
            field['stixtype'] = stixtype
        fields.append(field)


def _joined(fields, name, values):
    if values:
        fields.append({'name': name, 'value': ', '.join(values)})


def _asns(numbers):
    return ['AS%s' % (number,) for number in _strings(numbers) if number.isdigit()]


def _software(answer):
    names = []
    for item in _dicts(answer.get('software')):
        for tag in _dicts(item.get('tag')):
            for name in _strings(tag.get('fullname') or tag.get('name'))[:1]:
                if name not in names:
                    names.append(name)
    return names


def _ip_fields(answer, target):
    whois = _dict(answer.get('whois'))
    net, asn, geo = _dict(whois.get('net')), _dict(whois.get('asn')), _dict(answer.get('geo'))
    fields = [_typed_ip('IP Address', (_strings(answer.get('ip')) or [target])[0])]
    _add(fields, 'PTR', _strings(answer.get('ptr'))[:_limit('MAX_DOMAINS', 15)], 'domain-name')
    _joined(fields, 'Organization', _strings(answer.get('organization'))[:1])
    for code in _strings(geo.get('country'))[:1]:
        fields.append(cmdutils.country_field(code))
    _joined(fields, 'ASN', _asns(asn.get('number')))
    _joined(fields, 'AS Name', _strings(asn.get('name'))[:1])
    _joined(fields, 'Network', _strings(net.get('cidr')) or _strings(net.get('range'))[:1])
    _joined(fields, 'Net Name', _strings(net.get('name'))[:1])
    _joined(fields, 'Abuse', _strings(whois.get('abuse'))[:1])
    privacy = _dict(answer.get('privacy'))
    _joined(fields, 'Anonymity', [label for key, label in _ANONYMITY if privacy.get(key) is True])
    domains = _strings(answer.get('domains'))
    _add(fields, 'Domain', domains[:_limit('MAX_DOMAINS', 15)], 'domain-name')
    count = answer.get('domains_count')
    if isinstance(count, int) and not isinstance(count, bool) and count > len(domains[:_limit('MAX_DOMAINS', 15)]):
        fields.append({'name': 'Domains', 'value': '%d in all' % (count,)})
    _joined(fields, 'Software', _software(answer))
    return fields


def _domain_fields(answer, target):
    dns, whois = _dict(answer.get('dns')), _dict(answer.get('whois'))
    most = _limit('MAX_DOMAINS', 15)
    fields = [{'name': 'Domain', 'value': (_strings(answer.get('domain')) or [target])[0], 'stixtype': 'domain-name'}]
    fields += [_typed_ip('A', value) for value in _strings(dns.get('a'))[:most]]
    fields += [_typed_ip('AAAA', value) for value in _strings(dns.get('aaaa'))[:most]]
    _add(fields, 'CNAME', _strings(dns.get('cname'))[:most], 'domain-name')
    _add(fields, 'NS', _strings(dns.get('ns'))[:MAX_ROWS], 'domain-name')
    _add(fields, 'MX', _strings(dns.get('mx'))[:MAX_ROWS])
    registrar = whois.get('registrar')
    registrar = _strings(_dict(registrar).get('name') or _dict(registrar).get('organization')) or _strings(registrar)
    _joined(fields, 'Registrar', registrar[:1])
    for name, key in (('Created', 'created_date'), ('Updated', 'updated_date'), ('Expires', 'expiration_date')):
        _joined(fields, name, _strings(whois.get(key))[:1])
    related = _strings(answer.get('related_domains'))
    _add(fields, 'Related Domain', related[:most], 'domain-name')
    count = answer.get('related_domains_count')
    if isinstance(count, int) and not isinstance(count, bool) and count > len(related[:most]):
        fields.append({'name': 'Related Domains', 'value': '%d in all' % (count,)})
    _joined(fields, 'Software', _software(answer))
    return fields


def _port(entry):
    if not isinstance(entry, dict):         # older answers list the numbers only
        entry = {'port': entry}
    number = entry.get('port')
    return {'fields': [
        {'name': 'Port', 'value': str(number) if isinstance(number, (str, int)) and not isinstance(number, bool) else '-'},
        {'name': 'Transport', 'value': (_strings(entry.get('prot4')) or ['-'])[0]},
        {'name': 'Protocol', 'value': (_strings(entry.get('protocol') or entry.get('prot7')) or ['-'])[0]},
    ]}


def _port_number(record):
    value = record['fields'][0]['value']
    return int(value) if value.isdigit() else 0


def _ioc(entry):
    domain, url = _strings(entry.get('domain'))[:1], _strings(entry.get('url'))[:1]
    return {'fields': [
        {'name': 'First Seen', 'value': (_strings(entry.get('fseen')) or ['-'])[0]},
        {'name': 'Last Seen', 'value': (_strings(entry.get('lseen')) or ['-'])[0]},
        {'name': 'Domain', 'value': domain[0], 'stixtype': 'domain-name'} if domain else {'name': 'Domain', 'value': '-'},
        {'name': 'URL', 'value': url[0], 'stixtype': 'url'} if url else {'name': 'URL', 'value': '-'},
        {'name': 'Tags', 'value': ', '.join(_strings(entry.get('tags'))) or '-'},
    ]}


def _host(target, kind):
    answer, response = _get('host/%s/' % (target,), 'the host lookup')
    if answer is None:
        return {'messages': [{'text': 'Netlas has no record for `%s`.' % (_plain(target),)}]}
    fields = _ip_fields(answer, target) if kind == 'ip' else _domain_fields(answer, target)
    first = {'preamble': 'Netlas host record for `%s`:' % (_plain(target),), 'render': 'kv', 'records': [{'fields': fields}]}
    responses = [first]
    ports = sorted((_port(entry) for entry in answer.get('ports') or [] if not isinstance(entry, (list, bool))),
                   key=_port_number) if isinstance(answer.get('ports'), list) else []
    if ports:
        shown = ports[:_limit('MAX_PORTS', 20)]
        table = {'paragraph': 'Ports (%d of %d)' % (len(shown), len(ports)), 'render': 'table', 'records': shown}
        if len(ports) > len(shown):
            table['raw_markdown'] = '_The JSON file has the rest._'
        responses.append(table)
    iocs = _dicts(answer.get('ioc'))
    if iocs:
        first['tone'] = 'danger'
        shown = iocs[:MAX_ROWS]
        table = {'paragraph': 'Indicators of compromise (%d of %d)' % (len(shown), len(iocs)), 'render': 'table',
                 'records': [_ioc(entry) for entry in shown]}
        if len(iocs) > len(shown):
            table['raw_markdown'] = '_The JSON file has the rest._'
        responses.append(table)
    return {'source': 'Netlas', 'responses': responses, 'uploads': [_upload('host', response)]}


def _span(data):
    """How many addresses a WHOIS network holds, to find the narrowest; None when it does not say."""
    span = _dict(data.get('ip'))
    try:
        return int(ipaddress.ip_address(str(span.get('lte')))) - int(ipaddress.ip_address(str(span.get('gte'))))
    except ValueError:
        size = _dict(data.get('net')).get('net_size')
        return size if isinstance(size, int) and not isinstance(size, bool) else None


def _ip_whois(data):
    net, asn, span = _dict(data.get('net')), _dict(data.get('asn')), _dict(data.get('ip'))
    fields = []
    if _strings(span.get('gte'))[:1] and _strings(span.get('lte'))[:1]:
        fields.append({'name': 'Range', 'value': '%s - %s' % (_strings(span['gte'])[0], _strings(span['lte'])[0])})
    else:
        _joined(fields, 'Range', _strings(net.get('range'))[:1])
    _joined(fields, 'Network', _strings(net.get('cidr')))
    _joined(fields, 'Net Name', _strings(net.get('name'))[:1])
    organization = _strings(net.get('organization')) or _strings(net.get('description'))
    _joined(fields, 'Organization', organization[:1])
    description = _strings(net.get('description'))[:1]
    if description and description != organization[:1]:
        _joined(fields, 'Description', description)
    for code in _strings(net.get('country'))[:1]:
        fields.append(cmdutils.country_field(code))
    _joined(fields, 'Handle', _strings(net.get('handle'))[:1])
    _joined(fields, 'Created', _strings(net.get('created'))[:1])
    _joined(fields, 'Updated', _strings(net.get('updated'))[:1])
    _joined(fields, 'ASN', _asns(asn.get('number')))
    _joined(fields, 'AS Name', _strings(asn.get('name'))[:1])
    _joined(fields, 'Abuse', _strings(data.get('abuse'))[:1])
    _add(fields, 'Contact Email', _strings(_dict(net.get('contacts')).get('emails'))[:MAX_ROWS])
    return fields


def _domain_whois(data, target):
    registrar, registrant = data.get('registrar'), _dict(data.get('registrant'))
    fields = [{'name': 'Domain', 'value': (_strings(data.get('domain')) or [target])[0], 'stixtype': 'domain-name'}]
    registrar = _strings(_dict(registrar).get('name') or _dict(registrar).get('organization')) or _strings(registrar)
    _joined(fields, 'Registrar', registrar[:1])
    _joined(fields, 'Registrant', (_strings(registrant.get('organization')) or _strings(registrant.get('name')))[:1])
    for code in _strings(registrant.get('country'))[:1]:
        fields.append(cmdutils.country_field(code, name='Registrant Country'))
    for name, key in (('Created', 'created_date'), ('Updated', 'updated_date'), ('Expires', 'expiration_date')):
        _joined(fields, name, _strings(data.get(key))[:1])
    _add(fields, 'Name Server', _strings(data.get('name_servers'))[:MAX_ROWS], 'domain-name')
    _joined(fields, 'Status', _strings(data.get('status')))
    if isinstance(data.get('dnssec'), bool):
        fields.append({'name': 'DNSSEC', 'value': 'yes' if data['dnssec'] else 'no'})
    return fields


def _whois(target, kind):
    if kind == 'ip':
        path, query = 'whois_ip/', 'ip:"%s"' % (target,)
    else:
        path, query = 'whois_domains/', 'domain:"%s"' % (target,)
    answer, response = _get(path, 'the WHOIS search', {'q': query, 'fields': _WHOIS_FIELDS[kind], 'source_type': 'include'})
    records = [_dict(item.get('data')) for item in _dicts((answer or {}).get('items'))]
    records = [record for record in records if record]
    if not records:
        return {'messages': [{'text': 'Netlas has no WHOIS record for `%s`.' % (_plain(target),)}]}
    preamble = 'Netlas WHOIS for `%s`' % (_plain(target),)
    if kind == 'ip':
        # The search finds every network the address is in; the narrowest is the one that names its holder.
        record = min(records, key=lambda data: (_span(data) is None, _span(data) or 0))
        if len(records) > 1:
            preamble += ', the narrowest of %d networks' % (len(records),)
        fields = _ip_whois(record)
    else:
        fields = _domain_whois(records[0], target)
    section = {'preamble': preamble + ':', 'render': 'kv', 'records': [{'fields': fields}]}
    return {'source': 'Netlas', 'responses': [section], 'uploads': [_upload('whois', response)]}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': _USAGE}]}
    sub, raw, named = 'host', params[0], params[0].lower() in ('host', 'whois')
    if named:
        if len(params) < 2:
            return {'messages': [{'text': _USAGE}]}
        sub, raw = params[0].lower(), params[1]
    target, kind = _target(raw)
    if not target:
        if not named:                       # a bare word that is neither: silent, as on an @ioc fan-out
            return {'messages': []}
        return {'messages': [{'text': 'Netlas: `%s` is not an IP address or a domain.' % (_plain(raw),)}]}
    if not _key():
        return {'messages': [{'text': 'Netlas is not configured. Set `key` in `settings.py` (free tier at https://netlas.io/).'}]}
    try:
        return _whois(target, kind) if sub == 'whois' else _host(target, kind)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("netlas module error")
        return {'messages': [{'text': 'The Netlas lookup failed; see the bot log for details.'}]}
