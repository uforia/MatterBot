#!/usr/bin/env python3
"""What the reply shows.

One record for an address (its Network in a group) or a range; `tone` warning
from a 25% abuse confidence and danger from 75%, AbuseIPDB's own thresholds for
its blacklist.
"""

import ipaddress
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

# CIDR: netblocks are looked up via the check-block endpoint, single addresses via check.

_CATEGORIES = {
    '1': 'DNS compromise', '2': 'DNS poisoning', '3': 'Order fraud', '4': 'DDoS', '5': 'FTP brute-force',
    '6': 'Ping of death', '7': 'Phishing', '8': 'VoIP fraud', '9': 'Open proxy', '10': 'Web spam',
    '11': 'Email spam', '12': 'Blog spam', '13': 'VPN', '14': 'Portscan', '15': 'Hacking', '16': 'SQLi',
    '17': 'Spoofing', '18': 'Brute-force', '19': 'Web bot', '20': 'Infected host', '21': 'Web attack',
    '22': 'SSH abuse', '23': 'IoT targeted',
}
_EMPTY = (None, '', [])


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _target(value):
    """(the address or range, as ipaddress writes it, and its kind), or (None, None).

    Not with an IPv6 zone (fe80::1%eth0): ipaddress takes any text after the %, a backtick too.
    """
    value = value.strip().replace('[', '').replace(']', '')
    if '%' in value:
        return None, None
    try:
        if '/' in value:
            return str(ipaddress.ip_network(value, strict=False)), 'network'
        if value.count(':') == 1:
            value = value.split(':')[0]  # an IPv4 address with a port
        return str(ipaddress.ip_address(value)), 'ipAddress'
    except ValueError:
        return None, None


def _tone(score):
    """AbuseIPDB keeps addresses under 25% off its blacklist, and recommends 75% to 100% for blocking."""
    if not isinstance(score, (int, float)) or score < 25:
        return None
    return 'danger' if score >= 75 else 'warning'


def _address_fields(data):
    categories = {_CATEGORIES.get(str(category), str(category))
                  for report in data.get('reports') or [] if isinstance(report, dict)
                  for category in report.get('categories') or []}
    # Only what the answer has: AbuseIPDB sends null for a whitelist status it does not know.
    whitelisted = {True: 'Yes', False: 'No'}.get(data.get('isWhitelisted'), 'Unknown') if 'isWhitelisted' in data else None
    tor = ('Yes' if data['isTor'] else 'No') if 'isTor' in data else None
    fields = [{'name': 'Abuse Confidence', 'value': f"{data['abuseConfidenceScore']}%"}] \
        if data.get('abuseConfidenceScore') is not None else []
    for name, value in (('Reports', data.get('totalReports')), ('Last Reported', data.get('lastReportedAt')),
                        ('Categories', ', '.join(sorted(categories))), ('Whitelisted', whitelisted), ('Tor', tor)):
        if value not in _EMPTY:
            fields.append({'name': name, 'value': str(value)})
    hostnames = data.get('hostnames')
    network = [('Hostnames', ', '.join(map(str, hostnames)) if isinstance(hostnames, list) else hostnames),
               ('Usage', data.get('usageType')), ('ISP', data.get('isp')), ('Domain', data.get('domain'))]
    fields += [{'name': name, 'value': str(value), 'group': 'Network'} for name, value in network if value not in _EMPTY]
    # AbuseIPDB has no country for an address that is not public (10.0.0.1, ::1).
    if data.get('countryCode') not in _EMPTY:
        fields.append(cmdutils.country_field(data['countryCode'], data.get('countryName') or data['countryCode'], group='Network'))
    return fields


def _network_fields(data):
    reported = [report for report in data.get('reportedAddress') or [] if isinstance(report, dict)]
    reports = sum(report['numReports'] for report in reported if isinstance(report.get('numReports'), int))
    fields = [('Network Address', data.get('networkAddress')), ('Netmask', data.get('netmask')),
              ('Possible Hosts', data.get('numPossibleHosts')), ('Usage', data.get('addressSpaceDesc')),
              ('Reported Addresses', len(reported)), ('Reports', reports)]
    return [{'name': name, 'value': str(value)} for name, value in fields if value not in _EMPTY]


def _failed(response, target):
    """The reply for an answer without data: AbuseIPDB's own reason, in a code span, when it gives one."""
    try:
        errors = response.json().get('errors')
        detail = errors[0].get('detail') if isinstance(errors, list) and errors and isinstance(errors[0], dict) else None
    except (ValueError, AttributeError):
        detail = None
    if response.status_code == 429:
        return 'AbuseIPDB: rate-limited (HTTP 429).'
    reason = f": `{_cell(detail)}`" if detail else '.'
    return f"AbuseIPDB could not look up `{target}` (HTTP {response.status_code}){reason}"


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.CIDR)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    target, querytype = _target(params[0])
    if not target:
        return {'messages': []}
    days = params[1] if len(params) > 1 else None
    if days is not None and not (days.isdigit() and 1 <= int(days) <= 365):
        return {'messages': [{'text': 'AbuseIPDB takes the number of days as a whole number from 1 to 365.'}]}
    if not settings.APIURL['abuseipdb']['key']:
        return {'messages': [{'text': 'Error: the AbuseIPDB module requires a valid API key.'}]}
    headers = {
        'Accept': 'application/json',
        'Key': settings.APIURL['abuseipdb']['key'],
        'Content-Type': settings.CONTENTTYPE,
    }
    querystring = {'verbose': True, querytype: target}
    if days:
        querystring['maxAgeInDays'] = days
    endpoint = 'check-block' if querytype == 'network' else 'check'
    try:
        with requests.get(settings.APIURL['abuseipdb']['url'] + endpoint, headers=headers, params=querystring,
                          timeout=(10, 30), allow_redirects=False) as response:
            try:
                answer = response.json()
            except ValueError:
                answer = None
            data = answer.get('data') if isinstance(answer, dict) else None
            if response.status_code != 200 or not isinstance(data, dict):
                return {'messages': [{'text': _failed(response, target)}]}
        fields = _network_fields(data) if querytype == 'network' else _address_fields(data)
        if not fields:
            return {'messages': [{'text': f"AbuseIPDB has no data for `{target}`."}]}
        section = {'preamble': f"AbuseIPDB lookup for `{target}`{f', the last {days} days' if days else ''}:",
                   'records': [{'fields': fields}]}
        tone = _tone(data.get('abuseConfidenceScore')) if querytype == 'ipAddress' else None
        if tone:
            section['tone'] = tone
        return {'source': 'AbuseIPDB', 'responses': [section]}
    except Exception:
        log.exception("abuseipdb module error")
        return {'messages': [{'text': 'The AbuseIPDB lookup failed; see the bot log for details.'}]}
