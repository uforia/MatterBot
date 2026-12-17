#!/usr/bin/env python3
"""What the reply shows.

The zone with its documented meaning (`tone` from it) and the general
information as a card, addresses and names typed so they are defanged, the
categories read from the general information; a file's detections as a table,
the description a link only to a page on threats.kaspersky.com.
"""

from commands import cmdutils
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
    """Return (normalized, endpoint, label) or (None, None, None).

    Kaspersky OpenTIP exposes /search/{ip,domain,url,hash}.
    """
    if not raw:
        return None, None, None
    q = raw.strip()

    # Hash family is checked first (case-insensitive, normalised to lower).
    if SHA256_RE.match(q):
        return q.lower(), 'hash', 'SHA256'
    if SHA1_RE.match(q):
        return q.lower(), 'hash', 'SHA1'
    if MD5_RE.match(q):
        return q.lower(), 'hash', 'MD5'

    # URL detection — requires explicit scheme (defang-restored).
    norm = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    if re.match(r'^hxxps?://', norm, re.IGNORECASE):
        norm = re.sub(r'^hxxps?://', lambda m: m.group(0).lower().replace('hxxp', 'http'), norm, flags=re.IGNORECASE)
    if norm.lower().startswith(('http://', 'https://')):
        return norm, 'url', 'URL'

    # IP / domain — strip URL path before hostname check (CIDR rejected).
    norm_l = norm.lower()
    if _is_ip(norm_l):
        return norm_l, 'ip', 'IP'
    norm_l = norm_l.split('/', 1)[0]
    if HOSTNAME_RE.match(norm_l):
        return norm_l, 'domain', 'domain'
    return None, None, None


def _cell(value):
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _text(text):
    return {'messages': [{'text': text}]}


# What a zone means, from https://opentip.kaspersky.com/Help/Doc_data/en-US/HashLookupAPI.htm and the IP, domain
# and URL lookup pages (Orange is only given to an address, a domain or a web address), and the card's colour.
_ZONES = {
    'Red': ('dangerous', 'danger'),
    'Orange': ('not trusted', 'danger'),
    'Yellow': ('adware and other', 'warning'),
    'Green': ('no threats detected', 'good'),
    'Grey': ('no data', None),
}
# Per lookup: the object with the general information, and its fields as (field, name, stixtype).
_GENERAL = {
    'hash': ('FileGeneralInfo', (
        ('FileStatus', 'File Status', None), ('Type', 'File Type', None), ('Size', 'File Size', None),
        ('Signer', 'Signer', None), ('Packer', 'Packer', None), ('FirstSeen', 'First Seen', None),
        ('LastSeen', 'Last Seen', None), ('HitsCount', 'Hits', None), ('Md5', 'MD5', None), ('Sha1', 'SHA1', None),
        ('Sha256', 'SHA256', None))),
    'ip': ('IpGeneralInfo', (
        ('Ip', 'IP', 'ip'), ('Status', 'Status', None), ('CountryCode', 'Country', None), ('HitsCount', 'Hits', None),
        ('FirstSeen', 'First Seen', None), ('LastSeen', 'Last Seen', None))),
    'domain': ('DomainGeneralInfo', (
        ('Domain', 'Domain', 'domain-name'), ('Ipv4Count', 'IPv4 Addresses', None),
        ('FilesCount', 'Malicious Files', None), ('UrlsCount', 'Malicious URLs', None), ('HitsCount', 'Hits', None))),
    'url': ('UrlGeneralInfo', (
        ('Url', 'URL', 'url'), ('Host', 'Host', 'domain-name'), ('Ipv4Count', 'IPv4 Addresses', None),
        ('FilesCount', 'Malicious Files', None))),
}
# A detection's description page, linked only when it is one.
_DESCRIPTION_RE = re.compile(r'https://threats\.kaspersky\.com/[A-Za-z0-9._~/%-]+')


def _typed(name, value, stixtype):
    """A field; an address typed by its version, so the renderer defangs it."""
    field = {'name': name, 'value': value}
    if stixtype == 'ip':
        try:
            field['stixtype'] = f"ipv{ipaddress.ip_address(str(value)).version}-addr"
        except ValueError:
            pass
    elif stixtype:
        field['stixtype'] = stixtype
    return field


def _detection(item):
    url = item.get('DescriptionUrl')
    link = (f"[threats.kaspersky.com]({url})" if isinstance(url, str) and _DESCRIPTION_RE.fullmatch(url) else '-')
    return {'fields': [
        {'name': 'Detection', 'value': item.get('DetectionName') or '-'},
        {'name': 'Method', 'value': item.get('DetectionMethod') or '-'},
        {'name': 'Zone', 'value': item.get('Zone') or '-'},
        {'name': 'Last Detected', 'value': item.get('LastDetectDate') or '-'},
        {'name': 'Description', 'value': link, 'stixtype': 'x-mb:markdown'}]}


def _format(query, label, endpoint, payload, max_detections, max_categories):
    """The card for OpenTIP's answer, or None when the answer is not one."""
    if not isinstance(payload, dict) or not isinstance(payload.get('Zone'), str):
        return None
    zone = payload['Zone']
    meaning, tone = _ZONES.get(zone, (None, None))
    fields = [{'name': 'Zone', 'value': f"{zone} ({meaning})" if meaning else zone}]
    key, names = _GENERAL[endpoint]
    info = payload.get(key) if isinstance(payload.get(key), dict) else {}
    for field, name, stixtype in names:
        value = info.get(field)
        if value is not None and value != '' and not isinstance(value, (dict, list)):
            fields.append(_typed(name, value, stixtype))
    # The lookups of an address, a domain and a web address list their categories with the general information.
    categories = [str(c) for c in info.get('Categories') or [] if isinstance(c, str) and c.strip()]
    if categories:
        shown = ', '.join(categories[:max_categories])
        if len(categories) > max_categories:
            shown += f", …(+{len(categories) - max_categories} more)"
        fields.append({'name': 'Categories', 'value': shown})
    section = {'preamble': f"OpenTIP record for `{_cell(query)}` ({label}):", 'render': 'kv',
               'records': [{'fields': fields}]}
    if tone:
        section['tone'] = tone
    sections = [section]

    detections = [item for item in payload.get('DetectionsInfo') or [] if isinstance(item, dict)]
    if detections:
        shown = detections[:max_detections]
        detail = {'paragraph': f"Detections ({len(shown)} of {len(detections)})", 'render': 'table',
                  'records': [_detection(item) for item in shown]}
        if len(detections) > max_detections:
            detail['raw_markdown'] = f"_…{len(detections) - max_detections} more detection(s) not shown._"
        sections.append(detail)
    return {'source': 'Kaspersky OpenTIP', 'responses': sections}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}

    query, endpoint, label = _classify(params[0])
    if not query:
        # Silent no-op on shape mismatch (matches the rest of the TI modules).
        return {'messages': []}

    cfg = getattr(settings, 'APIURL', {}).get('kaspersky', {})
    key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_detections = int(getattr(settings, 'MAX_DETECTIONS', 10))
    max_categories = int(getattr(settings, 'MAX_CATEGORIES', 10))

    if not key or key.startswith('<'):
        return _text('Kaspersky OpenTIP is not configured. Set `key` in `settings.py` (free at https://opentip.kaspersky.com/).')

    url = base + 'search/' + endpoint
    headers = {
        'x-api-key': key,
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot Kaspersky OpenTIP module',
    }

    try:
        resp = requests.get(
            url,
            params={'request': query},
            headers=headers,
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        log.exception("kaspersky request failed")
        return _text('The Kaspersky OpenTIP lookup failed; see the bot log for details.')

    # The statuses the lookup pages document: 400 an incorrect query, 401 a failed authentication,
    # 403 the quota or request limit reached, 404 no result, 414 a web address over 2000 characters.
    if resp.status_code == 401:
        return _text('Kaspersky OpenTIP: authentication failed — check `key`.')
    if resp.status_code in (403, 429):
        return _text(f"Kaspersky OpenTIP: the quota or request limit is reached (HTTP {resp.status_code}).")
    if resp.status_code == 404:
        return _text(f"Kaspersky OpenTIP: no record for `{_cell(query)}` ({label}).")
    if resp.status_code != 200:
        return _text(f"Kaspersky OpenTIP returned HTTP {resp.status_code}.")

    try:
        payload = resp.json()
    except ValueError:
        log.warning("kaspersky: the answer is not JSON")
        return _text('Kaspersky OpenTIP returned a non-JSON response.')

    try:
        result = _format(query, label, endpoint, payload, max_detections, max_categories)
    except Exception:
        log.exception("kaspersky: the answer could not be read")
        return _text('The Kaspersky OpenTIP lookup failed; see the bot log for details.')
    return result or _text(f"Kaspersky OpenTIP: unrecognised response shape for `{_cell(query)}`.")
