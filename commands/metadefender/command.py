#!/usr/bin/env python3
"""What the reply shows.

One record for the file, address or domain, `tone` danger for an infected file
and warning for any detection; the engines or sources that detected it as a
second section, as a table.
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


def _is_network(value):
    try:
        ipaddress.ip_network(value, strict=False)
        return '/' in value
    except ValueError:
        return False


def _classify(raw):
    """Return (normalized, endpoint, label) or (None, None, None).

    Endpoint values are MetaDefender v4 path segments: 'hash', 'ip', 'domain'.
    """
    if not raw:
        return None, None, None
    q = raw.strip()
    for r, label in [(MD5_RE, 'MD5'), (SHA1_RE, 'SHA1'), (SHA256_RE, 'SHA256')]:
        if r.fullmatch(q):
            return q.lower(), 'hash', label

    norm = q.lower().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    bare = norm
    norm = re.sub(r'^(?:https?|hxxps?)://', '', norm)
    if _is_ip(norm):
        return norm, 'ip', 'IP'
    if norm == bare and _is_network(norm):
        return None, None, None     # 192.0.2.0/24 is a range, not the address 192.0.2.0 with a path
    # What is left of a URL is its host: without the path, the query, any
    # user name, the port, and the brackets of an IPv6 address.
    norm = re.split(r'[/?#]', norm, maxsplit=1)[0].rsplit('@', 1)[-1]
    if norm.startswith('['):
        norm = norm[1:].split(']', 1)[0]
    elif norm.count(':') == 1:
        norm = norm.split(':', 1)[0]
    if _is_ip(norm):
        return norm, 'ip', 'IP'
    if HOSTNAME_RE.fullmatch(norm):
        return norm, 'domain', 'domain'
    return None, None, None


_MARKDOWN = 'x-mb:markdown'


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': str(value)}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _more(shown, total, what):
    return f"_…{total - shown} more {what}(s) not shown._" if total > shown else None


def _hash_sections(query, label, payload, max_engines):
    if not isinstance(payload, dict):
        return None
    file_info = payload.get('file_info') if isinstance(payload.get('file_info'), dict) else {}
    scan = payload.get('scan_results') if isinstance(payload.get('scan_results'), dict) else {}
    fields = []
    if file_info.get('file_type_description'):
        fields.append(_field('File Type', file_info['file_type_description']))
    if file_info.get('file_size') is not None:
        fields.append(_field('File Size', file_info['file_size']))
    verdict = scan.get('scan_all_result_a')
    if verdict:
        fields.append(_field('Verdict', verdict))
    detected = scan.get('total_detected_avs')
    if detected is not None and scan.get('total_avs') is not None:
        fields.append(_field('Detection Ratio', f"{detected} / {scan['total_avs']}"))
    if scan.get('start_time'):
        fields.append(_field('Scan Start', scan['start_time']))
    sha256 = file_info.get('sha256')
    if not re.fullmatch(r'[A-Fa-f0-9]{64}', str(sha256 or '')):
        sha256 = query  # the link only for a hash: the API's field, or else the one asked for
    fields.append(_field('Report', f"[MetaDefender hash report](https://metadefender.opswat.com/results/file/{sha256}/hash/overview)", _MARKDOWN))
    record = {'preamble': f"MetaDefender hash record for `{query}` ({label}):", 'records': [{'fields': fields}]}
    if verdict == 'Infected':
        record['tone'] = 'danger'
    elif verdict == 'Suspicious' or str(detected).isdigit() and int(detected) > 0:
        record['tone'] = 'warning'
    sections = [record]

    # Engine detections: scan_results.scan_details is a dict {engine: {...}}; only the engines that found something.
    engines = scan.get('scan_details')
    detections = [(name, found) for name, found in engines.items() if isinstance(found, dict) and found.get('threat_found')] \
        if isinstance(engines, dict) else []
    if detections:
        shown = detections[:max_engines]
        section = {'paragraph': f"Engine detections ({len(shown)} of {len(detections)})", 'render': 'table',
                   'records': [{'fields': [_field('Engine', name), _field('Threat', found.get('threat_found', '?')),
                                           _field('Scan Time', found.get('scan_time', '?'))]} for name, found in shown]}
        note = _more(len(shown), len(detections), 'engine')
        if note:
            section['raw_markdown'] = note
        sections.append(section)
    return sections


def _ip_or_domain_sections(query, label, endpoint, payload, max_sources):
    if not isinstance(payload, dict):
        return None
    fields = []
    geo = payload.get('geo_info') if isinstance(payload.get('geo_info'), dict) else {}
    # geo_info.country is {"code": "US", "name": "United States"}; `address` is the address, as text.
    country = geo.get('country')
    if isinstance(country, dict) and country.get('name'):
        fields.append(cmdutils.country_field(country.get('code'), country['name']))
    elif isinstance(country, str) and country:
        fields.append(_field('Country', country))
    org = geo.get('organization') or geo.get('asn_name')
    if org:
        fields.append(_field('Organisation', org))
    if geo.get('asn'):
        fields.append(_field('ASN', geo['asn']))
    # Source detections live in lookup_results.sources (v4 IP/domain shape).
    lookup = payload.get('lookup_results') if isinstance(payload.get('lookup_results'), dict) else {}
    detected_by = lookup.get('detected_by')
    if detected_by is not None:
        fields.append(_field('Detected By', detected_by))
    # `query` passed ipaddress or HOSTNAME_RE: nothing in it can leave the link.
    fields.append(_field('Report', f"[MetaDefender {endpoint} report](https://metadefender.opswat.com/threat-intelligence-feeds/{endpoint}/{query})", _MARKDOWN))
    record = {'preamble': f"MetaDefender {endpoint} record for `{query}` ({label}):", 'records': [{'fields': fields}]}
    if str(detected_by).isdigit() and int(detected_by) > 0:
        record['tone'] = 'warning'
    sections = [record]

    sources = [source for source in lookup.get('sources') or [] if isinstance(source, dict)] \
        if isinstance(lookup.get('sources'), list) else []
    if sources:
        shown = sources[:max_sources]
        records = []
        for source in shown:
            status = source.get('status') if 'status' in source else source.get('assessment', '?')
            records.append({'fields': [
                _field('Provider', source.get('provider') or source.get('source') or '?'),
                _field('Status', status),
                _field('Update', source.get('update_time') or source.get('updated') or ''),
                _field('Detail', source.get('detail') or source.get('category') or source.get('detection') or ''),
            ]})
        section = {'paragraph': f"Detection sources ({len(shown)} of {len(sources)})", 'render': 'table', 'records': records}
        note = _more(len(shown), len(sources), 'source')
        if note:
            section['raw_markdown'] = note
        sections.append(section)
    return sections


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    query, endpoint, label = _classify(params[0])
    if not query:
        return {'messages': [{'text': 'MetaDefender takes an IP address, a domain, a URL or a file hash (MD5, SHA1, SHA256).'}]}

    cfg = getattr(settings, 'APIURL', {}).get('metadefender', {})
    key = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_engines = int(getattr(settings, 'MAX_ENGINES', 8))
    max_sources = int(getattr(settings, 'MAX_SOURCES', 8))

    if not key or key.startswith('<'):
        return {'messages': [{'text': 'MetaDefender is not configured. Set `key` in `settings.py` (free at https://metadefender.opswat.com/).'}]}

    url = base + endpoint + '/' + requests.utils.quote(query, safe='')
    headers = {
        'apikey': key,
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot MetaDefender module',
    }

    try:
        resp = requests.get(url, headers=headers, allow_redirects=False, timeout=(10, 30))
    except requests.RequestException:
        log.exception("metadefender request failed")
        return {'messages': [{'text': 'The MetaDefender lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401 or resp.status_code == 403:
        return {'messages': [{'text': 'MetaDefender: authentication failed — check `key`.'}]}
    if resp.status_code == 429:
        return {'messages': [{'text': 'MetaDefender: rate-limited (HTTP 429). Free-tier quota may be exhausted.'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"MetaDefender: no record for `{query}` ({label})."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"MetaDefender returned HTTP {resp.status_code}."}]}

    try:
        payload = resp.json()
    except ValueError:
        log.exception("metadefender returned non-JSON")
        return {'messages': [{'text': 'MetaDefender returned a non-JSON response.'}]}

    if endpoint == 'hash':
        sections = _hash_sections(query, label, payload, max_engines)
    else:
        sections = _ip_or_domain_sections(query, label, endpoint, payload, max_sources)
    if not sections:
        return {'messages': [{'text': f"MetaDefender: unrecognised response shape for `{query}`."}]}
    return {'source': 'MetaDefender', 'responses': sections}
