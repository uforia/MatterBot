#!/usr/bin/env python3
"""What the reply shows.

The record as a card, `tone` from its classification; its blacklist entries as
a table.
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
SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')


def _is_ip(value):
    # Not with an IPv6 zone (fe80::1%eth0): that is any text, a backtick too, and no address on the internet.
    try:
        return '%' not in value and bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def _classify(raw):
    """Return (normalized, endpoint, label) or (None, None, None).

    Maltiverse exposes resources at /ip, /hostname, /url, /sample. Other hash
    families aren't supported by name — only SHA256 — so MD5/SHA1 are rejected.
    """
    if not raw:
        return None, None, None
    q = raw.strip()
    if SHA256_RE.match(q):
        return q.lower(), 'sample', 'SHA256 sample'

    url = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    scheme = re.match(r'(?i)h[tx]{2}ps?://', url)
    if scheme:
        # Only the scheme is lower-cased: the checksum is over the URL as it is, and a path is case-sensitive.
        return scheme.group(0).lower().replace('hxxp', 'http') + url[scheme.end():], 'url', 'URL'
    norm = url.lower()

    if _is_ip(norm):
        return norm, 'ip', 'IP'

    # Strip URL path if any before hostname check (CIDR not relevant here).
    norm = norm.split('/', 1)[0]
    if HOSTNAME_RE.match(norm):
        return norm, 'hostname', 'hostname'
    return None, None, None


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _maltiverse_id_for_url(url):
    """Maltiverse /url/<id> takes a SHA256 of the URL string as the id.

    Implemented in-process so the operator just passes a URL and the module
    figures out the lookup id.
    """
    import hashlib
    return hashlib.sha256(url.encode('utf-8')).hexdigest()


_TONES = {'malicious': 'danger', 'suspicious': 'warning'}


def _format(query, label, endpoint, payload, max_tags, max_blacklist):
    """The card for Maltiverse's record, or None when the answer is not one."""
    if not isinstance(payload, dict):
        return None
    rows = []

    def add(name, value):
        if value not in (None, '', []):
            rows.append({'name': name, 'value': value})

    classification = payload.get('classification')
    add('Classification', classification)
    add('Risk score', payload.get('score'))
    add('First seen', payload.get('creation_time') or payload.get('first_seen'))
    add('Last updated', payload.get('modification_time') or payload.get('last_seen'))
    if endpoint == 'ip':
        add('Country', payload.get('country_code'))
        add('AS', payload.get('as_name'))
        add('ASN/CIDR', payload.get('asn_cidr') or payload.get('asn'))
    elif endpoint == 'hostname':
        add('Registrar', payload.get('registrar'))
        a_records = payload.get('resolved_ip')
        if isinstance(a_records, list) and a_records:
            ips = ', '.join(str((r.get('ip_addr') if isinstance(r, dict) else r) or '?') for r in a_records[:5])
            add('Resolved IPs', ips + ('' if len(a_records) <= 5 else f", …(+{len(a_records) - 5})"))
    elif endpoint == 'sample':
        add('File type', payload.get('file_type') or payload.get('type'))
        add('MD5', payload.get('md5'))
        add('SHA1', payload.get('sha1'))
    tags = payload.get('tag') or payload.get('tags') or []
    if isinstance(tags, list) and tags:
        add('Tags', ', '.join(str(t) for t in tags[:max_tags]) + (f", …(+{len(tags) - max_tags})" if len(tags) > max_tags else ''))

    ref_id = payload.get('_id') or payload.get('id')
    if ref_id:
        if not re.fullmatch(r'[A-Za-z0-9.:-]+', str(ref_id)):
            # In the link only an ID that is one; else the one the module asked for.
            ref_id = _maltiverse_id_for_url(query) if endpoint == 'url' else query
        # /sample/<sha256>, /ip/<ip>, /hostname/<host>, /url/<sha256-of-url>
        rows.append({'name': 'Reference', 'stixtype': 'x-mb:markdown',
                     'value': f"[Maltiverse {endpoint} page](https://maltiverse.com/{endpoint}/{ref_id})"})
    if not rows:
        return None
    section = {'preamble': f"Maltiverse record for `{_cell(query)}` ({label}):", 'records': [{'fields': rows}]}
    tone = _TONES.get(str(classification).lower())
    if tone:
        section['tone'] = tone
    sections = [section]

    blacklist = [entry for entry in payload.get('blacklist') or [] if isinstance(entry, dict)] \
        if isinstance(payload.get('blacklist'), list) else []
    if blacklist:
        shown = blacklist[:max_blacklist]
        listed = {'paragraph': f"Blacklist entries ({len(shown)} of {len(blacklist)})", 'render': 'table', 'records': [{'fields': [
            {'name': 'Source', 'value': entry.get('source') or entry.get('name') or '?'},
            {'name': 'First Seen', 'value': entry.get('first_seen') or '-'},
            {'name': 'Description', 'value': str(entry.get('description') or '-')[:120]},
        ]} for entry in shown]}
        if len(blacklist) > max_blacklist:
            listed['raw_markdown'] = f"_…{len(blacklist) - max_blacklist} more not shown._"
        sections.append(listed)
    return {'source': 'Maltiverse', 'responses': sections}


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    raw = params[0]
    query, endpoint, label = _classify(raw)
    if not query:
        # Silent no-op on shape mismatch (matches @ioc convention).
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('maltiverse', {})
    token = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    max_tags = int(getattr(settings, 'MAX_TAGS', 15))
    max_blacklist = int(getattr(settings, 'MAX_BLACKLIST', 8))

    if not token or token.startswith('<'):
        return {'messages': [{'text': 'Maltiverse is not configured. Set `key` in `settings.py` (free token at https://maltiverse.com/).'}]}

    # For /url, the lookup id is sha256(url). For everything else, the
    # resource value goes in the path verbatim (urlencoded so : and / can't
    # reshape the request URL).
    path_id = _maltiverse_id_for_url(query) if endpoint == 'url' else query
    url = base + endpoint + '/' + requests.utils.quote(path_id, safe='')

    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot Maltiverse module',
    }

    try:
        resp = requests.get(
            url,
            headers=headers,
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        log.exception("maltiverse request failed")
        return {'messages': [{'text': 'The Maltiverse lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401 or resp.status_code == 403:
        return {'messages': [{'text': 'Maltiverse: authentication failed — check the bearer token.'}]}
    if resp.status_code == 429:
        return {'messages': [{'text': 'Maltiverse: rate-limited (HTTP 429). Free tier quota may be exhausted.'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"Maltiverse: no record for `{_cell(query)}`."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"Maltiverse returned HTTP {resp.status_code}."}]}

    try:
        payload = resp.json()
    except ValueError:
        log.exception("maltiverse returned non-JSON")
        return {'messages': [{'text': 'Maltiverse returned a non-JSON response.'}]}

    result = _format(query, label, endpoint, payload, max_tags, max_blacklist)
    if not result:
        return {'messages': [{'text': f"Maltiverse: unrecognised response shape for `{_cell(query)}`."}]}
    return result
