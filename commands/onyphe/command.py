#!/usr/bin/env python3
"""What the reply shows.

What Onyphe has from the last 30 days on an IP address, a domain or a host
name: a table for each category of data it answers with (geolocation, network,
threat lists, DNS resolutions, certificate transparency, services and the
rest), each row the day it was seen and the category's own columns, at most
`MAX_RECORDS` rows a table. `resolver`, `threatlist`, `ctl` and `datascan`
ask Onyphe for that one category; threat lists are shown in red.
"""

from commands import cmdutils
import functools
import ipaddress
import re
import urllib.parse

import requests
import tldextract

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

_SOURCE = 'Onyphe'
_FAILED = 'The Onyphe lookup failed; see the bot log for details.'
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.)+'
    r'[a-z]{2,63}$'
)
# The Onyphe endpoint for each subcommand and kind of target (https://search.onyphe.io/docs/general-apis/summary
# and .../simple): the summary takes an IP address, a domain or a host name; the simple API one category.
_PATHS = {
    'summary': {'ip': 'summary/ip', 'domain': 'summary/domain', 'hostname': 'summary/hostname'},
    'resolver': {'ip': 'simple/resolver', 'domain': 'simple/resolver/forward', 'hostname': 'simple/resolver/forward'},
    'threatlist': {'ip': 'simple/threatlist'},
    'ctl': {'domain': 'simple/ctl', 'hostname': 'simple/ctl'},
    'datascan': {'ip': 'simple/datascan'},
}
_WANTS = {
    'summary': 'an IP address, a domain or a host name',
    'resolver': 'an IP address, a domain or a host name',
    'threatlist': 'an IP address',
    'ctl': 'a domain or a host name',
    'datascan': 'an IP address',
}
_WHAT = {
    'summary': 'summary', 'resolver': 'DNS resolutions', 'threatlist': 'threat lists',
    'ctl': 'certificate transparency entries', 'datascan': 'services seen',
}
# A section heading per category Onyphe answers with; another category is shown by its own name.
_CATEGORIES = {
    'geoloc': 'Geolocation', 'inetnum': 'Network', 'whois': 'WHOIS', 'threatlist': 'Threat lists',
    'resolver': 'DNS resolutions', 'ctl': 'Certificate transparency', 'datascan': 'Services seen',
    'synscan': 'Open ports', 'vulnscan': 'Vulnerabilities', 'riskscan': 'Risks', 'ctiscan': 'CTI scan',
    'topsite': 'Top sites', 'pastries': 'Pastes', 'sniffer': 'Sniffer', 'datashot': 'Screenshots',
    'onionscan': 'Onion services', 'onionshot': 'Onion screenshots',
}
_CATEGORY_RE = re.compile(r'[a-z][a-z0-9_-]{0,31}')
# The columns a category's table may have, in this order: the record's key, the column's name, and
# what the value is. A column is shown when a record of the category has it; at most _MOST_COLUMNS.
_COLUMNS = (
    ('ip', 'IP', 'ip'),
    ('port', 'Port', None),
    ('transport', 'Transport', None),
    ('protocol', 'Protocol', None),
    ('threatlist', 'Threat list', None),
    ('hostname', 'Host name', 'name'),
    ('domain', 'Domain', 'name'),
    ('forward', 'Forward', 'name'),
    ('reverse', 'Reverse', 'name'),
    ('subnet', 'Subnet', None),
    ('country', 'Country', None),
    ('city', 'City', None),
    ('organization', 'Organization', None),
    ('asn', 'AS', None),
    ('product', 'Product', None),
    ('cve', 'CVE', None),
    ('tag', 'Tag', None),
)
_MOST_COLUMNS = 6
_MOST_LISTED = 3
_STRIP_RE = re.compile('[`|\n\r\'"]')
_USAGE = ('Usage: `@onyphe [summary|resolver|threatlist|ctl|datascan] <target>`; '
          'a bare `@onyphe <IP|domain>` asks for the summary.')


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


@functools.lru_cache(maxsize=1)
def _extractor():
    """The public-suffix list that comes with tldextract: nothing is fetched or cached on disk."""
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def _registered_domain(name):
    result = _extractor()(name)
    # tldextract 5.3 renamed `registered_domain`; requirements.txt does not pin a version.
    found = getattr(result, 'top_domain_under_public_suffix', None)
    return found if found is not None else result.registered_domain


def _target(raw):
    """('ip' | 'domain' | 'hostname', the target as sent), or (None, None) for what is none of them."""
    text = raw.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    text = re.sub(r'^(?:https?|hxxps?)://', '', text, flags=re.IGNORECASE).split('/', 1)[0]
    if '%' in text:
        # An IPv6 zone names an interface on one machine, and ipaddress keeps any text after
        # the % (a backtick, a mention): refused, as cmdutils.classify() refuses it.
        return None, None
    try:
        return 'ip', str(ipaddress.ip_address(text))
    except ValueError:
        pass
    name = text.lower().rstrip('.')
    if not HOSTNAME_RE.match(name):
        return None, None
    return ('domain' if _registered_domain(name) == name else 'hostname'), name


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _category(record):
    name = record.get('@category')
    return name if isinstance(name, str) and _CATEGORY_RE.fullmatch(name) else 'other'


def _scalars(value):
    """A value as a list of strings: a list's scalars, or the value itself; nothing for a dict or an empty value."""
    values = value if isinstance(value, list) else [value]
    return [str(item) for item in values if item not in (None, '') and not isinstance(item, (dict, list))]


def _seen(record):
    day = record.get('seen_date') or record.get('@timestamp') or ''
    return str(day)[:10] if isinstance(day, str) else ''


def _field(name, kind, value):
    values = _scalars(value)
    if kind == 'name' and len(values) > 1:
        # Several names in one cell: each defanged as the renderer defangs one.
        values = [item.replace('.', '[.]', 1) for item in values]
    field = {'name': name, 'value': ', '.join(values[:_MOST_LISTED])}
    if len(values) > _MOST_LISTED:
        field['value'] += f' (+{len(values) - _MOST_LISTED})'
    if len(values) == 1 and kind == 'name':
        field['stixtype'] = 'domain-name'
    elif len(values) == 1 and kind == 'ip':
        try:
            field['stixtype'] = 'ipv%d-addr' % ipaddress.ip_address(values[0]).version
        except ValueError:
            pass
    return field


def _table(category, records, target):
    """The section for one category: a table of when each record was seen and the category's own columns.

    An IP column that only repeats the address asked about is left out.
    """
    columns = [column for column in _COLUMNS if any(_scalars(record.get(column[0])) for record in records)
               and not (column[0] == 'ip' and all(_scalars(record.get('ip')) == [target] for record in records))]
    shown = records[:_setting('MAX_RECORDS', 10)]
    rows = [{'fields': [{'name': 'Seen', 'value': _seen(record)}]
             + [_field(name, kind, record.get(key)) for key, name, kind in columns[:_MOST_COLUMNS]]}
            for record in shown]
    heading = _CATEGORIES.get(category, category)
    count = f'{len(shown)} of {len(records)}' if len(records) > len(shown) else str(len(records))
    section = {'paragraph': f'{heading} ({count})', 'render': 'table', 'records': rows}
    if category == 'threatlist':
        section['tone'] = 'danger'
    return section


def _reply(sub, label, target, payload):
    results = [record for record in payload.get('results') or () if isinstance(record, dict)]
    if not results:
        return _text(f"Onyphe has no {_WHAT[sub]} for {label} in the last 30 days.")
    groups = {}
    for record in results:
        groups.setdefault(_category(record), []).append(record)
    total = _count(payload.get('total'))
    total = total if total and total > len(results) else len(results)
    count = f'{len(results)} of {total}' if total > len(results) else str(total)
    noun = 'record' if total == 1 else 'records'
    responses = [{'preamble': f"Onyphe {_WHAT[sub]} for {label}, last 30 days ({count} {noun}):"}]
    responses.extend(_table(category, records, target) for category, records in groups.items())
    return {'source': _SOURCE, 'responses': responses}


def _refused(payload):
    """Onyphe's own reason when it answers with an error, or None."""
    number = _count(payload.get('error')) if isinstance(payload, dict) else None
    if not number:
        return None
    reason = _plain(payload.get('text') or 'no reason given', 160)
    return _text(f"Onyphe refused the lookup: `{reason}` (error {number}).")


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _text(_USAGE)
    sub = params[0].lower()
    explicit = sub in _PATHS
    if explicit and len(params) < 2:
        return _text(f"Usage: `@onyphe {sub} <target>`, with {_WANTS[sub]}.")
    kind, target = _target(params[1] if explicit else params[0])
    sub = sub if explicit else 'summary'
    path = _PATHS[sub].get(kind)
    if not path:
        # A bare word that is no IP address or name gets no reply, as before; a subcommand says what it takes.
        return _text(f"Onyphe {sub} takes {_WANTS[sub]}.") if explicit else {'messages': []}

    cfg = getattr(settings, 'APIURL', {}).get('onyphe', {})
    token = cfg.get('key') or ''
    base = (cfg.get('url') or 'https://www.onyphe.io/api/v2/').rstrip('/') + '/'
    if not isinstance(token, str) or not token or token.startswith('<'):
        return _text('Onyphe is not configured. Set `key` in `settings.py` (free tier at https://www.onyphe.io/).')

    url = base + path + '/' + urllib.parse.quote(target, safe='')
    headers = {
        'Authorization': f'bearer {token}',
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot Onyphe module',
    }
    try:
        resp = requests.get(url, headers=headers, allow_redirects=False, timeout=(10, 30))
    except requests.RequestException:
        log.exception("onyphe request failed")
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
        return _text('Onyphe: authentication failed — check the API token.')
    if status == 429:
        return _text('Onyphe: rate-limited (HTTP 429). Free-tier quota may be exhausted.')
    if status != 200:
        return _text(f"Onyphe returned HTTP {int(status)}.")
    if not isinstance(payload, dict):
        return _text('Onyphe: unrecognised response shape.')
    label = {'ip': 'IP', 'domain': 'domain', 'hostname': 'host name'}[kind] + f' `{target}`'
    try:
        return _reply(sub, label, target, payload)
    except Exception:
        log.exception("onyphe reply failed")
        return _text(_FAILED)
