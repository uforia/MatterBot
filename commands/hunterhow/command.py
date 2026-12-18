#!/usr/bin/env python3
"""What the reply shows.

The services Hunter.how saw in the last `DAYS` days for an IP address, a domain
or a query in Hunter.how's own syntax, as a table: address, port, protocol,
domain, web page title, country and AS. At most `MAX_RECORDS` rows; the
preamble says how many Hunter.how has in all.
"""

from commands import cmdutils
import base64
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

_SOURCE = 'Hunter.how'
_FAILED = 'The Hunter.how lookup failed; see the bot log for details.'
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
# Hunter.how query strings can contain spaces, equals, quotes, ANDs etc.
# Cap to 512 chars and reject control characters.
QUERY_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,512}$')
# The fields a Starter account may ask for (https://hunter.how/search-api, "membership level"); without `fields`
# Hunter.how sends IP, port and domain only. `updated_at` is a Professional field.
_FIELDS = 'ip,port,domain,protocol,web_title,country,asn,as_name,as_org'
# The page sizes Hunter.how takes.
_PAGE_SIZES = (10, 20, 50, 100)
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


def _build_query(raw):
    """(Hunter.how query, what it asks for, as Markdown) or (None, why not)."""
    q = (raw or '').strip()
    if not q:
        return None, 'give an IP address, a domain or a Hunter.how query'
    if not QUERY_RE.match(q):
        return None, 'the query has control characters or is longer than 512 characters'
    bare = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    bare = re.sub(r'^(?:https?|hxxps?)://', '', bare)
    bare_first = bare.split('/', 1)[0]
    try:
        address = str(ipaddress.ip_address(bare_first))
    except ValueError:
        address = None
    if address and '%' in address:
        # An IPv6 zone names an interface on one machine, and ipaddress keeps any text after
        # the % (a backtick, a mention): refused, as cmdutils.classify() refuses it.
        return None, 'an IPv6 address with a zone (`%`) is no indicator'
    if address:
        return f'ip="{address}"', f'IP `{address}`'
    if HOSTNAME_RE.match(bare_first.lower()):
        name = bare_first.lower()
        return f'domain="{name}"', f'domain `{name}`'
    # Anything else is passed as it is: Hunter.how's own query syntax.
    return q, 'the query given'


def _ip_field(value):
    field = {'name': 'IP', 'value': value}
    try:
        field['stixtype'] = 'ipv%d-addr' % ipaddress.ip_address(str(value)).version
    except ValueError:
        pass
    return field


def _row(record):
    asn = str(record.get('asn') or '')
    owner = ' '.join(bit for bit in ('AS' + asn if asn else '', str(record.get('as_name') or record.get('as_org') or '')) if bit)
    return {'fields': [
        _ip_field(record.get('ip') or ''),
        {'name': 'Port', 'value': record.get('port') or ''},
        {'name': 'Protocol', 'value': record.get('protocol') or ''},
        {'name': 'Domain', 'value': record.get('domain') or '', 'stixtype': 'domain-name'},
        {'name': 'Title', 'value': record.get('web_title') or ''},
        {'name': 'Country', 'value': record.get('country') or ''},
        {'name': 'AS', 'value': owner},
    ]}


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _refused(payload, status):
    """Hunter.how's own reason for an answer without results, or None when it gives none."""
    if not isinstance(payload, dict) or payload.get('code') == 200 or not payload.get('message'):
        return None
    number = _count(payload.get('code')) or status
    return _text(f"Hunter.how refused the query: `{_plain(payload['message'], 160)}` (code {number}).")


def _reply(label, payload, days):
    """The answer as a table of records, or a line saying there is none."""
    data = payload.get('data') if isinstance(payload.get('data'), dict) else {}
    records = [record for record in data.get('list') or () if isinstance(record, dict)]
    if not records:
        return _text(f"Hunter.how has no records for {label} in the last {days} days.")
    shown = records[:_setting('MAX_RECORDS', 8)]
    total = max(_count(data.get('total')) or 0, len(records))
    count = f"{len(shown)} of {total}" if total > len(shown) else str(total)
    return {'source': _SOURCE, 'responses': [{
        'preamble': f"Hunter.how records for {label} in the last {days} days ({count}):",
        'records': [_row(record) for record in shown],
        'render': 'table',
    }]}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _text("Usage: `@hunterhow <IP|domain|hunter-query>`.")
    hunter_q, label = _build_query(' '.join(params))
    if not hunter_q:
        return _text(f"Hunter.how: {label}.")

    cfg = getattr(settings, 'APIURL', {}).get('hunterhow', {})
    key = cfg.get('key') or ''
    base = cfg.get('url') or 'https://api.hunter.how/search'
    if not isinstance(key, str) or not key or key.startswith('<'):
        return _text('Hunter.how is not configured. Set `key` in `settings.py` (https://hunter.how/).')

    days = _setting('DAYS', 30)
    today = datetime.datetime.now(datetime.timezone.utc).date()
    most = _setting('MAX_RECORDS', 8)
    params_q = {
        'api-key': key,
        # Hunter.how takes the query in URL-safe base64.
        'query': base64.urlsafe_b64encode(hunter_q.encode('utf-8')).decode('ascii'),
        # Both dates are required (yyyy-mm-dd).
        'start_time': (today - datetime.timedelta(days=days)).isoformat(),
        'end_time': today.isoformat(),
        'page': 1,
        'page_size': next((size for size in _PAGE_SIZES if size >= most), _PAGE_SIZES[-1]),
        'fields': _FIELDS,
    }
    try:
        resp = requests.get(base, params=params_q, headers={'Accept': settings.CONTENTTYPE,
                                                            'User-Agent': 'MatterBot Hunter.how module'},
                            allow_redirects=False, timeout=(10, 30))
    except requests.RequestException as error:
        # The key is in the query string, and a request error's text may hold the URL: only its class is logged.
        log.warning("hunter.how request failed: %s", type(error).__name__)
        return _text(_FAILED)
    status = resp.status_code
    try:
        payload = resp.json()
    except ValueError:
        payload = None

    refused = _refused(payload, status)
    if refused:
        return refused
    if status in (401, 403):
        return _text('Hunter.how: authentication failed — check `key`.')
    if status == 429:
        return _text('Hunter.how: rate-limited (HTTP 429): one request per two seconds, and a monthly quota.')
    if status != 200:
        return _text(f"Hunter.how returned HTTP {int(status)}.")
    if not isinstance(payload, dict) or payload.get('code') != 200:
        return _text('Hunter.how: unrecognised response shape.')
    try:
        return _reply(label, payload, days)
    except Exception:
        log.exception("hunter.how reply failed")
        return _text(_FAILED)
