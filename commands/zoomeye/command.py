#!/usr/bin/env python3
"""What the reply shows.

A search as a table of services (address, port, service, product, domain,
country, banner, last seen), the query as sent; the page read as an upload.
"""

from commands import cmdutils
import base64
import datetime
import ipaddress
import json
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

# The ZoomEye v2 search API as documented in github.com/knownsec/ZoomEye-python (api.md).
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
# Cap raw queries at 512 chars; reject control chars.
QUERY_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,512}$')
_STRIP_RE = re.compile('[`|\n\r\'"]')
# Without `fields` ZoomEye returns ip, port, domain and update_time only. Every field
# here is open to all accounts.
FIELDS = 'ip,port,domain,service,product,version,country.name,banner,update_time'
_SUCCESS = (0, 60000)


class _Refused(Exception):
    """ZoomEye answered, but not with what was asked for. The text is for the channel."""


def _key():
    key = settings.APIURL['zoomeye'].get('key') or ''
    return key if not str(key).startswith('<') else ''


def _plain(value, limit=60):
    """A value from ZoomEye as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _shown_query(query):
    """The query as sent, for a code span: a backtick is the one character that would end it."""
    return query.replace('\n', ' ').replace('`', "'")[:100] + ('[...]' if len(query) > 100 else '')


def _build_query(raw):
    """(the ZoomEye query, the data type to search), or (None, why not)."""
    q = (raw or '').strip()
    if not q:
        return None, 'give an IP address, a domain or a ZoomEye query'
    if not QUERY_RE.match(q):
        return None, 'the query has control characters or is longer than 512 characters'
    bare = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    bare = re.sub(r'^(?:https?|hxxps?)://', '', bare).split('/', 1)[0]
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        address = None
    if address is not None and '%' in bare:
        # An IPv6 zone names an interface on one machine, and ipaddress keeps any text after
        # the % (a backtick, a mention): refused, as cmdutils.classify() refuses it.
        return None, 'an IPv6 address with a zone (`%`) is no indicator'
    if address is not None:
        # The search covers IPv4 unless told otherwise.
        return 'ip="%s"' % (address,), 'v6' if address.version == 6 else None
    if HOSTNAME_RE.match(bare.lower()):
        # `domain` finds the domain and its subdomains; `hostname` is an address's own host name.
        return 'domain="%s"' % (bare.lower(),), None
    return q, None


def _said(answer):
    if not isinstance(answer, dict):
        return ''
    text = _plain(str(answer.get('message') or answer.get('error') or '').strip().rstrip('.'), 200)
    return ': `%s`' % (text,) if text else ''


def _search(query, sub_type):
    body = {'qbase64': base64.b64encode(query.encode('utf-8')).decode('ascii'), 'page': 1,
            'pagesize': max(_limit(), 10), 'fields': FIELDS}
    if sub_type:
        body['sub_type'] = sub_type
    headers = {'API-KEY': _key(), 'Content-Type': settings.CONTENTTYPE, 'Accept': settings.CONTENTTYPE,
               'User-Agent': 'MatterBot Zoomeye module'}
    response = requests.post(settings.APIURL['zoomeye']['url'].rstrip('/') + '/search', data=json.dumps(body),
                             headers=headers, allow_redirects=False, timeout=(10, 30))
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if response.status_code != 200:
        said = _said(answer)
        if response.status_code == 401:
            raise _Refused('Zoomeye refused the key%s. Check `key` in `settings.py`.' % (said,))
        if response.status_code == 403:
            raise _Refused('Zoomeye does not allow this search with this account%s.' % (said,))
        if response.status_code == 429:
            raise _Refused('Zoomeye says the request limit of this account is reached%s.' % (said,))
        raise _Refused('Zoomeye answered the search with HTTP %s%s.' % (response.status_code, said))
    if not isinstance(answer, dict):
        raise _Refused('Zoomeye answered the search with something that is not a JSON object.')
    code = answer.get('code')
    if code is not None and code not in _SUCCESS:
        shown = ' %d' % (code,) if isinstance(code, int) and not isinstance(code, bool) else ''
        raise _Refused('Zoomeye refused the search (code%s)%s.' % (shown, _said(answer) or ''))
    return answer, response


def _limit():
    try:
        return max(1, int(getattr(settings, 'MAX_RECORDS', 8)))
    except (TypeError, ValueError):
        return 8


def _text(value, limit=60):
    """One value of a record as one line, or '-'."""
    if isinstance(value, list):
        value = next((item for item in value if isinstance(item, (str, int)) and not isinstance(item, bool)), None)
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return '-'
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return (text[:limit] + '…' if len(text) > limit else text) or '-'


def _row(record):
    ip, domain = _text(record.get('ip'), 64), _text(record.get('domain'), 253)
    ip_field = {'name': 'IP Address', 'value': ip}
    try:
        ip_field['stixtype'] = 'ipv4-addr' if ipaddress.ip_address(ip).version == 4 else 'ipv6-addr'
    except ValueError:
        pass
    product = ' '.join(word for word in (_text(record.get('product'), 40), _text(record.get('version'), 20)) if word != '-')
    return {'fields': [
        ip_field,
        {'name': 'Port', 'value': _text(record.get('port'), 10)},
        {'name': 'Service', 'value': _text(record.get('service'), 30)},
        {'name': 'Product', 'value': product or '-'},
        {'name': 'Domain', 'value': domain, 'stixtype': 'domain-name'} if domain != '-' else {'name': 'Domain', 'value': '-'},
        # A dotted name, not a nested object: `country.name` is one key.
        {'name': 'Country', 'value': _text(record.get('country.name'), 30)},
        {'name': 'Banner', 'value': _text(record.get('banner'), 60)},
        {'name': 'Updated', 'value': _text(record.get('update_time'), 30)},
    ]}


def _total(answer, found):
    total = answer.get('total')
    if isinstance(total, str) and total.isdigit():
        total = int(total)
    return total if isinstance(total, int) and not isinstance(total, bool) else len(found)


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'Usage: `@zoomeye <IP|domain|query>`.'}]}
    query, sub_type = _build_query(' '.join(params))
    if not query:
        return {'messages': [{'text': 'Zoomeye: %s.' % (sub_type,)}]}
    if not _key():
        return {'messages': [{'text': 'Zoomeye is not configured. Set `key` in `settings.py` (https://www.zoomeye.ai/).'}]}
    try:
        answer, response = _search(query, sub_type)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("zoomeye request failed")
        return {'messages': [{'text': 'The Zoomeye lookup failed; see the bot log for details.'}]}
    found = [record for record in answer.get('data') or [] if isinstance(record, dict)] \
        if isinstance(answer.get('data'), list) else []
    total = _total(answer, found)
    asked = 'Zoomeye search for `%s`' % (_shown_query(query),)
    if not found:
        return {'messages': [{'text': asked + ': nothing found.'}]}
    shown = found[:_limit()]
    preamble = asked + ': %d result(s)' % (total,)
    preamble += ', the first %d:' % (len(shown),) if total > len(shown) else ':'
    section = {'preamble': preamble, 'render': 'table', 'records': [_row(record) for record in shown]}
    if len(found) > len(shown):
        section['raw_markdown'] = '_The JSON file has the %d results of the page read._' % (len(found),)
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'source': 'Zoomeye', 'responses': [section],
            'uploads': [{'filename': 'zoomeye-search-%s.json' % (stamp,), 'bytes': response.content}]}
