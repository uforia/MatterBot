#!/usr/bin/env python3
"""What the reply shows.

A search as a table with a column per field of `FOFA_FIELDS` (an address, a
domain and a URL typed), the query as sent; the page read as an upload.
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

# The FOFA search API as github.com/fofapro/fofa-py (fofa/client.py) uses it.
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
QUERY_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,512}$')
_FIELD_RE = re.compile(r'[a-z0-9_]{1,40}')
_STRIP_RE = re.compile('[`|\n\r\'"]')
DEFAULT_FIELDS = 'host,ip,port,protocol,country_name,as_organization,server,title'
# Column names for FOFA's field names; a field without one is shown under its own name.
_NAMES = {'host': 'Host', 'ip': 'IP Address', 'port': 'Port', 'protocol': 'Protocol', 'base_protocol': 'Transport',
          'country': 'Country Code', 'country_name': 'Country', 'region': 'Region', 'city': 'City',
          'as_number': 'ASN', 'as_organization': 'AS Organization', 'server': 'Server', 'title': 'Title',
          'domain': 'Domain', 'os': 'OS', 'product': 'Product', 'banner': 'Banner', 'link': 'Link',
          'lastupdatetime': 'Updated', 'icp': 'ICP', 'jarm': 'JARM', 'cname': 'CNAME', 'header': 'Header'}
# How much of a value a column shows, so a long banner cannot blow out the table.
_WIDTHS = {'host': 60, 'ip': 40, 'port': 10, 'protocol': 12, 'country_name': 20, 'as_organization': 30,
           'server': 40, 'title': 50, 'banner': 60, 'header': 60}


class _Refused(Exception):
    """FOFA answered, but not with what was asked for. The text is for the channel."""


def _plain(value, limit=60):
    """A value from FOFA as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _shown_query(query):
    """The query as sent, for a code span: a backtick is the one character that would end it."""
    return query.replace('\n', ' ').replace('`', "'")[:100] + ('[...]' if len(query) > 100 else '')


def _build_query(raw):
    """The FOFA query for what was typed, or (None, why not)."""
    q = (raw or '').strip()
    if not q:
        return None, 'give an IP address, a domain or a FOFA query'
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
        return 'ip="%s"' % (address,), None
    if HOSTNAME_RE.match(bare.lower()):
        return 'domain="%s"' % (bare.lower(),), None
    return q, None


def _fields():
    """The field names to ask for: the configured ones FOFA could know, else the default."""
    names = [name.strip() for name in str(getattr(settings, 'FOFA_FIELDS', DEFAULT_FIELDS)).split(',')]
    names = list(dict.fromkeys(name for name in names if _FIELD_RE.fullmatch(name)))
    return names or DEFAULT_FIELDS.split(',')


def _limit():
    try:
        return max(1, int(getattr(settings, 'MAX_RECORDS', 8)))
    except (TypeError, ValueError):
        return 8


def _search(query, fields, email, key):
    params = {'email': email, 'key': key, 'qbase64': base64.b64encode(query.encode('utf-8')).decode('ascii'),
              'size': max(_limit(), 10), 'fields': ','.join(fields)}
    response = requests.get(settings.APIURL['fofa'].get('url') or 'https://fofa.info/api/v1/search/all', params=params,
                            headers={'Accept': settings.CONTENTTYPE, 'User-Agent': 'MatterBot Fofa module'},
                            allow_redirects=False, timeout=(10, 30))
    if response.status_code in (401, 403):
        raise _Refused('Fofa refused the account. Check `email` and `key` in `settings.py`.')
    if response.status_code == 429:
        raise _Refused('Fofa says the request limit of this account is reached.')
    if response.status_code != 200:
        raise _Refused('Fofa answered the search with HTTP %s.' % (response.status_code,))
    try:
        answer = response.json()
    except ValueError:
        raise _Refused('Fofa answered the search with something that is not JSON.')
    if not isinstance(answer, dict):
        raise _Refused('Fofa answered the search with something that is not a JSON object.')
    # FOFA reports a failure as HTTP 200 with `error` set.
    if answer.get('error'):
        said = _plain(str(answer.get('errmsg') or '').strip().rstrip('.'), 200)
        raise _Refused('Fofa refused the search%s.' % (': `%s`' % (said,) if said else '',))
    return answer, response


def _text(value, limit):
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return '-'
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return (text[:limit] + '…' if len(text) > limit else text) or '-'


def _cell(name, value):
    text = _text(value, _WIDTHS.get(name, 40))
    field = {'name': _NAMES.get(name, name), 'value': text}
    if text == '-':
        return field
    if name == 'ip':
        try:
            field['stixtype'] = 'ipv4-addr' if ipaddress.ip_address(text).version == 4 else 'ipv6-addr'
        except ValueError:
            pass
    elif name == 'domain' and HOSTNAME_RE.match(text):
        field['stixtype'] = 'domain-name'
    elif name in ('host', 'link') and re.match(r'https?://', text):
        field['stixtype'] = 'url'
    return field


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': "Usage: `@fofa <IP|domain|query>`."}]}
    query, why = _build_query(' '.join(params))
    if not query:
        return {'messages': [{'text': 'Fofa: %s.' % (why,)}]}
    cfg = settings.APIURL.get('fofa', {})
    email, key = str(cfg.get('email') or ''), str(cfg.get('key') or '')
    if not email or not key or email.startswith('<') or key.startswith('<'):
        return {'messages': [{'text': 'Fofa is not configured. Set `email` and `key` in `settings.py` (free tier at https://en.fofa.info/).'}]}
    fields = _fields()
    try:
        answer, response = _search(query, fields, email, key)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        # email and key are in the query string, which an exception's text can show.
        log.exception("fofa request failed")
        return {'messages': [{'text': 'The Fofa lookup failed; see the bot log for details.'}]}
    rows = answer.get('results') if isinstance(answer.get('results'), list) else []
    # With one field FOFA returns each result as that value, not as a list of one.
    rows = [row if isinstance(row, list) else [row] for row in rows if isinstance(row, (list, str, int)) and not isinstance(row, bool)]
    total = answer.get('size') if isinstance(answer.get('size'), int) and not isinstance(answer.get('size'), bool) else len(rows)
    asked = 'Fofa search for `%s`' % (_shown_query(query),)
    if not rows:
        return {'messages': [{'text': asked + ': nothing found.'}]}
    shown = rows[:_limit()]
    preamble = asked + ': %d result(s)' % (total,)
    preamble += ', the first %d:' % (len(shown),) if total > len(shown) else ':'
    records = [{'fields': [_cell(name, row[i] if i < len(row) else None) for i, name in enumerate(fields)]} for row in shown]
    section = {'preamble': preamble, 'render': 'table', 'records': records}
    if len(rows) > len(shown):
        section['raw_markdown'] = '_The JSON file has the %d results of the page read._' % (len(rows),)
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'source': 'Fofa', 'responses': [section],
            'uploads': [{'filename': 'fofa-search-%s.json' % (stamp,), 'bytes': response.content}]}
