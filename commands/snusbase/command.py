#!/usr/bin/env python3
"""What the reply shows.

The records that hold the value as a table, at most `ENTRIES`: the breach,
email, username, name, the last IP (typed, so defanged, only when it is an
address), and the names of the other fields a record has; password, hash and salt say `present, hidden`
unless `SHOW_SECRETS` is set, and the preamble says so. The search value stays
out of the log.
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

# What a user types -> the column Snusbase searches.
_TYPES = {
    'email': 'email', 'username': 'username', 'ip': 'lastip',
    'domain': '_domain', 'hash': 'hash', 'name': 'name',
}
# The search type of a value that is recognised without the first word.
_DETECTED = {
    cmdutils.IP: 'lastip', cmdutils.IPV6: 'lastip', cmdutils.DOMAIN: '_domain',
    cmdutils.MD5: 'hash', cmdutils.SHA1: 'hash', cmdutils.SHA256: 'hash',
}
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
_SECRETS = ('password', 'hash', 'salt')
_SHOWN = ('email', 'username', 'name', 'lastip') + _SECRETS
_MAX_TERM = 256
_USAGE = ('Usage: `[email|username|ip|domain|hash|name] <search value>`. '
          'An email address, IP address, domain or hash is recognised without the first word.')
_FAILED = 'Failed Snusbase search, try again later ...'
_STRIP_RE = re.compile('[`|\n\r\'"]')


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=200):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _said(response):
    """Snusbase's own messages (its documentation calls them safe to show), or ''."""
    try:
        errors = response.json().get('errors')
    except (ValueError, AttributeError):
        return ''
    if not isinstance(errors, list):
        return ''
    return '; '.join(str(error) for error in errors if isinstance(error, (str, int))).strip()


def _address_type(value):
    """The STIX type of a last IP, or None when it is not an address: the breached site wrote the field."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return 'ipv6-addr' if address.version == 6 else 'ipv4-addr'


def _refang(value):
    return value.replace('[@]', '@').replace('[.]', '.')


def _parse(params):
    """(the column to search, the term), or (None, None) when it is not a search."""
    if len(params) > 1 and params[0].lower() in _TYPES:
        column, term = _TYPES[params[0].lower()], ' '.join(params[1:]).strip()
        # An address or a domain is often pasted defanged; a username or a name is taken as typed.
        return column, _refang(term) if column in ('email', 'lastip', '_domain') else term
    if len(params) != 1:
        return None, None
    email = _refang(params[0])
    if _EMAIL_RE.match(email):
        return 'email', email
    term, termtype = cmdutils.classify(params[0])
    return _DETECTED.get(termtype), term


def _secret(record, key):
    value = record.get(key)
    if value in (None, ''):
        return None
    return value if settings.SHOW_SECRETS else 'present, hidden'


def _record(table, record):
    """One row. Every row has the same columns, so the table renders as one."""
    lastip = {'name': 'Last IP', 'value': record.get('lastip')}
    if _address_type(lastip['value']):
        lastip['stixtype'] = _address_type(lastip['value'])
    return {'fields': [
        {'name': 'Breach', 'value': table},
        {'name': 'Email', 'value': record.get('email')},
        {'name': 'Username', 'value': record.get('username')},
        {'name': 'Name', 'value': record.get('name')},
        lastip,
        {'name': 'Password', 'value': _secret(record, 'password')},
        {'name': 'Hash', 'value': _secret(record, 'hash')},
        {'name': 'Salt', 'value': _secret(record, 'salt')},
        {'name': 'Other fields', 'value': ', '.join(str(key) for key in record if key not in _SHOWN)},
    ]}


def _rows(results, limit):
    rows = []
    for table, records in results.items():
        for record in records if isinstance(records, list) else []:
            if len(rows) == limit:
                return rows
            if isinstance(record, dict):
                rows.append(_record(table, record))
    return rows


def _limit_reply(response):
    reset = str(response.headers.get('X-Rate-Limit-Reset') or '')
    wait = f" in about {int(reset) // 60 + 1} minutes" if reset.isdigit() else ' later'
    return _text(f"Snusbase search limit reached, try again{wait} ...")


def process(command, channel, username, params, files, conn):
    if not params:
        return _text(_USAGE)
    column, term = _parse(params)
    if not column or not term or len(term) > _MAX_TERM:
        return _text(_USAGE)
    key = settings.APIURL['snusbase'].get('key')
    if not isinstance(key, str) or not key or key.startswith('<'):
        return _text('Snusbase is not configured. Set `key` in `settings.py`.')
    shown_term = term.replace('`', '').replace('\n', ' ').replace('\r', ' ')
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'Auth': key,
        'User-Agent': 'MatterBot integration for Snusbase v1.0',
    }
    # Who searched leaked data, and in which column; the value itself stays out of the log.
    log.info("snusbase: %s search by %s in %s", column, username, channel)
    try:
        # The key is in a header of its own, which `requests` keeps on a redirect to another host.
        with requests.post(settings.APIURL['snusbase']['url'], headers=headers,
                           json={'terms': [term], 'types': [column]},
                           timeout=(10, 60), allow_redirects=False) as response:
            if response.status_code == 400:
                said = _plain(_said(response))
                return _text(f"Snusbase refused the search value: `{said}`" if said else
                             'Snusbase refused the search value.')
            if response.status_code == 401:
                return _text('Incorrect Snusbase activation code or not configured!')
            if response.status_code == 429:
                return _limit_reply(response)
            if response.status_code != 200:
                return _text(_FAILED)
            answer = response.json()
        if not isinstance(answer, dict) or not isinstance(answer.get('results'), dict):
            return _text(_FAILED)
        results = answer['results']
        rows = _rows(results, int(settings.ENTRIES))
        if not rows:
            return _text(f"Snusbase has no records for `{shown_term}`.")
        size = answer.get('size')
        size = size if isinstance(size, int) and not isinstance(size, bool) else len(rows)
        preamble = f"{size} records in {len(results)} breaches for `{shown_term}`; {len(rows)} shown."
        if not settings.SHOW_SECRETS:
            preamble += ' Passwords, hashes and salts are hidden.'
        return {
            'source': 'Snusbase',
            'responses': [{'preamble': preamble, 'records': rows, 'render': 'table'}],
        }
    except Exception:
        log.exception("snusbase module error")
        return _text('The Snusbase search failed; see the bot log for details.')
