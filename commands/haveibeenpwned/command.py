#!/usr/bin/env python3
"""What the reply shows.

`breach` as a field/value record (dates, accounts, data classes, flags, the
description as text, a logo only from HIBP's own logo host), `tone` warning for
malware or stealer logs; `email` as a table of its breaches, newest first, and
`domain` as a table of its breached addresses, at most `MAX_ROWS` rows, `tone`
warning; a 404 as no breach, not a failure; HIBP's JSON as an upload.
"""

import datetime
import html
import re
import requests
import urllib.parse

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

# The HIBP API v3 as documented at https://haveibeenpwned.com/API/v3.
_EMAIL_RE = re.compile(r'[^@\s/\\?#%`|<>"\']{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}')
_DOMAIN_RE = re.compile(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}')
_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}')
_LOGO_RE = re.compile(r'https://logos\.haveibeenpwned\.com/[A-Za-z0-9._-]+\.(?:png|svg)')
_STRIP_RE = re.compile('[`|\n\r\'"]')
_USAGE = 'HIBP: give a search type and a value: `@hibp email <address>`, `@hibp domain <domain>` or `@hibp breach <name>`.'
# The breach model's flags, shown when they are true; IsVerified is shown when it is false.
_FLAGS = (('IsFabricated', 'fabricated'), ('IsSensitive', 'sensitive'), ('IsRetired', 'retired'),
          ('IsSpamList', 'spam list'), ('IsMalware', 'malware'), ('IsStealerLog', 'stealer log'),
          ('IsSubscriptionFree', 'subscription free'))


class _Refused(Exception):
    """HIBP answered, but not with what was asked for. The text is for the channel."""


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _key():
    key = settings.APIURL['hibp'].get('key') or ''
    return key if not str(key).startswith('<') else ''


def _limit():
    try:
        return max(1, int(getattr(settings, 'MAX_ROWS', 25)))
    except (TypeError, ValueError):
        return 25


def _said(response):
    """What HIBP said was wrong: its error bodies are JSON objects, JSON strings, text or HTML."""
    try:
        body = response.json()
    except ValueError:
        return ''
    if isinstance(body, dict):
        body = body.get('message') or body.get('Message') or ''
    text = _plain(body.strip().rstrip('.') if isinstance(body, str) else '', 200)
    return ': `%s`' % (text,) if text else ''


def _get(url, what, missing, key=True):
    """The answer, or None for a 404, which HIBP sends when it has nothing to disclose."""
    headers = {'Accept': settings.CONTENTTYPE, 'User-Agent': 'MatterBot integration for HaveIBeenPwned v0.1'}
    if key:
        headers['hibp-api-key'] = _key()
    response = requests.get(url, headers=headers, timeout=(10, 30), allow_redirects=False)
    if response.status_code == 404:
        raise _Refused(missing)
    if response.status_code != 200:
        said = _said(response)
        if response.status_code == 400:
            raise _Refused('HIBP does not take %s%s.' % (what, said))
        if response.status_code == 401:
            raise _Refused('HIBP refused the key%s. Check `key` in `settings.py`.' % (said,))
        if response.status_code == 403:
            raise _Refused('HIBP does not allow this search with this key%s.' % (said,))
        if response.status_code == 429:
            raise _Refused('HIBP says the rate limit of this key is reached%s.' % (said,))
        raise _Refused('HIBP answered with HTTP %s%s.' % (response.status_code, said))
    try:
        return response.json(), response
    except ValueError:
        raise _Refused('HIBP answered with something that is not JSON.')


def _upload(kind, response):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': 'hibp-%s-%s.json' % (kind, stamp), 'bytes': response.content}


def _text(value, limit=None):
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return ''
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return text[:limit] + '…' if limit and len(text) > limit else text


def _count(value):
    return '{:,}'.format(value) if isinstance(value, int) and not isinstance(value, bool) else _text(value)


def _classes(breach, most=None):
    classes = [_text(name) for name in breach.get('DataClasses') or [] if _text(name)] \
        if isinstance(breach.get('DataClasses'), list) else []
    if most and len(classes) > most:
        return ', '.join(classes[:most]) + ', +%d' % (len(classes) - most,)
    return ', '.join(classes)


def _description(value):
    """HIBP's description is HTML: its text, without the markup."""
    if not isinstance(value, str):
        return ''
    return _text(html.unescape(re.sub(r'<[^>]*>', ' ', value)), 300)


def _breach(name):
    url = settings.APIURL['hibp_breach']['url'] + urllib.parse.quote(name, safe='')
    quoted = _plain(name, 100)
    breach, response = _get(url, 'that as a breach name', 'HIBP has no breach named `%s`.' % (quoted,), key=False)
    if not isinstance(breach, dict) or not (_text(breach.get('Name')) or _text(breach.get('Title'))):
        raise _Refused('HIBP answered with something other than a breach.')
    fields = []
    for label, key in (('Title', 'Title'), ('Name', 'Name')):
        if _text(breach.get(key)):
            fields.append({'name': label, 'value': _text(breach.get(key))})
    domain = _text(breach.get('Domain'))
    if domain:
        fields.append({'name': 'Domain', 'value': domain, 'stixtype': 'domain-name'} if _DOMAIN_RE.fullmatch(domain)
                      else {'name': 'Domain', 'value': domain})
    for label, key in (('Breach Date', 'BreachDate'), ('Added', 'AddedDate'), ('Modified', 'ModifiedDate')):
        if _text(breach.get(key)):
            fields.append({'name': label, 'value': _text(breach.get(key))})
    if _count(breach.get('PwnCount')):
        fields.append({'name': 'Accounts', 'value': _count(breach.get('PwnCount'))})
    if _classes(breach):
        fields.append({'name': 'Data Classes', 'value': _classes(breach)})
    flags = ([] if breach.get('IsVerified') is not False else ['unverified']) + \
        [label for key, label in _FLAGS if breach.get(key) is True]
    if flags:
        fields.append({'name': 'Flags', 'value': ', '.join(flags)})
    if _description(breach.get('Description')):
        fields.append({'name': 'Description', 'value': _description(breach.get('Description'))})
    logo = _text(breach.get('LogoPath'))
    if _LOGO_RE.fullmatch(logo):
        fields.append({'name': 'Logo', 'value': '[%s](%s)' % (logo.rsplit('/', 1)[1], logo), 'stixtype': 'x-mb:markdown'})
    section = {'preamble': 'HIBP breach `%s`:' % (quoted,), 'render': 'kv', 'records': [{'fields': fields}]}
    if breach.get('IsMalware') is True or breach.get('IsStealerLog') is True:
        section['tone'] = 'warning'
    return {'source': 'HIBP', 'responses': [section], 'uploads': [_upload('breach', response)]}


def _email(address):
    url = settings.APIURL['hibp_email']['url'] + urllib.parse.quote(address, safe='@') + '?truncateResponse=false'
    quoted = _plain(address, 320)
    breaches, response = _get(url, '`%s` as an email address' % (quoted,),
                              'HIBP has no breach it can disclose for `%s`.' % (quoted,))
    if not isinstance(breaches, list):
        raise _Refused('HIBP answered with something other than a list of breaches.')
    breaches = [breach for breach in breaches if isinstance(breach, dict)]
    if not breaches:
        return {'messages': [{'text': 'HIBP has no breach it can disclose for `%s`.' % (quoted,)}]}
    breaches.sort(key=lambda breach: _text(breach.get('BreachDate')), reverse=True)
    rows = []
    for breach in breaches:
        domain = _text(breach.get('Domain'))
        rows.append({'fields': [
            {'name': 'Breach', 'value': _text(breach.get('Title')) or _text(breach.get('Name')) or '-'},
            {'name': 'Domain', 'value': domain, 'stixtype': 'domain-name'} if _DOMAIN_RE.fullmatch(domain)
            else {'name': 'Domain', 'value': domain or '-'},
            {'name': 'Breach Date', 'value': _text(breach.get('BreachDate')) or '-'},
            {'name': 'Accounts', 'value': _count(breach.get('PwnCount')) or '-'},
            {'name': 'Data Classes', 'value': _classes(breach, 4) or '-'},
        ]})
    shown = rows[:_limit()]
    section = {'preamble': 'HIBP finds `%s` in %d breach(es), newest first:' % (quoted, len(rows)), 'render': 'table',
               'records': shown, 'tone': 'warning'}
    if len(rows) > len(shown):
        section['raw_markdown'] = '_The JSON file has the rest._'
    return {'source': 'HIBP', 'responses': [section], 'uploads': [_upload('email', response)]}


def _domain(domain):
    url = settings.APIURL['hibp_domain']['url'] + urllib.parse.quote(domain, safe='')
    quoted = _plain(domain, 260)
    aliases, response = _get(url, '`%s` as a domain' % (quoted,),
                             'HIBP has no breached email address on `%s`.' % (quoted,))
    if not isinstance(aliases, dict):
        raise _Refused('HIBP answered with something other than a list of addresses.')
    rows = []
    for alias in sorted(aliases, key=str.lower):
        names = [_text(name) for name in aliases[alias] if _text(name)] if isinstance(aliases[alias], list) else []
        rows.append({'fields': [{'name': 'Email Address', 'value': '%s@%s' % (_text(alias), domain)},
                                {'name': 'Breaches', 'value': ', '.join(names) or '-'}]})
    if not rows:
        return {'messages': [{'text': 'HIBP has no breached email address on `%s`.' % (quoted,)}]}
    shown = rows[:_limit()]
    section = {'preamble': 'HIBP finds %d breached email address(es) on `%s`:' % (len(rows), quoted), 'render': 'table',
               'records': shown, 'tone': 'warning'}
    if len(rows) > len(shown):
        section['raw_markdown'] = '_The JSON file has the rest._'
    return {'source': 'HIBP', 'responses': [section], 'uploads': [_upload('domain', response)]}


def process(command, channel, username, params, files, conn):
    if len(params) < 2:
        return {'messages': [{'text': _USAGE}]}
    searchtype, value = params[0].lower(), params[1].strip()
    checks = {'email': (_EMAIL_RE, 'an email address'), 'domain': (_DOMAIN_RE, 'a domain'), 'breach': (_NAME_RE, 'a breach name')}
    if searchtype not in checks:
        return {'messages': [{'text': _USAGE}]}
    pattern, what = checks[searchtype]
    if not pattern.fullmatch(value):
        return {'messages': [{'text': 'HIBP: `%s` is not %s.' % (_plain(value), what)}]}
    if searchtype != 'breach' and not _key():
        return {'messages': [{'text': 'HIBP is not configured: an `email` or `domain` search needs `key` in `settings.py` '
                                      '(https://haveibeenpwned.com/API/Key).'}]}
    try:
        if searchtype == 'email':
            return _email(value)
        if searchtype == 'domain':
            return _domain(value.lower())
        return _breach(value)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("haveibeenpwned module error")
        return {'messages': [{'text': 'The HIBP lookup failed; see the bot log for details.'}]}
