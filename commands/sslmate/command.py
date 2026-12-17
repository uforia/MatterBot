#!/usr/bin/env python3
"""What the reply shows.

Several records as a table, one line each in the card; a note on the older
certificates not shown.
"""

import re
import logging
import requests
import urllib.parse

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
from commands import cmdutils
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

log = logging.getLogger('MatterBot')

_MARKDOWN = 'x-mb:markdown'
_DOMAIN_RE = re.compile(r"^(((?!\-))(xn\-\-)?[a-z0-9\-_]{0,61}[a-z0-9]{1,1}\.)*(xn\-\-)?([a-z0-9\-]{1,61}|[a-z0-9\-]{1,30})\.[a-z]{2,}$")


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _record(issuance):
    """One certificate: the names it is for, the CA that issued it, when, its hash, and whether it is revoked."""
    names = issuance.get('dns_names')
    names = ', '.join(str(name) for name in names) if isinstance(names, list) else ''
    issuer = issuance.get('issuer')
    issuer = (issuer.get('friendly_name') or issuer.get('name') or '') if isinstance(issuer, dict) else ''
    revoked = issuance.get('revoked')
    # Cert Spotter sends null when it does not know.
    status = '**Revoked**' if revoked is True else 'Not revoked' if revoked is False else 'Unknown'
    return {'fields': [
        {'name': 'Hostname(s)', 'value': names},
        {'name': 'Certificate Authority', 'value': issuer},
        {'name': 'Issued', 'value': str(issuance.get('not_before') or '')[:10]},
        {'name': 'SHA256 hash', 'value': issuance.get('cert_sha256') or ''},
        {'name': 'Revocation Status', 'value': status, 'stixtype': _MARKDOWN},
    ]}


def _section(hostname, issuances, limit):
    """The certificates in Cert Spotter's answer, the newest first, at most `limit` of them."""
    issuances = sorted((i for i in issuances if isinstance(i, dict)),
                       key=lambda issuance: str(issuance.get('not_before') or ''), reverse=True)
    shown = issuances[:limit]
    section = {'preamble': f'Certificate Transparency lookup for `{hostname}`:',
               'records': [_record(issuance) for issuance in shown], 'render': 'table'}
    if len(shown) < len(issuances):
        section['raw_markdown'] = f"_…{len(issuances) - len(shown)} older certificate(s) not shown._"
    return section


@cmdutils.handles(cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return None
    query = params[0].replace('[.]', '.')
    try:
        # Domain or URL? The host alone: a URL's netloc may carry a port or a login.
        try:
            hostname = urllib.parse.urlparse(query).hostname if query.startswith('http') else query
        except ValueError:
            hostname = None
        if not hostname or not _DOMAIN_RE.fullmatch(hostname):
            return {'messages': [{'text': 'SSLMate: that is not a valid domain name or URL.'}]}
        endpoint = settings.APIURL['sslmate']['url'] + urllib.parse.quote(hostname, safe='')
        if len(settings.EXPANDFIELDS):
            endpoint += '&expand=' + '&expand='.join(settings.EXPANDFIELDS)
        headers = {
            'Content-Type': settings.CONTENTTYPE,
        }
        # Cert Spotter answers without a key too, a few times an hour: the placeholder is no key.
        apikey = settings.APIURL['sslmate'].get('key')
        if apikey and not str(apikey).startswith('<'):
            headers['Authorization'] = 'Bearer %s' % apikey
        with requests.get(endpoint, headers=headers, timeout=(10, 30)) as response:
            answer = response.json()
        # A list of issuances; an object with `code` and `message` when Cert Spotter refuses.
        if isinstance(answer, list) and answer:
            limit = int(getattr(settings, 'MAX_ROWS', 20))
            return {'source': 'SSLMate', 'responses': [_section(hostname, answer, limit)]}
        if isinstance(answer, list):
            return {'messages': [{'text': f'SSLMate: no certificates found for `{hostname}`.'}]}
        if isinstance(answer, dict):
            said = _cell(answer.get('message') or answer.get('code') or 'no reason given').strip() or 'no reason given'
            return {'messages': [{'text': f'SSLMate: Cert Spotter refused the lookup: `{said}`'}]}
        return {'messages': []}
    except Exception:
        log.exception("sslmate module error")
        return {'messages': [{'text': 'The SSLMate lookup failed; see the bot log for details.'}]}
