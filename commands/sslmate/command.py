#!/usr/bin/env python3

import collections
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

# The table's columns: a field of an issuance, and its heading.
FIELDS = collections.OrderedDict({
    'dns_names': 'Hostname(s)',
    'issuer': 'Certificate Authority',
    'cert_sha256': 'SHA256 hash',
    'revoked': 'Revocation Status',
})


def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _code(value):
    """A value from the API in a code span; a dash for an empty one, as `` is no code span."""
    text = _cell(value).strip()
    return f"`{text}`" if text else '-'


def _row(issuance):
    """One certificate: the names it is for, the CA that issued it, its hash, and whether it is revoked."""
    names = issuance.get('dns_names')
    names = ', '.join(str(name) for name in names) if isinstance(names, list) else ''
    issuer = issuance.get('issuer')
    issuer = (issuer.get('friendly_name') or issuer.get('name') or '') if isinstance(issuer, dict) else ''
    revoked = issuance.get('revoked')
    # Cert Spotter sends null when it does not know.
    status = '**Revoked**' if revoked is True else 'Not revoked' if revoked is False else 'Unknown'
    return f"| {_code(names)} | {_code(issuer)} | {_code(issuance.get('cert_sha256') or '')} | {status} |"


def _table(query, issuances, limit):
    """The certificates in Cert Spotter's answer, the newest first, at most `limit` of them."""
    issuances = sorted((i for i in issuances if isinstance(i, dict)),
                       key=lambda issuance: str(issuance.get('not_before') or ''), reverse=True)
    shown = issuances[:limit]
    lines = ['SSLMate Certificate Transparency lookup for `%s`:' % (query,), '',
             '| ' + ' | '.join(FIELDS.values()) + ' |',
             '| :- ' * len(FIELDS) + '|']
    lines.extend(_row(issuance) for issuance in shown)
    if len(shown) < len(issuances):
        lines.append('')
        lines.append(f"_…{len(issuances) - len(shown)} older certificate(s) not shown._")
    return '\n'.join(lines)


@cmdutils.handles(cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        messages = []
        params = params[0].replace('[.]','.')
        try:
            # Domain or URL?
            hostname = None
            if re.search(r"^(((?!\-))(xn\-\-)?[a-z0-9\-_]{0,61}[a-z0-9]{1,1}\.)*(xn\-\-)?([a-z0-9\-]{1,61}|[a-z0-9\-]{1,30})\.[a-z]{2,}$", params):
                hostname = params
            elif params.startswith('http'):
                try:
                    # The host alone: a URL's netloc may carry a port or a login.
                    hostname = urllib.parse.urlparse(params).hostname
                except:
                    messages.append({'text': 'SSLMate: `%s` is not a valid domain name!' % (params,)})
            if hostname:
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
                    messages.append({'text': _table(params, answer, int(getattr(settings, 'MAX_ROWS', 20)))})
                elif isinstance(answer, list):
                    messages.append({'text': 'SSLMate: no certificates found for `%s`.' % (params,)})
                elif isinstance(answer, dict):
                    said = answer.get('message') or answer.get('code') or 'no reason given'
                    messages.append({'text': 'SSLMate: Cert Spotter refused the lookup: %s' % (_code(said),)})
        except Exception:
            log.exception("sslmate module error")
            messages.append({'text': 'The SSLMate lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}
