#!/usr/bin/env python3
"""What the reply shows.

Several records as a table, one line each in the card: the newest certificate
per common name.
"""

import requests
import re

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

# Function to validate a domain name using regex
def is_valid_domain(domain):
    # Regular expression to validate a domain name
    domain_regex = r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,})$"
    return bool(re.fullmatch(domain_regex, str(domain)))



_ISSUER_ORG_RE = re.compile(r'(?:^|, )O=([^,]+)')


def _issuer(name):
    """The organisation in an issuer's name (`C=US, O=Let's Encrypt, CN=R11` is Let's Encrypt), else the whole name."""
    found = _ISSUER_ORG_RE.search(str(name or ''))
    return found.group(1).strip() if found else str(name or 'Unknown Issuer')


def _day(value):
    return str(value or 'N/A')[:10]


def _newest(entries):
    """One certificate per common name, the newest first.

    crt.sh no longer sends `entry_timestamp`, so the order is by `not_before`.
    """
    entries = [entry for entry in entries if isinstance(entry, dict) and entry.get('common_name')]
    shown = {}
    for entry in sorted(entries, key=lambda e: str(e.get('entry_timestamp') or e.get('not_before') or ''), reverse=True):
        shown.setdefault(str(entry['common_name']), entry)
    return list(shown.values())


@cmdutils.handles(cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    param = params[0] if params else None
    if not param or not is_valid_domain(param):
        return {'messages': []}
    try:
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'User-Agent': 'MatterBot integration for crtsh v0.1'
        }
        response = requests.get(f"{settings.APIURL['crtsh']['url']}{param}", headers=headers, timeout=(10, 30))
        response.raise_for_status()
        answer = response.json()
        if not isinstance(answer, list):
            return {'messages': [{'text': f'crt.sh sent no list of certificates for `{param}`.'}]}
        names = _newest(answer)
        if not names:
            return {'messages': [{'text': f'crt.sh has no certificates for `{param}`.'}]}
        shown = names[: settings.ENTRIES]
        records = [{'fields': [
            {'name': 'Common Name', 'value': entry['common_name']},
            {'name': 'Issuer', 'value': _issuer(entry.get('issuer_name'))},
            {'name': 'Valid', 'value': f"{_day(entry.get('not_before'))} to {_day(entry.get('not_after'))}"},
        ]} for entry in shown]
        return {'source': 'crt.sh', 'responses': [{
            'preamble': f'The newest certificate per common name for `{param}` ({len(shown)} of {len(names)} names):',
            'records': records, 'render': 'table',
        }]}
    except Exception:
        log.exception("crtsh module error")
        return {'messages': [{'text': 'The crt.sh lookup failed; see the bot log for details.'}]}
