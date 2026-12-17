#!/usr/bin/env python3
"""What the reply shows.

A record per hit on an address, one per domain with its subdomains, one for an
actor; `tone` warning for a hit; recorded answers without indicators, see
below.
"""
import functools
import logging
from commands import cmdutils
import re
import tldextract

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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

from . import cyberthreat

_actorlist = None


def _actors():
    """The actors cyberthreat.nl knows, by name. Fetched on first use, not on import.

    A request at import time meant that an API that was down, or a key that was
    not set yet, kept the whole module from loading until the bot was restarted.
    A failed fetch is not remembered, so the next command tries again; the
    indicator lookups work without the list.
    """
    global _actorlist
    if _actorlist is None:
        try:
            results = cyberthreat.wget('actors')
            _actorlist = {actor['name']: actor for actor in results['results']}
        except Exception:
            return {}
    return _actorlist


log = logging.getLogger('MatterBot')

_IPV4_RE = re.compile(r'((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])')
_INTRO = 'cyberthreat.nl *Hosting Intelligence*'
# A host name in ASCII: tldextract splits on dots and lets anything else through, a backtick or
# an `&` included, and the domain goes into the API's query string and into the reply.
_DOMAIN_RE = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def _key():
    return settings.APIURL['cyberthreat'].get('apikey')


@functools.lru_cache(maxsize=1)
def _extractor():
    """The registered domain of a name, from the public-suffix list that comes with tldextract.

    No list is fetched and nothing is cached on disk. Private suffixes count, so
    `mysite.blogspot.com` is a domain of its own, as in TTycho's `Domain` type.
    """
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def _credibility(value):
    """`4 · Doubtful`: the number cyberthreat.nl gives, and what it means (see confidence_tabel)."""
    try:
        return f"{int(value)} · {settings.confidence_tabel[int(value)]['short_description']}"
    except (TypeError, ValueError, KeyError):
        return str(value)


def _day(value):
    return str(value or '')[:10]


def _joined(values):
    return ', '.join(sorted({str(value) for value in values if value}))


def _record(pairs):
    """A record of the (name, value) pairs that have a value."""
    return {'fields': [{'name': name, 'value': value} for name, value in pairs if value]}


def _registered_domain(name):
    """The registered domain of `name` in ASCII (an IDN in punycode), or '' when it has none or it is no host name."""
    result = _extractor()(name)
    # tldextract 5.3 renamed `registered_domain`; requirements.txt does not pin a version.
    found = getattr(result, 'top_domain_under_public_suffix', None)
    found = found if found is not None else result.registered_domain
    try:
        found = found.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    return found if _DOMAIN_RE.fullmatch(found) else ''


def _address_record(hit):
    return _record([
        ('Actor', str(hit.get('actor') or '')),
        ('Network', str(hit.get('type') or '')),
        ('Credibility', _credibility(hit.get('credibility')) if hit.get('credibility') is not None else ''),
        ('Last Seen', _day(hit.get('last_seen'))),
    ])


def _domain_records(hits):
    """One record per registered domain: its actors and networks, the best credibility, the last sighting and its subdomains."""
    domains = {}
    for hit in hits:
        domains.setdefault(str(hit.get('domain') or ''), []).append(hit)
    records = []
    for domain, found in domains.items():
        credibilities = [hit.get('credibility') for hit in found if isinstance(hit.get('credibility'), int)]
        subdomains = [hit.get('fqdn') for hit in found if hit.get('fqdn') and hit.get('fqdn') != domain]
        records.append(_record([
            ('Domain', domain),
            ('Actor', _joined(hit.get('actor') for hit in found)),
            ('Network', _joined(hit.get('type') for hit in found)),
            ('Credibility', _credibility(min(credibilities)) if credibilities else ''),
            ('Last Seen', max(_day(hit.get('last_seen')) for hit in found)),
            ('Subdomains', _joined(subdomains)),
        ]))
    return records


def _found(preamble, records):
    return {'source': 'cyberthreat.nl', 'responses': [{'preamble': preamble, 'records': records, 'tone': 'warning'}]}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # The placeholder from defaults.py is not a key: say so and send nothing.
    key = _key()
    if not key or str(key).startswith('<'):
        return {'messages': [{'text': 'cyberthreat.nl is not configured. Set `apikey` in `settings.py` (https://cyberthreat.nl/).'}]}
    if not params:
        return None
    filters = '&'.join(settings.APIURL['cyberthreat']['filters'])
    query = params[0].replace('[', '').replace(']', '').replace('hxxp', 'http').lower()
    try:
        # An actor's handle, as an answer names it: `@ct abushost`.
        actor = _actors().get(query)
        if isinstance(actor, dict):
            return {'source': 'cyberthreat.nl', 'responses': [{'preamble': f'{_INTRO} for this actor:', 'records': [{'fields': [
                {'name': 'Actor', 'value': str(actor.get('name') or '')},
                {'name': 'Description', 'value': str(actor.get('description') or '')},
            ]}]}]}
        address = _IPV4_RE.fullmatch(query.split(':')[0])
        if address:
            ip = address.group(0)
            answer = cyberthreat.wget(f'addresses/{ip}?{filters}')
            hits = [hit for hit in answer if isinstance(hit, dict)] if isinstance(answer, list) else []
            if not hits:
                return {'messages': [{'text': f'cyberthreat.nl has no record of `{ip}`.'}]}
            return _found(f'{_INTRO} for `{ip}`:', [_address_record(hit) for hit in hits])
        domain = _registered_domain(query)
        if not domain:
            # Not an address, an actor or a name with a public suffix: `@ioc` sends every indicator here.
            return None
        answer = cyberthreat.wget(f'domains?domain={domain}&{filters}')
        results = answer.get('results') if isinstance(answer, dict) else None
        hits = [hit for hit in results if isinstance(hit, dict)] if isinstance(results, list) else []
        if not hits:
            return {'messages': [{'text': f'cyberthreat.nl has no record of `{domain}`.'}]}
        return _found(f'{_INTRO} for `{domain}`:', _domain_records(hits))
    except Exception:
        log.exception("cyberthreat module error")
        return {'messages': [{'text': 'The cyberthreat.nl lookup failed; see the bot log for details.'}]}
