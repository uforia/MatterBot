#!/usr/bin/env python3
"""What the reply shows.

An IPv4 address or a CIDR range: its registry records, as one card. Registry
keys are read in any case, so ARIN's `Country` and RIPE's `country` both count;
each value once over all records. The maintainer of the registration and the
maintainer of the route object are told apart: for leased space they differ.

An AS number (#541): its registry record; how many prefixes it announced in
RIPEstat's window (the last two weeks) and how many of those stand out; and the
holder and ROA status of up to MAX_PREFIXES of them, the ones that stand out
first. The counts come before the table, so a cut at the end loses rows, not them.
"""

import concurrent.futures
import ipaddress
import logging
import re
import time
import urllib.parse

import requests

from commands import cmdutils
from matterbot_formatting import sanitize_inline

settings = cmdutils.load_settings(__package__, __file__)

log = logging.getLogger('MatterBot')


# IPv4 only: an IPv6 address is not looked up. A port after the address is dropped.
_IPV4_RE = re.compile(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$")
# Registry keys, read in any case: RIPE, APNIC and AFRINIC write `country`,
# ARIN writes `Country`. Each field collects the values of its keys over all records.
_KEYS = {
    'inetnum': 'Range', 'inet6num': 'Range', 'netrange': 'Range',
    'cidr': 'CIDR', 'route': 'CIDR', 'route6': 'CIDR',
    'origin': 'Origin AS', 'originas': 'Origin AS',
    'aut-num': 'AS', 'as-name': 'AS Name',
    'netname': 'Network Name',
    'orgname': 'Organisation', 'org-name': 'Organisation', 'descr': 'Organisation',
    'org': 'Org ID', 'orgid': 'Org ID',
    'country': 'Country',
}
# mnt-by means one thing in a registration and another in a route object.
_SUBTREE_KEYS = {'records': {'mnt-by': 'Maintainer'}, 'irr_records': {'mnt-by': 'Route Maintainer'}}
_GROUPS = (('Network', ('Range', 'CIDR', 'Origin AS')), ('AS', ('AS', 'AS Name')),
           ('Owner', ('Network Name', 'Organisation', 'Org ID', 'Maintainer', 'Route Maintainer')))
_ASN_RE = re.compile(r'(?i)(?:AS)?([0-9]{1,10})')
_STATS_URL = 'https://stat.ripe.net/data/'
# An AS lookup ends within _DEADLINE_SECONDS, well inside Matterbot.command_timeout
# (30 s by default), past which the bot recycles its worker pool. The first three
# calls get _FIRST_SECONDS; the per-prefix lookups, four at a time, get the rest.
_WORKERS = 4
_FIRST_SECONDS = 10
_DEADLINE_SECONDS = 22
_TIMEOUT = (5, 10)
# A table cell longer than this is cut: the answer reaches the AI analyst in 4,000 characters.
_CELL_CHARS = 80


def _collected(data):
    """Every value of the keys in _KEYS, per field, each once, in the order the records give them."""
    found = {}
    for subtree, extra in _SUBTREE_KEYS.items():
        keys = {**_KEYS, **extra}
        for record in data.get(subtree) or []:
            for entry in record if isinstance(record, list) else []:
                if not isinstance(entry, dict) or str(entry.get('key', '')).lower() not in keys:
                    continue
                label = keys[str(entry['key']).lower()]
                for value in str(entry.get('value') or '').split(', '):
                    value = value.strip()
                    if label in ('Origin AS', 'AS') and _ASN_RE.fullmatch(value):
                        value = 'AS' + _ASN_RE.fullmatch(value).group(1)
                    if value:
                        found.setdefault(label, {})[value] = None
    return {label: list(values) for label, values in found.items()}


def _fields(data):
    found = _collected(data)
    fields = []
    for group, labels in _GROUPS:
        fields += [{'name': label, 'value': ', '.join(found[label]), 'group': group} for label in labels if label in found]
    countries = found.get('Country', [])
    if len(countries) == 1:
        fields.append(cmdutils.country_field(countries[0], group='Owner'))
    elif countries:
        fields.append({'name': 'Country', 'value': ', '.join(countries), 'group': 'Owner'})
    authorities = [str(name).upper() for name in data.get('authorities') or [] if name]
    if fields and authorities:
        fields.append({'name': 'Registry', 'value': ', '.join(authorities), 'group': 'Owner'})
    return fields


def _stats_url(call, **params):
    """A RIPEstat data call, with the operator's `sourceapp` when one is set."""
    base = str((settings.APIURL.get('ripestat') or {}).get('url') or _STATS_URL)
    if getattr(settings, 'SOURCEAPP', ''):
        params['sourceapp'] = settings.SOURCEAPP
    return f'{base}{call}/data.json?{urllib.parse.urlencode(params)}'


def _whois_url(resource):
    url = settings.APIURL['ripewhois']['url'] + resource
    if getattr(settings, 'SOURCEAPP', ''):
        url += '&' + urllib.parse.urlencode({'sourceapp': settings.SOURCEAPP})
    return url


def _answer(url, timeout=_TIMEOUT):
    """A RIPEstat answer: (its `data`, or None, and whether it said it errored)."""
    with requests.get(url, timeout=timeout) as response:
        answer = response.json()
    if not isinstance(answer, dict) or answer.get('status') == 'error':
        return None, True
    return (answer['data'] if isinstance(answer.get('data'), dict) else None), False


def _data(url):
    """The `data` of a RIPEstat answer, or None: a call that fails costs its part of the answer, not all of it."""
    try:
        return _answer(url)[0]
    except Exception:
        log.warning('ripewhois: no answer from %s', url.split('?')[0])
        return None


def _network(value):
    """The registry card for an IPv4 address or a CIDR range."""
    data, errored = _answer(_whois_url(value), timeout=(10, 30))
    shown = sanitize_inline(value)
    if errored:
        return {'messages': [{'text': f'RIPE WHOIS errored out while searching for `{shown}`'}]}
    fields = _fields(data) if data else []
    if not fields:
        return {'messages': [{'text': f'RIPE WHOIS has no records for `{shown}`.'}]}
    return {'source': 'RIPE WHOIS', 'responses': [{'preamble': f'Lookup of `{shown}`:', 'records': [{'fields': fields}]}]}


def _prefix_rows(announced, consistency):
    """One entry per announced prefix: (prefix, first seen, the reasons it stands out)."""
    start = str(announced.get('query_starttime') or '')
    no_route = {str(entry.get('prefix')) for entry in (consistency or {}).get('prefixes') or []
                if isinstance(entry, dict) and entry.get('in_whois') is False}
    rows = []
    for entry in announced.get('prefixes') or []:
        if not isinstance(entry, dict) or not entry.get('prefix'):
            continue
        timelines = [t for t in entry.get('timelines') or [] if isinstance(t, dict)]
        first = min((str(t.get('starttime') or '') for t in timelines), default='')
        prefix = str(entry['prefix'])
        why = [reason for reason, applies in (
            ('new in the window', bool(start and first and first > start)),
            ('no route object', prefix in no_route),
            ('intermittent', len(timelines) > 1)) if applies]
        rows.append((prefix, first, why))
    return rows


def _size(prefix):
    try:
        return ipaddress.ip_network(prefix, strict=False).num_addresses
    except ValueError:
        return 0


def _picked(rows, limit):
    """Up to `limit` rows, in the order of #541: new, no route object, intermittent, then the largest."""
    def rank(row):
        _prefix, _first, why = row
        return (*(reason not in why for reason in ('new in the window', 'no route object', 'intermittent')),
                -_size(row[0]), row[0])
    return sorted(rows, key=rank)[:limit]


def _cell(values):
    """Values for one table cell, cut at _CELL_CHARS: a lease token in a `descr` runs to 200."""
    return (', '.join(values) or '-')[:_CELL_CHARS]


def _holder_and_roa(asn, prefix, deadline):
    """(holder, maintainer, ROA status) of one prefix, '-' for what did not come back."""
    found = _collected(_data(_whois_url(prefix)) or {})
    holder = _cell(found.get('Organisation') or found.get('Network Name') or [])
    maintainer = _cell(found.get('Maintainer') or [])
    if time.monotonic() > deadline:
        return holder, maintainer, 'no answer in time'
    rpki = _data(_stats_url('rpki-validation', resource=asn, prefix=prefix)) or {}
    return holder, maintainer, str(rpki.get('status') or '-')


def _within(calls, workers, seconds):
    """{name: result} of `calls` ({name: (function, *args)}), None for each one not done in `seconds`.

    The ones still running are left to finish in the background, ignored: their
    requests end at their own timeout.
    """
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {name: pool.submit(*call) for name, call in calls.items()}
        concurrent.futures.wait(futures.values(), timeout=max(0, seconds))
        late = [name for name, future in futures.items() if not future.done()]
        if late:
            log.warning('ripewhois: no answer in time for %d of %d calls', len(late), len(calls))
        return {name: future.result() if future.done() and not future.exception() else None
                for name, future in futures.items()}
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _announced_section(asn, announced, consistency, deadline):
    """(the count fields, the table section or None) for the prefixes an AS announced."""
    rows = _prefix_rows(announced, consistency)
    limit = max(0, int(getattr(settings, 'MAX_PREFIXES', 20)))
    picked = _picked(rows, limit)
    fields = [
        {'name': 'Announced', 'value': len(rows), 'group': 'Prefixes'},
        {'name': 'From', 'value': announced.get('query_starttime') or '-', 'group': 'Prefixes'},
        {'name': 'To', 'value': announced.get('query_endtime') or '-', 'group': 'Prefixes'},
        {'name': 'New in the window', 'value': sum('new in the window' in why for _p, _f, why in rows), 'group': 'Prefixes'},
        {'name': 'Without a route object', 'group': 'Prefixes',
         'value': sum('no route object' in why for _p, _f, why in rows) if consistency else 'no answer'},
        {'name': 'Intermittent', 'value': sum('intermittent' in why for _p, _f, why in rows), 'group': 'Prefixes'},
        {'name': 'Holder and ROA shown', 'value': f'{len(picked)} of {len(rows)}', 'group': 'Prefixes'},
    ]
    if not picked:
        return fields, None
    enriched = _within({prefix: (_holder_and_roa, asn, prefix, deadline) for prefix, _first, _why in picked},
                       _WORKERS, deadline - time.monotonic())
    enriched = {prefix: found or ('-', '-', 'no answer in time') for prefix, found in enriched.items()}
    records = [{'fields': [
        {'name': 'Prefix', 'value': prefix},
        {'name': 'Holder', 'value': enriched[prefix][0]},
        {'name': 'Maintainer', 'value': enriched[prefix][1]},
        {'name': 'ROA', 'value': enriched[prefix][2]},
        {'name': 'First seen', 'value': first or '-'},
        {'name': 'Stands out', 'value': ', '.join(why) or '-'}]} for prefix, first, why in picked]
    return fields, {'paragraph': 'Announced prefixes, the ones that stand out first', 'render': 'table', 'records': records}


def _autonomous_system(asn):
    """The card for an AS number: its registry record, its announced prefixes and the ones that stand out."""
    deadline = time.monotonic() + _DEADLINE_SECONDS
    answers = _within({'whois': (_data, _whois_url(asn)),
                       'announced': (_data, _stats_url('announced-prefixes', resource=asn)),
                       'consistency': (_data, _stats_url('as-routing-consistency', resource=asn))},
                      3, _FIRST_SECONDS)
    if all(answer is None for answer in answers.values()):
        return {'messages': [{'text': 'The RIPE WHOIS lookup failed; see the bot log for details.'}]}
    fields = _fields(answers['whois']) if answers['whois'] else []
    table = None
    if answers['announced']:
        counts, table = _announced_section(asn, answers['announced'], answers['consistency'], deadline)
        fields += counts
    if not fields:
        return {'messages': [{'text': f'RIPEstat has no records for `{sanitize_inline(asn)}`.'}]}
    responses = [{'preamble': f'Lookup of `{sanitize_inline(asn)}`:', 'records': [{'fields': fields}]}]
    if table:
        responses.append(table)
    return {'source': 'RIPE WHOIS', 'responses': responses}


@cmdutils.handles(cmdutils.IP, cmdutils.CIDR, cmdutils.ASN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return None
    query = params[0].replace('[', '').replace(']', '').replace('hxxp', 'http')
    if _IPV4_RE.fullmatch(query):
        value, kind = query.split(':')[0], cmdutils.IP
    else:
        value, kind = cmdutils.classify(query)
        if kind not in (cmdutils.CIDR, cmdutils.ASN):
            return None
    try:
        return _autonomous_system(value) if kind == cmdutils.ASN else _network(value)
    except Exception:
        log.exception("ripewhois module error")
        return {'messages': [{'text': 'The RIPE WHOIS lookup failed; see the bot log for details.'}]}
