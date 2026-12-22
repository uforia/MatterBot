#!/usr/bin/env python3
"""What the reply shows.

An IPv4 address or a CIDR range: its registry records, as one card. Registry
keys are read in any case, so ARIN's `Country` and RIPE's `country` both count;
each value once over all records. The maintainer of the registration and the
maintainer of the route object are told apart: for leased space they differ.
Then its routing (#541): which AS announces it now and whether a ROA covers that
announcement, the ROA status of the route object's origin when that is another
AS, and which ASes announced it before and when, the most recent first.

An AS number (#541): its registry record; how many prefixes it announced in
RIPEstat's window (the last two weeks) and how many of those stand out; and the
holder and ROA status of up to MAX_PREFIXES of them, the ones that stand out
first. The counts come before the table, so a cut at the end loses rows, not them.

A window after the indicator (`@ripewhois AS3333 90d`, or a start date) sets
how far back the announced prefixes and the routing history reach, up to
MAX_WINDOW_DAYS; without one, RIPEstat's defaults hold (two weeks for an AS's
prefixes, everything it has for an address's history).
"""

import concurrent.futures
import datetime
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
# A routing history leaves out announcements wider than this (a leak or a
# default, not a holder's), unless the query itself is as wide.
_WIDEST = {4: 8, 6: 16}
# It shows this many announcements, the most recent first; the rest are counted.
_HISTORY_ROWS = 10
# ROA checks for an address or a range: the announcement now, then the route object's origin.
_ROA_PAIRS = 3
_STATS_URL = 'https://stat.ripe.net/data/'
# A lookup ends within _DEADLINE_SECONDS, well inside Matterbot.command_timeout
# (30 s by default), past which the bot recycles its worker pool. The first calls
# get _FIRST_SECONDS; the ones they call for, four at a time, get the rest.
_WORKERS = 4
_FIRST_SECONDS = 10
_DEADLINE_SECONDS = 22
_TIMEOUT = (5, 10)
# An address's whois is the answer itself: it may run until _ROA_SECONDS before the
# deadline, and the ROA checks it calls for get what is left.
_ROA_SECONDS = 4
# A table cell longer than this is cut: the answer reaches the AI analyst in 4,000 characters.
_CELL_CHARS = 80


def _asn(value):
    """`AS64500` for '64500', 'as64500' and 'AS64500'; anything else as it is."""
    match = _ASN_RE.fullmatch(str(value).strip())
    return 'AS' + match.group(1) if match else str(value).strip()


def _network_of(value):
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None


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
                    if label in ('Origin AS', 'AS'):
                        value = _asn(value)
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


def _roa(origin, prefix):
    """RIPEstat's ROA status for an origin AS and a prefix: valid, invalid_asn, invalid_length, unknown."""
    rpki = _data(_stats_url('rpki-validation', resource=origin, prefix=str(prefix))) or {}
    return str(rpki.get('status') or 'no answer')


def _announcements(history, query):
    """(origin, prefix, first seen, last seen, announced now) per announcement, the most recent first."""
    end = str(history.get('query_endtime') or '')
    rows = []
    for entry in history.get('by_origin') or []:
        for announced in (entry.get('prefixes') or []) if isinstance(entry, dict) else []:
            network = _network_of(announced.get('prefix') or '') if isinstance(announced, dict) else None
            timelines = [t for t in announced.get('timelines') or [] if isinstance(t, dict)] if network else []
            if not timelines or network.prefixlen < min(_WIDEST[network.version], query.prefixlen):
                continue
            first = min(str(t.get('starttime') or '') for t in timelines)
            last = max(str(t.get('endtime') or '') for t in timelines)
            rows.append((_asn(entry.get('origin')), network, first, last, bool(end) and last == end))
    return sorted(rows, key=lambda row: (row[3], row[1].prefixlen, row[2]), reverse=True)


def _announced_now(rows, query):
    """(origin, prefix) of the announcements now that cover the query, the most specific only."""
    covering = [(origin, network) for origin, network, _first, _last, now in rows
                if now and network.version == query.version and network.supernet_of(query) and _ASN_RE.fullmatch(origin)]
    longest = max((network.prefixlen for _origin, network in covering), default=None)
    return list(dict.fromkeys(pair for pair in covering if pair[1].prefixlen == longest))


def _route_objects(whois):
    """(origin, prefix) of each route object in a whois answer."""
    pairs = []
    for record in (whois or {}).get('irr_records') or []:
        entries = {str(entry.get('key', '')).lower(): str(entry.get('value') or '').strip()
                   for entry in record if isinstance(entry, dict)} if isinstance(record, list) else {}
        network = _network_of(entries.get('route') or entries.get('route6') or '')
        if network and _ASN_RE.fullmatch(entries.get('origin', '')):
            pairs.append((_asn(entries['origin']), network))
    return list(dict.fromkeys(pairs))


def _routing(query, whois, history, deadline):
    """(the routing fields, the history table or None) for an address or a range."""
    rows = _announcements(history, query) if history else []
    now = _announced_now(rows, query)
    route_objects = [pair for pair in _route_objects(whois) if pair not in now]
    pairs = (now + route_objects)[:_ROA_PAIRS]
    roas = {}
    if pairs:
        roas = {pair: status or 'no answer in time' for pair, status in
                _within({pair: (_roa, *pair) for pair in pairs}, _WORKERS, deadline - time.monotonic()).items()}
    fields = []
    if not rows:
        fields.append(('Routing history', 'no answer' if history is None else 'no announcement seen'))
    else:
        fields.append(('Announced now by', ', '.join(origin for origin, _network in now) or 'no route covers it now'))
        if now:
            fields.append(('Announced as', ', '.join(dict.fromkeys(str(network) for _origin, network in now))))
            fields.append(('ROA', ', '.join(roas.get(pair, 'not checked') for pair in now)))
    checked = [pair for pair in route_objects if pair in roas]
    if checked:
        fields.append(('ROA for the route object', ', '.join(roas[pair] for pair in checked)))
    if rows:
        fields += [('Origins seen', len({row[0] for row in rows})), ('Seen since', min(row[2] for row in rows)),
                   ('History shown', f'{min(len(rows), _HISTORY_ROWS)} of {len(rows)}')]
    fields = [{'name': name, 'value': value, 'group': 'Routing'} for name, value in fields]
    if not rows:
        return fields, None
    records = [{'fields': [
        {'name': 'Origin AS', 'value': origin},
        {'name': 'Prefix', 'value': str(network)},
        {'name': 'First seen', 'value': first or '-'},
        {'name': 'Last seen', 'value': 'now' if now_ else last or '-'}]}
        for origin, network, first, last, now_ in rows[:_HISTORY_ROWS]]
    return fields, {'paragraph': 'Who announced it, the most recent first', 'render': 'table', 'records': records}


def _network(value, start=None):
    """The card for an IPv4 address or a CIDR range: its registry records, then its routing."""
    deadline = time.monotonic() + _DEADLINE_SECONDS
    first = _DEADLINE_SECONDS - _ROA_SECONDS
    answers = _within({'whois': (_answer, _whois_url(value), (_TIMEOUT[0], first)),
                       'history': (_data, _stats_url('routing-history', resource=value, **_since(start)))},
                      2, first)
    shown = sanitize_inline(value)
    if answers['whois'] is None:
        return {'messages': [{'text': 'The RIPE WHOIS lookup failed; see the bot log for details.'}]}
    data, errored = answers['whois']
    if errored:
        return {'messages': [{'text': f'RIPE WHOIS errored out while searching for `{shown}`'}]}
    fields = _fields(data) if data else []
    query = _network_of(value)
    routing, table = _routing(query, data, answers['history'], deadline) if query else ([], None)
    if not fields and not table:
        return {'messages': [{'text': f'RIPE WHOIS has no records for `{shown}`.'}]}
    responses = [{'preamble': f'Lookup of `{shown}`:', 'records': [{'fields': fields + routing}]}]
    if table:
        responses.append(table)
    return {'source': 'RIPE WHOIS', 'responses': responses}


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
    return holder, maintainer, _roa(asn, prefix)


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
        for future in futures.values():
            if future.done() and future.exception():
                log.warning('ripewhois: a call failed', exc_info=future.exception())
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


def _since(start):
    """The `starttime` parameter for a window, or none."""
    return {'starttime': start} if start else {}


def _autonomous_system(asn, start=None):
    """The card for an AS number: its registry record, its announced prefixes and the ones that stand out."""
    deadline = time.monotonic() + _DEADLINE_SECONDS
    answers = _within({'whois': (_data, _whois_url(asn)),
                       'announced': (_data, _stats_url('announced-prefixes', resource=asn, **_since(start))),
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


def _window_start(window):
    """(the RIPEstat start time for a window, or None; or the message to answer instead)."""
    days = cmdutils.window_days(window)
    if days is None:
        return None, 'A window is a number of days or weeks ("90d", "12w") or a start date ("2026-10-01").'
    limit = max(1, int(getattr(settings, 'MAX_WINDOW_DAYS', 90)))
    if days > limit:
        return None, f'A window reaches back {int(limit)} days at most.'
    # At midnight UTC: RIPEstat counts in blocks from there, and a start inside
    # one would make every prefix seen since that block "new in the window".
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    return start.strftime('%Y-%m-%dT00:00'), None


@cmdutils.handles(cmdutils.IP, cmdutils.CIDR, cmdutils.ASN)
@cmdutils.takes_window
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
    start = None
    if len(params) > 1:
        start, refusal = _window_start(params[1])
        if refusal:
            return {'messages': [{'text': refusal}]}
    try:
        return _autonomous_system(value, start) if kind == cmdutils.ASN else _network(value, start)
    except Exception:
        log.exception("ripewhois module error")
        return {'messages': [{'text': 'The RIPE WHOIS lookup failed; see the bot log for details.'}]}
