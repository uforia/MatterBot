#!/usr/bin/env python3
"""What the reply shows.

A table of the lookalikes that resolve or have a mail server: lookalike typed
`domain-name` and address typed by its version, so both are defanged; the
counts (checked, with neither, failed, over the request limit) as notes.
"""

import concurrent.futures
import ipaddress
import itertools
import re
import threading
import time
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

FAILED = 'Failed dnstwister.report lookup, check the domain or try again later ...'
_HEX_RE = re.compile(r'^[0-9a-f]+$')
# The API returns lookalikes in ASCII, an internationalised one in punycode (xn--).
_LOOKALIKE_RE = re.compile(
    r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$')
_HEADERS = {
    'Accept': 'application/json',
    'User-Agent': 'MatterBot integration for dnstwister.report v1.0',
}
_NOT_RUN = None
_FAILED = object()

def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

def _url(endpoint, domain):
    hexed = domain.encode('ascii').hex()
    if not _HEX_RE.match(hexed):
        raise ValueError('domain does not encode to hexadecimal')
    return f"{settings.APIURL['dnstwister']['url']}{endpoint}/{hexed}"

def _get(endpoint, domain):
    return requests.get(_url(endpoint, domain), headers=_HEADERS, timeout=settings.TIMEOUT, allow_redirects=False)

class _Run(object):
    def __init__(self, deadline):
        self.deadline = deadline
        self.stop = threading.Event()
        self.limited = threading.Event()

    def may_send(self):
        return not self.stop.is_set() and time.monotonic() < self.deadline

def _ask(run, endpoint, domain):
    """The answer to one check as a dict, _NOT_RUN if it was not sent, or _FAILED."""
    if not run.may_send():
        return _NOT_RUN
    try:
        with _get(endpoint, domain) as response:
            if response.status_code == 429:
                run.limited.set()
                run.stop.set()
                return _FAILED
            if response.status_code != 200:
                return _FAILED
            answer = response.json()
    except Exception:
        log.debug('dnstwister %s lookup failed', endpoint, exc_info=True)
        return _FAILED
    # An answer that says it failed is not an answer that says "none".
    if not isinstance(answer, dict) or answer.get('error') is not False:
        return _FAILED
    return answer

def _address(answer):
    if answer is _NOT_RUN or answer is _FAILED:
        return answer
    ip = answer.get('ip')
    if ip is False:
        return False
    if not isinstance(ip, str):
        return _FAILED
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return _FAILED

def _mail(answer):
    if answer is _NOT_RUN or answer is _FAILED:
        return answer
    mx = answer.get('mx')
    return mx if isinstance(mx, bool) else _FAILED

def _check(run, domain):
    return _address(_ask(run, 'ip', domain)), _mail(_ask(run, 'mx', domain))

def _lookalikes(query, entries):
    """[(domain, fuzzer)] in the answer's order without the query and repeats, and how many entries were unusable."""
    found, seen, unusable = [], {query}, 0
    for entry in entries:
        domain = entry.get('domain') if isinstance(entry, dict) else None
        domain = domain.lower() if isinstance(domain, str) else ''
        if not _LOOKALIKE_RE.match(domain):
            unusable += 1
            continue
        if domain in seen:
            continue
        seen.add(domain)
        fuzzer = entry.get('fuzzer')
        found.append((domain, fuzzer if isinstance(fuzzer, str) and fuzzer.strip() else None))
    return found, unusable

def _by_turns(lookalikes):
    """The lookalikes with each fuzzer taking turns, so a capped check samples every kind."""
    groups = {}
    for item in lookalikes:
        groups.setdefault(item[1], []).append(item)
    return [item for turn in itertools.zip_longest(*groups.values()) for item in turn if item is not None]

def _check_all(run, domains):
    results = {}
    if not domains:
        return results
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, settings.CONCURRENCY))
    try:
        futures = {pool.submit(_check, run, domain): domain for domain in domains}
        done, _ = concurrent.futures.wait(futures, timeout=max(0, run.deadline - time.monotonic()))
        for future in done:
            results[futures[future]] = future.result()
    finally:
        # Checks still waiting on an answer are not waited for, and send nothing more.
        run.stop.set()
        pool.shutdown(wait=False, cancel_futures=True)
    return results

def _text(text):
    return {'messages': [{'text': text}]}

def _field(name, value):
    """A field for the answer to one check: words when there is no address, an address typed by its version."""
    if value is _FAILED:
        return {'name': name, 'value': 'failed'}
    if value is _NOT_RUN:
        return {'name': name, 'value': 'not checked'}
    if isinstance(value, bool):
        return {'name': name, 'value': 'yes' if value else 'no'}
    return {'name': name, 'value': value, 'stixtype': f'ipv{ipaddress.ip_address(value).version}-addr'}

def _plural(count, one, many):
    return f'{count} {one if count == 1 else many}'

def _report(query, lookalikes, unusable, results, tried, limited):
    records, clean, failed, unfinished = [], 0, 0, 0
    failed_address = failed_mail = 0
    for domain, fuzzer in lookalikes:
        if domain not in tried:
            continue
        address, mail = results.get(domain, (_NOT_RUN, _NOT_RUN))
        failed_address += address is _FAILED
        failed_mail += mail is _FAILED
        if isinstance(address, str) or mail is True:
            records.append({'fields': [
                # Typed, so the renderer defangs it: a lookalike that resolves may be a phishing domain.
                {'name': 'Lookalike', 'value': domain, 'stixtype': 'domain-name'},
                {'name': 'Fuzzer', 'value': fuzzer or '-'},
                _field('Address', address),
                _field('Mail server', mail)]})
        elif address is False and mail is False:
            clean += 1
        elif address is _FAILED or mail is _FAILED:
            failed += 1
        else:
            unfinished += 1
    checked, total, over_cap = len(records) + clean, len(lookalikes), len(lookalikes) - len(tried)
    notes = []
    if checked == 0 and (failed or unfinished):
        notes.append("Failed dnstwister.report lookup: no lookalike could be checked, try again later ...")
    notes.append(f"Checked **{checked}** of {_plural(total, 'lookalike', 'lookalikes')}: "
                 f"{len(records)} with an address or a mail server, {clean} with neither.")
    missing = []
    if failed:
        missing.append(f'{failed} whose lookups failed')
    if unfinished and limited:
        missing.append(f'{unfinished} after dnstwister.report answered that too many requests were sent')
    elif unfinished:
        missing.append(f'{unfinished} that did not finish within {settings.DEADLINE} seconds')
    if over_cap:
        missing.append(f'{over_cap} over the limit of {settings.MAX_REQUESTS} requests per command')
    if missing:
        notes.append(f"Not checked: {', '.join(missing)}.")
    if failed_address or failed_mail:
        notes.append(f"Lookups that failed: {failed_address} for an address, {failed_mail} for a mail server.")
    if unusable:
        notes.append(f"Skipped {_plural(unusable, 'entry', 'entries')} of the answer that were not a domain name.")
    if len(records) > settings.MAX_ROWS:
        notes.append(f"_{len(records) - settings.MAX_ROWS} more not shown._")
    response = {'preamble': f"Lookalikes of `{_cell(query)}`:", 'raw_markdown': '\n'.join(notes)}
    if records:
        response.update(render='table', records=records[:settings.MAX_ROWS])
    return {'source': 'dnstwister.report', 'responses': [response]}

@cmdutils.handles(cmdutils.DOMAIN)
def process(command, channel, username, params, files, conn):
    if not params:
        return _text('You must specify a domain!')
    query, querytype = cmdutils.classify(params[0])
    if querytype != cmdutils.DOMAIN:
        return _text('You must specify a domain!')
    run = _Run(time.monotonic() + settings.DEADLINE)
    try:
        with _get('fuzz', query) as response:
            if response.status_code == 429:
                return _text('dnstwister.report lookup limit reached, try again later ...')
            if response.status_code != 200:
                return _text(FAILED)
            json_response = response.json()
        entries = json_response.get('fuzzy_domains') if isinstance(json_response, dict) else None
        if not isinstance(entries, list):
            return _text(FAILED)
        lookalikes, unusable = _lookalikes(query, entries)
        if not lookalikes:
            if unusable:
                return _text(FAILED)
            return _text(f'dnstwister.report generates no lookalikes of `{_cell(query)}`.')
        tried = [domain for domain, _ in _by_turns(lookalikes)[:max(0, (settings.MAX_REQUESTS - 1) // 2)]]
        results = _check_all(run, tried)
        if run.limited.is_set():
            log.warning('dnstwister.report answered HTTP 429; stopped checking lookalikes')
        return _report(query, lookalikes, unusable, results, set(tried), run.limited.is_set())
    except Exception:
        log.exception("dnstwister module error")
        return _text('The dnstwister.report lookup failed; see the bot log for details.')
