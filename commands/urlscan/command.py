#!/usr/bin/env python3
"""What the reply shows.

Several records as a table; one section per hostname; links kept only when they
are on the configured API host with the expected path.
"""

from commands import cmdutils
import concurrent.futures
import ipaddress
import re
import requests
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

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

# Written by this module, so rendered as Markdown; everything else is the API's.
_MARKDOWN = 'x-mb:markdown'
_USAGE = 'You must specify an IP address, a domain, a hostname, a URL or a SHA-256!'
_SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')
_HOSTNAME_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9-]+)\b")
# The paths urlscan answers with: /api/v1/result/<uuid>/ and /screenshots/<uuid>.png.
_RESULT_PATH_RE = re.compile(r'^/api/v1/result/[0-9a-f-]{36}/$')
_SCREENSHOT_PATH_RE = re.compile(r'^/screenshots/[0-9a-f-]{36}\.png$')


def _text(text):
    return {'messages': [{'text': text}]}


def _on_api_host(url, path_re):
    """Whether `url` is on the configured urlscan host and has the expected path.

    The result and screenshot URLs come from the search answer. The first is
    fetched with the API key in its headers and both are posted as links, so a
    crafted answer must not be able to point either anywhere else.
    """
    api = urlparse(settings.APIURL['urlscan']['url'])
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    return (bool(api.hostname)
            and (parsed.hostname or '').lower() == api.hostname.lower()
            and parsed.scheme == api.scheme
            and not parsed.query and not parsed.fragment and not parsed.username
            and bool(path_re.match(parsed.path)))


def _fetch_verdicts(urls, headers):
    """The result document of each scan, by position; None where it could not be had."""
    def fetch(url):
        if not _on_api_host(url, _RESULT_PATH_RE):
            return None
        try:
            with requests.get(url, headers=headers, timeout=(10, 30), allow_redirects=False) as r:
                if r.status_code not in (200, 206):
                    return None
                return r.json()
        except Exception:
            return None

    results = {}
    pool = ThreadPoolExecutor(max_workers=min(len(urls), 6))
    try:
        futures = {pool.submit(fetch, url): i for i, url in enumerate(urls)}
        done, _not_done = concurrent.futures.wait(list(futures), timeout=25)
        for future in done:
            results[futures[future]] = future.result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return results


def _verdict(document):
    try:
        malicious = document['verdicts']['overall']['malicious']
    except (KeyError, TypeError):
        return '-'
    return '*MALICIOUS*' if malicious else 'Safe'


def _link(label, url, path_re):
    return f'[{label}]({url})' if isinstance(url, str) and _on_api_host(url, path_re) else '-'


def _record(result, document):
    page = result.get('page') if isinstance(result.get('page'), dict) else {}
    ip = page.get('ip')
    details = str(result.get('result') or '').replace('api/v1/', '', 1)
    return {'fields': [
        {'name': 'Timestamp', 'value': result['task'].get('time')},
        {'name': 'Title', 'value': page.get('title')},
        {'name': 'IP', 'value': ip, 'stixtype': 'ipv6-addr' if ':' in str(ip) else 'ipv4-addr'},
        {'name': 'URL', 'value': page.get('url'), 'stixtype': 'url'},
        {'name': 'Verdict', 'value': _verdict(document), 'stixtype': _MARKDOWN},
        {'name': 'Details', 'stixtype': _MARKDOWN,
         'value': f'[Details]({details})' if _on_api_host(result.get('result'), _RESULT_PATH_RE) else '-'},
        {'name': 'Screenshot', 'stixtype': _MARKDOWN,
         'value': _link('Screenshot', result.get('screenshot'), _SCREENSHOT_PATH_RE)},
    ]}


def _address(value):
    try:
        return str(ipaddress.ip_address(value.strip('[]')))
    except ValueError:
        return None


def _targets(params):
    """What to search for, as (search term, what to call it, whether every hit is kept).

    - a URL or a host name: `domain:<its host>`, which urlscan also answers for
      a host that is an IP address (`http://192.0.2.1/a`). Only the scans OF
      what was typed are kept.
    - a bare IP address: `page.ip:"<address>"`, the pages served from it.
    - a SHA-256: `hash:<sha256>`, the scans that loaded that file.
    """
    targets = []
    for param in params:
        if _SHA256_RE.match(param):
            targets.append((f"hash:{param.lower()}", param.lower(), True))
            continue
        address = _address(param)
        if address:
            targets.append((f'page.ip:"{address}"', address, True))
            continue
        if '://' in param:
            try:
                host = urllib.parse.urlsplit(param).hostname
            except ValueError:
                host = None
            if host and _address(host):
                targets.append((f"domain:{_address(host)}", _address(host), False))
                continue
        for hostname in _HOSTNAME_RE.findall(param):
            targets.append((f"domain:{hostname}", hostname, False))
    seen, unique = set(), []
    for target in targets:
        if target[0] not in seen:
            seen.add(target[0])
            unique.append(target)
    return unique


def _search(target, params, headers):
    """One section for a target: its scans, or a line saying what failed.

    None when the search worked and found no scan of it: the module shares the
    @ioc bind with many others, and stays silent when it has nothing to add.
    """
    term, hostname, every_hit = target
    query = {
        "q": term,
        "size": settings.ENTRIES,
        "datasource": "scans",
    }
    with requests.get(settings.APIURL['urlscan']['url'], headers=headers, params=query, timeout=(10, 30)) as response:
        if response.status_code == 400:
            return {'preamble': f"Incorrect Urlscan query for `{hostname}`!"}
        if response.status_code == 401:
            return {'preamble': "Incorrect Urlscan API key or not configured!"}
        if response.status_code == 429:
            return {'preamble': "Urlscan lookup limit reached, try again later ..."}
        if response.status_code != 200:
            return {'preamble': f"Failed Urlscan lookup for `{hostname}`, try again later ..."}
        answer = response.json()
    if not isinstance(answer, dict) or not isinstance(answer.get('results'), list):
        return {'preamble': f"Failed Urlscan lookup for `{hostname}`, try again later ..."}
    # The search matches every scan that touched the domain; keep the scans OF it.
    scans = [
        result for result in answer['results']
        if isinstance(result, dict) and isinstance(result.get('task'), dict)
        and isinstance(result['task'].get('url'), str)
        and (every_hit or any(param in result['task']['url'] for param in params))
    ]
    if not scans:
        return None
    documents = _fetch_verdicts([scan.get('result') for scan in scans], headers)
    return {
        'preamble': f"Search results for `{hostname}`:",
        'records': [_record(scan, documents.get(i)) for i, scan in enumerate(scans)],
        'render': 'table',
    }


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _text(_USAGE)
    # `[.]` and `hxxp` are undone; the brackets of an IPv6 host stay.
    params = [_.replace('[.]', '.').replace('[:]', ':').replace('[://]', '://').replace('hxxp', 'http') for _ in params]
    targets = _targets(params)
    if not targets:
        return _text(_USAGE)
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'api-key': settings.APIURL['urlscan']['key'],
    }
    try:
        sections = [_search(target, params, headers) for target in targets]
        sections = [section for section in sections if section]
        if not sections:
            return {'messages': []}
        return {'source': 'Urlscan.io', 'responses': sections}
    except Exception:
        log.exception("urlscan module error")
        return _text('The Urlscan lookup failed; see the bot log for details.')
