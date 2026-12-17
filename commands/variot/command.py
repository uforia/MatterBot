#!/usr/bin/env python3
"""What the reply shows.

A vulnerability or an exploit as one record (an exploit's code attached),
`tone` from the CVSS v3 rating; a search as a table, a CVE looked up as a CVE.
"""

from commands import cmdutils
import datetime
import html.parser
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

_MARKDOWN = 'x-mb:markdown'
# A link only for a plain web address; anything else is left out.
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
_VULN_RE = re.compile(r'VAR-\d{6}-\d{4,}', re.I)
_EXPLOIT_RE = re.compile(r'VAR-E-\d{6}-\d{4,}', re.I)
_CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)
# `@ioc` asks every module about every value, and VARIoT holds none of these: no request, no reply.
_NOT_SEARCHED = (cmdutils.IP, cmdutils.IPV6, cmdutils.CIDR, cmdutils.DOMAIN, cmdutils.URL,
                 cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256, cmdutils.ASN, cmdutils.TECHNIQUE)
# CVSS v3's qualitative ratings (FIRST): High is 7.0 to 8.9, Critical 9.0 to 10.0.
_TONES = {'CRITICAL': 'danger', 'HIGH': 'warning'}


def _cell(value):
    """Text the module writes into its own Markdown: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _text(value):
    """Text from the answer, its runs of white space (no-break spaces too) made one space."""
    return '' if value is None else ' '.join(str(value).split())


def _data(answer, key):
    item = answer.get(key)
    return item.get('data') if isinstance(item, dict) else None


def _dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _date(stamp):
    for layout in ('%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S'):
        try:
            return datetime.datetime.strptime(str(stamp), layout).strftime('%B %d, %Y at %H:%M:%S UTC')
        except ValueError:
            continue
    return _text(stamp)  # shown as it came, where it used to fail the lookup


def _dates(answer):
    released = _dicts(_data(answer, 'sources_release_date'))
    return (('Released', _date(released[0]['date']) if released and released[0].get('date') else None),
            ('Last Updated', _date(answer['last_update_date']) if answer.get('last_update_date') else None))


def _fields(pairs, group=None):
    fields = []
    for name, value in pairs:
        if value not in (None, ''):
            fields.append({'name': name, 'value': str(value), **({'group': group} if group else {})})
    return fields


def _links(pairs, name):
    """A field of Markdown links for (text, url) pairs whose url is a plain web address; [] when there are none."""
    links = [f"[{text}]({url})" for text, url in pairs if _LINK_RE.fullmatch(str(url))]
    return [{'name': name, 'value': ', '.join(links), 'stixtype': _MARKDOWN, 'group': 'Links'}] if links else []


def _host(url):
    return urllib.parse.urlsplit(str(url)).hostname or 'link'


def _score(cvss, version):
    """(score, severity) of the first entry of that CVSS version that has a score."""
    for block in _dicts(cvss):
        for entry in _dicts(block.get(version)):
            if entry.get('baseScore') is not None:
                return entry['baseScore'], entry.get('baseSeverity') or entry.get('severity')
    return None, None


def _scored(score, severity):
    if score is None:
        return None
    return f"{score} ({severity})" if severity else str(score)


def _vuln(answer, var):
    v3, severity3 = _score(_data(answer, 'cvss'), 'cvssV3')
    v2, severity2 = _score(_data(answer, 'cvss'), 'cvssV2')
    weakness = [item['problemtype'] for item in _dicts(_data(answer, 'problemtype_data')) if item.get('problemtype')]
    fields = _fields((('Title', _text(_data(answer, 'title'))), ('CVE', _text(answer.get('cve'))),
                      ('Description', _text(_data(answer, 'description'))),
                      ('CVSS v3', _scored(v3, severity3)), ('CVSS v2', _scored(v2, severity2)),
                      ('Weakness', weakness[0] if weakness else None),
                      ('IoT', {True: 'Yes', False: 'No'}.get(_data(answer, 'iot'))), *_dates(answer)))
    fields += _links(((_host(item.get('url')), item.get('url')) for item in _dicts(_data(answer, 'references'))), 'References')
    if not fields:
        return None
    section = {'preamble': f"VARIoT vulnerability `{var}`:", 'records': [{'fields': fields}]}
    if v3 is not None and _TONES.get(str(severity3).upper()):
        section['tone'] = _TONES[str(severity3).upper()]
    return {'source': 'VARIoT', 'responses': [section]}


def _exploit(answer, var):
    hashes = (_data(answer, 'exploit_hash') or {}).get('local') if isinstance(_data(answer, 'exploit_hash'), dict) else None
    hashes = hashes if isinstance(hashes, dict) else {}
    tags = sorted({str(item['tag']) for item in _dicts(_data(answer, 'tags')) if item.get('tag')}, key=str.lower)
    fields = _fields((('Title', _text(_data(answer, 'title'))), ('Type', _text(_data(answer, 'type'))),
                      ('Description', _text(_data(answer, 'description'))), ('Tags', ', '.join(tags)), *_dates(answer)))
    for name, key, stixtype in (('MD5', 'md5', 'file:hashes.MD5'), ('SHA1', 'sha-1', 'file:hashes.SHA-1'),
                                ('SHA256', 'sha-256', 'file:hashes.SHA-256')):
        if hashes.get(key):
            fields.append({'name': name, 'value': str(hashes[key]), 'stixtype': stixtype, 'group': 'Exploit File'})
    # The source's name is a link's text, so only its letters, digits and dashes: a dot could make a name a link.
    fields += _links(((re.sub(r'[^A-Za-z0-9 -]', '', str(item.get('db') or '')).strip() or _host(item.get('url')), item.get('url'))
                      for item in _dicts(_data(answer, 'sources'))), 'Sources')
    code = _data(answer, 'exploit')
    if not fields:
        return None
    result = {'source': 'VARIoT', 'responses': [{'preamble': f"VARIoT exploit `{var}`" + (", its code attached:" if code else ':'),
                                                'records': [{'fields': fields}]}]}
    if isinstance(code, str) and code:
        result['uploads'] = [{'filename': f"{var}_exploit_code", 'bytes': code}]
    return result


class _Rows(html.parser.HTMLParser):
    """The cells of each result on VARIoT's search page: the first table row of a div.accordion-item."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self.pages, self._row, self._cell = [], 1, None, None

    def handle_starttag(self, tag, attrs):
        if tag == 'div' and 'accordion-item' in (dict(attrs).get('class') or '').split():
            self._row = []
            self.rows.append(self._row)
        elif tag == 'td' and self._row is not None:
            self._cell = []
        elif tag == 'br' and self._cell is not None:
            self._cell.append(' ')

    def handle_endtag(self, tag):
        if tag == 'td' and self._cell is not None:
            self._row.append(' '.join(''.join(self._cell).split()))
            self._cell = None
        elif tag in ('tr', 'table'):
            self._row = None  # the item's description, after its first row, is not a cell

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)
        pages = re.search(r'Page \d+ of (\d+)', data)
        if pages:
            self.pages = int(pages.group(1))


def _search(text, headers):
    by_cve = bool(_CVE_RE.fullmatch(text))
    query = {'cve': text.upper()} if by_cve else {'free_text': text}
    site = settings.APIURL['variot']['url'].replace('/api/', '/')
    shown = text.upper() if by_cve else _cell(text)
    with requests.get(site + 'vulns/', params=query, headers=headers, timeout=(10, 30)) as response:
        if response.status_code != 200:
            return _failed(response.status_code, f"the search for `{shown}`")
        page = _Rows()
        page.feed(response.text)
    rows = [row for row in page.rows if len(row) >= 4 and row[0]]
    if not rows:
        return {'messages': [{'text': f"VARIoT: nothing found for `{shown}`" + (" as a CVE." if by_cve else " in titles and descriptions.")}]}
    limit = max(1, int(getattr(settings, 'LIMIT', 10)))
    records = []
    for var, cve, title, cvss in (row[:4] for row in rows[:limit]):
        ident = ', '.join(var.split())
        link = _VULN_RE.fullmatch(ident)
        records.append({'fields': [
            {'name': 'VAR ID', 'value': f"[{ident.upper()}]({site}vuln/{ident.upper()}/)" if link else ident,
             **({'stixtype': _MARKDOWN} if link else {})},
            {'name': 'CVE', 'value': ', '.join(cve.split()) or '-'},
            {'name': 'Title', 'value': title or '-'},
            {'name': 'CVSS', 'value': cvss or '-'}]})
    where = 'as a CVE' if by_cve else 'in titles and descriptions'
    more = len(rows) > limit or page.pages > 1
    count = f"the first {len(records)} results" if more else f"{len(records)} result{'s' if len(records) != 1 else ''}"
    section = {'preamble': f"VARIoT search for `{shown}` {where}, {count}:", 'records': records, 'render': 'table'}
    if more:
        url = site + 'vulns/?' + urllib.parse.urlencode(query)
        more = f"[VARIoT]({url})" if _LINK_RE.fullmatch(url) else 'VARIoT'
        section['raw_markdown'] = f"_More results on {more}._"
    return {'source': 'VARIoT', 'responses': [section]}


def _failed(status, what):
    if status == 429:
        return {'messages': [{'text': 'VARIoT: rate-limited (HTTP 429).'}]}
    return {'messages': [{'text': f"VARIoT answered HTTP {status} to {what}."}]}


def _lookup(kind, var, headers):
    with requests.get(f"{settings.APIURL['variot']['url']}{kind}/{var}/", headers=headers, timeout=(10, 30)) as response:
        if response.status_code == 404:
            return {'messages': [{'text': f"VARIoT has no {'vulnerability' if kind == 'vuln' else 'exploit'} `{var}`."}]}
        if response.status_code != 200:
            return _failed(response.status_code, f"`{var}`")
        try:
            answer = response.json()
        except ValueError:
            answer = None
    result = (_vuln if kind == 'vuln' else _exploit)(answer, var) if isinstance(answer, dict) else None
    return result or {'messages': [{'text': f"VARIoT sent no record for `{var}`."}]}


def _request(params):
    """(what to ask, the value) for the words given, or (None, a reply) when there is nothing to ask."""
    words = [str(param) for param in params]
    first = words[0].lower() if words else ''
    if first in ('vuln', 'exploit'):
        pattern, example = (_VULN_RE, 'VAR-202404-0001') if first == 'vuln' else (_EXPLOIT_RE, 'VAR-E-202403-0059')
        if len(words) < 2 or not pattern.fullmatch(words[1]):
            given = f"`{_cell(words[1])}` is not" if len(words) > 1 else 'Give'
            return None, f"{given} a VARIoT {'vulnerability' if first == 'vuln' else 'exploit'} ID, such as `{example}`."
        return first, words[1].upper()
    if words and _EXPLOIT_RE.fullmatch(words[0]):
        return 'exploit', words[0].upper()
    if words and _VULN_RE.fullmatch(words[0]):
        return 'vuln', words[0].upper()
    if first == 'search':
        return ('search', ' '.join(words[1:])) if len(words) > 1 else (None, 'Give `@variot search` something to search for.')
    if len(words) == 1 and cmdutils.classify(words[0])[1] in _NOT_SEARCHED:
        return None, None
    return 'search', ' '.join(words)


@cmdutils.ai_accepts(cmdutils.CVE)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    kind, value = _request(params)
    if kind is None:
        return {'messages': [{'text': value}] if value else []}
    headers = {'Content-Type': settings.CONTENTTYPE, 'User-Agent': 'MatterBot integration for VARIoT v1.0'}
    if settings.APIURL['variot']['key']:
        headers['Authorization'] = settings.APIURL['variot']['key']
    try:
        return _search(value, headers) if kind == 'search' else _lookup(kind, value, headers)
    except Exception:
        log.exception("variot module error")
        return {'messages': [{'text': 'The VARIoT lookup failed; see the bot log for details.'}]}
