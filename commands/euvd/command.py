#!/usr/bin/env python3
"""What the reply shows.

A record for an EUVD or CVE ID, `tone` danger for an exploited or critical one
and warning for a high one, its references as a list; a search as a table of
the 10 most recently updated, at most `MAX_PAGES` pages read, all of them in an
attached CSV.
"""

from commands import cmdutils
import csv
import datetime
import io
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

_SOURCE = 'EUVD'
_MARKDOWN = 'x-mb:markdown'
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
_ID_RE = re.compile(r'(?i)(?:EUVD-)?([0-9]{4})-([0-9]{1,9})')
_QUERYTYPES = ('euvd', 'search')
# The lowest score of each CVSS qualitative rating (FIRST's CVSS v3 and v4 specifications).
_FROM_SCORE = {'low': 0.1, 'medium': 4.0, 'high': 7.0, 'critical': 9.0}
# The most results EUVD sends in one page, whatever `size` asks.
_PAGE = 100
_SHOWN = 10
_DATE = '%b %d, %Y, %I:%M:%S %p'
_HEADERS = {'Accept': 'application/json', 'User-Agent': 'MatterBot integration for ENISA EUVD v1.0'}
_SPECIFY = 'EUVD: you need to specify one of `%s`!' % ('`, `'.join(_QUERYTYPES),)


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _when(text):
    try:
        return datetime.datetime.strptime(str(text), _DATE)
    except ValueError:
        return None


def _number(item):
    match = _ID_RE.fullmatch(str(item.get('id') or ''))
    return (int(match.group(1)), int(match.group(2))) if match else (0, 0)


def _newest(item):
    """Most recently updated first; then the higher EUVD ID, compared as numbers (EUVD-2025-10000 after -9999)."""
    return (_when(item.get('dateUpdated')) or datetime.datetime.min, _number(item))


def _id(item):
    return str(item.get('id') or '')


def _link(item):
    euvd = _id(item)
    if re.fullmatch(r'EUVD-[0-9]{4}-[0-9]+', euvd):
        return {'name': 'EUVD ID', 'value': f"[{euvd}](https://euvd.enisa.europa.eu/vulnerability/{euvd})", 'stixtype': _MARKDOWN}
    return {'name': 'EUVD ID', 'value': euvd or '-'}


def _aliases(item):
    return [alias for alias in str(item.get('aliases') or '').split() if alias]


def _score(item):
    score, version = item.get('baseScore'), item.get('baseScoreVersion')
    if score in (None, ''):
        return None
    return f"{score} (CVSS {version})" if version else str(score)


def _epss(item):
    # EUVD sends the EPSS as a percentage: 100.0 for CVE-2021-44228.
    epss = item.get('epss')
    return f"{epss}%" if isinstance(epss, (int, float)) and not isinstance(epss, bool) else None


def _products(item):
    names = []
    for entry in item.get('enisaIdProduct') or [] if isinstance(item.get('enisaIdProduct'), list) else []:
        product = entry.get('product') if isinstance(entry, dict) and isinstance(entry.get('product'), dict) else {}
        vendor = product.get('vendor') if isinstance(product.get('vendor'), dict) else {}
        # EUVD writes `n/a` for a part it does not know.
        name = ' '.join(str(part) for part in (vendor.get('name'), product.get('name'), entry.get('product_version'))
                        if part and str(part).strip().lower() != 'n/a')
        if name and name not in names:
            names.append(name)
    return names


def _tone(item):
    score = item.get('baseScore')
    if item.get('exploitedSince') or (isinstance(score, (int, float)) and score >= 9):
        return 'danger'
    return 'warning' if isinstance(score, (int, float)) and score >= 7 else None


def _get(url):
    with requests.get(url, headers=_HEADERS, timeout=(10, 30)) as response:
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, None


def _card(item, preamble):
    fields = [_link(item)]
    for name, value in (('Aliases', ', '.join(_aliases(item))), ('CVSS', _score(item)), ('Vector', item.get('baseScoreVector')),
                        ('EPSS', _epss(item)), ('Exploited Since', item.get('exploitedSince')), ('Assigner', item.get('assigner')),
                        ('Products', '; '.join(_products(item))), ('Published', item.get('datePublished')),
                        ('Updated', item.get('dateUpdated')), ('Description', item.get('description'))):
        if value not in (None, ''):
            fields.append({'name': name, 'value': str(value)})
    section = {'preamble': preamble, 'records': [{'fields': fields}]}
    if _tone(item):
        section['tone'] = _tone(item)
    # One reference a line.
    references = [line.strip() for line in str(item.get('references') or '').splitlines() if line.strip()][:10]
    sections = [section]
    if references:
        sections.append({'paragraph': 'References', 'render': 'list', 'records': [{'fields': [
            {'name': 'Link', 'value': f"[{reference}]({reference})", 'stixtype': _MARKDOWN} if _LINK_RE.fullmatch(reference)
            else {'name': 'Link', 'value': reference}]} for reference in references]})
    return sections


def _row(item):
    return {'fields': [_link(item), {'name': 'Aliases', 'value': ', '.join(_aliases(item)) or '-'},
                       {'name': 'CVSS', 'value': _score(item) or '-'}, {'name': 'EPSS', 'value': _epss(item) or '-'},
                       {'name': 'Updated', 'value': str(item.get('dateUpdated') or '-')},
                       {'name': 'Description', 'value': str(item.get('description') or '-')}]}


def _csv(items):
    """Every result read, as CSV; a cell that a spreadsheet would run as a formula starts with a quote."""
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL)
    writer.writerow(('EUVD ID', 'Aliases', 'CVSS', 'EPSS', 'Published', 'Updated', 'Description'))
    for item in items:
        euvd = _id(item)
        link = f'=HYPERLINK("https://euvd.enisa.europa.eu/vulnerability/{euvd}";"{euvd}")' \
            if re.fullmatch(r'EUVD-[0-9]{4}-[0-9]+', euvd) else euvd
        cells = [', '.join(_aliases(item)), _score(item) or '', _epss(item) or '', item.get('datePublished') or '',
                 item.get('dateUpdated') or '', item.get('description') or '']
        writer.writerow([link] + ["'" + str(cell) if str(cell)[:1] in ('=', '+', '-', '@', '\t', '\r') else str(cell) for cell in cells])
    return out.getvalue().encode()


def _search(words, shown):
    """(the results read, how many EUVD has, None), or (None, None, a reply) for a failure."""
    severity = None
    keywords = []
    for word in words:
        if word.lower().startswith('cvss:'):
            severity = word[5:].lower()
        else:
            keywords.append(word)
    if not keywords:
        return None, None, 'EUVD: you need to specify something to look up!'
    if severity is not None and severity not in _FROM_SCORE:
        return None, None, 'EUVD: `cvss:` takes `low`, `medium`, `high` or `critical`.'
    query = {'text': ' '.join(keywords), 'size': _PAGE}
    if severity:
        query['fromScore'] = _FROM_SCORE[severity]
    items, total = [], None
    # Paging starts at 0: the first page is asked without `page`.
    for page in range(max(1, int(settings.MAX_PAGES))):
        url = settings.APIURL['euvd']['url'] + 'search?' + urllib.parse.urlencode(dict(query, **({'page': page} if page else {})),
                                                                                  quote_via=urllib.parse.quote)
        status, answer = _get(url)
        if status != 200:
            return None, None, f"EUVD answered HTTP {status} to the search for {shown}."
        if not isinstance(answer, dict) or not isinstance(answer.get('items'), list):
            return None, None, f"EUVD sent no list of results for the search for {shown}."
        total = answer.get('total') if isinstance(answer.get('total'), int) else total
        found = [item for item in answer['items'] if isinstance(item, dict)]
        items += found
        if len(found) < _PAGE or (total is not None and len(items) >= total):
            break
    return items, max(total or 0, len(items)), None


def _by_id(value):
    match = _ID_RE.fullmatch(value)
    if not match:
        return _reply(f"EUVD: `{_cell(value)}` is not an EUVD ID, such as `EUVD-2021-34768`.")
    euvd = f"EUVD-{match.group(1)}-{int(match.group(2))}"
    shown = f"`{_cell(euvd)}`"
    status, answer = _get(settings.APIURL['euvd']['url'] + 'enisaid?' + urllib.parse.urlencode({'id': euvd}))
    if status == 404:
        return _reply(f"EUVD has no record of {shown}.")
    if status != 200:
        return _reply(f"EUVD answered HTTP {status} to the lookup of {shown}.")
    if not isinstance(answer, dict) or not answer.get('id'):
        return _reply(f"EUVD sent no record for {shown}.")
    return {'source': _SOURCE, 'responses': _card(answer, f"EUVD record {shown}:")}


@cmdutils.ai_accepts(cmdutils.CVE)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    words = [str(param) for param in params if str(param).strip()]
    if not words:
        return _reply(_SPECIFY)
    querytype = words[0].lower()
    cve = None
    if querytype not in _QUERYTYPES and len(words) == 1:
        value, itype = cmdutils.classify(words[0])
        if itype == cmdutils.CVE:
            # A bare CVE ID: what the AI analyst sends, and a shortcut for people.
            cve, querytype, words = value.upper(), 'search', ['search', value.upper()]
    if querytype not in _QUERYTYPES:
        return _reply(_SPECIFY)
    if len(words) < 2:
        return _reply('EUVD: you need to specify something to look up!')
    try:
        if querytype == 'euvd':
            return _by_id(words[1].strip())
        shown = f"`{_cell(' '.join(words[1:]))}`"
        items, total, failed = _search(words[1:], shown)
        if failed:
            return _reply(failed)
        if cve:
            # The search is a text search: keep the records that have the CVE ID as an alias.
            items = [item for item in items if cve in (alias.upper() for alias in _aliases(item))]
            if not items:
                return _reply(f"EUVD has no record of `{_cell(cve)}`.")
            return {'source': _SOURCE, 'responses': [section for item in sorted(items, key=_newest, reverse=True)
                                                     for section in _card(item, f"EUVD record for `{_cell(cve)}`:")]}
        if not items:
            return _reply(f"EUVD found nothing for {shown}.")
        items.sort(key=_newest, reverse=True)
        notes = []
        if total > len(items):
            notes.append(f"_EUVD has {total}; the first {len(items)} were read. Narrow the search to see the rest._")
        section = {'preamble': f"EUVD results for {shown}: {total} found.", 'render': 'table',
                   'records': [_row(item) for item in items[:_SHOWN]]}
        result = {'source': _SOURCE, 'responses': [section]}
        if len(items) > _SHOWN:
            notes.insert(0, f"_The {_SHOWN} most recently updated are shown; all {len(items)} read are in the attached CSV._")
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            result['uploads'] = [{'filename': f"euvd-search-{stamp}.csv", 'bytes': _csv(items)}]
        if notes:
            section['raw_markdown'] = '\n'.join(notes)
        return result
    except Exception:
        log.exception("euvd module error")
        return _reply('The EUVD lookup failed; see the bot log for details.')
