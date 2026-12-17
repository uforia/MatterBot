#!/usr/bin/env python3
"""What the reply shows.

A CVE as a field/value record (each CVSS version with its rating and vector,
EPSS and percentile from FIRST, the CISA KEV listing, SSVC, weaknesses,
products), its ID a link built only from a CVE ID, `tone` danger for a KEV
listing or a score from 9 and warning from 7; OpenCVE's record as an upload; a
search as a table of the 10 updated most recently, each looked up for its
scores and FIRST asked once for all of them, pages asked by number on the
configured address, at most `MAX_RESULTS` CVEs read into an attached CSV.
"""

from commands import cmdutils
import csv
import datetime
import io
import json
import math
import re
import requests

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

MAX_ROWS = 10      # CVEs in a search's table, each looked up for its scores
MAX_RESULTS = 100  # CVEs read for a search's CSV file
MAX_VALUES = 25    # products and weaknesses in a card
DESCRIPTION = 200  # characters of a description in a table
_MARKDOWN = 'x-mb:markdown'
_SOURCE = 'OpenCVE'
_USER_AGENT = 'MatterBot integration for OpenCVE v1.0'
_FIRST = 'https://api.first.org/data/v1/epss'
_CVE_RE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}')
_SITE_RE = re.compile(r'https?://[^\s()<>\[\]`|"]+')
_SEVERITIES = ('low', 'medium', 'high', 'critical')
_CVSS = (('cvssV4_0', '4.0'), ('cvssV3_1', '3.1'), ('cvssV3_0', '3.0'), ('cvssV2_0', '2.0'))
_SSVC = (('Exploitation', 'SSVC Exploitation'), ('Automatable', 'SSVC Automatable'),
         ('Technical Impact', 'SSVC Technical Impact'))
_KEV_CELL = {True: 'yes', False: 'no', None: '-'}
_SPECIFY = ('OpenCVE: give a CVE ID (`cve CVE-2021-44228`), or a text to search for (`search log4j`), '
            'with `cvss:<low|medium|high|critical>` to keep one CVSS v3.1 severity.')


class _Refused(Exception):
    """OpenCVE did not answer: the text says why, for the reply."""


def _cell(value):
    """A value from the API or the user, safe in a code span in the module's own text: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _is_set(value):
    """A setting that holds a value: not empty, and not the placeholder from defaults.py."""
    return bool(value) and '<' not in str(value)


def _credentials(opencve):
    """(headers, auth) for a request to OpenCVE, and the names of the settings still to set.

    An organization API token goes in `Authorization: Bearer`. Without one, the user
    name and password go in basic authentication, for an instance from before tokens.
    """
    if _is_set(opencve.get('token')):
        return {'Authorization': 'Bearer %s' % opencve['token']}, None, []
    missing = [name for name in ('username', 'password') if not _is_set(opencve.get(name))]
    if not missing:
        return {}, (opencve['username'], opencve['password']), []
    if len(missing) == 2:
        missing = ['token']
    return {}, None, missing


def _base():
    return str(settings.APIURL['opencve']['url']).rstrip('/')


def _link(cve_id):
    """The CVE's page on the instance, for an ID that is a CVE ID: the API's address without `/api`."""
    site = re.sub(r'/api$', '', _base())
    if _CVE_RE.fullmatch(cve_id) and _SITE_RE.fullmatch(site):
        return {'name': 'CVE', 'value': f'[{cve_id}]({site}/cve/{cve_id})', 'stixtype': _MARKDOWN}
    return {'name': 'CVE', 'value': cve_id or '-'}


def _said(body):
    """The error message in an answer: `detail` in API v1, `error.message` in v2."""
    if not isinstance(body, dict):
        return ''
    said = body.get('detail')
    if not isinstance(said, str) and isinstance(body.get('error'), dict):
        said = body['error'].get('message')
    return said if isinstance(said, str) else ''


def _get(path, what, params=None, missing=False):
    """OpenCVE's answer to a GET of `path`, a JSON object; None for a 404 when `missing`; else _Refused."""
    headers, auth, _ = _credentials(settings.APIURL['opencve'])
    with requests.get(_base() + path, headers={'Accept': 'application/json', 'User-Agent': _USER_AGENT, **headers},
                      auth=auth, params=params, timeout=(10, 30), allow_redirects=False) as response:
        status = response.status_code
        try:
            body = response.json()
        except ValueError:
            body = None
    said = _cell(_said(body))[:200]
    told = f': `{said}`' if said else '.'
    if status == 404 and missing:
        return None
    if status in (401, 403):
        raise _Refused(f'OpenCVE refused the credentials (HTTP {status}){told}')
    if status == 429:
        raise _Refused('OpenCVE is rate-limiting these credentials (HTTP 429). Try again later.')
    if status != 200:
        raise _Refused(f'OpenCVE did not answer {what} (HTTP {status}){told}')
    if not isinstance(body, dict):
        raise _Refused(f'OpenCVE answered {what} with something that is not a JSON object (HTTP 200).')
    return body


def _number(value):
    """A number from the answer, which may send it as text; None for anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        number = float(value)
    except ValueError:
        return None
    return number if math.isfinite(number) else None


def _percent(fraction):
    return f'{fraction * 100:.2f}%' if fraction is not None else None


def _data(detail, key):
    """The `data` of one of the record's metrics, or None."""
    metrics = detail.get('metrics')
    block = metrics.get(key) if isinstance(metrics, dict) else None
    return block.get('data') if isinstance(block, dict) else None


def _scores(detail):
    """(version, score, vector) of each CVSS version the record scores, newest version first."""
    found = []
    for key, version in _CVSS:
        data = _data(detail, key)
        score = _number(data.get('score')) if isinstance(data, dict) else None
        if score is not None and 0 <= score <= 10:
            vector = data.get('vector')
            found.append((version, score, vector if isinstance(vector, str) else None))
    return found


_BANDS_V2 = ((7.0, 'high'), (4.0, 'medium'), (0.0, 'low'))
_BANDS = ((9.0, 'critical'), (7.0, 'high'), (4.0, 'medium'), (0.1, 'low'), (0.0, 'none'))


def _severity(score, version):
    """The rating of a score: CVSS 2.0 has three, later versions five."""
    return next(name for floor, name in (_BANDS_V2 if version == '2.0' else _BANDS) if score >= floor)


def _listed(detail):
    """True when CISA's KEV catalog lists the CVE, False when OpenCVE says it does not, None when OpenCVE does not say."""
    metrics = detail.get('metrics')
    if not isinstance(metrics, dict) or 'kev' not in metrics:
        return None
    data = _data(detail, 'kev')
    return isinstance(data, dict) and bool(data)


def _kev(detail):
    """The card's CISA KEV field: `yes, added <date>, due <date>`, `no`, or None."""
    listed = _listed(detail)
    if not listed:
        return None if listed is None else 'no'
    data = _data(detail, 'kev')
    dates = [f'{label} {str(data.get(key))[:10]}' for key, label in (('dateAdded', 'added'), ('dueDate', 'due'))
             if isinstance(data.get(key), str) and data.get(key)]
    return ', '.join(['yes'] + dates)


def _tone(detail):
    scores = _scores(detail)
    score = scores[0][1] if scores else None
    if _listed(detail) or (score is not None and score >= 9):
        return 'danger'
    return 'warning' if score is not None and score >= 7 else None


def _epss(detail, first, cve_id):
    """(score, percentile) as fractions: FIRST's, else the score in OpenCVE's record without a percentile."""
    if cve_id in first:
        return first[cve_id]
    data = _data(detail, 'epss')
    score = _number(data.get('score')) if isinstance(data, dict) else None
    return (score, None) if score is not None and 0 <= score <= 1 else (None, None)


def _first(cve_ids):
    """FIRST's EPSS score and percentile of each CVE ID, in one request, without OpenCVE's credentials.

    FIRST failing costs only the percentile: the score is also in OpenCVE's record.
    """
    if not cve_ids:
        return {}
    try:
        # The IDs are CVE IDs, so they need no quoting; FIRST takes several separated by commas.
        with requests.get(_FIRST + '?cve=' + ','.join(cve_ids), headers={'Accept': 'application/json', 'User-Agent': _USER_AGENT},
                          timeout=(10, 30), allow_redirects=False) as response:
            status, body = response.status_code, response.json()
    except (requests.RequestException, ValueError):
        return {}
    items = body.get('data') if status == 200 and isinstance(body, dict) else None
    found = {}
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get('cve'), str):
            continue
        score, percentile = _number(item.get('epss')), _number(item.get('percentile'))
        if item['cve'].upper() in cve_ids and score is not None and 0 <= score <= 1:
            found[item['cve'].upper()] = (score, percentile if percentile is not None and 0 <= percentile <= 1 else None)
    return found


def _joined(values):
    shown = ', '.join(values[:MAX_VALUES])
    return shown + (f' (+{len(values) - MAX_VALUES} more)' if len(values) > MAX_VALUES else '')


def _products(detail):
    """`vendor product` for each product the record lists, and each vendor listed with none of its products."""
    entries = [entry for entry in detail.get('vendors') or [] if isinstance(entry, str)] \
        if isinstance(detail.get('vendors'), list) else []
    pairs = [entry.partition('$PRODUCT$') for entry in entries]
    with_products = {vendor for vendor, separator, _ in pairs if separator}
    names = []
    for vendor, separator, product in pairs:
        name = f'{vendor} {product}' if separator else vendor
        if (separator or vendor not in with_products) and name not in names:
            names.append(name)
    return names


def _card(cve_id, detail, first):
    fields = [_link(cve_id)]

    def add(name, value):
        if value not in (None, ''):
            fields.append({'name': name, 'value': str(value)})

    add('Title', detail.get('title') if isinstance(detail.get('title'), str) else None)
    for version, score, vector in _scores(detail):
        add(f'CVSS {version}', f'{score:.1f} {_severity(score, version)}')
        add(f'CVSS {version} Vector', vector)
    score, percentile = _epss(detail, first, cve_id)
    add('EPSS', _percent(score))
    add('EPSS Percentile', _percent(percentile))
    add('CISA KEV', _kev(detail))
    ssvc = _data(detail, 'ssvc')
    options = ssvc.get('options') if isinstance(ssvc, dict) and isinstance(ssvc.get('options'), dict) else {}
    for option, name in _SSVC:
        add(name, options.get(option) if isinstance(options.get(option), str) else None)
    redhat = _data(detail, 'threat_severity')
    add('Red Hat Severity', redhat if isinstance(redhat, str) else None)
    weaknesses = detail.get('weaknesses')
    add('Weaknesses', _joined([str(w) for w in weaknesses if isinstance(w, str)]) if isinstance(weaknesses, list) else None)
    add('Products', _joined(_products(detail)))
    add('Created', detail.get('created_at'))
    add('Updated', detail.get('updated_at'))
    add('Description', detail.get('description') if isinstance(detail.get('description'), str) else None)
    response = {'preamble': f'OpenCVE on {cve_id}:', 'records': [{'fields': fields}],
                'raw_markdown': "_The JSON file has OpenCVE's record._"}
    if _tone(detail):
        response['tone'] = _tone(detail)
    return response


def _stamp():
    return datetime.datetime.now().strftime('%Y%m%dT%H%M%S')


def _lookup(cve_id):
    detail = _get(f'/cve/{cve_id}', f'the lookup of {cve_id}', missing=True)
    if detail is None:
        return {'messages': [{'text': f'OpenCVE does not know {cve_id}.'}]}
    return {'source': _SOURCE, 'responses': [_card(cve_id, detail, _first([cve_id]))],
            'uploads': [{'filename': f'opencve-{cve_id}-{_stamp()}.json', 'bytes': json.dumps(detail, indent=2).encode()}]}


def _results(page):
    results = page.get('results')
    return [item for item in results if isinstance(item, dict)] if isinstance(results, list) else None


def _read(params):
    """The search's CVEs, a page at a time up to MAX_RESULTS, the count OpenCVE gives, and a note on a page that failed.

    Each page is asked by its number on the configured address: a `next` link
    only says whether there is one, so the credentials never go where an answer points.
    """
    page = _get('/cve', 'the search', {**params, 'page': 1})
    results = _results(page)
    if results is None:
        raise _Refused('OpenCVE did not answer the search with a list of CVEs.')
    count = page.get('count')
    count = count if isinstance(count, int) and not isinstance(count, bool) and count >= len(results) else len(results)
    number, note = 1, None
    while page.get('next') and len(results) < min(count, MAX_RESULTS):
        number += 1
        try:
            page = _get('/cve', 'the search', {**params, 'page': number}, missing=True)
        except _Refused as refused:
            note = f'_Page {number} was not read: {refused}_'
            break
        more = _results(page) if page is not None else None
        if not more:
            break
        results.extend(more)
    return results[:MAX_RESULTS], count, note


def _row(item, details, first):
    cve_id = item.get('cve_id') if isinstance(item.get('cve_id'), str) else ''
    detail = details.get(cve_id)
    scores = _scores(detail) if detail is not None else []
    score, percentile = _epss(detail, first, cve_id) if detail is not None else first.get(cve_id, (None, None))
    description = _cell(item.get('description') or '-') if isinstance(item.get('description'), str) else '-'
    if len(description) > DESCRIPTION:
        description = description[:DESCRIPTION].rstrip() + '…'
    cvss = f'{scores[0][1]:.1f} {_severity(scores[0][1], scores[0][0])} ({scores[0][0]})' if scores else '-'
    return {'fields': [_link(cve_id), {'name': 'CVSS', 'value': cvss},
                       {'name': 'EPSS', 'value': _percent(score) or '-'},
                       {'name': 'Percentile', 'value': _percent(percentile) or '-'},
                       {'name': 'KEV', 'value': _KEV_CELL[_listed(detail) if detail is not None else None]},
                       {'name': 'Updated', 'value': str(item.get('updated_at') or '-')},
                       {'name': 'Description', 'value': description}]}


def _inert(value):
    """A cell of the API's text, which a spreadsheet must not run as a formula: one that would starts with a quote."""
    text = str(value) if value is not None else ''
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def _csv(results):
    """Every CVE read, as CSV, the CVE ID a link to its page when it is a CVE ID."""
    site = re.sub(r'/api$', '', _base())
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL)
    writer.writerow(('CVE ID', 'Created', 'Updated', 'Description'))
    for item in results:
        cve_id = item.get('cve_id')
        if isinstance(cve_id, str) and _CVE_RE.fullmatch(cve_id) and _SITE_RE.fullmatch(site):
            link = f'=HYPERLINK("{site}/cve/{cve_id}";"{cve_id}")'
        else:
            link = _inert(cve_id)
        writer.writerow([link] + [_inert(item.get(key)) for key in ('created_at', 'updated_at', 'description')])
    return out.getvalue()


def _search(text, cvss):
    params = {'search': text} if text else {}
    if cvss:
        params['cvss'] = cvss
    results, count, note = _read(params)
    asked = (f' for `{_cell(text)[:100]}`' if text else '') + (f' with a {cvss} CVSS v3.1 score' if cvss else '')
    if not results:
        return {'messages': [{'text': f'OpenCVE finds no CVE{asked}.' + (f'\n\n{note}' if note else '')}]}
    rows = results[:MAX_ROWS]
    cve_ids = [item['cve_id'] for item in rows if isinstance(item.get('cve_id'), str) and _CVE_RE.fullmatch(item['cve_id'])]
    details = {}
    for cve_id in cve_ids:
        try:
            details[cve_id] = _get(f'/cve/{cve_id}', f'the lookup of {cve_id}', missing=True)
        except _Refused:
            details[cve_id] = None
    details = {cve_id: detail for cve_id, detail in details.items() if detail is not None}
    first = _first(cve_ids)
    shown = f', the {len(rows)} updated most recently' if count > len(rows) else ''
    notes = [note] if note else []
    if len(details) < len(rows):
        notes.append(f'_The scores of {len(rows) - len(details)} of these CVEs were not read._')
    answer = {'source': _SOURCE, 'responses': []}
    if len(results) > len(rows):
        read = f'all {count}' if len(results) == count else f'the {len(results)} updated most recently'
        notes.append(f'_The CSV file has {read}._')
        answer['uploads'] = [{'filename': f'opencve-search-{_stamp()}.csv', 'bytes': _csv(results).encode()}]
    response = {'preamble': f"OpenCVE finds {count} CVE{'s' if count != 1 else ''}{asked}{shown}:", 'render': 'table',
                'records': [_row(item, details, first) for item in rows]}
    if notes:
        response['raw_markdown'] = '\n\n'.join(notes)
    answer['responses'].append(response)
    return answer


def _cve_id(words):
    """The CVE ID asked for, `CVE-` added when it was left out, or None."""
    if len(words) != 1:
        return None
    cve_id = words[0].upper()
    cve_id = cve_id if cve_id.startswith('CVE-') else 'CVE-' + cve_id
    return cve_id if _CVE_RE.fullmatch(cve_id) else None


@cmdutils.ai_accepts(cmdutils.CVE)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # The placeholders from defaults.py are not an instance or an account: the
    # request went to the host `<your-OpenCVE-instance>`.
    _, _, unset = _credentials(settings.APIURL['opencve'])
    if not _is_set(settings.APIURL['opencve'].get('url')):
        unset.insert(0, 'url')
    if unset:
        return {'messages': [{'text': 'OpenCVE is not configured. Set `%s` in `settings.py`.' % '`, `'.join(unset)}]}
    words = [str(param).strip() for param in params if str(param).strip()]
    if not words:
        return {'messages': [{'text': _SPECIFY}]}
    querytype = words[0].lower()
    if querytype not in ('cve', 'search') and len(words) == 1 and cmdutils.classify(words[0])[1] == cmdutils.CVE:
        # A bare CVE ID, with no query type: what the AI analyst sends, and a shortcut for people.
        querytype, words = 'cve', ['cve', words[0]]
    if querytype not in ('cve', 'search'):
        return {'messages': [{'text': _SPECIFY}]}
    try:
        if querytype == 'cve':
            if len(words) == 1:
                return {'messages': [{'text': _SPECIFY}]}
            cve_id = _cve_id(words[1:])
            if cve_id is None:
                return {'messages': [{'text': f"OpenCVE: `{_cell(' '.join(words[1:]))[:100]}` is not a CVE ID."}]}
            return _lookup(cve_id)
        severities = [word.split(':', 1)[1].lower() for word in words[1:] if word.lower().startswith('cvss:')]
        text = ' '.join(word for word in words[1:] if not word.lower().startswith('cvss:'))
        if len(severities) > 1 or (severities and severities[0] not in _SEVERITIES):
            return {'messages': [{'text': 'OpenCVE: `cvss:` takes one of `low`, `medium`, `high` and `critical`: '
                                          'OpenCVE filters on one CVSS v3.1 severity.'}]}
        if not text and not severities:
            return {'messages': [{'text': _SPECIFY}]}
        return _search(text, severities[0] if severities else None)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception('opencve module error')
        return {'messages': [{'text': 'The OpenCVE lookup failed; see the bot log for details.'}]}
