#!/usr/bin/env python3
"""What the reply shows.

A search as a table of samples, read a page at a time up to `limit`, the
samples read as an upload; a sample's overview report as a field/value record
(score, family, tags, ATT&CK, hashes typed), `tone` danger from score 8 and
warning from 6, its malware configuration with each C2 a typed field, its
network indicators typed and its signatures as a table; the report and the
sample file as uploads.
"""

from commands import cmdutils
import datetime
import ipaddress
import json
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

MAX_ROWS = 10
MAX_VALUES = 25
MAX_CONFIGS = 5
_SAMPLE_ID_RE = re.compile(r'[0-9]{6}-[A-Za-z0-9]{10}')
_TTP_RE = re.compile(r'T\d{4}(\.\d{3})?')
_WALLET_RES = (re.compile(r'0x[a-fA-F0-9]{40}'), re.compile(r'[13][a-km-zA-HJ-NP-Z1-9]{25,34}'),
               re.compile(r'X[1-9A-HJ-NP-Za-km-z]{33}'), re.compile(r'4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}'))
_SEARCH_TYPES = {cmdutils.IP: 'ip', cmdutils.IPV6: 'ip', cmdutils.DOMAIN: 'domain', cmdutils.URL: 'url',
                 cmdutils.MD5: 'md5', cmdutils.SHA1: 'sha1', cmdutils.SHA256: 'sha256'}
_HASHES = (('MD5', 'md5', 'file:hashes.MD5'), ('SHA1', 'sha1', 'file:hashes.SHA-1'),
           ('SHA256', 'sha256', 'file:hashes.SHA-256'), ('SHA512', 'sha512', 'file:hashes.SHA-512'))
_USER_AGENT = 'Tria.ge Python MatterBot v0.1'


class _Refused(Exception):
    """Tria.ge answered, but not with what was asked for. The text is for the channel."""


def _cell(value):
    """A value from the API as one line of text: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _key():
    key = settings.APIURL['triage'].get('key')
    return None if not key or str(key).startswith('<') else str(key)


def _base():
    return str(settings.APIURL['triage']['url']).rstrip('/')


def _headers():
    return {'User-Agent': _USER_AGENT, 'Authorization': 'Bearer %s' % (_key(),)}


def _get(url, what, params=None, missing=False):
    """The answer to one request: its JSON object, or None for a 404 when `missing` allows it. _Refused otherwise."""
    with requests.get(url, params=params, headers=_headers(), timeout=(10, 30), allow_redirects=False) as response:
        if missing and response.status_code == 404:
            return None
        try:
            answer = response.json()
        except ValueError:
            answer = None
        if response.status_code != 200:
            said = (answer.get('message') or answer.get('error')) if isinstance(answer, dict) else None
            said = f': `{_cell(said)[:200]}`' if isinstance(said, str) and _cell(said) else '.'
            raise _Refused(f'Tria.ge did not answer {what} (HTTP {response.status_code}){said}')
        if not isinstance(answer, dict):
            raise _Refused(f'Tria.ge answered {what} with something that is not a JSON object (HTTP 200).')
        if isinstance(answer.get('error'), str) and 'data' not in answer and 'sample' not in answer:
            said = _cell(answer.get('message') or answer['error'])[:200]
            raise _Refused(f'Tria.ge did not answer {what}' + (f': `{said}`' if said else '.'))
        return answer


def _dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _strings(value):
    if not isinstance(value, list):
        value = [value] if isinstance(value, str) else []
    return [item for item in (_cell(v) for v in value if isinstance(v, (str, int)) and not isinstance(v, bool)) if item]


def _joined(values, limit=MAX_VALUES):
    shown = ', '.join(values[:limit])
    return shown + (f' …(+{len(values) - limit} more)' if len(values) > limit else '')


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': value}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _table(rows):
    """Rows of fields as table records: every row gets every column, '-' where it has no value."""
    columns = []
    for row in rows:
        columns.extend(field['name'] for field in row if field['name'] not in columns)
    records = []
    for row in rows:
        named = {field['name']: field for field in row}
        records.append({'fields': [named.get(name, {'name': name, 'value': '-'}) for name in columns]})
    return records


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _score(score):
    """The score as Tria.ge's scale reads it, 1 to 10."""
    if score is None or not 1 <= score <= 10:
        return None
    for floor, text in ((10, 'known bad'), (8, 'likely malicious'), (6, 'shows suspicious behaviour'),
                        (2, 'likely benign'), (1, 'no (potentially) malicious behaviour was detected')):
        if score >= floor:
            return f'{score}/10, {text}'


def _tone(scores):
    worst = max((score for score in scores if score is not None), default=None)
    if worst is None:
        return None
    return 'danger' if worst >= 8 else 'warning' if worst >= 6 else None


def _typed(name, value):
    """A network value as its type, so it is defanged: a URL, an address with or without a port, or a host name."""
    if re.match(r'(?i)[a-z][a-z0-9+.-]*://', value):
        return _field(name, value, 'url')
    bracketed = re.fullmatch(r'\[([^\]]+)\](?::\d+)?', value)  # [2001:db8::1]:443
    if bracketed:
        target = bracketed.group(1)
    elif value.count(':') == 1:
        target = value.rsplit(':', 1)[0]
    else:
        target = value
    try:
        address = ipaddress.ip_address(target)
        return _field(name, value, 'ipv6-addr' if address.version == 6 else 'ipv4-addr')
    except ValueError:
        pass
    return _field(name, value, 'domain-name' if '.' in target else None)


def _parse(params):
    """(query, filters): the words after `query:` and after `filter:`, or every word as the query."""
    query, filters, current = [], [], None
    for word in ' '.join(params).split():
        if word.lower().startswith('query:'):
            current, word = query, word[6:]
        elif word.lower().startswith('filter:'):
            current, word = filters, word[7:]
        elif current is None:
            current = query
        if word:
            current.append(word)
    return ' '.join(query), ' '.join(filters)


def _querytype(query):
    """(the value, what Tria.ge searches it as: 'sample' for a sample ID), or (value, None)."""
    query = re.sub(r'[`\'"]', '', query).strip()
    if _SAMPLE_ID_RE.fullmatch(query):
        return query.lower(), 'sample'
    if any(pattern.fullmatch(query) for pattern in _WALLET_RES):
        return query, 'wallet'
    if len(query) == 128 and re.fullmatch(r'[A-Fa-f0-9]+', query):
        return query.lower(), 'sha512'
    value, kind = cmdutils.classify(query)
    if kind == cmdutils.URL:
        # As before: Tria.ge's url: operator is given the address without its scheme.
        return re.sub(r'(?i)^https?://', '', value), 'url'
    return value, _SEARCH_TYPES.get(kind)


def _upload(kind, answer):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': f'triage-{kind}-{stamp}.json', 'bytes': json.dumps(answer, indent=4).encode()}


def _sample_row(sample):
    fields = [_field('ID', _cell(sample.get('id') or '-'))]
    if sample.get('kind'):
        fields.append(_field('Kind', _cell(sample['kind'])))
    if isinstance(sample.get('url'), str) and _cell(sample['url']):
        fields.append(_typed('Target', _cell(sample['url'])))
    elif sample.get('filename'):
        fields.append(_field('Target', _cell(sample['filename'])))
    for name, key in (('Status', 'status'), ('Submitted', 'submitted'), ('Completed', 'completed')):
        if sample.get(key):
            fields.append(_field(name, _cell(sample[key])))
    if _strings(sample.get('tags')):
        fields.append(_field('Tags', _joined(_strings(sample['tags']), MAX_ROWS)))
    if _score(_number(sample.get('score'))):
        fields.append(_field('Score', _score(sample['score'])))
    return fields


def _search(search, kind):
    """Samples that match a search, read a page of `apilimit` at a time up to `limit`."""
    page_size = max(1, min(int(settings.APIURL['triage']['apilimit']), 200))
    ceiling = max(1, int(settings.APIURL['triage']['limit']))
    found, seen, notes, offset, pages, more = [], set(), [], None, 0, False
    while True:
        params = {'query': search, 'limit': page_size}
        if offset:
            params['offset'] = offset
        try:
            answer = _get(_base() + '/search', 'the search', params=params)
        except _Refused as refused:
            if not pages:
                raise
            notes.append(f'_Page {pages + 1} was not read: {refused}_')
            more = True
            break
        pages += 1
        data = _dicts(answer.get('data'))
        for sample in data:
            if str(sample.get('id')) not in seen:
                seen.add(str(sample.get('id')))
                found.append(sample)
        following = answer.get('next')
        if not data or not following or not isinstance(following, (str, int)) or following == offset:
            break
        if len(found) >= ceiling:
            more = True
            break
        offset = following
    if not found:
        return {'messages': [{'text': f'Tria.ge finds no sample for `{_cell(search)}`.'}]}
    rows = _table([_sample_row(sample) for sample in found[:MAX_ROWS]])
    counted = f'{len(found)} or more' if more else str(len(found))
    first = f', the first {len(rows)}:' if len(found) > len(rows) else ':'
    section = {'preamble': f'Tria.ge finds {counted} sample(s) for `{_cell(search)}`{first}',
               'records': rows, 'render': 'table',
               'tone': _tone(_number(sample.get('score')) for sample in found[:MAX_ROWS])}
    result = {'source': 'Tria.ge', 'responses': [section]}
    if len(found) > len(rows):
        notes.append('_The JSON file has every sample read._')
        result['uploads'] = [_upload(kind or 'search', found)]
    if notes:
        section['raw_markdown'] = '\n'.join(notes)
    return result


def _iocs(overview):
    """The domains, addresses and URLs of the sample and of each of its targets, each once."""
    found = {'domains': [], 'ips': [], 'urls': []}
    for source in _dicts([overview.get('sample')] + (overview.get('targets') if isinstance(overview.get('targets'), list) else [])):
        iocs = source.get('iocs') if isinstance(source.get('iocs'), dict) else {}
        for key, values in found.items():
            values.extend(value for value in _strings(iocs.get(key)) if value not in values)
    return found


def _config_sections(overview):
    """What Tria.ge extracted from the malware: its configuration, a dropper's URLs, a ransom note's contacts."""
    sections = []
    for extract in _dicts(overview.get('extracted'))[:MAX_CONFIGS]:
        for kind, label in (('config', 'Configuration'), ('dropper', 'Dropper'), ('ransom_note', 'Ransom note')):
            part = extract.get(kind)
            if not isinstance(part, dict):
                continue
            fields = []
            for name, key in (('Family', 'family'), ('Botnet', 'botnet'), ('Campaign', 'campaign'), ('Version', 'version')):
                if _strings(part.get(key)):
                    fields.append(_field(name, _strings(part[key])[0]))
            for name, key in (('C2', 'c2'), ('DNS', 'dns'), ('URL', 'urls'), ('Decoy', 'decoy')):
                values = _strings(part.get(key)) + [_cell(url['url']) for url in _dicts(part.get(key))
                                                    if isinstance(url.get('url'), str) and _cell(url['url'])]
                fields.extend(_typed(name, value) for value in values[:MAX_VALUES])
                if len(values) > MAX_VALUES:
                    fields.append(_field(f'{name}s', f'and {len(values) - MAX_VALUES} more'))
            for name, key in (('Mutex', 'mutex'), ('Wallet', 'wallet'), ('Wallets', 'wallets'), ('Email', 'emails'),
                              ('Contact', 'contact')):
                if _strings(part.get(key)):
                    fields.append(_field(name, _joined(_strings(part[key]))))
            if fields:
                # The family is a field: a heading is Markdown, and no text from the API goes in one.
                sections.append({'paragraph': label, 'records': [{'fields': fields}], 'render': 'kv', 'tone': 'danger'})
    return sections


def _sample_fields(overview, sample, analysis, score):
    fields = []
    target = _cell(sample.get('target') or '')
    if target:
        fields.append(_typed('Target', target) if re.match(r'(?i)https?://', target) else _field('Target', target))
    if _score(score):
        fields.append(_field('Score', _score(score)))
    for name, key in (('Family', 'family'), ('Tags', 'tags')):
        if _strings(analysis.get(key)):
            fields.append(_field(name, _joined(_strings(analysis[key]))))
    ttps = sorted({ttp for signature in _dicts(overview.get('signatures')) for ttp in _strings(signature.get('ttp'))
                   if _TTP_RE.fullmatch(ttp)})
    if ttps:
        fields.append(_field('ATT&CK', _joined(ttps, 50)))
    if sample.get('filetype'):
        fields.append(_field('File Type', _cell(sample['filetype'])))
    if _number(sample.get('size')):
        fields.append(_field('Size', f"{sample['size']:,} bytes"))
    for name, key, stixtype in _HASHES:
        if isinstance(sample.get(key), str) and re.fullmatch(r'[A-Fa-f0-9]+', sample[key]):
            fields.append(_field(name, sample[key].lower(), stixtype))
    if sample.get('ssdeep'):
        fields.append(_field('SSDeep', _cell(sample['ssdeep'])))
    for name, key in (('Submitted', 'submitted'), ('Completed', 'completed')):
        if sample.get(key):
            fields.append(_field(name, _cell(sample[key])))
    return fields


def _lookup_sample(sample_id):
    # Hatching's own Go and Python clients ask /v1/ for the overview report, and /v0/ for everything else.
    overview_base = re.sub(r'/v0$', '/v1', _base())
    overview = _get(f'{overview_base}/samples/{sample_id}/overview.json', 'the sample lookup', missing=True)
    if overview is None:
        return {'messages': [{'text': f'Tria.ge does not know the sample `{_cell(sample_id)}`.'}]}
    sample = overview.get('sample') if isinstance(overview.get('sample'), dict) else {}
    analysis = overview.get('analysis') if isinstance(overview.get('analysis'), dict) else {}
    score = _number(analysis.get('score')) if _number(analysis.get('score')) is not None else _number(sample.get('score'))
    fields = _sample_fields(overview, sample, analysis, score)
    responses = [{'preamble': f'Tria.ge sample `{_cell(sample_id)}`:', 'records': [{'fields': fields}] if fields else [],
                  'render': 'kv', 'tone': _tone([score])}]
    responses.extend(_config_sections(overview))
    iocs, network = _iocs(overview), []
    for name, key in (('Domain', 'domains'), ('IP', 'ips'), ('URL', 'urls')):
        network.extend(_typed(name, value) for value in iocs[key][:MAX_VALUES])
        if len(iocs[key]) > MAX_VALUES:
            network.append(_field(f'{name}s', f'and {len(iocs[key]) - MAX_VALUES} more'))
    if network:
        responses.append({'paragraph': 'Network indicators', 'records': [{'fields': network}], 'render': 'kv'})
    signatures = [signature for signature in _dicts(overview.get('signatures')) if _strings(signature.get('name'))]
    signatures.sort(key=lambda signature: -(_number(signature.get('score')) or 0))
    if signatures:
        rows = []
        for signature in signatures[:MAX_ROWS]:
            row = [_field('Score', str(_number(signature.get('score')) or '-')),
                   _field('Signature', _strings(signature['name'])[0])]
            if _strings(signature.get('ttp')):
                row.append(_field('ATT&CK', _joined(_strings(signature['ttp']), 10)))
            rows.append(row)
        responses.append({'paragraph': f'Signatures ({len(rows)} of {len(signatures)}, worst first)', 'records': _table(rows),
                          'render': 'table'})
    uploads = [_upload('sample', overview)]
    notes = ['_The JSON file has the overview report._']
    with requests.get(f'{_base()}/samples/{sample_id}/sample', headers=_headers(), timeout=(10, 30),
                      allow_redirects=False) as response:
        if response.status_code == 200 and response.content:
            uploads.append({'filename': f'triage-sample-{sample_id}.bin', 'bytes': response.content})
            notes.append('**Tria.ge Malware Sample (DANGEROUS):** the `.bin` file is the sample itself.')
    responses[-1]['raw_markdown'] = '\n'.join(notes)
    return {'source': 'Tria.ge', 'responses': responses, 'uploads': uploads}


def process(command, channel, username, params, files, conn):
    try:
        if not _key():
            return {'messages': [{'text': 'Tria.ge is not configured. Set `key` in `settings.py`.'}]}
        query, filters = _parse(params)
        if not query and not filters:
            return {'messages': [{'text': 'Tria.ge: give a sample ID, a hash, an address, a domain, a URL or a wallet '
                                          '(`query:<value>`), Tria.ge search operators (`filter:family:emotet`), or both.'}]}
        value, querytype = _querytype(query) if query else ('', None)
        if query and not querytype:
            return {'messages': [{'text': f'Tria.ge: `{_cell(query)[:100]}` is not a sample ID, a hash, an address, '
                                          'a domain, a URL or a wallet.'}]}
        if querytype == 'sample':
            return _lookup_sample(value)
        search = ' and '.join(part for part in (f'{querytype}:{value}' if querytype else '', filters) if part)
        return _search(search, querytype)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("triage module error")
        return {'messages': [{'text': 'The Tria.ge lookup failed; see the bot log for details.'}]}
