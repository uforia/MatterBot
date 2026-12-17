#!/usr/bin/env python3
"""What the reply shows.

A hash as a field/value record (hashes typed, verdict, threat score, AV
detection, family, names), `tone` from the worst verdict; its reports, and the
ATT&CK techniques, signatures and extracted files of the first report that
succeeded, as tables; its network as typed fields; samples similar to it or in
its context as a table; every answer as one upload; a search as a table of
samples.
"""

from commands import cmdutils
import datetime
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
_HASHES = {32: ('MD5', 'file:hashes.MD5'), 40: ('SHA1', 'file:hashes.SHA-1'),
           64: ('SHA256', 'file:hashes.SHA-256'), 128: ('SHA512', 'file:hashes.SHA-512')}
_HEX_RE = re.compile(r'[A-Fa-f0-9]+')
_SSDEEP_RE = re.compile(r'\d+:[A-Za-z0-9/+]+:[A-Za-z0-9/+]+')
_REPORT_ID_RE = re.compile(r'[A-Za-z0-9_-]{1,80}')
# The verdicts the API documents (search/terms: 1 'whitelisted' to 5 'malicious').
_TONES = {'malicious': 'danger', 'suspicious': 'warning', 'whitelisted': 'good'}
_RANK = {'malicious': 0, 'suspicious': 1, 'no specific threat': 2, 'no verdict': 3, 'whitelisted': 4}
# What a value is searched as, by its type: the search/terms parameter and how it reads in a reply.
_TERMS = {cmdutils.IP: ('host', 'address'), cmdutils.IPV6: ('host', 'address'), cmdutils.DOMAIN: ('domain', 'domain'),
          cmdutils.URL: ('url', 'URL'), 'ssdeep': ('ssdeep', 'ssdeep hash'), 'family': ('vx_family', 'malware family')}


class _Refused(Exception):
    """Hybrid Analysis answered, but not with what was asked for. The text is for the channel."""


def _refusal(name, response):
    """What to say when the API did not answer 200, or None when it did.

    The API's own message is passed on: it is what tells an operator what to do
    ("Your API key is incompatible with API v2. Please regenerate it ...").
    """
    status = response.status_code
    if status == 200:
        return None
    try:
        body = response.json()
    except Exception:
        body = None
    if isinstance(body, dict):
        body = body.get('message') or body.get('error')
    said = _cell(body if isinstance(body, str) else '')[:200]
    said = f": `{said}`" if said else '.'
    if status in (401, 403):
        return f"{name} refused the API key (HTTP {status}){said}"
    if status == 429:
        return f"{name} is rate-limiting this key (HTTP 429){said}"
    return f"{name} did not answer the lookup (HTTP {status}){said}"


def _cell(value):
    """A value from the API as one line of text: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _key():
    key = settings.APIURL['hybridanalysis']['key']
    return None if not key or str(key).startswith('<') else str(key)


def _ask(method, path, missing=False, **kwargs):
    """The JSON answer to one request; None for a 404 when `missing` allows it. _Refused otherwise."""
    headers = {'User-Agent': 'VxApi CLI Connector', 'api-key': _key(), 'Accept': 'application/json'}
    url = settings.APIURL['hybridanalysis']['url'] + path
    send = requests.get if method == 'get' else requests.post
    with send(url, headers=headers, timeout=(10, 30), allow_redirects=False, **kwargs) as response:
        if missing and response.status_code == 404:
            return None
        refusal = _refusal('Hybrid-Analysis', response)
        if refusal:
            raise _Refused(refusal)
        try:
            return response.json()
        except ValueError:
            raise _Refused('Hybrid-Analysis answered with something that is not JSON (HTTP 200).')


def _dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _strings(value):
    if not isinstance(value, list):
        return []
    return [item for item in (_cell(v) for v in value if isinstance(v, (str, int))) if item]


def _joined(values, limit=MAX_VALUES):
    shown = ', '.join(values[:limit])
    return shown + (f' …(+{len(values) - limit} more)' if len(values) > limit else '')


def _field(name, value, stixtype=None, group=None):
    field = {'name': name, 'value': value}
    if stixtype:
        field['stixtype'] = stixtype
    if group:
        field['group'] = group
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


def _sha256(value):
    return isinstance(value, str) and len(value) == 64 and bool(_HEX_RE.fullmatch(value))


def _verdict(value):
    return _cell(value).lower() if isinstance(value, str) and value.strip() else ''


def _tone(verdicts):
    """The colour of the worst verdict: red for malicious, amber for suspicious, green when every one is whitelisted."""
    found = [verdict for verdict in verdicts if verdict]
    if not found:
        return None
    # Whitelisted ranks last, so it is the worst only when every verdict is whitelisted.
    return _TONES.get(min(found, key=lambda verdict: _RANK.get(verdict, 2)))


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _typed_host(name, value, group=None):
    stixtype = 'ipv6-addr' if ':' in value else 'ipv4-addr'
    return _field(name, value, stixtype, group)


def _upload(kind, answer):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': f'hybridanalysis-{kind}-{stamp}.json', 'bytes': json.dumps(answer, indent=4).encode()}


def _sample_fields(overview, summary):
    """The sample as one record: the overview's view of it, or the report's where there is no overview."""
    source = overview if isinstance(overview, dict) else {}
    report = summary if isinstance(summary, dict) else {}
    fields = []
    sha256 = source.get('sha256') or report.get('sha256')
    if _sha256(sha256):
        fields.append(_field('SHA256', sha256.lower(), 'file:hashes.SHA-256'))
    for name, length, stixtype in (('MD5', 32, 'file:hashes.MD5'), ('SHA1', 40, 'file:hashes.SHA-1')):
        value = report.get(name.lower())
        if isinstance(value, str) and len(value) == length and _HEX_RE.fullmatch(value):
            fields.append(_field(name, value.lower(), stixtype))
    for name, keys in (('Name', ('last_file_name', 'submit_name')), ('Type', ('type',)), ('Verdict', ('verdict',)),
                       ('Family', ('vx_family',))):
        value = next((_cell(both.get(key)) for key in keys for both in (source, report) if both.get(key)), '')
        if value:
            fields.append(_field(name, value))
    others = [name for name in _strings(source.get('other_file_name')) if name != _cell(source.get('last_file_name') or '')]
    if others:
        fields.append(_field('Other Names', _joined(others, MAX_ROWS)))
    size = _number(source.get('size')) if _number(source.get('size')) is not None else _number(report.get('size'))
    if size is not None:
        fields.append(_field('Size', f'{size:,} bytes'))
    score = _number(source.get('threat_score')) if _number(source.get('threat_score')) is not None else _number(report.get('threat_score'))
    if score is not None:
        fields.append(_field('Threat Score', f'{score}/100'))
    detect = _number(source.get('multiscan_result')) if _number(source.get('multiscan_result')) is not None else _number(report.get('av_detect'))
    if detect is not None:
        fields.append(_field('AV Detection', f'{detect}%'))
    tags = _strings(source.get('tags')) or _strings(report.get('tags'))
    if tags:
        fields.append(_field('Tags', _joined(tags)))
    for name, key in (('First Seen', 'submitted_at'), ('Last Analysed', 'analysis_start_time')):
        if source.get(key):
            fields.append(_field(name, _cell(source[key])))
    if source.get('whitelisted') is True:
        fields.append(_field('Whitelisted', 'yes'))
    return fields


def _report_sections(report, summary):
    """What one sandbox run saw: its network, its ATT&CK techniques, its signatures and the files it dropped."""
    sections = []
    environment = _cell(summary.get('environment_description') or report.get('environment_description') or '')
    network = [_field('Environment', environment)] if environment else []
    for name, key in (('Domain', 'domains'), ('Host', 'hosts'), ('Compromised Host', 'compromised_hosts')):
        values = _strings(summary.get(key))
        for value in values[:MAX_VALUES]:
            network.append(_field(name, value, 'domain-name') if key == 'domains' else _typed_host(name, value))
        if len(values) > MAX_VALUES:
            network.append(_field(f'{name}s', f'and {len(values) - MAX_VALUES} more'))
    if len(network) > bool(environment):
        sections.append({'paragraph': 'Network', 'records': [{'fields': network}], 'render': 'kv'})
    techniques = {}
    for attck in _dicts(summary.get('mitre_attcks')):
        attck_id = _cell(attck.get('attck_id') or '')
        if re.fullmatch(r'T\d{4}(\.\d{3})?', attck_id) and attck_id not in techniques:
            techniques[attck_id] = attck
    if techniques:
        rows = [{'fields': [_field('ID', attck_id), _field('Technique', _cell(techniques[attck_id].get('technique') or '-')),
                            _field('Tactic', _cell(techniques[attck_id].get('tactic') or '-'))]}
                for attck_id in sorted(techniques)[:MAX_ROWS * 2]]
        sections.append({'paragraph': f'ATT&CK techniques ({len(rows)} of {len(techniques)})', 'records': rows, 'render': 'table'})
    signatures = sorted(_dicts(summary.get('signatures')),
                        key=lambda signature: -(_number(signature.get('threat_level')) or 0))
    signatures = [signature for signature in signatures if signature.get('name')]
    if signatures:
        rows = []
        for signature in signatures[:MAX_ROWS]:
            fields = [_field('Level', _cell(signature.get('threat_level_human') or signature.get('threat_level') or '-')),
                      _field('Signature', _cell(signature['name']))]
            if signature.get('category'):
                fields.append(_field('Category', _cell(signature['category'])))
            if signature.get('attck_id'):
                fields.append(_field('ATT&CK', _cell(signature['attck_id'])))
            rows.append(fields)
        sections.append({'paragraph': f'Signatures ({len(rows)} of {len(signatures)}, worst first)', 'records': _table(rows),
                         'render': 'table'})
    dropped = [item for item in _dicts(summary.get('extracted_files')) if item.get('name') or _sha256(item.get('sha256'))]
    if dropped:
        rows = []
        for item in dropped[:MAX_ROWS]:
            fields = [_field('Name', _cell(item.get('name') or '-'))]
            if _sha256(item.get('sha256')):
                fields.append(_field('SHA256', item['sha256'].lower(), 'file:hashes.SHA-256'))
            if item.get('threat_level_readable'):
                fields.append(_field('Verdict', _cell(item['threat_level_readable'])))
            if _number(item.get('av_matched')) is not None and _number(item.get('av_total')):
                fields.append(_field('AV', f"{item['av_matched']}/{item['av_total']}"))
            rows.append(fields)
        sections.append({'paragraph': f'Extracted files ({len(rows)} of {len(dropped)})', 'records': _table(rows),
                         'render': 'table'})
    return sections


def _samples(results, relation=None):
    """Samples a search found, as the fields of table rows."""
    rows = []
    for result in results:
        fields = []
        if relation:
            fields.append(_field('Relation', relation))
        if _sha256(result.get('sha256')):
            fields.append(_field('SHA256', result['sha256'].lower(), 'file:hashes.SHA-256'))
        for name, key in (('Name', 'submit_name'), ('Verdict', 'verdict')):
            if result.get(key):
                fields.append(_field(name, _verdict(result[key]) if key == 'verdict' else _cell(result[key])))
        if _number(result.get('threat_score')) is not None:
            fields.append(_field('Threat Score', f"{result['threat_score']}/100"))
        if isinstance(result.get('av_detect'), (str, int)) and _cell(result['av_detect']):
            fields.append(_field('AV Detection', f"{_cell(result['av_detect'])}%"))
        for name, key in (('Family', 'vx_family'), ('Analysed', 'analysis_start_time'), ('Environment', 'environment_description')):
            if result.get(key):
                fields.append(_field(name, _cell(result[key])))
        rows.append(fields)
    return rows


def _terms(term, value):
    """The samples a search for one term finds, and how many it counts. _Refused when the answer is no search result."""
    answer = _ask('post', 'search/terms', data={term: value})
    if isinstance(answer, list):  # The spec documents an array of one search result.
        answer = next(iter(_dicts(answer)), {})
    if not isinstance(answer, dict) or not isinstance(answer.get('result'), list):
        raise _Refused('Hybrid-Analysis did not answer the search with a result.')
    results = _dicts(answer['result'])
    count = _number(answer.get('count'))
    return results, max(count or 0, len(results)), answer


def _lookup_terms(querytype, value):
    term, kind = _TERMS[querytype]
    results, count, answer = _terms(term, value)
    if not results:
        return {'messages': [{'text': f'Hybrid-Analysis finds no sample for the {kind} `{_cell(value)}`.'}]}
    rows = _table(_samples(results[:MAX_ROWS]))
    first = f', the first {len(rows)}:' if count > len(rows) else ':'
    section = {'preamble': f'Hybrid-Analysis finds {count} sample(s) for the {kind} `{_cell(value)}`{first}',
               'records': rows, 'render': 'table',
               'tone': _tone(_verdict(result.get('verdict')) for result in results[:MAX_ROWS])}
    result = {'source': 'Hybrid-Analysis', 'responses': [section]}
    if count > len(rows):
        section['raw_markdown'] = '_The JSON file has the rest._'
        result['uploads'] = [_upload(querytype, answer)]
    return result


def _lookup_hash(value):
    name, stixtype = _HASHES[len(value)]
    found = _ask('get', 'search/hash', params={'hash': value})
    if not isinstance(found, dict) or not ('sha256s' in found or 'reports' in found):
        raise _Refused('Hybrid-Analysis did not answer the hash search with a result.')
    sha256s = [sha256.lower() for sha256 in found.get('sha256s') or [] if _sha256(sha256)]
    reports = [report for report in _dicts(found.get('reports')) if _REPORT_ID_RE.fullmatch(str(report.get('id') or ''))]
    if not sha256s and not reports:
        return _pivot(value, name)
    sha256 = sha256s[0] if sha256s else (value.lower() if len(value) == 64 else None)
    answers = {'search': found}
    overview = _ask('get', f'overview/{sha256}', missing=True) if sha256 else None
    answers['overview'] = overview
    done = next((report for report in reports if str(report.get('state') or '').upper() == 'SUCCESS'), None)
    summary = _ask('get', f"report/{done['id']}/summary", missing=True) if done else None
    summary = summary if isinstance(summary, dict) else None
    answers['summary'] = summary
    fields = _sample_fields(overview, summary)
    if len(sha256s) > 1:
        fields.append(_field('Other SHA256', f'and {len(sha256s) - 1} more with this {name}'))
    verdicts = [_verdict((overview or {}).get('verdict') if isinstance(overview, dict) else '')]
    verdicts += [_verdict(report.get('verdict')) for report in reports]
    first = {'preamble': f'Hybrid-Analysis on the {name} `{_cell(value)}`:', 'records': [{'fields': fields}] if fields else [],
             'render': 'kv', 'tone': _tone(verdicts)}
    responses = [first]
    if reports:
        rows = []
        for report in reports[:MAX_ROWS]:
            rows.append({'fields': [_field('Environment', _cell(report.get('environment_description') or report.get('environment_id') or '-')),
                                    _field('State', _cell(report.get('state') or '-')),
                                    _field('Verdict', _verdict(report.get('verdict')) or '-'),
                                    _field('Report', _cell(report['id']))]})
        responses.append({'paragraph': f'Reports ({len(rows)} of {len(reports)})', 'records': rows, 'render': 'table'})
    if done and summary:
        responses.extend(_report_sections(done, summary))
    if sha256:
        related, notes = [], []
        for term, relation in (('similar_to', 'similar'), ('context', 'context')):
            try:
                results, _, answer = _terms(term, sha256)
            except _Refused as refused:
                notes.append(f'_The search for samples {"similar to" if term == "similar_to" else "in the context of"} '
                             f'this one was not read: {refused}_')
                continue
            answers[term] = answer
            related.extend(_samples([result for result in results if result.get('sha256') != sha256][:MAX_ROWS], relation))
        if related:
            responses.append({'paragraph': f'Related samples ({len(related)})', 'records': _table(related), 'render': 'table'})
        if notes:
            responses.append({'raw_markdown': '\n'.join(notes)})
    responses[-1]['raw_markdown'] = '\n'.join(part for part in (responses[-1].get('raw_markdown'), '_The JSON file has every answer._') if part)
    return {'source': 'Hybrid-Analysis', 'responses': responses, 'uploads': [_upload('hash', answers)]}


def _pivot(value, name):
    """A hash no sample has: an MD5 may be an import hash, a SHA256 an Authenticode hash."""
    term = {32: 'imp_hash', 64: 'authentihash'}.get(len(value))
    if term:
        try:
            results, count, answer = _terms(term, value)
        except _Refused:
            # The pivot is a second guess at the value; its refusal is not the answer to the lookup.
            results = []
        if results:
            label = 'import hash' if term == 'imp_hash' else 'Authenticode hash'
            rows = _table(_samples(results[:MAX_ROWS]))
            first = f', the first {len(rows)}:' if count > len(rows) else ':'
            section = {'preamble': f'Hybrid-Analysis has no sample with the {name} `{_cell(value)}`, '
                                   f'and finds {count} sample(s) with it as their {label}{first}',
                       'records': rows, 'render': 'table',
                       'tone': _tone(_verdict(result.get('verdict')) for result in results[:MAX_ROWS])}
            result = {'source': 'Hybrid-Analysis', 'responses': [section]}
            if count > len(rows):
                section['raw_markdown'] = '_The JSON file has the rest._'
                result['uploads'] = [_upload(term, answer)]
            return result
    return {'messages': [{'text': f'Hybrid-Analysis has no sample with the {name} `{_cell(value)}`.'}]}


def _querytype(value):
    """What the value is searched as: a hash, a search term from _TERMS, or a malware family."""
    value, kind = cmdutils.classify(value)
    if kind in (cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256):
        return value, 'hash'
    if len(value) == 128 and _HEX_RE.fullmatch(value):
        return value.lower(), 'hash'
    if kind in _TERMS:
        return value, kind
    if _SSDEEP_RE.fullmatch(value):
        return value, 'ssdeep'
    return value, 'family'


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    try:
        if not params:
            return {'messages': [{'text': 'Hybrid-Analysis: give a hash (MD5, SHA1, SHA256 or SHA512), an address, '
                                          'a domain, a URL, an ssdeep hash or a malware family.'}]}
        if not _key():
            return {'messages': [{'text': 'Hybrid-Analysis is not configured. Set `key` in `settings.py` (https://www.hybrid-analysis.com/).'}]}
        value = re.sub(r'[`\r\n\'"]', '', params[0]).strip()
        value, querytype = _querytype(value)
        if not value or not _cell(value) or len(value) > 2000:
            return {'messages': [{'text': 'Hybrid-Analysis: give a hash, an address, a domain, a URL, an ssdeep hash or a malware family.'}]}
        if querytype == 'hash':
            return _lookup_hash(value)
        return _lookup_terms(querytype, value)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("hybridanalysis module error")
        return {'messages': [{'text': 'The Hybrid-Analysis lookup failed; see the bot log for details.'}]}
