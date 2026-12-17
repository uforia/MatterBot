#!/usr/bin/env python3
"""What the reply shows.

An A1000 sample as a card row, the A1000 answer attached as JSON and the sample
as the A1000 sends it (downloaded last, within `SAMPLE_SECONDS`), and
TitaniumCloud's malware presence as a card; an address, domain or URL as a card
with its top threats and DNS records as tables.
"""

from commands import cmdutils
import datetime
import re
import requests
import time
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
_SHA256_RE = re.compile(r'[0-9a-f]{64}')
# What a value is, by cmdutils.classify(), and the lookup that takes it.
_KINDS = {cmdutils.IP: 'ip', cmdutils.IPV6: 'ip', cmdutils.DOMAIN: 'host', cmdutils.URL: 'url',
          cmdutils.MD5: 'hash', cmdutils.SHA1: 'hash', cmdutils.SHA256: 'hash'}
_NAMES = {'ip': 'an IP address', 'host': 'a domain', 'url': 'a URL', 'hash': 'an MD5, SHA1 or SHA256 hash'}
_TONES = {'malicious': 'danger', 'suspicious': 'warning'}


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _set(value):
    return bool(value) and not str(value).startswith('<')


def _a1000():
    """(the API base, the web interface's base or None, the key), or None when A1000 is not configured."""
    config = settings.APIURL.get('a1000', {})
    if not (_set(config.get('url')) and _set(config.get('key'))):
        return None
    api = str(config['url']).rstrip('/') + '/'
    parts = urllib.parse.urlsplit(api)
    ui = f"{parts.scheme}://{parts.netloc}"
    return api, ui if re.fullmatch(r'https?://[A-Za-z0-9.:-]+', ui) else None, config['key']


def _ticloud():
    """(the API base, (username, password)), or None when TitaniumCloud is not configured."""
    config = settings.APIURL.get('ticloud', {})
    if not all(_set(config.get(name)) for name in ('url', 'username', 'password')):
        return None
    return str(config['url']).rstrip('/') + '/', (config['username'], config['password'])


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': value}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _get(url, **kwargs):
    """(HTTP status, the JSON answer or None, the body as bytes)."""
    with requests.request(kwargs.pop('method', 'GET'), url, timeout=(10, 30), allow_redirects=False, **kwargs) as response:
        try:
            return response.status_code, response.json(), response.content
        except ValueError:
            return response.status_code, None, response.content


def _failed(source, status, shown):
    """A note on a failed answer; None for a value the source does not have."""
    if status == 404:
        return None
    if status in (401, 403):
        return f"{source} refused the credentials (HTTP {status})."
    if status == 429:
        return f"{source}: rate-limited (HTTP 429)."
    return f"{source} answered HTTP {status} to the lookup of {shown}."


def _verdicts(statistics):
    """The third-party verdicts as one line: A1000 sends no `suspicious` count, TitaniumCloud does."""
    if not isinstance(statistics, dict):
        return None
    parts = [f"{statistics[name]} {name}" for name in ('malicious', 'suspicious', 'clean', 'undetected') if name in statistics]
    if not parts:
        return None
    total = f" of {statistics['total']}" if 'total' in statistics else ''
    return ', '.join(parts) + total


def _network(kind, query, a1000):
    """The A1000 network threat intelligence for an address, a domain or a URL: (sections, notes)."""
    api, ui, key = a1000
    shown = f"`{_cell(query)}`"
    headers = {'Accept': 'application/json', 'Authorization': f"Token {key}"}
    paths = {'ip': (f"network-threat-intel/ip/{urllib.parse.quote(query, safe='')}/report/", None),
             'host': (f"network-threat-intel/domain/{urllib.parse.quote(query, safe='')}/", None),
             # The URL as a parameter: requests encodes it, as the API asks.
             'url': ('network-threat-intel/url/', {'url': query})}
    path, params = paths[kind]
    status, answer, _ = _get(api + path, headers=headers, params=params)
    if status != 200:
        note = _failed('ReversingLabs A1000', status, shown)
        return [], [note] if note else []
    if not isinstance(answer, dict):
        return [], [f"ReversingLabs A1000 sent no JSON for {shown}."]
    reputations = answer.get('third_party_reputations')
    statistics = reputations.get('statistics') if isinstance(reputations, dict) else None
    analysis = answer.get('analysis') if isinstance(answer.get('analysis'), dict) else {}
    classification = answer.get('classification')
    fields = []
    for name, value in (('Classification', classification), ('Threat Level', answer.get('threat_level')),
                        ('Reason', answer.get('reason')), ('First Seen', analysis.get('first_analysis')),
                        ('Last Updated', answer.get('modified_time')), ('Third-party verdicts', _verdicts(statistics))):
        if value not in (None, ''):
            fields.append(_field(name, value))
    threats = [t for t in answer.get('top_threats') or [] if isinstance(t, dict)] if isinstance(answer.get('top_threats'), list) else \
        [t for t in analysis.get('top_threats') or [] if isinstance(t, dict)] if isinstance(analysis.get('top_threats'), list) else []
    records = [r for r in answer.get('last_dns_records') or [] if isinstance(r, dict)] \
        if isinstance(answer.get('last_dns_records'), list) else []
    if not (fields or threats or records):
        return [], []
    pages = {'ip': f"/ip/{query}/analysis/ip/", 'host': f"/domain/{query}/analysis/domain/"}
    if ui and kind in pages:
        fields.append(_field('Reference', f"[Spectra Analyze report]({ui}{pages[kind]})", _MARKDOWN))
    section = {'preamble': f"ReversingLabs A1000 network threat intelligence for {shown}:", 'records': [{'fields': fields}]}
    malicious = isinstance(statistics, dict) and str(statistics.get('malicious', '0')).isdigit() and int(statistics['malicious']) > 0
    tone = _TONES.get(str(classification).lower()) or ('warning' if malicious else None)
    if tone:
        section['tone'] = tone
    sections = [section]
    if threats:
        sections.append({'paragraph': 'Top threats', 'render': 'table', 'records': [{'fields': [
            _field('Name', t.get('threat_name') or '-'), _field('Risk', t.get('risk_score', '-')),
            _field('Files', t.get('files_count', '-'))]} for t in threats]})
    if records:
        when = answer.get('last_dns_records_time')
        dns = {'paragraph': 'Last DNS records', 'render': 'table', 'records': [{'fields': [
            _field('Type', r.get('type') or '-'), _field('Value', r.get('value') or '-'),
            _field('Resolver', r.get('provider') or '-')]} for r in records]}
        if when:
            dns['raw_markdown'] = f"Resolved `{_cell(when)}`."
        sections.append(dns)
    return sections, []


def _sample(result):
    """One A1000 sample: its documented fields, else the same in its `ticloud` and `ticore` parts."""
    cloud = result.get('ticloud') if isinstance(result.get('ticloud'), dict) else {}
    core = result.get('ticore') if isinstance(result.get('ticore'), dict) else {}
    info = core.get('info') if isinstance(core.get('info'), dict) else {}
    file = info.get('file') if isinstance(info.get('file'), dict) else {}
    hashes = {str(h.get('name')).lower(): h.get('value') for h in file.get('hashes') or [] if isinstance(h, dict)} \
        if isinstance(file.get('hashes'), list) else {}
    classification = result.get('classification') or cloud.get('classification')
    risk = result.get('riskscore', cloud.get('riskscore'))
    verdict = f"{classification} (risk {risk})" if classification and risk is not None else classification
    fields = []
    for name, value in (('Classification', verdict),
                        ('Threat', result.get('classification_result') or cloud.get('classification_result')),
                        ('File Type', result.get('file_type')), ('File Size', result.get('file_size') or file.get('size')),
                        ('First Seen', result.get('local_first_seen') or cloud.get('first_seen')),
                        ('MD5', result.get('md5') or hashes.get('md5')), ('SHA1', result.get('sha1') or hashes.get('sha1')),
                        ('SHA256', result.get('sha256') or hashes.get('sha256'))):
        if value not in (None, ''):
            fields.append(_field(name, value))
    record = {'fields': fields}
    sha256 = str(result.get('sha256') or hashes.get('sha256') or '').lower()
    return record, _TONES.get(str(classification).lower()), sha256 if _SHA256_RE.fullmatch(sha256) else None


def _a1000_hash(query, a1000):
    api, _, key = a1000
    shown = f"`{_cell(query)}`"
    headers = {'Accept': 'application/json', 'Authorization': f"Token {key}"}
    body = {'hash_values': [query], 'skip_reanalysis': True}
    status, answer, content = _get(api + 'samples/v2/list/details/', method='POST', headers=headers, json=body)
    if status != 200:
        note = _failed('ReversingLabs A1000', status, shown)
        return [], [note] if note else [], [], []
    results = [r for r in answer.get('results') or [] if isinstance(r, dict)] \
        if isinstance(answer, dict) and isinstance(answer.get('results'), list) else None
    if results is None:
        return [], [f"ReversingLabs A1000 sent no list of samples for {shown}."], [], []
    if not results:
        return [], [], [], []
    samples = [_sample(result) for result in results]
    tones = [tone for _, tone, _ in samples if tone]
    # Each sample once, by its SHA256, or by the hash asked for when a result has none.
    wanted = list(dict.fromkeys(sha256 or query for _, _, sha256 in samples))
    section = {'preamble': f"ReversingLabs A1000 for {shown}:", 'records': [record for record, _, _ in samples],
               'raw_markdown': '_The A1000 answer is attached as JSON._'}
    if tones:
        section['tone'] = 'danger' if 'danger' in tones else 'warning'
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    return [section], [], [{'filename': f"reversinglabs-{query}-{stamp}.json", 'bytes': content}], wanted


def _download(api, key, sample_hash, deadline):
    """(the sample as the A1000 sends it, None), or (None, why it is not attached)."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None, f"it was not downloaded within {settings.SAMPLE_SECONDS} seconds"
    url = f"{api}samples/{sample_hash}/download/"
    try:
        with requests.request('GET', url, headers={'Authorization': f"Token {key}"}, timeout=(10, remaining),
                              allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                return None, f"HTTP {response.status_code}"
            chunks = []
            for chunk in response.iter_content(chunk_size=1 << 16):
                if time.monotonic() > deadline:
                    return None, f"it was not downloaded within {settings.SAMPLE_SECONDS} seconds"
                chunks.append(chunk)
    except Exception:
        log.warning('reversinglabs: the download of sample %s failed', sample_hash, exc_info=True)
        return None, 'the request failed (see the bot log)'
    return b''.join(chunks), None


def _samples(wanted, a1000, deadline):
    """The samples as uploads, and a line for each: attached, or why not."""
    api, _, key = a1000
    uploads, notes = [], []
    for sample_hash in wanted:
        content, why = _download(api, key, sample_hash, deadline)
        if content is None:
            notes.append(f"The sample `{_cell(sample_hash)}` is not attached: {why}.")
            continue
        # The A1000 documents its download as readable by ZIP tools; whatever else it sends is attached as it is.
        extension = 'zip' if content.startswith(b'PK\x03\x04') else 'bin'
        filename = f"sample-{sample_hash}.{extension}"
        uploads.append({'filename': filename, 'bytes': content})
        notes.append(f"_The sample is attached as `{_cell(filename)}`._")
    return uploads, notes


def _ticloud_hash(query, kind, ticloud):
    api, auth = ticloud
    shown = f"`{_cell(query)}`"
    url = f"{api}databrowser/malware_presence/query/{kind}/{query}"
    status, answer, _ = _get(url, params={'format': 'json', 'extended': 'true'}, auth=auth, headers={'Accept': 'application/json'})
    if status != 200:
        note = _failed('ReversingLabs TitaniumCloud', status, shown)
        return [], [note] if note else []
    rl = answer.get('rl') if isinstance(answer, dict) else None
    presence = rl.get('malware_presence') if isinstance(rl, dict) else None
    if not isinstance(presence, dict):
        return [], [f"ReversingLabs TitaniumCloud sent no malware presence for {shown}."]
    status_text = presence.get('status')
    fields = []
    detection = None
    if presence.get('scanner_match') is not None and presence.get('scanner_count') is not None:
        detection = f"{presence['scanner_match']} of {presence['scanner_count']}"
        if isinstance(presence.get('scanner_percent'), (int, float)):
            detection += f" ({round(presence['scanner_percent'], 2)}%)"
    elif isinstance(presence.get('scanner_percent'), (int, float)):
        detection = f"{round(presence['scanner_percent'], 2)}%"
    for name, value in (('Status', status_text), ('Reason', presence.get('reason')), ('Threat', presence.get('threat_name')),
                        # Documented as 0 to 5: the threat level for a suspicious or malicious file, the trust factor for a known one.
                        ('Threat Level', f"{presence['threat_level']} of 5" if presence.get('threat_level') is not None
                         and str(status_text).upper() in ('SUSPICIOUS', 'MALICIOUS') else None),
                        ('Trust Factor', f"{presence['trust_factor']} (0 is the most trusted, 5 the least)"
                         if presence.get('trust_factor') is not None and str(status_text).upper() == 'KNOWN' else None),
                        ('First Seen', presence.get('first_seen')), ('Last Seen', presence.get('last_seen')),
                        ('Detection', detection)):
        if value not in (None, ''):
            fields.append(_field(name, value))
    if not fields:
        return [], []
    section = {'preamble': f"ReversingLabs TitaniumCloud malware presence for {shown}:", 'records': [{'fields': fields}]}
    tone = _TONES.get(str(status_text).lower())
    if tone:
        section['tone'] = tone
    return [section], []


def _parse(params):
    """(the lookup, the value) for `[ip|host|url|hash] <value>`; (None, value) for a value that is none of them."""
    words = [str(param) for param in params]
    explicit = words[0].lower() if words and words[0].lower() in _NAMES else None
    value = ' '.join(words[1:] if explicit else words[:1]).strip()
    query, itype = cmdutils.classify(value)
    kind = _KINDS.get(itype)
    if explicit and kind != explicit:
        return explicit, None, value
    return kind, query, value


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'Give `@rl` an IP address, a domain, a URL or a hash, optionally after `ip`, `host`, `url` or `hash`.'}]}
    kind, query, value = _parse(params)
    if kind and query is None:
        return {'messages': [{'text': f"ReversingLabs: `{_cell(value)}` is not {_NAMES[kind]}."}]}
    if not kind:
        # Not an indicator: @ioc asks every module about every value.
        return {'messages': []}
    a1000, ticloud = _a1000(), _ticloud()
    if kind != 'hash' and not a1000:
        return {'messages': [{'text': 'ReversingLabs A1000 is not configured. Set `url` and `key` under `a1000` in `settings.py`.'}]}
    if kind == 'hash' and not (a1000 or ticloud):
        return {'messages': [{'text': 'ReversingLabs is not configured. Set `key` under `a1000`, or `username` and `password` '
                                      'under `ticloud`, in `settings.py`.'}]}
    deadline = time.monotonic() + settings.SAMPLE_SECONDS
    sections, notes, uploads, wanted = [], [], [], []
    try:
        if kind == 'hash':
            if a1000:
                found, failed, attached, wanted = _a1000_hash(query, a1000)
                sections, notes, uploads = sections + found, notes + failed, uploads + attached
            if ticloud:
                found, failed = _ticloud_hash(query, len(query) == 32 and 'md5' or len(query) == 40 and 'sha1' or 'sha256', ticloud)
                sections, notes = sections + found, notes + failed
            # Last, so a slow download cannot hold up the lookups.
            if wanted:
                samples, lines = _samples(wanted, a1000, deadline)
                # The sample's lines go under the A1000 card, the first section when the A1000 had the hash.
                sections[0]['raw_markdown'] = '\n'.join([sections[0]['raw_markdown']] + lines)
                uploads = uploads + samples
        else:
            sections, notes = _network(kind, query, a1000)
    except Exception:
        log.exception("reversinglabs module error")
        notes.append('The ReversingLabs lookup failed; see the bot log for details.')
    if not sections:
        return {'messages': [{'text': ' '.join(notes)}]} if notes else {'messages': []}
    if notes:
        # The notes are the module's own text, each value already in its code span.
        sections[-1]['raw_markdown'] = '\n'.join(filter(None, [sections[-1].get('raw_markdown')] + notes))
    result = {'source': 'ReversingLabs', 'responses': sections}
    if uploads:
        result['uploads'] = uploads
    return result
