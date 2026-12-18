#!/usr/bin/env python3
"""What the reply shows.

One record per indicator type, its fields in groups (DNS, Certificate,
Verdict); a second section from a second request (ATT&CK) that may fail without
costing the first; links built from a validated id, never taken from the
answer; an upload.
"""

from commands import cmdutils
import base64
import logging
import random
import re
import requests

log = logging.getLogger('MatterBot')

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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


_GUI = 'https://www.virustotal.com/gui/'
# Indicator type -> (API collection, the same thing in a report link). The link
# is built from this table and the validated query, never from the answer.
_COLLECTIONS = {
    cmdutils.IP: ('ip_addresses', 'ip-address'),
    cmdutils.DOMAIN: ('domains', 'domain'),
    cmdutils.URL: ('urls', 'url'),
    cmdutils.MD5: ('files', 'file'),
    cmdutils.SHA1: ('files', 'file'),
    cmdutils.SHA256: ('files', 'file'),
}
_DNS_RECORD_TYPES = ('A', 'NS', 'MX', 'CNAME', 'TXT')
_MITRE_TREES = ('malwares', 'subtechniques', 'techniques', 'tools')
_MALPEDIA_SOURCE = 'https://malpedia.caad.fkie.fraunhofer.de/'
# A ruleset name goes into a request path and a file name. Both patterns below are matched whole
# (fullmatch): `$` also matches before a final line break, and the names and ids come from the answer.
_RULESET_RE = re.compile(r'^[A-Za-z0-9._-]{1,100}$')
# The MITRE ATT&CK pages this module links to, by the shape of the id. The link
# is built from the id; the link in the answer is not used.
_MITRE_PAGES = (
    (re.compile(r'^TA\d{4}$'), 'tactics/{0}/'),
    (re.compile(r'^(T\d{4})\.(\d{3})$'), 'techniques/{1}/{2}/'),
    (re.compile(r'^T\d{4}$'), 'techniques/{0}/'),
    (re.compile(r'^S\d{4}$'), 'software/{0}/'),
)
# Written by this module, so rendered as Markdown; everything else is the API's.
_MARKDOWN = 'x-mb:markdown'


def _text(text):
    return {'messages': [{'text': text}]}


def _dig(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': value}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _grouped(group, fields):
    """The fields that are there, each in a group: one block of the card."""
    return [dict(field, group=group) for field in fields if field]


def _joined(values):
    """Sorted and without repeats: the same answer reads the same on every lookup."""
    return ', '.join(sorted({str(value) for value in values if value not in (None, '')}))


def _maliciousness(attributes, likely='potentially'):
    """The share of engines that flag the indicator, as the module has always worded it."""
    stats = attributes.get('last_analysis_stats')
    if not isinstance(stats, dict):
        return None
    counts = {key: value for key, value in stats.items()
              if isinstance(value, (int, float)) and not isinstance(value, bool)}
    total = sum(counts.values())
    if not total:
        return None
    probability = round((counts.get('suspicious', 0) + counts.get('malicious', 0)) / total * 100, 2)
    if probability > 80:
        verdict = 'certain'
    elif probability > 60:
        verdict = 'highly likely'
    elif probability > 20:
        verdict = likely
    elif probability > 0:
        verdict = 'possibly'
    else:
        verdict = 'safe'
    return _field('Maliciousness', f'{verdict} ({probability}%)')


def _certificate_fields(attributes):
    certificate = attributes.get('last_https_certificate')
    if not isinstance(certificate, dict):
        return []
    names = [_dig(certificate, 'subject', 'CN')]
    alternatives = _dig(certificate, 'extensions', 'subject_alternative_name')
    if isinstance(alternatives, list):
        names.extend(alternatives)
    fields = []
    if _joined(names):
        fields.append(_field('Domain Name(s)', _joined(names)))
    algorithm = _dig(certificate, 'public_key', 'algorithm')
    details = _dig(certificate, 'public_key', str(algorithm).lower()) or {}
    size = details.get('key_size') or details.get('oid') or 'N/A' if isinstance(details, dict) else 'N/A'
    fields.append(_field('Key', f"{algorithm or 'N/A'}-{size}"))
    fields.append(_field('Signature', certificate.get('signature_algorithm')
                         or _dig(certificate, 'cert_signature', 'signature_algorithm') or 'N/A'))
    issuer = certificate.get('issuer') if isinstance(certificate.get('issuer'), dict) else {}
    fields.append(_field('Issuer', ', '.join(
        str(issuer[part]) for part in ('O', 'OU', 'CN', 'C') if issuer.get(part)) or 'N/A'))
    return fields


def _threat_fields(attributes):
    fields = []
    for key, title in (('threat_names', 'Threat(s)'), ('tags', 'Tags')):
        if isinstance(attributes.get(key), list) and _joined(attributes[key]):
            fields.append(_field(title, _joined(attributes[key])))
    return fields


def _file_fields(attributes):
    names = [attributes.get('bytehero_info'),
             _dig(attributes, 'popular_threat_classification', 'suggested_threat_label')]
    for entry in _dig(attributes, 'popular_threat_classification', 'popular_threat_name') or ():
        if isinstance(entry, dict):
            names.append(entry.get('value'))
    names = [str(name) for name in names if name]
    fields = [_field('Name(s)', ', '.join(names) if names else 'Unknown')]
    if attributes.get('magic'):
        fields.append(_field('Type', attributes['magic']))
    trid = attributes.get('trid')
    if isinstance(trid, list) and trid and isinstance(trid[0], dict) and trid[0].get('file_type'):
        fields.append(_field('TrID', f"{trid[0]['file_type']} ({trid[0].get('probability')}%)"))
    return _grouped('File', fields) + _grouped('Verdict', [_maliciousness(attributes, likely='probably')])


def _ip_fields(attributes):
    return _grouped('Certificate', _certificate_fields(attributes)) + _grouped('Verdict', [_maliciousness(attributes)])


def _url_fields(attributes):
    fields = []
    if attributes.get('last_final_url'):
        fields.append(_field('Final URL', attributes['last_final_url'], 'url'))
    if attributes.get('last_http_response_code') is not None:
        fields.append(_field('Status', attributes['last_http_response_code']))
    headers = attributes.get('last_http_response_headers')
    if isinstance(headers, dict):
        # Header names do not depend on case, and over HTTP/2 they arrive in lower case.
        headers = {str(name).lower(): value for name, value in headers.items()}
        if headers.get('content-type'):
            content = str(headers['content-type'])
            if headers.get('content-length'):
                content += f" ({headers['content-length']} bytes)"
            fields.append(_field('Content', content))
        if headers.get('server'):
            fields.append(_field('Server', headers['server']))
    return _grouped('Response', fields) + _grouped('Verdict', [_maliciousness(attributes)] + _threat_fields(attributes))


def _domain_fields(attributes):
    fields = []
    records = attributes.get('last_dns_records')
    if isinstance(records, list):
        for record_type in _DNS_RECORD_TYPES:
            values = _joined(record.get('value') for record in records
                             if isinstance(record, dict) and record.get('type') == record_type)
            if values:
                fields.append(_field(record_type, values))
    return (_grouped('DNS', fields) + _grouped('Certificate', _certificate_fields(attributes))
            + _grouped('Verdict', [_maliciousness(attributes)] + _threat_fields(attributes)))


_FIELDS = {'ip_addresses': _ip_fields, 'domains': _domain_fields, 'urls': _url_fields,
           'files': _file_fields}


def _mitre_page(identifier):
    """The ATT&CK page of an id this module recognises, or None."""
    for pattern, path in _MITRE_PAGES:
        match = pattern.fullmatch(identifier)
        if match:
            return 'https://attack.mitre.org/' + path.format(*([match.group(0)] + list(match.groups())))
    return None


def _mitre_record(kind, entry):
    identifier = str(entry.get('id') or '')
    page = _mitre_page(identifier)
    if page:
        shown = _field('ID', f'[{identifier}]({page})', _MARKDOWN)
    else:
        # Not an id this module knows: the API's text, so it stays data.
        shown = _field('ID', identifier)
    return {'fields': [_field('Kind', kind), shown, _field('Name', entry.get('name'))]}, bool(page)


def _mitre_section(endpoint, headers):
    """The Zenbox sandbox's ATT&CK tactics and techniques for a file, or None."""
    with requests.get(endpoint + '/behaviour_mitre_trees', headers=headers, timeout=(10, 30),
                      allow_redirects=False) as response:
        if response.status_code != 200:
            return None
        answer = response.json()
    tactics, ttps = {}, {}
    for tactic in _dig(answer, 'data', 'Zenbox', 'tactics') or ():
        if not isinstance(tactic, dict):
            continue
        if tactic.get('id'):
            tactics.setdefault(str(tactic['id']), tactic)
        for tree in _MITRE_TREES:
            for ttp in tactic.get(tree) or ():
                if isinstance(ttp, dict) and ttp.get('id'):
                    ttps.setdefault(str(ttp['id']), ttp)
    if not tactics and not ttps:
        return None
    records, pivots = [], []
    for kind, entries in (('TTP', ttps), ('Tactic', tactics)):
        known = []
        for identifier in sorted(entries):
            record, is_known = _mitre_record(kind, entries[identifier])
            records.append(record)
            if is_known:
                known.append(identifier)
        if known:
            pivots.append(f"{kind} MITRE IDs for easy pivoting: `{' '.join(known)}`")
    section = {'paragraph': 'MITRE ATT&CK (Zenbox sandbox)', 'records': records, 'render': 'table'}
    if pivots:
        section['raw_markdown'] = '\n'.join(pivots)
    return section


def _malpedia_uploads(attributes):
    """The Malpedia YARA rulesets that matched the file, as uploads."""
    malpedia = settings.APIURL.get('malpedia') or {}
    if not malpedia.get('enabled'):
        return []
    headers = {'Content-Type': settings.CONTENTTYPE,
               'Authorization': 'apitoken %s' % (malpedia.get('key'),)}
    uploads, seen = [], set()
    for result in attributes.get('crowdsourced_yara_results') or ():
        if not isinstance(result, dict) or result.get('source') != _MALPEDIA_SOURCE:
            continue
        ruleset = str(result.get('ruleset_name') or '').replace('_auto', '')
        if ruleset in seen or not _RULESET_RE.fullmatch(ruleset):
            continue
        seen.add(ruleset)
        with requests.get(malpedia['url'] + '/' + ruleset + '/zip', headers=headers,
                          timeout=(10, 30), allow_redirects=False) as response:
            if response.status_code == 200 and response.content:
                uploads.append({'filename': ruleset + '.zip', 'bytes': response.content})
    return uploads


def _optional(what, call, *args):
    """A second request must not cost the answer the first one already gave."""
    try:
        return call(*args)
    except Exception:
        log.exception('virustotal: %s failed', what)
        return None


@cmdutils.handles(cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    usage = _text('You must specify an IPv4 address, domain, URL or file hash!')
    if not params:
        return usage
    query, querytype = cmdutils.classify(params[0])
    if querytype not in _COLLECTIONS:
        return usage
    shown = query.replace('`', '')
    try:
        collection, page = _COLLECTIONS[querytype]
        identifier = query
        if querytype == cmdutils.URL:
            identifier = base64.urlsafe_b64encode(query.encode()).strip(b'=').decode()
        key = settings.APIURL['virustotal']['key']
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'x-apikey': key if isinstance(key, str) else random.choice(key),
        }
        endpoint = settings.APIURL['virustotal']['url'] + f'{collection}/{identifier}'
        with requests.get(endpoint, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
            status = response.status_code
            try:
                answer = response.json()
            except Exception:
                answer = None
        if status == 404:
            # VirusTotal has never seen it: nothing to post.
            return {'messages': []}
        attributes = _dig(answer, 'data', 'attributes')
        if status != 200 or not isinstance(attributes, dict):
            return _text(f'Failed VirusTotal lookup for `{shown}`, check the API key or try again later ...')
        fields = [field for field in _FIELDS[collection](attributes) if field]
        fields += _grouped('Verdict', [_field('Report', f'[VirusTotal detailed report]({_GUI}{page}/{identifier})', _MARKDOWN)])
        responses = [{'preamble': f'Search for `{shown}`:', 'records': [{'fields': fields}]}]
        result = {'source': 'VirusTotal', 'responses': responses}
        if collection == 'files':
            section = _optional('the MITRE ATT&CK lookup', _mitre_section, endpoint, headers)
            if section:
                responses.append(section)
            uploads = _optional('the Malpedia YARA download', _malpedia_uploads, attributes)
            if uploads:
                names = ', '.join(f"`{upload['filename']}`" for upload in uploads)
                responses.append({'preamble': f'Malpedia YARA ruleset(s) attached: {names}'})
                result['uploads'] = uploads
        return result
    except Exception:
        log.exception("virustotal module error")
        return _text('The VirusTotal lookup failed; see the bot log for details.')
