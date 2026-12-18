#!/usr/bin/env python3
"""What the reply shows.

The CVE as one record, from VulnCheck's `vulncheck-nvd2` index (`nist-nvd2` when
the key may not read it): the description (at most `MAX_DESC_CHARS`), the
highest CVSS version's score and vector, CWEs, dates and status; then, from the
`exploits` index when the key may read it, an Exploitation block: the number of
known exploits, whether exploitation is reported, CISA and VulnCheck KEV, the
most mature exploit, threat actors, ransomware families, botnets and EPSS.
`tone` danger for an exploited or critical CVE, warning for a high one. Then
at most `MAX_REFERENCES` references, a link each.
"""

from commands import cmdutils
import logging
import re
import requests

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

log = logging.getLogger('MatterBot')

# CVE-YYYY-NNNN+ — uppercase normalised; 4-digit year then 4-or-more-digit sequence.
CVE_RE = re.compile(r'^CVE-(\d{4})-(\d{4,8})$', re.IGNORECASE)
# The CVE record: VulnCheck's enriched NVD 2.0 index, or NIST's when the key may not read that one.
DETAIL_INDEXES = ('vulncheck-nvd2', 'nist-nvd2')
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
_STRIP_RE = re.compile('[`|\n\r\'"]')
_SOURCE = 'VulnCheck'
_MARKDOWN = 'x-mb:markdown'
_FAILED = 'The VulnCheck lookup failed; see the bot log for details.'
_CVSS = (('cvssMetricV40', 'v4.0'), ('cvssMetricV31', 'v3.1'), ('cvssMetricV30', 'v3.0'), ('cvssMetricV2', 'v2'))


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _setting(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _normalize_cve(raw):
    if not raw:
        return None
    m = CVE_RE.match(raw.strip())
    if not m:
        return None
    return f"CVE-{m.group(1)}-{m.group(2)}"


def _pick_description(cve_obj):
    """Return the first English description from a NIST-NVD shape."""
    descs = cve_obj.get('descriptions') or []
    if not isinstance(descs, list):
        return None
    for d in descs:
        if isinstance(d, dict) and d.get('lang') == 'en':
            return d.get('value')
    if descs and isinstance(descs[0], dict):
        return descs[0].get('value')
    return None


def _pick_cvss(cve_obj):
    """Return (version, score, severity, vector) from the highest-version CVSS metric available."""
    metrics = cve_obj.get('metrics') if isinstance(cve_obj.get('metrics'), dict) else {}
    for key, label in _CVSS:
        bucket = metrics.get(key)
        if not isinstance(bucket, list) or not bucket or not isinstance(bucket[0], dict):
            continue
        cvss = bucket[0].get('cvssData') if isinstance(bucket[0].get('cvssData'), dict) else {}
        score = cvss.get('baseScore')
        severity = cvss.get('baseSeverity') or bucket[0].get('baseSeverity')
        vector = cvss.get('vectorString')
        if score is not None or severity or vector:
            return label, score, severity, vector
    return None, None, None, None


def _pick_cwes(cve_obj):
    cwes = []
    for weakness in cve_obj.get('weaknesses') or ():
        for d in (weakness.get('description') or ()) if isinstance(weakness, dict) else ():
            v = d.get('value') if isinstance(d, dict) else None
            if isinstance(v, str) and v.startswith('CWE-') and v not in cwes:
                cwes.append(v)
    return cwes


def _pick_references(cve_obj, cap):
    refs = []
    for r in cve_obj.get('references') or ():
        if isinstance(r, dict) and r.get('url'):
            refs.append(str(r['url']))
        elif isinstance(r, str):
            refs.append(r)
        if len(refs) >= cap:
            break
    return refs


def _extract_cve_object(payload):
    """The CVE record in an index's answer: its `data` holds the matching records."""
    data = payload.get('data') if isinstance(payload, dict) else None
    for record in (data if isinstance(data, list) else [data]):
        if isinstance(record, dict) and isinstance(record.get('cve'), dict):
            return record['cve']
        if isinstance(record, dict) and 'id' in record and ('descriptions' in record or 'metrics' in record):
            return record
    return None


def _ask(base, index, cve_id, headers):
    """(status, the answer or None): an index searched for the CVE."""
    with requests.get(base + 'index/' + index, params={'cve': cve_id}, headers=headers, allow_redirects=False,
                      timeout=(10, 30)) as response:
        if response.status_code != 200:
            return response.status_code, None
        return 200, response.json()


def _exploits(base, cve_id, headers):
    """VulnCheck's exploits record of the CVE: {} when it has none, None when it could not be read."""
    try:
        status, payload = _ask(base, 'exploits', cve_id, headers)
    except (requests.RequestException, ValueError):
        log.warning("vulncheck: the exploits index could not be read for %s", cve_id)
        return None
    data = payload.get('data') if isinstance(payload, dict) else None
    if status != 200 or not isinstance(data, list):
        return None
    return next((entry for entry in data if isinstance(entry, dict)), {})


def _yes(value):
    return '' if value is None else ('yes' if value else 'no')


def _exploit_fields(entry):
    """The exploitation the exploits index records: one document per CVE, its counts inside."""
    counts = entry.get('counts') if isinstance(entry.get('counts'), dict) else {}
    epss = entry.get('epss') if isinstance(entry.get('epss'), dict) else {}
    score, percentile = epss.get('epss_score'), epss.get('epss_percentile')
    pairs = (
        ('Known exploits', counts.get('exploits', 0 if not entry else None)),
        ('Exploitation reported', _yes(entry.get('reported_exploited'))),
        ('In CISA KEV', _yes(entry.get('inKEV'))),
        ('In VulnCheck KEV', _yes(entry.get('inVCKEV'))),
        ('Most mature exploit', entry.get('max_exploit_maturity')),
        ('Threat actors', counts.get('threat_actors')),
        ('Ransomware families', counts.get('ransomware_families')),
        ('Botnets', counts.get('botnets')),
        ('EPSS', '' if score is None else '%s (percentile %s)' % (score, percentile)),
    )
    return [{'name': name, 'value': value, 'group': 'Exploitation'} for name, value in pairs if value not in (None, '')]


def _tone(score, entry):
    if entry and (entry.get('reported_exploited') or entry.get('inKEV') or entry.get('inVCKEV')):
        return 'danger'
    if isinstance(score, (int, float)) and score >= 9:
        return 'danger'
    return 'warning' if isinstance(score, (int, float)) and score >= 7 else None


def _reply(cve_id, cve_obj, exploits):
    label, score, severity, vector = _pick_cvss(cve_obj)
    desc = _pick_description(cve_obj) or ''
    most = _setting('MAX_DESC_CHARS', 800)
    if len(desc) > most:
        desc = desc[:most - 1].rstrip() + '…'
    pairs = (
        ('CVE', cve_id),
        ('Description', desc),
        ('CVSS %s' % label if label else 'CVSS', ' / '.join(str(bit) for bit in (score, severity) if bit not in (None, ''))),
        ('Vector', vector),
        ('Weakness', ', '.join(_pick_cwes(cve_obj)[:8])),
        ('Published', cve_obj.get('published') or cve_obj.get('publishedDate')),
        ('Modified', cve_obj.get('lastModified') or cve_obj.get('lastModifiedDate')),
        ('Status', cve_obj.get('vulnStatus')),
    )
    fields = [{'name': name, 'value': value} for name, value in pairs if value not in (None, '')]
    if exploits is not None:
        fields += _exploit_fields(exploits)
    section = {'preamble': f"VulnCheck record for `{cve_id}`:", 'records': [{'fields': fields}], 'render': 'kv'}
    tone = _tone(score, exploits)
    if tone:
        section['tone'] = tone
    responses = [section]
    references = _pick_references(cve_obj, _setting('MAX_REFERENCES', 8))
    if references:
        responses.append({'paragraph': 'References', 'render': 'list', 'records': [{'fields': [
            {'name': 'Link', 'value': f"[{reference}]({reference})", 'stixtype': _MARKDOWN}
            if _LINK_RE.fullmatch(reference) else {'name': 'Link', 'value': reference}]} for reference in references]})
    return {'source': _SOURCE, 'responses': responses}


@cmdutils.ai_accepts(cmdutils.CVE)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _text('Please give a CVE ID, such as `CVE-2021-44228`.')
    cve_id = _normalize_cve(params[0])
    if not cve_id:
        return _text(f"VulnCheck: `{_plain(params[0])}` is not a valid CVE identifier (expected `CVE-YYYY-NNNN+`).")

    cfg = getattr(settings, 'APIURL', {}).get('vulncheck', {})
    token = cfg.get('key') or ''
    base = (cfg.get('url') or '').rstrip('/') + '/'
    if not isinstance(token, str) or not token or token.startswith('<'):
        return _text('VulnCheck is not configured. Set `key` in `settings.py` (https://vulncheck.com/).')
    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot VulnCheck module',
    }

    cve_obj, status = None, None
    try:
        for index in DETAIL_INDEXES:
            status, payload = _ask(base, index, cve_id, headers)
            if status == 401:
                return _text('VulnCheck: authentication failed — check API token.')
            if status in (403, 404):
                # The key may not read this index, or it has no such CVE: try the next one.
                continue
            if status != 200:
                return _text(f"VulnCheck returned HTTP {int(status)}.")
            if not isinstance(payload, dict) or not isinstance(payload.get('data'), list):
                return _text(f"VulnCheck: unrecognised response shape for `{cve_id}`.")
            cve_obj = _extract_cve_object(payload)
            if cve_obj:
                break
            # An index without the CVE answers with no records.
            status = 404
    except requests.RequestException:
        log.exception("vulncheck request failed")
        return _text(_FAILED)
    except ValueError:
        log.exception("vulncheck returned non-JSON")
        return _text('VulnCheck returned a non-JSON response.')
    if not cve_obj:
        if status == 403:
            return _text('VulnCheck: API token does not have access to the CVE indexes '
                         '(free tier may not include vulncheck-nvd2).')
        return _text(f"VulnCheck: no record for `{cve_id}`.")
    return _reply(cve_id, cve_obj, _exploits(base, cve_id, headers))
