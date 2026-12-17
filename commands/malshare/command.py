#!/usr/bin/env python3
"""What the reply shows.

The sample's record as a card, its sources defanged in a list.
"""

import datetime
import re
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

MD5_RE = re.compile(r'^[A-Fa-f0-9]{32}$')
SHA1_RE = re.compile(r'^[A-Fa-f0-9]{40}$')
SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')


def _classify_hash(raw):
    if not raw:
        return None, None
    q = raw.strip()
    if MD5_RE.match(q):
        return q.lower(), 'md5'
    if SHA1_RE.match(q):
        return q.lower(), 'sha1'
    if SHA256_RE.match(q):
        return q.lower(), 'sha256'
    return None, None


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _get(payload, *names):
    """The first of `names` in the answer, whatever its case: MalShare's clients read MD5, F_TYPE, SOURCES."""
    keys = {str(key).lower(): key for key in payload}
    for name in names:
        value = payload.get(keys.get(name.lower()))
        if value not in (None, '', []):
            return value
    return None


def _fmt_added(value):
    """MalShare returns `added` as a unix timestamp or YYYY-MM-DD HH:MM:SS string."""
    if value is None:
        return None
    try:
        ts = int(value)
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)


def _defang(source):
    """A source URL that no client turns into a link: hxxp, and every dot of its host as [.]."""
    text = str(source)
    match = re.match(r'(?i)(h[tx]{2}ps?)://([^/?#]*)(.*)', text)
    if not match:
        return text
    scheme, host, rest = match.groups()
    return f"{scheme.lower().replace('http', 'hxxp')}://{host.replace('.', '[.]')}{rest}"


def _strings(value):
    items = value if isinstance(value, list) else [value] if value not in (None, '') else []
    return [str(item) for item in items if isinstance(item, (str, int, float)) and str(item).strip()]


def _format(query_hash, query_kind, payload, max_sources):
    """The card for MalShare's answer, or None when it holds no hash of the sample."""
    if not isinstance(payload, dict):
        return None
    md5, sha1, sha256 = _get(payload, 'md5'), _get(payload, 'sha1'), _get(payload, 'sha256')
    if not (md5 or sha1 or sha256):
        return None
    fields = []
    for name, value in (('MD5', md5), ('SHA1', sha1), ('SHA256', sha256), ('ssdeep', _get(payload, 'ssdeep')),
                        ('File Type', _get(payload, 'f_type', 'filetype', 'type')),
                        ('File Names', ', '.join(_strings(_get(payload, 'filenames', 'filename')))),
                        ('First Seen', _fmt_added(_get(payload, 'added', 'timestamp')))):
        if value:
            fields.append({'name': name, 'value': value})
    # The link names the SHA256 hash when the answer has one, otherwise the hash asked for.
    ref_hash = str(sha256).lower() if SHA256_RE.fullmatch(str(sha256 or '')) else query_hash
    fields.append({'name': 'Reference', 'stixtype': 'x-mb:markdown',
                   'value': f"[MalShare sample](https://malshare.com/sample.php?action=detail&hash={ref_hash})"})
    sections = [{'preamble': f"MalShare record for `{query_hash}` ({query_kind}):", 'records': [{'fields': fields}],
                 'tone': 'danger'}]
    sources = _strings(_get(payload, 'sources', 'source'))
    if sources:
        shown = sources[:max_sources]
        # Defanged, so the channel does not make a link of a URL that served malware.
        section = {'paragraph': f"Sources ({len(shown)} of {len(sources)})", 'render': 'list',
                   'records': [{'fields': [{'name': 'Source', 'value': _defang(source)}]} for source in shown]}
        if len(sources) > max_sources:
            section['raw_markdown'] = f"_…{len(sources) - max_sources} more source(s) not shown._"
        sections.append(section)
    return {'source': 'MalShare', 'responses': sections}


@cmdutils.handles(cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': messages}

    raw = params[0]
    query_hash, query_kind = _classify_hash(raw)
    if not query_hash:
        # Silent no-op on shape mismatch (matches @ioc convention).
        return {'messages': messages}

    cfg = getattr(settings, 'APIURL', {}).get('malshare', {})
    key = cfg.get('key') or ''
    base = cfg.get('url') or 'https://malshare.com/api.php'
    max_sources = int(getattr(settings, 'MAX_SOURCES', 10))

    if not key or key.startswith('<'):
        return {'messages': [{'text': 'MalShare is not configured. Set `key` in `settings.py` (free registration at https://malshare.com/).'}]}

    try:
        resp = requests.get(
            base,
            params={'api_key': key, 'action': 'details', 'hash': query_hash},
            headers={
                'Accept': settings.CONTENTTYPE,
                'User-Agent': 'MatterBot MalShare module',
            },
            allow_redirects=False,
            timeout=(10, 30),
        )
    except requests.RequestException:
        # Note: api_key is in the query string. Don't echo the URL.
        log.exception("malshare request failed")
        return {'messages': [{'text': 'The MalShare lookup failed; see the bot log for details.'}]}

    if resp.status_code == 401 or resp.status_code == 403:
        return {'messages': [{'text': 'MalShare: authentication failed — check API key.'}]}
    if resp.status_code == 429:
        return {'messages': [{'text': 'MalShare: rate-limited (HTTP 429). Daily quota may be exhausted.'}]}
    if resp.status_code == 404:
        return {'messages': [{'text': f"MalShare: no sample matching `{query_hash}`."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"MalShare returned HTTP {resp.status_code}."}]}

    body = resp.text.strip()
    # MalShare returns either JSON object on hit, or a plain error string like
    # `Sample not found by hash` on miss.
    if not body:
        return {'messages': [{'text': f"MalShare: no sample matching `{query_hash}`."}]}
    try:
        payload = resp.json()
    except ValueError:
        # Plain-text error path — surface the message.
        return {'messages': [{'text': f"MalShare: `{_cell(body[:300])}`"}]}

    error = _get(payload, 'error') if isinstance(payload, dict) else None
    if error is not None:
        # {"ERROR": {"CODE": ..., "MESSAGE": "..."}}
        message = _get(error, 'message') if isinstance(error, dict) else error
        return {'messages': [{'text': f"MalShare: `{_cell(str(message or 'error')[:300])}`"}]}
    result = _format(query_hash, query_kind, payload, max_sources)
    if not result:
        return {'messages': [{'text': f"MalShare: no record for `{query_hash}`."}]}
    return result
