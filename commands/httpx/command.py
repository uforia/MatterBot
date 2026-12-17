#!/usr/bin/env python3
"""What the reply shows.

The first record ProjectDiscovery's httpx prints, as a field/value record: the
URLs, the status after redirects, title, server, technologies, the address it
connected to, the CDN, and the certificate's names, issuer, validity and
problems; the record as an upload.
"""

import datetime
import ipaddress
import json
import re
import shutil
import subprocess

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

# Strict input: optional scheme, then RFC-1123 hostname OR strict IPv4 dotted
# quad, optional :port, optional /path. Used as the trust boundary — the
# validated string is passed to httpx via list-form subprocess (no shell), so
# nothing inside this pattern needs additional shell escaping, but everything
# outside it (whitespace, `;`, `|`, `$`, `&`, backtick, leading `-`) is rejected.
_IPV4_OCTET = r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'
TARGET_RE = re.compile(
    r'^'
    r'(?:(?:https?|hxxps?)://)?'                                          # optional scheme
    r'(?:'
        r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'           # hostname labels
        r'[a-zA-Z]{2,63}'                                                 # TLD
        r'|'
        rf'{_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}'                          # IPv4 dotted quad (each octet 0-255)
    r')'
    r'(?::[0-9]{1,5})?'                                                   # optional port
    r"(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?"                        # optional path
    r'$'
)


def _normalize(raw):
    if not raw:
        return None
    q = raw.strip()
    # Defang restore — only the host portion typically gets defanged.
    q = q.replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    q = re.sub(r'^hxxps?://', lambda m: m.group(0).replace('hxxp', 'http'), q, flags=re.IGNORECASE)
    if not TARGET_RE.match(q):
        return None
    return q


HOSTNAME_RE = re.compile(r'^(?=.{1,253}$)(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')
URL_RE = re.compile(r'^https?://[^\s\x00-\x1f]{1,2048}$', re.IGNORECASE)
_STRIP_RE = re.compile('[`|\n\r\'"]')
_TLS_PROBLEMS = (('expired', 'expired'), ('self_signed', 'self-signed'), ('mismatched', 'name mismatch'),
                 ('untrusted', 'untrusted'), ('revoked', 'revoked'))


def _plain(value, limit=100):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _text(value, limit=None):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ''
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return text[:limit] + '…' if limit and len(text) > limit else text


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _strings(value, limit=None):
    """A list of names as text, or the one name a string is."""
    items = value if isinstance(value, list) else [value]
    return [text for text in (_text(item, limit) for item in items) if text]


def _address(value):
    try:
        return ipaddress.ip_address(_text(value))
    except ValueError:
        return None


def _url_field(name, value):
    return {'name': name, 'value': value, 'stixtype': 'url'} if URL_RE.match(value) else {'name': name, 'value': value}


def _status(rec):
    """The status code, after the codes of the redirects that led to it."""
    status = _number(rec.get('status_code'))
    if status is None:
        return None
    chain = [code for code in rec.get('chain_status_codes') or [] if _number(code) is not None] \
        if isinstance(rec.get('chain_status_codes'), list) else []
    if chain and chain[-1] == status:
        chain = chain[:-1]
    return ' → '.join(str(code) for code in chain + [status])


def _web_fields(rec):
    fields = []
    url = _text(rec.get('url'), 2048)
    if url:
        fields.append(_url_field('URL', url))
    final = _text(rec.get('final_url'), 2048)
    if final and final != url:
        fields.append(_url_field('Final URL', final))
    if _status(rec):
        fields.append({'name': 'Status', 'value': _status(rec)})
    for name, key, limit in (('Title', 'title', 200), ('Server', 'webserver', 100), ('Content-Type', 'content_type', 100)):
        if _text(rec.get(key), limit):
            fields.append({'name': name, 'value': _text(rec.get(key), limit)})
    if _number(rec.get('content_length')) is not None:
        fields.append({'name': 'Content-Length', 'value': str(rec['content_length'])})
    tech = _strings(rec.get('tech'), 60)
    if tech:
        more = ' (+%d)' % (len(tech) - 30,) if len(tech) > 30 else ''
        fields.append({'name': 'Technologies', 'value': ', '.join(tech[:30]) + more})
    return fields


def _host_fields(rec):
    fields = []
    # httpx puts the address it connected to in `host_ip`; before it had that field, in `host`.
    address = _address(rec.get('host_ip')) or _address(rec.get('host'))
    if address:
        fields.append({'name': 'IP Address', 'value': str(address), 'stixtype': 'ipv%d-addr' % (address.version,)})
    cdn = _text(rec.get('cdn_name'), 60)
    if cdn:
        kind = _text(rec.get('cdn_type'), 20)
        fields.append({'name': 'CDN', 'value': cdn + (' (%s)' % (kind,) if kind else '')})
    return fields


def _tls_fields(tls):
    if not isinstance(tls, dict):
        return []
    fields = []
    subject = _text(tls.get('subject_cn'), 253)
    if subject:
        typed = HOSTNAME_RE.match(subject) and not subject.startswith('*.')
        fields.append({'name': 'TLS Subject', 'value': subject, **({'stixtype': 'domain-name'} if typed else {})})
    names = [name for name in _strings(tls.get('subject_an'), 253) if name != subject]
    if names:
        more = ' (+%d)' % (len(names) - 10,) if len(names) > 10 else ''
        fields.append({'name': 'TLS Other Names', 'value': ', '.join(names[:10]) + more})
    issuer = ', '.join(_strings(tls.get('issuer_org'), 100)) or _text(tls.get('issuer_cn'), 100)
    if issuer:
        fields.append({'name': 'TLS Issuer', 'value': issuer})
    for name, key in (('TLS Version', 'tls_version'), ('TLS Valid Until', 'not_after')):
        if _text(tls.get(key), 40):
            fields.append({'name': name, 'value': _text(tls.get(key), 40)})
    problems = [label for key, label in _TLS_PROBLEMS if tls.get(key) is True]
    if problems:
        fields.append({'name': 'TLS Problems', 'value': ', '.join(problems)})
    return fields


def _fields(rec):
    fields = _web_fields(rec) + _host_fields(rec) + _tls_fields(rec.get('tls'))
    if _text(rec.get('time'), 20):
        fields.append({'name': 'Response Time', 'value': _text(rec.get('time'), 20)})
    return fields


def _no_binary():
    """Why no ProjectDiscovery httpx was found: none on PATH, or another program called httpx."""
    on_path = shutil.which('httpx')
    if on_path:
        return ("httpx: the `httpx` on the bot's PATH is not ProjectDiscovery's httpx (it did not answer "
                "`-version` as that does). It is most likely the Python HTTP client's command-line tool, from "
                "`pip install httpx[cli]`. Install ProjectDiscovery's "
                "(`go install github.com/projectdiscovery/httpx/cmd/httpx@latest`) and put it earlier in the PATH, "
                "or set `HTTPX_BIN` in `settings.py` to its full path.")
    return ("httpx: ProjectDiscovery's httpx is not installed. Install it "
            "(`go install github.com/projectdiscovery/httpx/cmd/httpx@latest`) and put it on the bot's PATH, "
            "or set `HTTPX_BIN` in `settings.py` to its full path.")


def _first_record(stdout):
    """httpx -json prints one JSON object per line; the first is the target's."""
    for line in (stdout or '').splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            return rec, line
    return None, None


def _is_projectdiscovery_httpx(path):
    """Probe a candidate `httpx` binary and verify it's ProjectDiscovery's.

    A common collision: `pip install httpx[cli]` (or any transitive dep that
    pulls in the python httpx HTTP-client library with its `[cli]` extra)
    installs a script named `httpx` in the venv's bin/. `shutil.which('httpx')`
    then finds the Python one first. Python httpx CLI expects
    `httpx [OPTIONS] [METHOD] URL`, NOT the `-u <target> -json -tech-detect`
    argv shape we use; the subprocess fails / returns garbage.

    Filter at resolution time so the operator gets a clear "wrong binary"
    message instead of a confusing subprocess error later.
    """
    try:
        proc = subprocess.run(
            [path, '-version'],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    blob = ((proc.stdout or '') + (proc.stderr or '')).lower()
    # ProjectDiscovery httpx -version output contains "projectdiscovery"
    # and/or "current version". Python httpx CLI doesn't recognise the
    # single-dash `-version` flag and emits an argparse error, missing
    # both signatures.
    return 'projectdiscovery' in blob or 'current version' in blob


def _resolve_binary():
    """Return a path to ProjectDiscovery's `httpx` binary, or None.

    Probes each candidate with `_is_projectdiscovery_httpx` so a Python
    httpx[cli] script on PATH doesn't get picked up by accident.
    """
    candidates = []
    explicit = (getattr(settings, 'HTTPX_BIN', '') or '').strip()
    if explicit:
        if Path(explicit).is_file():
            candidates.append(explicit)
        else:
            found = shutil.which(explicit)
            if found:
                candidates.append(found)
    if not candidates:
        # Fall back to PATH lookup for the bare name.
        found = shutil.which('httpx')
        if found:
            candidates.append(found)
    for path in candidates:
        if _is_projectdiscovery_httpx(path):
            return path
    return None


def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'Usage: `@httpx <URL|host[:port]>`.'}]}
    target = _normalize(params[0])
    if not target:
        quoted = _plain(params[0])
        return {'messages': [{'text': "httpx: `%s` is not a URL or host name." % (quoted,)}]}
    binary = _resolve_binary()
    if not binary:
        return {'messages': [{'text': _no_binary()}]}
    try:
        timeout_secs = max(1, int(getattr(settings, 'TIMEOUT_SECS', 30)))
    except (TypeError, ValueError):
        timeout_secs = 30
    # A list, not a shell line: the target cannot be read as anything but the target.
    # -tls-grab reads the certificate; -tls-probe would also probe every name in it.
    argv = [binary, '-u', target, '-json', '-no-color', '-silent', '-tech-detect', '-title', '-status-code',
            '-content-length', '-content-type', '-server', '-tls-grab', '-timeout', '15',
            '-follow-redirects', '-max-redirects', '5']
    quoted = _plain(target, 300)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_secs, check=False)
    except subprocess.TimeoutExpired:
        return {'messages': [{'text': 'httpx: no answer from `%s` within %d seconds.' % (quoted, timeout_secs)}]}
    except (OSError, ValueError):
        log.exception("httpx subprocess failed")
        return {'messages': [{'text': 'httpx failed to start; see the bot log for details.'}]}
    rec, line = _first_record(proc.stdout)
    if rec is None:
        if proc.returncode != 0:
            log.warning("httpx exited with %s: %s", proc.returncode, (proc.stderr or '').strip()[-500:])
            return {'messages': [{'text': 'httpx exited with code %d; see the bot log for details.' % (proc.returncode,)}]}
        return {'messages': [{'text': 'httpx got no answer from `%s`: it may be down or filtered.' % (quoted,)}]}
    fields = _fields(rec)
    if rec.get('failed') is True or not fields:
        return {'messages': [{'text': 'httpx got no answer from `%s`: it may be down or filtered.' % (quoted,)}]}
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'source': 'httpx', 'responses': [{'preamble': 'httpx probe of `%s`:' % (quoted,), 'render': 'kv',
                                              'records': [{'fields': fields}]}],
            'uploads': [{'filename': 'httpx-%s.json' % (stamp,), 'bytes': line.encode('utf-8')}]}
