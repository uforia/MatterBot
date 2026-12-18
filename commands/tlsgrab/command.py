#!/usr/bin/env python3
"""What the reply shows.

For each IP address asked for (at most `MAX_ADDRESSES`), the certificate its
TLS server presents on the port given (443 when none is), unverified, as one
record: the subject's common names and organisation, the issuer, whether it is
self-signed, the validity dates, the serial number and the SHA-1 and SHA-256
fingerprints; then, in an Alternative names block, the certificate's DNS names
and IP addresses (at most `MAX_NAMES`). `tone` warning for an expired
certificate. Only public addresses are asked; the module waits at most
`TIMEOUT` seconds for each.
"""

import datetime
import ipaddress
import logging
import re
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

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

_SOURCE = 'TLSGrab'
_FAILED = 'The TLSGrab lookup failed; see the bot log for details.'
_USAGE = 'Please give an IP address, and a port when it is not `443`: such as `8.8.8.8` or `8.8.8.8:853`.'
# An IPv4 address with an optional port; an IPv6 address in brackets with an optional port.
_IPV4_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})(?::(.*))?$')
_IPV6_RE = re.compile(r'^\[([^\]]*)\](?::(.*))?$')
_PORT_RE = re.compile(r'[0-9]{1,5}')
_STRIP_RE = re.compile('[`|\n\r\'"]')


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


def _target(param):
    """(address, port) to connect to, or (None, why not) for anything else."""
    text = param.replace('[.]', '.').strip()
    match = _IPV4_RE.match(text) or _IPV6_RE.match(text)
    address, port = (match.group(1), match.group(2)) if match else (text, None)
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None, 'is not an IP address'
    if '%' in address:
        # An IPv6 zone names an interface on one machine, and ipaddress keeps any text after
        # the % (a backtick, a mention): refused, as cmdutils.classify() refuses it.
        return None, 'is refused: an IPv6 address with a zone (`%`) is no indicator'
    if port is None:
        port = '443'
    if not _PORT_RE.fullmatch(port) or not 0 < int(port) < 65536:
        return None, 'has no valid port: give one from 1 to 65535'
    # Not to the bot's own networks: private, shared (100.64.0.0/10), loopback, link-local, reserved and the like.
    if not ip.is_global:
        return None, 'is refused: it is not a public address'
    return ip, int(port)


def _when(cert, name):
    """A validity date, in UTC; cryptography before 42 has only the naive attribute."""
    return getattr(cert, name + '_utc', None) or getattr(cert, name).replace(tzinfo=datetime.timezone.utc)


def _names(cert):
    """The DNS names and IP addresses in the certificate's subjectAltName."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        return [], []
    return san.get_values_for_type(x509.DNSName), san.get_values_for_type(x509.IPAddress)


def _section(ip, port, cert):
    """The certificate as one kv record: its subject, issuer and dates, then its alternative names."""
    fields = [{'name': 'Address', 'value': str(ip), 'stixtype': 'ipv%d-addr' % ip.version},
              {'name': 'Port', 'value': port}]
    for attribute in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        fields.append({'name': 'Common name', 'value': attribute.value, 'stixtype': 'domain-name'})
    for attribute in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME):
        fields.append({'name': 'Organisation', 'value': attribute.value})
    fields.append({'name': 'Issuer', 'value': cert.issuer.rfc4514_string()})
    if cert.issuer == cert.subject:
        fields.append({'name': 'Self-signed', 'value': 'yes'})
    start, end = _when(cert, 'not_valid_before'), _when(cert, 'not_valid_after')
    expired = end < datetime.datetime.now(datetime.timezone.utc)
    fields += [
        {'name': 'Valid from', 'value': start.strftime('%Y-%m-%d %H:%M:%S UTC')},
        {'name': 'Valid until', 'value': end.strftime('%Y-%m-%d %H:%M:%S UTC') + (' (expired)' if expired else '')},
        {'name': 'Serial', 'value': '%x' % cert.serial_number},
        # Fingerprints to look the certificate up elsewhere (Shodan has SHA-1, Censys SHA-256); not a security use.
        {'name': 'SHA-1', 'value': cert.fingerprint(hashes.SHA1()).hex()},  # nosec B303
        {'name': 'SHA-256', 'value': cert.fingerprint(hashes.SHA256()).hex()},
    ]
    dns, addresses = _names(cert)
    names = [('DNS', name, 'domain-name') for name in dns]
    names += [('IP', address, 'ipv%d-addr' % address.version) for address in addresses]
    most = _setting('MAX_NAMES', 25)
    for kind, name, stixtype in names[:most]:
        fields.append({'name': kind, 'value': str(name), 'stixtype': stixtype, 'group': 'Alternative names'})
    if len(names) > most:
        fields.append({'name': 'Not shown', 'value': '%d more' % (len(names) - most), 'group': 'Alternative names'})
    section = {'preamble': f"Certificate of `{ip}` port `{port}`:", 'records': [{'fields': fields}], 'render': 'kv'}
    if expired:
        section['tone'] = 'warning'
    return section


def _grab(param):
    """The section for one address: its certificate, or why there is none."""
    ip, port = _target(param)
    if ip is None:
        asked = _plain(param)
        return {'preamble': f"`{asked}` {port}."}
    try:
        pem = ssl.get_server_certificate((str(ip), port), timeout=_setting('TIMEOUT', 5))
    except (OSError, ValueError) as error:
        log.info("tlsgrab: no certificate from %s port %s: %s", ip, port, error)
        return {'preamble': f"`{ip}` port `{port}`: no certificate could be retrieved."}
    try:
        cert = x509.load_pem_x509_certificate(pem.encode('ascii'))
    except ValueError:
        log.info("tlsgrab: the certificate of %s port %s could not be read", ip, port)
        return {'preamble': f"`{ip}` port `{port}`: the certificate could not be read."}
    return _section(ip, port, cert)


def process(command, channel, username, params, files, conn):
    if not params:
        return _text(_USAGE)
    try:
        most = _setting('MAX_ADDRESSES', 5)
        responses = [_grab(param) for param in params[:most]]
        if len(params) > most:
            responses.append({'preamble': f"{len(params) - most} more not checked: at most {most} addresses a command."})
        return {'source': _SOURCE, 'responses': responses}
    except Exception:
        log.exception("tlsgrab module error")
        return _text(_FAILED)
