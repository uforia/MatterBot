"""tlsgrab shows the TLS certificate a public IP address presents, one record per address.

The certificate is read with `cryptography`. These tests read it through the
`certificate` fake of tests/test_command_render.py, where the answer is the
certificate; when `cryptography` itself is installed, RealCertificateTest also
reads certificates made here.
"""

import contextlib
import datetime
import importlib
import ipaddress
import json
import ssl
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402
from test_command_render import FAKES  # noqa: E402

LATER = int(datetime.datetime(2100, 1, 1, tzinfo=datetime.timezone.utc).timestamp())
EARLIER = int(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc).timestamp())


def _cert(**extra):
    answer = {'subject': [['CN', 'example.com'], ['O', 'Example Org']], 'issuer': [['CN', 'Example CA']],
              'dns': ['example.com', 'www.example.com'], 'ip': ['192.0.2.1'],
              'not_before': EARLIER, 'not_after': LATER, 'serial': 0x1234}
    answer.update(extra)
    return answer


def _run(params, certificate=None, settings=None, fetch=None):
    """process(params) with every server presenting `certificate`, or `fetch` standing in for the TLS client.

    Returns (reply text, the reply, [(address, kwargs)] the module asked for)."""
    asked = []
    wire = types.SimpleNamespace(payload=certificate if certificate is not None else _cert())
    with harness._isolated(REPO_ROOT), FAKES['certificate'](wire):
        default = ssl.get_server_certificate

        def get_server_certificate(address, **kwargs):
            asked.append((address, kwargs))
            return fetch(address) if fetch else default(address, **kwargs)
        with mock.patch.object(ssl, 'get_server_certificate', get_server_certificate):
            command = importlib.import_module('commands.tlsgrab.command')
            for name, value in (settings or {}).items():
                setattr(command.settings, name, value)
            reply = command.process('@tlsgrab', 'debug', 'alice', list(params), [], None)
    return '\n'.join(m['text'] for m in to_legacy(reply)['messages']), reply, asked


def _fields(reply, index=0):
    return [(f['name'], f['value'], f.get('stixtype'), f.get('group'))
            for f in reply['responses'][index]['records'][0]['fields']]


class TlsgrabTest(unittest.TestCase):

    def test_the_certificate_is_one_record(self):
        text, reply, asked = _run(['8.8.8.8'])
        self.assertEqual(asked, [(('8.8.8.8', 443), {'timeout': 5})])
        self.assertEqual(reply['source'], 'TLSGrab')
        section = reply['responses'][0]
        self.assertEqual(section['render'], 'kv')
        self.assertNotIn('tone', section)
        fields = _fields(reply)
        self.assertEqual(fields[:6], [
            ('Address', '8.8.8.8', 'ipv4-addr', None), ('Port', 443, None, None),
            ('Common name', 'example.com', 'domain-name', None), ('Organisation', 'Example Org', None, None),
            ('Issuer', 'CN=Example CA', None, None), ('Valid from', '2026-01-01 00:00:00 UTC', None, None)])
        self.assertIn(('Valid until', '2100-01-01 00:00:00 UTC', None, None), fields)
        self.assertIn(('Serial', '1234', None, None), fields)
        self.assertEqual([name for name, *_ in fields if name.startswith('SHA')], ['SHA-1', 'SHA-256'])
        self.assertEqual([f for f in fields if f[3]], [
            ('DNS', 'example.com', 'domain-name', 'Alternative names'),
            ('DNS', 'www.example.com', 'domain-name', 'Alternative names'),
            ('IP', '192.0.2.1', 'ipv4-addr', 'Alternative names')])
        self.assertNotIn('Self-signed', [name for name, *_ in fields])
        self.assertIn('Certificate of `8.8.8.8` port `443`:', text)
        self.assertIn('`www[.]example.com`', text)

    def test_a_self_signed_certificate_says_so(self):
        _, reply, _ = _run(['8.8.8.8'], _cert(issuer=[['CN', 'example.com'], ['O', 'Example Org']]))
        self.assertIn(('Self-signed', 'yes', None, None), _fields(reply))

    def test_an_expired_certificate_is_a_warning(self):
        _, reply, _ = _run(['8.8.8.8'], _cert(not_after=EARLIER + 3600))
        self.assertEqual(reply['responses'][0]['tone'], 'warning')
        self.assertIn(('Valid until', '2026-01-01 01:00:00 UTC (expired)', None, None), _fields(reply))

    def test_no_alternative_names_no_block(self):
        _, reply, _ = _run(['8.8.8.8'], _cert(dns=[], ip=[]))
        self.assertFalse([f for f in _fields(reply) if f[3]])

    def test_alternative_names_are_capped(self):
        names = ['n%d.example.com' % i for i in range(30)]
        _, reply, _ = _run(['8.8.8.8'], _cert(dns=names, ip=['2001:db8::1']), settings={'MAX_NAMES': 25})
        grouped = [f for f in _fields(reply) if f[3]]
        self.assertEqual(len(grouped), 26)
        self.assertEqual(grouped[-1], ('Not shown', '6 more', None, 'Alternative names'))

    def test_ports_and_ipv6(self):
        _, reply, asked = _run(['8.8.8.8:853', '8[.]8[.]4[.]4', '[2001:4860:4860::8888]:853', '2001:4860:4860::8844'])
        self.assertEqual([address for address, _ in asked], [
            ('8.8.8.8', 853), ('8.8.4.4', 443), ('2001:4860:4860::8888', 853), ('2001:4860:4860::8844', 443)])
        self.assertEqual(_fields(reply, 2)[0], ('Address', '2001:4860:4860::8888', 'ipv6-addr', None))

    def test_no_valid_port_is_refused(self):
        params = ['8.8.8.8:', '8.8.8.8:0', '8.8.8.8:65536', '8.8.8.8:https', '8.8.8.8:٤٤٣']
        text, reply, asked = _run(params, settings={'MAX_ADDRESSES': 10})
        self.assertEqual(asked, [])
        self.assertEqual(len(reply['responses']), 5)
        self.assertEqual(text.count('has no valid port: give one from 1 to 65535.'), 5)

    def test_addresses_that_are_not_public_are_refused(self):
        params = ['10.0.0.1', '127.0.0.1:8443', '100.64.0.1', '169.254.169.254:80', '192.0.2.1', '[::1]',
                  '[::ffff:10.0.0.1]', 'fd00::1', '0.0.0.0']
        text, reply, asked = _run(params, settings={'MAX_ADDRESSES': 10})
        self.assertEqual(asked, [])
        self.assertEqual(text.count('is refused: it is not a public address.'), len(params))

    def test_an_ipv6_address_with_a_zone_is_refused(self):
        params = ['2001:db8::1%`@all`', '[2001:db8::1%eth0]:443', 'fe80::1%eth0']
        text, _, asked = _run(params, settings={'MAX_ADDRESSES': 10})
        self.assertEqual(asked, [])
        self.assertEqual(text.count('is refused: an IPv6 address with a zone (`%`) is no indicator.'), len(params))
        self.assertEqual(harness._escapes(text)[0], [])
        self.assertIn('`example%.com` is not an IP address.', _run(['example%.com'])[0])

    def test_what_is_not_an_address(self):
        text, _, asked = _run(['example.com', '999.1.1.1', 'x`@all|y'])
        self.assertEqual(asked, [])
        self.assertIn('`example.com` is not an IP address.', text)
        self.assertIn('`999.1.1.1` is not an IP address.', text)
        self.assertIn('`x @all y` is not an IP address.', text)
        self.assertNotIn('`x`', text)

    def test_a_server_without_a_certificate(self):
        def fetch(address):
            if address[0] == '8.8.8.8':
                raise ssl.SSLError('handshake failure')
            raise TimeoutError('timed out')
        text, reply, asked = _run(['8.8.8.8', '1.1.1.1'], fetch=fetch)
        self.assertEqual(len(asked), 2)
        self.assertIn('`8.8.8.8` port `443`: no certificate could be retrieved.', text)
        self.assertIn('`1.1.1.1` port `443`: no certificate could be retrieved.', text)

    def test_what_is_no_certificate(self):
        text, _, _ = _run(['8.8.8.8'], _cert(ip=['not an address']))
        self.assertIn('`8.8.8.8` port `443`: the certificate could not be read.', text)

    def test_at_most_max_addresses(self):
        params = ['8.8.8.%d' % i for i in range(1, 8)]
        text, reply, asked = _run(params, settings={'MAX_ADDRESSES': 5})
        self.assertEqual(len(asked), 5)
        self.assertEqual(reply['responses'][-1], {'preamble': '2 more not checked: at most 5 addresses a command.'})

    def test_timeout_setting(self):
        _, _, asked = _run(['8.8.8.8'], settings={'TIMEOUT': 3})
        self.assertEqual(asked[0][1], {'timeout': 3})

    def test_nothing_asked_gets_the_usage(self):
        text, reply, asked = _run([])
        self.assertIn('Please give an IP address', text)
        self.assertNotIn('responses', reply)

    def test_an_unexpected_error_is_logged_not_shown(self):
        def fetch(address):
            raise RuntimeError('secret detail')
        text, _, _ = _run(['8.8.8.8'], fetch=fetch)
        self.assertEqual(text, 'The TLSGrab lookup failed; see the bot log for details.')


def _real_cryptography():
    with contextlib.suppress(ImportError):
        from cryptography import x509  # noqa: F401
        return True
    return False


@unittest.skipUnless(_real_cryptography(), 'cryptography is not installed')
class RealCertificateTest(unittest.TestCase):
    """The module on certificates `cryptography` makes, without the fake."""

    def _pem(self, names, addresses, days):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        key = ec.generate_private_key(ec.SECP384R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')])
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Example CA')])
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                   .serial_number(0xABCDEF).not_valid_before(now - datetime.timedelta(days=400))
                   .not_valid_after(now + datetime.timedelta(days=days)))
        alt = [x509.DNSName(name) for name in names] + [x509.IPAddress(ipaddress.ip_address(a)) for a in addresses]
        if alt:
            builder = builder.add_extension(x509.SubjectAlternativeName(alt), critical=False)
        cert = builder.sign(key, hashes.SHA384())
        return cert.public_bytes(serialization.Encoding.PEM).decode('ascii'), cert.fingerprint(hashes.SHA256()).hex()

    def _run(self, pem):
        with harness._isolated(REPO_ROOT), mock.patch.object(ssl, 'get_server_certificate', lambda address, **kw: pem):
            command = importlib.import_module('commands.tlsgrab.command')
            return command.process('@tlsgrab', 'debug', 'alice', ['8.8.8.8'], [], None)

    def test_a_certificate(self):
        pem, sha256 = self._pem(['example.com', '*.example.com'], ['192.0.2.1', '2001:db8::1'], 90)
        reply = self._run(pem)
        fields = _fields(reply)
        self.assertIn(('Common name', 'example.com', 'domain-name', None), fields)
        self.assertIn(('Issuer', 'CN=Example CA', None, None), fields)
        self.assertIn(('Serial', 'abcdef', None, None), fields)
        self.assertIn(('SHA-256', sha256, None, None), fields)
        self.assertEqual([f[:3] for f in fields if f[3]], [
            ('DNS', 'example.com', 'domain-name'), ('DNS', '*.example.com', 'domain-name'),
            ('IP', '192.0.2.1', 'ipv4-addr'), ('IP', '2001:db8::1', 'ipv6-addr')])
        self.assertNotIn('tone', reply['responses'][0])
        self.assertIn('Certificate of', json.dumps(to_legacy(reply)))

    def test_an_expired_certificate_without_names(self):
        pem, _ = self._pem([], [], -30)
        reply = self._run(pem)
        self.assertEqual(reply['responses'][0]['tone'], 'warning')
        self.assertFalse([f for f in _fields(reply) if f[3]])


if __name__ == '__main__':
    unittest.main()
