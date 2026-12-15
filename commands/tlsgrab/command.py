#!/usr/bin/env python3

import logging
import OpenSSL
import ipaddress
import re
import ssl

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


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def process(command, channel, username, params, files, conn):
    if len(params)>0:
        try:
            messages = []
            for param in params:
                CNs = []
                param = param.replace('[.]','.')
                if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$", param):
                    host = param.split(':')[0]
                    port = int(param.split(':')[1]) if ':' in param else 443
                    message = '**TLSGrab** Canonical names for `'+host+'`:`'+str(port)+'`: '
                    try:
                        host_ip = ipaddress.ip_address(host)
                    except ValueError:
                        messages.append({'text': message + 'invalid IP address.'})
                        continue
                    if (host_ip.is_private or host_ip.is_loopback or host_ip.is_link_local
                            or host_ip.is_multicast or host_ip.is_reserved or host_ip.is_unspecified):
                        messages.append({'text': message + 'refused — non-routable / internal address.'})
                        continue
                    try:
                        cert = ssl.get_server_certificate((host, port))
                        x509 = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, cert)
                        for component in x509.get_subject().get_components():
                            if component[0] == b'CN':
                                # The certificate is the remote server's: its names stay in their code span.
                                CNs.append(_cell(component[1].decode('utf-8')).replace('.','[.]'))
                        if len(CNs)>0:
                            message += '`'+'`, `'.join(CNs)+'`'
                    except:
                        message += 'could not be retrieved.'
                    messages.append({'text': message})
            return {'messages': messages}
        except Exception:
            log.exception("tlsgrab module error")
            return {'messages': [
                {'text': 'The TLSGrab lookup failed; see the bot log for details.'},
            ]}
