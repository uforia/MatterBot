#!/usr/bin/env python3

BINDS = ['@tlsgrab', '@tg']
CHANS = ['debug']
# Seconds to wait for each server's certificate. TIMEOUT x MAX_ADDRESSES stays under the bot's
# command_timeout (30 seconds by default), after which the bot gives up on the command.
TIMEOUT = 5
# Addresses a command checks, and alternative names shown for each certificate.
MAX_ADDRESSES = 5
MAX_NAMES = 25
HELP = {
    'DEFAULT': {
        'args': '<IP address>[:optional port] ..., e.g.: 8.8.8.8:853 or [2001:4860:4860::8888]',
        'desc': 'Connect to each public IP address given (port 443 unless another is given) and show the '
                'TLS certificate it presents: subject, issuer, validity, fingerprints and alternative names.',
    },
}
