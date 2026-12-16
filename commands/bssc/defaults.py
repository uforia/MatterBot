#!/usr/bin/env python3

BINDS = ['@bssc', '@ioc']
CHANS = ['debug']
APIURL = {
    # `url` is the Threat Intel Insight API on your region's host; the token is asked from /v1/oauth2/tokens on
    # the same host. `key` is the client ID and secret as `client_id:client_secret` in Base64: the console's
    # "OAuth Client Credentials" string.
    'bssc':   {'url': 'https://api.sep.securitycloud.symantec.com/v1/threat-intel/insight',
               'key': '<your-API-key-here>'},
}
HELP = {
    'DEFAULT': {
        'args': '<SHA256>, <IP address>, <domain> or <URL>',
        'desc': 'Query the Broadcom Symantec Security Cloud for the given file hash, IP address, domain name or URL.',
    },
}
