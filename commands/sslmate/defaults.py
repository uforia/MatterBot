#!/usr/bin/env python3

BINDS = ['@sslmate', '@ioc']
CHANS = ['debug']
APIURL = {
    'sslmate':  {'url': 'https://api.certspotter.com/v1/issuances?domain=',
                'key': '<your-API-key-here>'},
}
CONTENTTYPE = 'application/json'
EXPANDFIELDS = (
    'dns_names',
    'issuer.friendly_name',
    'issuer.caa_domains',
)
# The most certificates one lookup shows, the newest first.
MAX_ROWS = 20
HELP = {
    'DEFAULT': {
        'args': '<domain> or <url>',
        'desc': 'Query the SSLMate Certificate Transparency logs for the given domain name (or URL).',
    },
}
