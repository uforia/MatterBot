#!/usr/bin/env python3

BINDS = ['@netlas', '@nl']
CHANS = ['debug']
APIURL = {
    'netlas': {
        # Free-tier registration at https://netlas.io/. Key sent as a
        # Bearer token in the Authorization header.
        'url': 'https://app.netlas.io/api/',
        'key': '<your-netlas-api-key-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_PORTS = 20      # rows in a host's ports table
MAX_DOMAINS = 15    # PTR names, domains, addresses and related domains in a host record
HELP = {
    'DEFAULT': {
        'args': '[host|whois] <IP|domain>',
        'desc': (
            'Netlas lookups: bare `@netlas <IP|domain>` returns the host record '
            '(addresses, names, network, ports, software, indicators of '
            'compromise). `whois <IP|domain>` returns the WHOIS record; for an '
            'address, the narrowest network it is in. Requires a free Netlas '
            'account (https://netlas.io/).'
        ),
    },
}
