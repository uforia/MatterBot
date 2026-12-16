#!/usr/bin/env python3

BINDS = ['@validin', '@vd']
CHANS = ['debug']
APIURL = {
    'validin': {
        # Free-tier registration at https://app.validin.com/. Bearer token via
        # Authorization header.
        'url': 'https://app.validin.com/api/axon/',
        'key': '<your-validin-api-token-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_RECORDS_PER_TYPE = 8
HELP = {
    'DEFAULT': {
        'args': '<domain|IP>',
        'desc': (
            'Validin DNS history lookup for a domain or IP. Auto-routes to '
            '/domain/dns/history or /ip/dns/history. Returns the historical '
            'records of each type (A, AAAA, NS and others), the latest first, '
            'with the dates they were first and last seen. '
            'Requires a Validin account (https://app.validin.com/).'
        ),
    },
}
