#!/usr/bin/env python3

BINDS = ['@onyphe', '@op']
CHANS = ['debug']
APIURL = {
    'onyphe': {
        # Free-tier registration at https://www.onyphe.io/. Bearer token via
        # Authorization header; asks the /summary and /simple paths, which hold
        # the last 30 days.
        'url': 'https://www.onyphe.io/api/v2/',
        'key': '<your-onyphe-api-token-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_RECORDS = 10    # rows in each category's table
HELP = {
    'DEFAULT': {
        'args': '[summary|resolver|threatlist|ctl|datascan] <target>',
        'desc': (
            'Onyphe lookups, the last 30 days: bare `@onyphe <IP|domain|host>` '
            'returns the summary, a table per category; `resolver <IP|domain>` '
            'for DNS, `threatlist <IP>` for threat-feed membership, `ctl '
            '<domain>` for Certificate Transparency entries, `datascan <IP>` for '
            'the services seen. Requires a free Onyphe account '
            '(https://www.onyphe.io/).'
        ),
    },
}
