#!/usr/bin/env python3

BINDS = ['@qualys', '@ql']
CHANS = ['debug']
APIURL = {
    'qualys':   {
        # Both on the API gateway of your Qualys platform:
        # https://www.qualys.com/platform-identification/
        'jwt':  'https://gateway.qg1.apps.qualys.com/auth',
        'am': 'https://gateway.qg1.apps.qualys.com/rest/2.0/search/am/asset',
        'username': '<your-username>',
        'password': '<your-password>',
    },
}
CONTENTTYPE = 'application/json'
MAX_ASSETS = 10     # assets shown for `ip` and `host`; the JSON file has them all
MAX_ROWS = 50       # product versions shown for `software`; the CSV file has them all
MAX_PAGES = 50      # pages of 100 assets the `software` search reads
HELP = {
    'DEFAULT': {
        'args': '<ip|host|software|sw|publisher> <value>',
        'desc': 'Query your company\'s Qualys CyberSecurity Asset Management for its assets. A bare IP address is looked up.',
    },
    'domain': {
        'args': '<domain>',
        'desc': 'Not implemented yet: search by `host` instead.',
    },
    'host': {
        'args': '<hostname>',
        'desc': 'Look up all Qualys information for a specific hostname, e.g. `... host srv01.example.com`',
    },
    'ip': {
        'args': '<IP address>',
        'desc': 'Look up all Qualys information for a specific IP address, e.g. `... ip 10.0.0.4`',
    },
    'publisher': {
        'args': '<string>',
        'desc': 'This is an alias for the `software` query.'
    },
    'software': {
        'args': '<string>',
        'desc': 'Search through the Qualys database for all assets running <software>, e.g. `... software apache`. '
                'Please be aware that this potentially is a very time-intensive lookup (several minutes). Try be as specific as possible!',
    },
    'sw': {
        'args': '<string>',
        'desc': 'This is an alias for the `software` query.'
    },
}
