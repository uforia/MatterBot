#!/usr/bin/env python3

BINDS = ['@variot', '@vi', '@ioc']
CHANS = ['debug']
APIURL = {
    'variot':
        {
            'url': 'https://www.variotdbs.pl/api/',
            'key': None, # Consider signing up to be able to do mome than 100 queries per day
        },
}
CONTENTTYPE = 'application/json'
LIMIT = 10
HELP = {
    'DEFAULT': {
        'args': '<exploit>, <search> or <vuln>',
        'desc': 'Search the VARIoT database for text or query it for information on a vulnerability '
                'or exploit. VAR Vulnerability and Exploit Identifiers are formatted as `VAR-YEARMONTH-ENUMERATOR` '
                'or `VAR-E-YEARMONTH-ENUMERATOR`.',
    },
    'search': {
        'args': '<text> [limit:<limit>]',
        'desc': 'Search the VARIoT database: a CVE ID is looked up as a CVE, other text in the titles and '
                'descriptions. The first `%s` results are shown, with a link to the rest.' % LIMIT,
    },
    'vuln': {
        'args': '<VAR ID>',
        'desc': 'Display information for the vulnerability with the given ID, e.g. `vuln VAR-202404-0001`.',
    },
    'exploit': {
        'args': '<VAR-E ID>',
        'desc': 'Display information for the exploit with the given ID, e.g. `VAR-E-202403-0059`.',
    },
}
