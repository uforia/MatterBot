#!/usr/bin/env python3

BINDS = ['@euvd']
CHANS = ['debug']
APIURL = {
    'euvd':
        {
            'url': 'https://euvdservices.enisa.europa.eu/api/',
        },
}
# The most pages of 100 results one search reads; EUVD has tens of thousands for a word such as `linux`.
MAX_PAGES = 5
HELP = {
    'DEFAULT': {
        'args': '<CVE ID>',
        'desc': 'Query ENISA\'s EU Vulnerability Database. A CVE ID shows its EUVD record; the subcommands '
                'are `search` and `euvd`.',
    },
    'search': {
        'args': '<keyword> [<keyword> ...] [cvss:<low|medium|high|critical>]',
        'desc': 'Search the EUVD for vulnerabilities that match the keywords, optionally only those of at least the '
                'given CVSS rating. The 10 most recently updated are shown; with more, every result read is attached '
                'as a CSV. At most MAX_PAGES pages of 100 are read.',
    },
    'euvd': {
        'args': '<EUVD ID>',
        'desc': 'Show the EUVD record for the given EUVD ID, such as `EUVD-2021-34768`.',
    },
}
