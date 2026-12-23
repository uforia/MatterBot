#!/usr/bin/env python3

BINDS = ['@vulncheck', '@vc']
CHANS = ['debug']
APIURL = {
    'vulncheck': {
        # Free-tier "Community" data is included; register at
        # https://vulncheck.com/ for an API token.
        'url': 'https://api.vulncheck.com/v3/',
        'key': '<your-vulncheck-api-token-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_REFERENCES = 8
MAX_DESC_CHARS = 800
MAX_C2_RECORDS = 10
HELP = {
    'DEFAULT': {
        'args': '<CVE-YYYY-NNNN+ | IPv4 address | domain>',
        'desc': 'Query VulnCheck for CVE detail (description, CVSS, CWE, references) and its exploitation (exploits, KEV, EPSS), '
                'or for an IPv4 address or a domain, what VulnCheck C2 Intelligence has seen of it as command-and-control or '
                'attacker infrastructure. Requires a free VulnCheck account (https://vulncheck.com/).',
    },
}
