#!/usr/bin/env python3

BINDS = ['@threatbook', '@tb', '@ioc']
CHANS = ['debug']
APIURL = {
    'threatbook': {
        # Community API base. It documents one endpoint, the IP report
        # (POST ip, key and address in the query string), with 50 free
        # requests a day: https://docs.threatbook.io/api-reference/enrichment/ip-report-v1
        # Free tier requires registration at https://threatbook.io/.
        'url': 'https://api.threatbook.io/v1/community/',
        'key': '<your-threatbook-api-key-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_JUDGMENTS = 10      # verdicts listed
MAX_PORTS = 20          # rows in the open ports table
MAX_CERTIFICATES = 10   # rows in the certificates table
HELP = {
    'DEFAULT': {
        'args': '<IP>',
        'desc': 'ThreatBook Community IP report: verdicts, whitelist, first and last seen, location, carrier, AS, open ports and certificates. IP addresses only: the Community API has no domain or file lookup. Requires a free ThreatBook account (https://threatbook.io/).',
    },
}
