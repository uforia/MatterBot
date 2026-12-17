#!/usr/bin/env python3

BINDS = ['@apivoid', '@av']
CHANS = ['debug']
APIURL = {
    'apivoid': {
        # APIVoid's v2 API: a POST with the key in an X-API-Key header.
        # A key from the v1 dashboard does not work with v2.
        # https://docs.apivoid.com/migrate-to-v2/
        'url': 'https://api.apivoid.com/v2/',
        'key': '<your-apivoid-api-key-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_DETECTIONS = 10     # engines shown that list the target; the JSON file has them all
MAX_RECORDS = 25        # DNS records shown
DNS_TYPES = 'A,AAAA,MX,NS,TXT,SOA,CAA,DMARC'    # what `dnslookup` asks for
INCLUDE_DOMAIN_AGE = False      # `domainrep` asks for the domain's age: one more credit per call
HELP = {
    'DEFAULT': {
        'args': '<iprep|domainrep|urlrep|dnslookup> <target>',
        'desc': (
            'APIVoid lookups. Subcommands: `iprep <ip>`, '
            '`domainrep <domain>`, `urlrep <url>`, `dnslookup <domain>`. '
            'A bare address, domain or URL gets its reputation looked up. '
            'Each call uses credits: 1, or 5 for `urlrep`. Requires an APIVoid '
            'account (https://www.apivoid.com/).'
        ),
    },
}
