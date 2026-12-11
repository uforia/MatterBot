#!/usr/bin/env python3

BINDS = ['@ip2locationio', '@ip2l']
CHANS = ['debug']
APIURL = {
    'ip2locationio':
        {
            'url': 'https://api.ip2location.io/',
            'key': None, # Optional: without a key the API allows 1,000 lookups a day. A free key (https://www.ip2location.io/sign-up) raises that to 50,000 a month.
        },
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<IP address>',
        'desc': 'Query the IP2Location.io API for the location, ASN and proxy flag of an IP address. Example query is `@ip2locationio 8.8.8.8`',
    },
}
