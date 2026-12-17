#!/usr/bin/env python3

BINDS = ['@leakix', '@li']
CHANS = ['debug']
# Note: if you use multiple API keys and you get banned, it's your own fault.
APIURL = {
    'leakix':   {'url': 'https://leakix.net/',
                 'key': ['<your-api-key>',]},
}
CONTENTTYPE = 'application/json'
MAX_ROWS = 10       # services and subdomains shown; the JSON files have them all
LEAKLIMIT = 10      # leaks shown, the most severe first
HELP = {
    'DEFAULT': {
        'args': '<IP|domain|URL>',
        'desc': 'What LeakIX knows about a host or a domain: its services, the leaks LeakIX found on them, the most severe'
                ' first, and for a domain its subdomains.',
    },
}
