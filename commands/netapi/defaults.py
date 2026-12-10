#!/usr/bin/env python3

BINDS = ['@netapi']
CHANS = ['debug']
APIURL = {
    'netapi':
        {
            'url': 'https://netapi.com/api-json/?method=compromised-check&value=',
            'key': None, # Not needed: the compromised check is free without a key (30 lookups a minute, 1,000 a day per IP)
        },
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<IPv4 address or domain>',
        'desc': 'Check an IPv4 address against the NetAPI honeypot attacker list (attacks on its sensors in the last 48 hours), or a domain against its malware and phishing domain list, with first and last seen and the reason. Example query is `@netapi 1.0.166.69`',
    },
}
