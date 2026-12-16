#!/usr/bin/env python3

BINDS = ['@threatfox', '@ioc', '@tf']
CHANS = ['debug']
APIURL = {
    'threatfox':   {
        'url': 'https://threatfox-api.abuse.ch/api/v1/',
        'key': '<your-threatfox-api-key-here>',
        },
}
# The most IOCs shown for one lookup, newest first.
MAX_RESULTS = 10
HELP = {
    'DEFAULT': {
        'args': '<IP address|domain|URL|MD5|SHA256>',
        'desc': 'Query ThreatFox for the IOCs it lists for an IP address (with any port), a domain or a URL, '
                'or for the IOCs of a sample by its MD5 or SHA256 hash.',
    },
}
