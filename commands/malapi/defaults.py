#!/usr/bin/env python3

BINDS = ['@malapi', '@ma']
CHANS = ['debug']
APIURL = {
    'malapi': {
        # MalAPI.io maps Windows APIs to malware tradecraft / MITRE
        # techniques. URL_PATTERN is interpolated with `{api}` (case-
        # preserved) so the operator can retarget if the site path
        # changes. No auth required.
        'url_pattern': 'https://malapi.io/winapi/{api}',
        'key': '',
    },
}
MAX_TECHNIQUES = 12   # techniques named; past it, how many more there are
HELP = {
    'DEFAULT': {
        'args': '<Windows API name>',
        'desc': (
            'Look up a Windows API on malapi.io: the library it is in, the malware '
            'techniques it is used for, a short description, the addresses of its '
            'documentation and a sample, and a link to its page. No key needed.'
        ),
    },
}
