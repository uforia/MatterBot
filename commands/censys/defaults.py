#!/usr/bin/env python3

BINDS = ['@censys']
CHANS = ['debug']
APIURL = {
    # The Censys Platform API. `token` is a personal access token from
    # https://accounts.censys.io/settings/personal-access-tokens. `organization`
    # is the organization ID of a Starter or paid account; a Free account has
    # none and leaves it empty. (The Legacy Search API with its API ID and
    # secret was switched off on 30 September 2026.)
    'censys':   {'url': 'https://api.platform.censys.io/v3',
                 'token': '<your-personal-access-token-here>',
                 'organization': ''},
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': None,
        'desc': 'Query the Censys API for various types of information. This module '
                'will include a valid JSON response from Censys as a file upload, so '
                'you can reuse the information and do not need to repeat queries.',
    },
    'ip': {
        'args': '<ip address>',
        'desc': 'Do a Censys IP lookup: the host\'s network, location, operating system, labels, DNS names and '
                'vulnerabilities, and its services as a table, red for a host with a threat on one of its services, '
                'amber for one with a critical or high vulnerability.',
    },
    'cert': {
        'args': '<sha256 fingerprint>',
        'desc': 'Do a Censys certificate lookup: the certificate itself, and where it is offered (the second part needs an account that may search).',
    },
    'credits': {
        'args': None,
        'desc': 'Display the credits your Censys account has left.',
    },
    'account': {
        'args': None,
        'desc': 'Display the credits your Censys account has left.',
    },
}
