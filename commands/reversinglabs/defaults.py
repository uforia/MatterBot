#!/usr/bin/env python3

BINDS = ['@a1000', '@a1k', '@reversinglabs', '@rl', '@ioc']
CHANS = ['debug']
APIURL = {
    'a1000':   {
        'url': 'https://a1000.reversinglabs.com/api/',
        'key': '<your-a1000-key-here>',
    },
    'ticloud': {
        'url': 'https://data.reversinglabs.com/api/',
        'username': '<your-TICloud-username-here>',
        'password': '<your-TICloud-password-here>',
    },
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '[ip|host|url|hash] <value>',
        'desc': 'Query ReversingLabs for an IP address, a domain, a URL or a file hash. A1000 (Spectra Analyze) answers all four; '
                'for a hash TitaniumCloud (Spectra Intelligence) adds its malware presence. A sample is linked on the A1000, '
                'not attached.',
    },
}
