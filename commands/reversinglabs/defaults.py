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
# A hash lookup attaches the sample as the A1000 sends it. A sample that has not arrived this many
# seconds after the command started is left out, with a note. MatterBot gives up on a command after
# Matterbot.command_timeout (30 seconds by default), so keep this below it.
SAMPLE_SECONDS = 20
HELP = {
    'DEFAULT': {
        'args': '[ip|host|url|hash] <value>',
        'desc': 'Query ReversingLabs for an IP address, a domain, a URL or a file hash. A1000 (Spectra Analyze) answers all four; '
                'for a hash TitaniumCloud (Spectra Intelligence) adds its malware presence, and the A1000 sample is attached '
                'as the A1000 sends it.',
    },
}
