#!/usr/bin/env python3

BINDS = ['@botscout']
CHANS = ['debug']
APIURL = {
    'botscout':
        {
            'url': 'https://botscout.com/test/?all=',
            'key': None, # Add your Botscout API key here, if you have one
        },
}
HELP = {
    'DEFAULT': {
        'args': 'An <IP address>, <email address> or <name>',
        'desc': 'Ask BotScout whether an IP address, e-mail address or name is listed as a bot, '
                'and how often it was seen as each kind of value.',
    },
}
