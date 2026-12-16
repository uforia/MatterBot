#!/usr/bin/env python3

BINDS = ['@proxycheck', '@pc']
CHANS = ['debug']
APIURL = {
    'proxycheck':
        {
            'url': 'https://proxycheck.io/v3/',
            'key': None, # Consider signing up for the free tier to be able to do momre queries per day
        },
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<IP address> or <E-mail>',
        'desc': 'Query the ProxyCheck API for an IP or email address: its network, location, risk score, the '
                'kinds of proxy or service it is flagged as, and the attacks seen from it.',
    },
}
