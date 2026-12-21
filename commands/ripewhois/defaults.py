#!/usr/bin/env python3

BINDS = ['@ripewhois', '@ioc']
CHANS = ['debug']
APIURL = {
    'ripewhois':   {'url': 'https://stat.ripe.net/data/whois/data.json?resource='},
    'ripestat':    {'url': 'https://stat.ripe.net/data/'},
}
CONTENTTYPE = 'application/json'
# For an AS number: the holder and ROA status of at most this many of the
# prefixes it announced, the ones that stand out first. Each costs two RIPEstat
# requests; the rest are counted, not shown.
MAX_PREFIXES = 20
# RIPEstat asks every caller to name itself, and to register that name above
# 1,000 requests a day. Set it to the name you register; empty sends none.
SOURCEAPP = ''
HELP = {
    'DEFAULT': {
        'args': '<IPv4 address, CIDR range or AS number>',
        'desc': 'Query RIPEstat: for an address or a range its registry record (holder, '
                'maintainers, origin AS), which AS announces it now and whether a ROA covers '
                'that, and which ASes announced it before; for an AS number its record, the '
                'prefixes it announced in the last two weeks, and the holder and ROA status '
                'of the ones that stand out.',
    },
}
