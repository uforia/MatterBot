#!/usr/bin/env python3

BINDS = ['@asnwhois', '@asn']
CHANS = ['debug']
APIURL = {
    'asnwhois':   {'url': 'https://api.asrank.caida.org/v2/restful/asns/'},
    'osmdata':    {'url': 'https://nominatim.openstreetmap.org/reverse?'},
}
HELP = {
    'DEFAULT': {
        'args': '<ASN>',
        'desc': 'Look up an AS number (`AS15169` or `15169`) in CAIDA ASRank: its name, country, registry, rank, peers, '
                'providers, customers and customer cone, and the address OpenStreetMap has for its coordinates.',
    },
}
