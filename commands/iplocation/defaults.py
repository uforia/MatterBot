#!/usr/bin/env python3

BINDS = ['@iplocation', '@il', '@geo', '@geolookup']
CHANS = ['debug']
APIURL = {
    'iplocation':    {'url': 'https://api.iplocation.net/?ip='},
}
HELP = {
    'DEFAULT': {
        'args': '<IP Address>',
        'desc': 'Returns the country and ISP IPLocation.net has for an IPv4 or IPv6 address. `@geo` and '
                '`@geolookup` are shared with geolookup, which answers for a latitude and longitude.',
    },
}
