#!/usr/bin/env python3

BINDS = ['@geo', '@geolookup', '@gl']
CHANS = ['debug']
APIURL = {
    'osmdata':    {'url': 'https://nominatim.openstreetmap.org/reverse?'},
}
HELP = {
    'DEFAULT': {
        'args': '<latitude> <longitude>',
        'desc': 'Returns the address OpenStreetMap has for a latitude and longitude, typed as `52.3731 4.8926` or `52.3731,4.8926`.',
    },
}
