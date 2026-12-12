#!/usr/bin/env python3

# Not bound to @ioc: every lookup counts against the account's monthly Iris
# Investigate quota. Add '@ioc' in settings.py to have it answer there too.
BINDS = ['@domaintools', '@dt']
CHANS = ['debug']
APIURL = {
    'domaintools': {
        # Needs an enterprise account that is authorized for Iris Investigate.
        # The key is made by the group's API administrator at
        # https://research.domaintools.com/ (Account > API Admin).
        'url': 'https://api.domaintools.com/v1/iris-investigate/',
        'key': '<your-domaintools-api-key-here>',
    },
}
CONTENTTYPE = 'application/json'
# How many domains an IP address lookup shows, and how many IP addresses, name
# servers, mail servers and tags a domain lookup shows.
ENTRIES = 10
MAX_ITEMS = 5
HELP = {
    'DEFAULT': {
        'args': '<domain|IPv4 address>',
        'desc': 'Query DomainTools Iris Investigate. A domain returns its risk score, registration, hosting, name servers and mail servers. An IPv4 address returns the domains that point at it, highest risk score first. Requires a DomainTools enterprise account with Iris Investigate. Example query is `@domaintools example.com`',
    },
}
