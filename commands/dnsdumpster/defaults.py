#!/usr/bin/env python3

BINDS = ['@dnsdumpster', '@dns']
CHANS = ['debug']
APIURL = {
    'dnsdumpster': {
        'url': 'https://api.dnsdumpster.com/domain/',
        'key': '<your-api-key-here>'
        }

}
CONTENTTYPE = 'application/json'
MAX_ROWS = 25       # rows per record type; the JSON file has them all
HELP = {
    'DEFAULT': {
        'args': '<domain> [record types]',
        'desc': 'Returns the DNS records DNSDumpster knows for a domain, a row per address. Example query is `@dnsdumpster domain.com`.'
                ' Optionally you can specify specific record types eg. `@dnsdumpster domain.com a, mx`.'
                ' If no records types are specified, all records types (`a`, `cname`, `mx`, `ns`) are shown.',
    },
}
