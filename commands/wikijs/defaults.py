#!/usr/bin/env python3

BINDS = ['@wiki', '@wikijs']
CHANS = ['debug']
WIKIURL = '<your-wikijs-webaddress-for-linking>'
APIENDPOINT = '<your-Microsoft-Azure-Cloud-Search-url>'
INDEX = '<Azure Cloud Search Index name>'
CONTENTTYPE = 'application/json'
APIKEY = '<your-API-key>'
# Pages listed in one reply.
MAX_ROWS = 20
HELP = {
    'DEFAULT': {
        'args': '<search terms/text>',
        'desc': 'Search your Wiki.js instance (its Azure AI Search index) and list the pages that hold every word '
                'given, with a link to each.',
    },
}
