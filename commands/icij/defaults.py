#!/usr/bin/env python3

BINDS = ['@icij', '@offshoreleaks']
CHANS = ['debug']
APIURL = {
    'icij':
        {
            'url': 'https://offshoreleaks.icij.org/api/v1/reconcile',
            'node': 'https://offshoreleaks.icij.org/nodes/',
            'key': None, # Not needed: the reconciliation API is public
        },
}
CONTENTTYPE = 'application/json'
LIMIT = 10 # Matches shown per search
HELP = {
    'DEFAULT': {
        'args': '<name of a company, person or address>',
        'desc': 'Search the ICIJ Offshore Leaks Database (Panama Papers, Paradise Papers, Pandora Papers and others) for entities, officers, intermediaries and addresses with a similar name. Names are matched by similarity, and a listing is not evidence of wrongdoing. Example query is `@icij Mossack Fonseca`',
    },
}
