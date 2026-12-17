#!/usr/bin/env python3

BINDS = ['@haveibeenpwnd', '@hibp']
CHANS = ['debug']
APIURL = {
    'hibp_email':   {'url': 'https://haveibeenpwned.com/api/v3/breachedaccount/'},
    'hibp_domain':  {'url': 'https://haveibeenpwned.com/api/v3/breacheddomain/'},
    'hibp_breach':  {'url': 'https://haveibeenpwned.com/api/v3/breach/'},
    # Needed for `email` and `domain`; `breach` needs no key and is sent none.
    'hibp':         {'key': '<your-api-key-here>'}
}
CONTENTTYPE = 'application/json'
MAX_ROWS = 25       # breaches of an address, or addresses on a domain; the JSON file has them all
HELP = {
    'DEFAULT': {
        'args': '<searchtype email|breach|domain> <search value>',
        'desc': 'Option `email` returns the breaches an email address is in, newest first; option `breach` returns what HIBP'
                ' knows about a breach; option `domain` returns the breached email addresses on a domain verified for your'
                ' HIBP key. Example query for querying breaches for an email is "@hibp email testuser@example.com".'
                ' Example query for searching a breach is "@hibp breach adobe"',
    },
}
