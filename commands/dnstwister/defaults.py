#!/usr/bin/env python3

BINDS = ['@dnstwister']
CHANS = ['debug']
APIURL = {
    'dnstwister':
        {
            'url': 'https://dnstwister.report/api/',
            'key': None, # Not needed: the public API is free without a key, "as long as you don't abuse it"
        },
}
CONTENTTYPE = 'application/json'
# Requests to dnstwister.report per command: 1 to generate the lookalikes, then 2 for
# each lookalike checked (address and mail server), so 101 checks at most 50 of them.
MAX_REQUESTS = 101
CONCURRENCY = 4 # Requests in flight at once
TIMEOUT = (5, 10) # (connect, read) seconds per request
# Seconds a command spends before it answers with what it has. MatterBot gives up on a
# command after Matterbot.command_timeout (30 seconds by default), so keep this below it.
DEADLINE = 20
MAX_ROWS = 25 # Lookalikes listed in the reply
HELP = {
    'DEFAULT': {
        'args': '<domain>',
        'desc': 'Find registered lookalike (typosquatting) domains of a domain with the dnstwister.report public API: the service generates the lookalikes, then each is checked for an IP address and a mail server (MX). Unlike `@dnstwist` it needs no local install and adds the mail server check, but it sends the domain and its lookalikes to a third-party service and checks a limited number of lookalikes per command (the reply says how many). Example query is `@dnstwister example.com`',
    },
}
