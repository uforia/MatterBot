#!/usr/bin/env python3

BINDS = ['@peeringdb', '@pdb']
CHANS = ['debug']
APIURL = {
    'peeringdb': {
        # Read endpoints are unauthenticated and quota-light. `key` is left
        # configurable so operators can drop in a PeeringDB API key for
        # higher rate limits or to query private fields, but it's optional.
        'url': 'https://www.peeringdb.com/api/',
        'key': '',
    },
}
MAX_IX = 10  # Internet exchanges shown, the most capacity first
MAX_FAC = 10  # Facilities shown
HELP = {
    'DEFAULT': {
        'args': '<ASN | AS<number>>',
        'desc': 'Look up an autonomous system on PeeringDB: its network record (type, scope, traffic ratio, '
                'IRR AS-set, peering policy, prefixes), its ports at internet exchanges and its facilities. '
                'No key needed.',
    },
}
