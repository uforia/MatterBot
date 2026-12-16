#!/usr/bin/env python3

BINDS = ['@d3fend', '@d3']
CHANS = ['debug']
APIURL = {
    'd3fend': {
        # MITRE D3FEND knowledge graph — no auth, public API.
        # https://d3fend.mitre.org/api-docs/
        'url': 'https://d3fend.mitre.org/api/',
        'key': '',
    },
}
MAX_COUNTERS = 15   # countermeasures shown, by tactic; a note says how many there are
HELP = {
    'DEFAULT': {
        'args': '<ATT&CK technique ID>',
        'desc': (
            'Look up the D3FEND countermeasures to an ATT&CK technique '
            '(e.g. `@d3fend T1055`, `@d3fend T1055.012`): the technique, and each '
            'countermeasure with its tactic and the artifacts it acts on, by tactic, '
            'linked to its page on D3FEND. Companion to the @attackmatrix command. No key needed.'
        ),
    },
}
