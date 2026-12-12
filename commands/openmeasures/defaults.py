#!/usr/bin/env python3

BINDS = ['@openmeasures', '@om']
CHANS = ['debug']
APIURL = {
    'openmeasures': {
        # Open Measures public API — https://api.openmeasures.io/docs
        # Free tier is ~39 requests/day per source IP, no auth required, and
        # only serves posts older than about six months.
        # A paid key (X-API-KEY header) raises the limit.
        'url': 'https://api.openmeasures.io/',
        'key': '',
    },
}
CONTENTTYPE = 'application/json'
# The platforms searched. The API takes one site per request, so every site
# listed here is one request per lookup, and MAX_RESULTS is shared between them.
# The names are the API's: see ALLOWED_SITES in command.py.
DEFAULT_SITES = 'telegram,gab,gettr,bitchute_video'
MAX_RESULTS = 8
MAX_OUTPUT_CHARS = 8000
HELP = {
    'DEFAULT': {
        'args': '<search term>',
        'desc': (
            'Search across alt-tech / fringe social platforms via Open '
            'Measures (Telegram, BitChute, Gab, Gettr, etc.). Free tier '
            '(~39 req/day, no auth, posts older than about six months only) '
            '— set `key` in `settings.py` for paid '
            'tier. See https://api.openmeasures.io/docs.'
        ),
    },
}
