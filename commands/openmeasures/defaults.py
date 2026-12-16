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
# The platforms searched. The API takes one site per request, so every site
# listed here is one request per lookup, and MAX_RESULTS is shared between them.
# The names are the API's: see ALLOWED_SITES in command.py.
DEFAULT_SITES = 'telegram,gab,gettr,bitchute_video'
MAX_RESULTS = 8   # posts shown in all, shared between the sites
# Seconds a lookup waits for the sites, which are asked at once; a site that has not answered
# by then is left out with a note. MatterBot gives up on a command after
# Matterbot.command_timeout (30 seconds by default), so keep this below it.
DEADLINE = 20
HELP = {
    'DEFAULT': {
        'args': '<search term>',
        'desc': (
            'Search alt-tech and fringe platforms through Open Measures (Telegram, Gab, Gettr, '
            'BitChute and others): each post with its site, date, text and defanged address. The sites '
            'are asked at once, and a site that fails or is slow costs only its own posts. Free tier: '
            'about 39 requests a day, no key, posts older than about six months only; set `key` in '
            '`settings.py` for the paid tier. '
            'See https://api.openmeasures.io/docs.'
        ),
    },
}
