#!/usr/bin/env python3

BINDS = ['@hunterhow', '@hh']
CHANS = ['debug']
APIURL = {
    'hunterhow': {
        # Free-tier registration at https://hunter.how/. API key sent as
        # `api-key` query parameter; search query is base64-encoded.
        'url': 'https://api.hunter.how/search',
        'key': '<your-hunterhow-api-key-here>',
    },
}
CONTENTTYPE = 'application/json'
MAX_RECORDS = 8     # rows shown (Hunter.how is asked for a page of 10, 20, 50 or 100)
DAYS = 30           # how far back Hunter.how searches: start_time and end_time are required
HELP = {
    'DEFAULT': {
        'args': '<query|IP|domain>',
        'desc': (
            'Surface search via Hunter.how: the services it saw in the last '
            '`DAYS` days. Plain IP / domain input is wrapped as `ip="…"` / '
            '`domain="…"`; anything else is passed as a Hunter.how query (e.g. '
            '`port="22" && country="NL"`). Requires a free Hunter.how account '
            '(https://hunter.how/).'
        ),
    },
}
