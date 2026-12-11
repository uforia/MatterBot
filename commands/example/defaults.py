#!/usr/bin/env python3

BINDS = ['hello', 'hi', 'hiya', 'howdi', 'greetings']
CHANS = ['debug']
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': None,
        'desc': 'The bot will reply to your greeting!',
    },
}

# Optional. If the API behind your module allows only so many calls, say so, and
# MatterBot stops calling the module when the limit is used up instead of letting
# the API refuse each call. Use per_minute, per_hour and/or per_day. An operator
# on another plan overrides this in settings.py.
#RATELIMIT = {'per_minute': 4, 'per_day': 500}
# If the module picks one of several API keys per call, give the limit of ONE key
# and the number of keys:
#RATELIMIT = {'per_minute': 4, 'per_day': 500, 'keys': len(APIURL['example']['key'])}

# Optional. How long a result may be reused for the AI analyst and MCP clients,
# in seconds. Leave it out for the default from config.yaml; 0 means never.
#CACHE_SECONDS = 3600
