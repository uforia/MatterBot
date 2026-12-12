#!/usr/bin/env python3

# Snusbase searches leaked databases, so its answers are personal data and
# credentials of real people. For that reason this module is not bound to @ioc,
# is not offered to the AI analyst or to MCP clients, and hides passwords and
# password hashes unless SHOW_SECRETS is set. Bind it only in channels whose
# members may see such data.
BINDS = ['@snusbase', '@sb']
CHANS = ['debug']
APIURL = {
    'snusbase': {
        # The key is the activation code of a Snusbase account (https://snusbase.com/).
        'url': 'https://api.snusbase.ge/data/search',
        'key': '<your-snusbase-activation-code-here>',
    },
}
CONTENTTYPE = 'application/json'
# How many records one search shows.
ENTRIES = 20
# False: a password, hash or salt is reported as present, without its value.
SHOW_SECRETS = False
# Optional. Snusbase allows 2,048 searches every 12 hours ("Rate Limiting" in
# https://github.com/snusbase/docs.snusbase.com); 170 an hour stays under that
# in any 12 hours. Set it in settings.py to have MatterBot stop in time.
#RATELIMIT = {'per_hour': 170}
HELP = {
    'DEFAULT': {
        'args': '[email|username|ip|domain|hash|name] <search value>',
        'desc': 'Search the Snusbase leaked-database index and list the breaches and records that hold the value. An email address, IP address, domain or hash is recognised without the first word; a username or a name needs it. Passwords and hashes are hidden unless the operator sets `SHOW_SECRETS`. Example query is `@snusbase email user@example.com` or `@snusbase username jdoe`',
    },
}
