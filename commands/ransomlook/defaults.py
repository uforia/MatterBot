#!/usr/bin/env python3

CHANS = ['debug']
BINDS = ['@rl', '@ransomlook']
APIURL = {
    'ransomlook':   {
        'url': 'https://www.ransomlook.io/api/',
    },
}
WIDTH = 6 # Number of columns in grouped displays
# How many posts `group`, `market` and `posts` show when no count is given (at most 100).
LIMIT = 10
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<group|groups|market|markets|posts>',
        'desc': 'Query Ransomlook for information. For subcommand usage, see the specific subcommand '
                'help information.',
    },
    'group': {
        'args': '<group name> [#]',
        'desc': 'Show the last # (number) of posts by <group name>, e.g.: `@ransomlook group '
                'Conti 20`. [#] is optional and defaults to 10.',
    },
    'groups': {
        'args': None,
        'desc': 'List all groups that are being tracked.',
    },
    'market': {
        'args': '<market name> [#]',
        'desc': 'Show the last # (number) of scrapes in <market name>, e.g.: `@ransomlook market '
                'kraken 3`. [#] is optional and defaults to 10.',
    },
    'markets': {
        'args': None,
        'desc': 'List all markets that are being tracked.',
    },
    'posts': {
        'args': '[string] [#]',
        'desc': 'Show the # (default: `%s`) newest posts. If [string] is specified, show the posts among ' % (LIMIT,) +
                'the newest 100 whose group, title or description contains [string].',
    },
}
