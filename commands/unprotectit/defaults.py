#!/usr/bin/env python3

BINDS = ['@upi', '@ttp']
CHANS = ['debug']
APIURL = {
    'unprotectit':   {'url': 'https://unprotect.it/api', # The site: only used for the links to its technique pages.
                      # The project's data, as one archive of its public repository. The cache is built from it.
                      'archive': 'https://codeload.github.com/Unprotect-Project/ContributeV2/tar.gz/refs/heads/main'},
}
CACHE = 'commands/unprotectit/unprotectit.json'
MAX_TECHNIQUES = 20   # techniques in the table; a note says how many match
HELP = {
    'DEFAULT': {
        'args': None,
        'desc': 'Search the Unprotect project (unprotect.it) for techniques, code snippets and detection rules (YARA, CAPA, '
                'Sigma) that hold every word given. The techniques come as a table, at most MAX_TECHNIQUES, with a link to '
                'each page; the snippets and rules as files, 10 to a post. On its first run, the module builds a cache from '
                'the project\'s public repository, so the very first query will be slow.',
    },
    'rebuildcache': {
        'args': None,
        'desc': 'Force a rebuild of the cache: one download of the project\'s repository. Please use this sparingly.',
    },
}
