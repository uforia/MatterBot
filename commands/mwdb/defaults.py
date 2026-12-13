#!/usr/bin/env python3

BINDS = ['@mwdb', '@ioc']
CHANS = ['debug']
APIURL = {
    'mwdb':   {
        'url': 'https://mwdb.cert.pl/api/',
        'key': None,
    },
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<blob|hash|multi>',
        'desc': 'Query MWDB for a hash, or for the text blobs that hold one or more words, and display the results.',
    },
    'blob': {
        'args': '<text>',
        'desc': 'Query MWDB for text blobs containing <text>.',
    },
    'hash': {
        'args': '<MD5|SHA1|SHA256|SHA512>',
        'desc': 'Query MWDB for the file, config or text blob with the given hash. For a file, a ZIP of the sample is attached if the API key may download it.',
    },
    'multi': {
        'args': '<word> [<word>] ...',
        'desc': 'Query MWDB for the text blobs that hold any of the given words (its \'multi\' search). This is what several words, or one word that is not a hash, do without a subcommand.',
    },
}
