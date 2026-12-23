#!/usr/bin/env python3

BINDS = ['@triage', '@tr']
CHANS = ['debug']
APIURL = {
    'triage':   {
                    'url': 'https://private.tria.ge/api/v0/', # Set to https://tria.ge/api/v0/ for the public API
                    'key': None, # Set to your own key (required!)
                    'apilimit': 200, # Default max API limit
                    'limit': 1000, # Hard limit on number of results,
                },
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<tria.ge search pattern>',
        'desc': 'Query the Triage API for various types of information. Searches somewhat follow the format as laid out by '
                'the [Tria.ge documentation](https://tria.ge/docs/cloud-api/search/#search-operators). Two fields can be '
                'specified: `query:...` and `filter:...`. `query:` can be any of the type `MD5`, `SHA1`, `SHA256`, '
                '`SHA512`, `URL`, `IPv4`, `IPv6`, `Domain/Host`, or a `BTC/ETH/DASH/XMR/XNO (Nano)` cryptocoin wallet string - the bot will auto-detect this. '
                'For example: `query:5ff465afaabcbf0150d1a3ab2c2e74f3a4426467 filter:family:wannacry and from:2024-08-03 '
                'to:2024-08-06` will show all entries related to the given hash, matching the family and within the given timespan. '
                'A value without `query:` is the query. A search shows the samples it finds as a table, the first ten, with the '
                'rest in a JSON file. A sample ID (`query:261201-abcd123456`) shows its overview report: the score, red from 8 '
                'and amber from 6, the family, the ATT&CK techniques, the malware configuration (C2s, botnet, mutexes), '
                'the network indicators and the signatures, worst first; the report is attached as JSON, and the sample file '
                'itself as a `.bin` file: live malware.',
    },
}