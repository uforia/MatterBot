#!/usr/bin/env python3

BINDS = ['@shodan']
CHANS = ['debug']
APIURL = {
    'shodan':   {'url': 'https://api.shodan.io',
                 'key': ['<your-api-key-here>','<another-api-key>','<yet-another-...>']}, # Set to None if no key available
}
CONTENTTYPE = 'application/json'
# The most pages of 100 results `search` reads; every page past the first costs a query credit.
MAX_PAGES = 5
HELP = {
    'DEFAULT': {
        'args': None,
        'desc': 'Query the Shodan API for various types of information. A bare IPv4 address is an `ip` '
                'lookup and a bare host name a `host` search. Every answer comes with Shodan\'s JSON '
                'as a file, so you can reuse the information and do not need to repeat queries.',
    },
    'ip': {
        'args': '<ip address>',
        'desc': 'Do a Shodan IP lookup: the host\'s names, network, location, open ports, tags and '
                'vulnerabilities, and its services as a table, red for a host Shodan tags as `c2`, '
                '`compromised` or `malware`, amber for one with vulnerabilities.',
    },
    'host': {
        'args': '<hostname>',
        'desc': 'Search Shodan\'s banners for a host name, as free text: the banners that mention it. '
                'No filter is used, so it costs no query credit.',
    },
    'credits': {
        'args': None,
        'desc': 'Display the Shodan account credits and status.',
    },
    'account': {
        'args': None,
        'desc': 'Display the Shodan account credits and status.',
    },
    'count': {
        'args': 'query:<word1,word2,...> [filters:<...,...>] [facets:<...,...>] ',
        'desc': 'The provided `word#N` fields are used to search the database of banners in Shodan, '
                'with additional options for filters and facets inside the search query using a '
                '`type:value` format for every `filter#N` entry and a list of facets in a `facets:'
                'facet#1,facet#2,...` format. Replace spaces with a comma. For example, '
                '`... count query:cobalt,strike filters:country:DE facets:org` would count '
                'the number of Cobalt Strike beacons in Germany, grouped by `organization`.\n'
                'This search does not return any host results; it only returns the '
                'total number of results that matched the query and any facet information that was '
                'requested. As a result, this method does not consume query credits.\n'
                'List of Shodan filters: [Shodan filters](https://beta.shodan.io/search/filters)\n'
                'List of Shodan facets: [Shodan facets](https://beta.shodan.io/search/facet)',
    },
    'search': {
        'args': 'query:<text1,text2,...> [filters:<...,...>] [facets:<...,...>] [limit:<#>]',
        'desc': 'The provided `text#N` fields are used to search the database of banners in Shodan, '
                'with additional options for filters and facets inside the search query using a '
                '`type:value` format for every `filter#N` entry and a list of facets in a `facets:'
                'facet#1,facet#2,...` format. Replace spaces with a comma. For example, '
                '`... search query:cobalt,strike filters:country:NL limit:200` would return the '
                'first 200 Cobalt Strike beacons in the Netherlands.\n'
                'This search returns detailed host results and consumes credits. Every 100 results '
                '(every Shodan \'page\') beyond the first will cost 1 credit.\n'
                'List of Shodan filters: [Shodan filters](https://beta.shodan.io/search/filters)\n'
                'List of Shodan facets: [Shodan facets](https://beta.shodan.io/search/facet)\n'
                'Default `limit` setting: `100` results (meaning: first page only). The table shows the first '
                'matches; the JSON files hold every page read, at most `MAX_PAGES` of them.',
    },
}

# Note: if you use multiple Shodan API keys to circumvent their API usage restrictions,
# you're probably breaking Shodan's terms of service. You're on your own.
