#!/usr/bin/env python3

# Not `@feeds`: that one lists the feeds (Matterbot.feedcmds).
BINDS = ['@feedsearch']
CHANS = ['debug']
HELP = {
    'DEFAULT': {
        'args': '<indicator, CVE or ATT&CK technique>',
        'desc': 'Find the feed posts that mentioned a CVE (`CVE-2021-44228`) or an ATT&CK '
                'technique (`T1059`, `T1059.001`), newest first. A technique also finds its '
                'sub-techniques. For the feeds named in Modules.feedstore_articles, also the '
                'IP addresses, domains, URLs and hashes their articles published. Searches the '
                'posts matterfeed sent since the feed store was switched on (Modules.feedstore), '
                'as far back as Modules.feedstore_days.',
    },
}
# How many posts an answer lists; it says how many more there are.
RESULTS = 10
# The store is a local file: nothing to save by reusing an answer, and a reused
# one would miss the posts sent since.
CACHE_SECONDS = 0
