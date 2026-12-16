#!/usr/bin/env python3

BINDS = ['@tweetfeed']
CHANS = ['debug']
# You can change the 'week' part of the APIURL to a different timeframe, if so desired.
APIURL = {
    'tweetfeed':   {'url': 'https://api.tweetfeed.live/v1/week',}
}
# The most IOCs shown; with more, all of them are attached as JSON.
LIMIT = 20
HELP = {
    'DEFAULT': {
        'args': '<IP, domain, URL, SHA256, MD5 or tag>',
        'desc': 'Search the IOCs TweetFeed collected from X in the last 7 days for the given IP, domain, URL, '
                'SHA256, MD5 or tag (at least four characters), in the value or its tags. The period is the '
                'end of `url` in the config file: `today`, `week` or `month`.',
    },
}