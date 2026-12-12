#!/usr/bin/env python3

BINDS = ['@4plebs']
CHANS = ['debug']
APIURL = {
    'fourplebs':
        {
            'url': 'https://archive.4plebs.org/_/api/chan/search/',
            'archive': 'https://archive.4plebs.org/',
            'key': None, # Not needed: the search API is public, but allows only a few requests a minute
        },
}
CONTENTTYPE = 'application/json'
BOARDS = ['pol'] # Board short names searched, e.g. ['pol', 'x']; see https://archive.4plebs.org/_/articles/faq/
LIMIT = 5 # Posts shown per search
EXCERPT = 160 # Characters of each post shown
HELP = {
    'DEFAULT': {
        'args': '<search text>',
        'desc': 'Search the 4plebs archive of 4chan boards (by default /pol/) for posts that contain the text, such as a handle, a domain or a leak name. Shows the date, a short excerpt and a link to the post for the newest matches. 4chan posts are anonymous and often offensive; the excerpts are shown as posted. Use "exact phrase", a|b for either word and -word to exclude a word. Example query is `@4plebs mattermost`',
    },
}
