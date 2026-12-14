#!/usr/bin/env python3

NAME = "Ransomware Data Leak"
CHANNELS = (
    "newsfeed",
)
HISTORY = "history.cache"
URL = "<URL-to-JSONs>"
AUTH = {
    'username': None,
    'password': None,
}
RENAMES = {
    'x_2': 'x',
}
ENTRIES = 100
TOPICS = (
    "CTI",
)
ADMIN_ONLY = False

# This module logs in to its source, so the feed store (Modules.feedstore) does
# not keep its posts, unless Modules.feedstore_private names it.
LOGS_IN = True

# This module posts from leak sites, whose text the attackers write: the
# articles behind its posts are never read (Modules.feedstore_articles).
LEAK_SITE = True
