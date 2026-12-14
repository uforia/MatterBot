#!/usr/bin/env python3

NAME = "Ransomware Activity tracker"
URL = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "CTI",
)
ADMIN_ONLY = False
ENTRIES = 20
HISTORY = "ransomwatch.cache"

# This module posts from leak sites, whose text the attackers write: the
# articles behind its posts are never read (Modules.feedstore_articles).
LEAK_SITE = True
