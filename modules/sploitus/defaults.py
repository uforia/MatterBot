#!/usr/bin/env python3

NAME = "Sploitus Exploits"
URL = "https://sploitus.com/rss"
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "Exploits",
)
ADMIN_ONLY = False
ENTRIES = 10
FILTER = True # Filter entries for cvss scores
# Name each exploit's GitHub repository, read once from its page and kept in
# sploitus.repos.json. Several new exploits for one CVE are one post either way.
REPOS = True
