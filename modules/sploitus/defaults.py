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
# Say whether the CVE is in CISA's Known Exploited Vulnerabilities catalog, and
# its EPSS score (FIRST: the chance of exploitation in the next 30 days). Shown
# only: the filter above still goes by CVSS. Looked up when an entry is first
# seen and kept with it, so a post's text does not change while it is in the feed.
KEV = True
EPSS = True
