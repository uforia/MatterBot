#!/usr/bin/env python3

NAME = "AWS Security Bulletins"
URL = "https://aws.amazon.com/security/security-bulletins/rss/feed/"
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "Advisories",
    "Vulnerabilities",
    "Vendor",
)
ADMIN_ONLY = False
# The feed is not in order of date, so all of it is looked at (28 entries in December 2026).
ENTRIES = 50
