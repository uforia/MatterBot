#!/usr/bin/env python3

NAME = "Red Hat Product Advisories"
URL = "https://security.access.redhat.com/data/meta/v1/rhsa.rss"
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "Advisories",
    "CTI",
    "Software",
    "Vulnerabilities"
)
ADMIN_ONLY = False
ENTRIES = 10
