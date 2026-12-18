#!/usr/bin/env python3

NAME = "Kubernetes CVE Feed"
URL = "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml"
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "Advisories",
    "Vulnerabilities",
    "Software",
)
ADMIN_ONLY = False
ENTRIES = 10
