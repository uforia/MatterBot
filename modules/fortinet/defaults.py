#!/usr/bin/env python3

NAME = "Fortinet PSIRT/Threat Research Blogs"
URLS = (
    "https://feeds.fortinet.com/fortinet/blog/psirt", 
    "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "https://filestore.fortinet.com/fortiguard/rss/outbreakalert.xml",
    "https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml",
    "https://feeds.fortinet.com/fortinet/blog/threat-research"
)
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "Advisories",
    "CTI",
    "Vendor",
    "Vulnerabilities"
)
ENTRIES = 10
FILTER = False # Filter entries for cvss scores (pretty noisy)
# With FILTER on: an entry whose page has a CVSS score is posted when the score
# meets opencve's ADVISORYTHRESHOLD. The blog feeds and some advisories have no
# score at all; True posts those, False drops them.
POST_UNSCORED = True
ADMIN_ONLY = False