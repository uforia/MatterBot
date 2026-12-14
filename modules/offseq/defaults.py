#!/usr/bin/env python3

NAME = "Offseq Threat Feed"
URL = "https://radar.offseq.com/rss.xml"
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "CTI",
    "Vulnerabilities"
)
ADMIN_ONLY = True
ENTRIES = 10
# Its pages carry a 1200x630 preview picture: with previews, every post takes up a screen.
LINK_PREVIEWS = False
