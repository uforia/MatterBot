#!/usr/bin/env python3

NAME = "CERT Türkiye Cumhuriyeti (USOM)"
URL = "https://siberguvenlik.gov.tr/api/incident/index"   # Security notifications, as JSON (the RSS feeds are gone)
DETAILURL = "https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/"   # A notification's page: this, then its slug
CHANNELS = (
    "newsfeed",
)
TOPICS = (
    "Advisories",
    "Government",
    "Vulnerabilities"
)
ENTRIES = 10
TRANSLATION = True
ADMIN_ONLY = False