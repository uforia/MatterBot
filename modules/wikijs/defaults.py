#!/usr/bin/env python3

NAME = "<name of your WikiJS instance>"
CHANNELS = (
    "<your WikiJS output channel on Mattermost>",
)
API = "<wiki URL>" # /graphql will be added automatically
TOPICS = (
    "General",
)
ADMIN_ONLY = True
TOKEN = "<bearer token for your API access"

# This module logs in to its source, so the feed store (Modules.feedstore) does
# not keep its posts, unless Modules.feedstore_private names it.
LOGS_IN = True
