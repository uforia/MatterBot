#!/usr/bin/env python3

# Every module must set the CHANNELS variable to indicate where information should be sent to in Mattermost
#
# Every module must implement the query() function.
# This query() function is called by the main worker and has only one parameter: the number of historic
# items that should be returned in the list.
#
# Every module must return a list [...] with 0, 1 ... n entries
# of 2-tuples: ('<channel>', '<content>')
#
# <channel>: basically the destination channel in Mattermost, e.g. 'Newsfeed', 'Incident', etc.
# <content>: the content of the message, MD format possible

import re
import os
import sys

try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils

try:
    from feedutils import clean_description, load_settings
except ImportError:
    sys.path.append(os.path.dirname(os.path.dirname(__file__)))
    from feedutils import clean_description, load_settings


_PREFIX_RX = re.compile(r'^\s*Cyber Security (Advisory|Notification)\s*-\s*', re.I)


def entry_title(title):
    """An ABB title without "Cyber Security ... - " in front: "Advisory - <what it is about>".

    This was `title[27:]`. The feed writes that prefix in four lengths
    ("Cyber Security Advisory - " with and without extra spaces, "Cyber
    Security Notification - "), so most titles lost a first letter or kept a
    stray " - " in front.
    """
    title = ' '.join((title or '').split())
    match = _PREFIX_RX.match(title)
    if not match:
        return title
    return f'{match.group(1).capitalize()} - {title[match.end():]}'


def query(settings=None):
    settings = load_settings(settings)
    items = []
    feed = feedutils.parse(settings.URL, agent='MatterBot RSS Automation 1.0')
    count = 0
    while count < settings.ENTRIES:
        try:
            title = feed.entries[count].title
            link = feed.entries[count].link
            content = settings.NAME + ': [' + entry_title(title) + '](' + link + ')'
            if len(feed.entries[count].get('description', '')):
                content += '\n>' + clean_description(feed.entries[count].description) + '\n'
            for channel in settings.CHANNELS:
                items.append([channel, content])
            count += 1
        except IndexError:
            return items # No more items
    return items

if __name__ == "__main__":
    print(query())
