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
import requests
from argostranslate import package, translate
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils

# USOM's services moved to siberguvenlik.gov.tr (T.C. Siber Güvenlik Başkanlığı)
# and its RSS feeds went with the old site: www.usom.gov.tr/rss/tehdit.rss now
# redirects to the documentation of an API. The security notifications are the
# API's "incident" list: {"models": [{"title": "TR-26-1744 (...)", "slug": "tr-26-1744", ...}]},
# newest first.
_SLUG_RX = re.compile(r'[a-z0-9][a-z0-9-]{0,80}')


def _title(text):
    """A notification's title as the text of a Markdown link."""
    return re.sub(r'\s+', ' ', str(text)).replace('[', '(').replace(']', ')').strip()


def query(settings=None):
    settings = feedutils.load_settings(settings)
    items = []
    with requests.get(settings.URL, headers={'User-Agent': 'MatterBot RSS Automation 1.0', 'Accept': 'application/json'},
                      timeout=(10, 30)) as response:
        if response.status_code != 200:
            raise feedutils.FeedFetchError(f'HTTP {response.status_code}')
        try:
            models = response.json().get('models')
        except (ValueError, AttributeError):
            models = None
    if not isinstance(models, list):
        raise feedutils.FeedFetchError('response is not the list of notifications')
    from_lan = "tr"
    to_lan = "en"
    if settings.TRANSLATION:
        # Install the translation package once, up front, and only when it is
        # missing. The previous code ran update_package_index() -- a network
        # fetch of the remote package index -- for every entry, which blows the
        # module timeout once a feed has many entries.
        if not any(p.from_code == from_lan and p.to_code == to_lan for p in package.get_installed_packages()):
            package.update_package_index()
            packageSelection = next(filter(lambda x: x.from_code == from_lan and x.to_code == to_lan, package.get_available_packages()))
            package.install_from_path(packageSelection.download())
    for model in models[:settings.ENTRIES]:
        if not isinstance(model, dict):
            continue
        slug, title = str(model.get('slug') or ''), model.get('title')
        # The slug becomes part of a link: only what a slug is made of.
        if not title or not _SLUG_RX.fullmatch(slug):
            continue
        if settings.TRANSLATION:
            title = feedutils.translated(str(title), translate.translate(str(title), from_lan, to_lan))
        content = settings.NAME + ': [' + _title(title) + '](' + settings.DETAILURL + slug + ')'
        for channel in settings.CHANNELS:
            items.append([channel, content])
    return items

if __name__ == "__main__":
    print(query())
