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

from argostranslate import package, translate
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils
from urllib.parse import unquote



def query(settings=None):
    if settings:
        try:
            from types import SimpleNamespace
            settings = SimpleNamespace(**settings)
        except:
            pass
    else:
        import defaults as settings
        try:
            import settings as _override
            settings.__dict__.update({k: v for k, v in vars(_override).items() if not k.startswith('__')})
        except ImportError:
            pass
    items = []
    feed = feedutils.parse(settings.URL, agent='MatterBot RSS Automation 1.0')
    from_lan = "sq"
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
    count = 0
    category = "Rekomandime"
    while count < settings.ENTRIES:
        try:
            title = feed.entries[count].title
            tags = feed.entries[count].tags
            for tag in tags:
                if category in tag['term']:
                    if settings.TRANSLATION:
                        title = feedutils.translated(title, translate.translate(title, from_lan, to_lan))
                    link = feed.entries[count].link
                    link = unquote(link)
                    content = settings.NAME + ': [' + title + '](' + link + ')'
                    for channel in settings.CHANNELS:
                        items.append([channel, content])
            count+=1
        except IndexError:
            return items # No more items
    return items

if __name__ == "__main__":
    print(query())