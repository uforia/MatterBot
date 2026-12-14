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
    from_lan = "es"
    to_lan = "en"
    if settings.TRANSLATION:
        # Install the translation package once, up front, and only when it is
        # missing. The previous code ran update_package_index() -- a network
        # fetch of the remote package index -- for every single entry, which
        # blows the module timeout once the working feeds have many entries.
        if not any(p.from_code == from_lan and p.to_code == to_lan for p in package.get_installed_packages()):
            package.update_package_index()
            packageSelection = next(filter(lambda x: x.from_code == from_lan and x.to_code == to_lan, package.get_available_packages()))
            package.install_from_path(packageSelection.download())
    errors = []
    for URL in settings.URLS:
        try:
            feed = feedutils.parse(URL, agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
        except Exception as e:
            errors.append((URL, str(e)))
            continue
        count = 0
        while count < settings.ENTRIES:
            try:
                entry = feed.entries[count]
            except IndexError:
                break  # No more entries in this feed; continue with the next URL
            count += 1
            try:
                title = entry.title
                if settings.TRANSLATION:
                    title = feedutils.translated(title, translate.translate(title, from_lan, to_lan))
                link = entry.link
                content = settings.NAME + ': [' + title + '](' + link + ')'
                for channel in settings.CHANNELS:
                    items.append([channel, content])
            except Exception:
                # A malformed or blocked entry (e.g. an anti-bot 403 page parsed
                # as junk) must not discard the items already collected.
                continue
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
